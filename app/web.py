import functools
import os
import re
import secrets
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)
from flask_login import (LoginManager, UserMixin, current_user, login_required, login_user,
                         logout_user)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import creds
import devices
import devplus
import feedback
import guac
import updater
import alarms
import notify
import summary
import guest
import hostctl
import i18n
import json
import mailer
import report
import roles
import vc
import xlsx_export
from db import DB, epoch_ms
from metrics import ENTITY_LABELS, HOST_COLS, LABELS, VM_COLS

TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Europe/Istanbul"))
ROLES = {"admin": "Yönetici", "operator": "Operatör", "viewer": "İzleyici"}
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}
SEVERITY = {"warning": "Uyarı", "critical": "Kritik"}
ACTIONS = {
    "power_on": "Aç", "power_off": "Kapat (zorla)", "reset": "Reset (zorla)",
    "suspend": "Askıya al", "shutdown_guest": "İşletim sistemini kapat",
    "reboot_guest": "İşletim sistemini yeniden başlat", "snapshot_create": "Snapshot al",
    "snapshot_revert": "Snapshot'a dön", "snapshot_delete": "Snapshot sil",
    "export_xlsx": "Excel'e aktar", "report_csv": "Rapor (CSV)", "report_pdf": "Rapor (PDF)",
    "rule_scope": "Kural kapsamı", "vm_alarm_settings": "VM alarm ayarları",
    "cred_create": "Kimlik bilgisi ekle", "cred_update": "Kimlik bilgisi güncelle", "cred_delete": "Kimlik bilgisi sil",
    "monitor_config": "VM izleme ayarı", "monitor_test": "VM bağlantı testi", "monitor_checks_add": "Kontrol ekle",
    "monitor_check_delete": "Kontrol sil", "winrm_enable": "WinRM etkinleştir",
    "host_apply": "Sunucu ağ ayarı", "host_port_apply": "Panel portu değiştir",
    "host_port_confirm": "Panel portu onay", "host_port_cancel": "Panel portu geri al", "host_confirm": "Sunucu ayarı onay", "host_cancel": "Sunucu ayarı geri al",
    "vcenter_create": "vCenter ekle", "vcenter_update": "vCenter güncelle", "vcenter_delete": "vCenter sil",
    "device_create": "Cihaz ekle", "device_update": "Cihaz güncelle", "device_delete": "Cihaz sil",
    "device_test": "Cihaz bağlantı testi", "device_check_delete": "Cihaz kontrolü sil",
    "license_create": "Lisans ekle", "license_update": "Lisans güncelle", "license_delete": "Lisans sil",
    "teams_test": "Teams test mesajı", "summary_send": "Özet raporu gönder",
    "update_check": "Güncellemeleri denetle (GitHub)", "update_apply": "Güncelleme yükle",
    "setup_finish": "İlk kurulum", "host_setup_apply": "İlk kurulum (sunucu)",
}
A_COLS = ("a.id, a.rule_id, a.check_id, a.entity_type, a.moid, a.entity_name, a.value, a.cur_value, a.threshold, "
          "a.detail, a.started_at, a.resolved_at, COALESCE(r.name, a.rule_name) rule_name, "
          "COALESCE(r.severity, a.severity) severity")
RANGES = {
    "1h": (60, "", 0), "6h": (360, "", 0), "24h": (1440, "", 0),
    "7d": (10080, "_5m", 0), "30d": (43200, "_5m", 1800),
    "90d": (129600, "_5m", 7200), "365d": (525600, "_5m", 21600),
}

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_NAME="volnetup_session",
    REMEMBER_COOKIE_NAME="volnetup_remember",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
    REMEMBER_COOKIE_DURATION=60 * 60 * 24 * 7,
    REMEMBER_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE="Lax",
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Devam etmek için giriş yapın."
login_manager.login_message_category = "info"


def db():
    if "db" not in g:
        g.db = DB()
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


class User(UserMixin):
    def __init__(self, row):
        self.id = str(row["id"])
        self.username = row["username"]
        self.role = row["role"]
        self.lang = row.get("lang")

    def can(self, role):
        return ROLE_LEVEL.get(self.role, 0) >= ROLE_LEVEL[role]


@login_manager.user_loader
def load_user(uid):
    row = db().one("SELECT * FROM users WHERE id=%s AND active=1", (uid,))
    return User(row) if row else None


def require(role):
    def deco(fn):
        @functools.wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if not current_user.can(role):
                if request.path.startswith("/api/"):
                    return jsonify(error="Bu işlem için yetkiniz yok"), 403
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


SETUP_OPEN = {"static", "healthz", "favicon", "app_js", "set_lang", "setup_page", "api_setup_info", "api_setup_check", "api_setup_finish",
              "api_setup_smtp_test", "api_setup_vcenter_test", "api_setup_port"}


def setup_required():
    if "setup_required" not in g:
        try:
            g.setup_required = db().get_setting("setup_required", "0") == "1"
        except Exception:
            g.setup_required = False
    return g.setup_required


@app.before_request
def _setup_gate():
    if request.endpoint in SETUP_OPEN or not setup_required():
        return None
    if request.path.startswith("/api/"):
        return jsonify(error="İlk kurulum tamamlanmadı"), 403
    return redirect(url_for("setup_page"))


@app.before_request
def _csrf_protect():
    if request.method == "POST":
        tok = request.headers.get("X-CSRF-Token") or request.form.get("_csrf")
        if not tok or tok != session.get("_csrf"):
            if request.path.startswith("/api/"):
                return jsonify(error="Oturum doğrulaması başarısız, sayfayı yenileyin"), 400
            flash("Oturum doğrulaması başarısız, lütfen tekrar deneyin.", "error")
            return redirect(request.full_path if request.path == "/login" else (request.referrer or url_for("dashboard")))


LANG_COOKIE = "vmmon_lang"


def get_lang():
    if "lang" not in g:
        lang = None
        try:
            if current_user.is_authenticated and getattr(current_user, "lang", None):
                lang = current_user.lang
        except Exception:
            lang = None
        lang = lang or request.cookies.get(LANG_COOKIE) or i18n.best_lang(request.headers.get("Accept-Language"))
        g.lang = i18n.norm(lang)
    return g.lang


def T(s):
    return i18n.text(s, get_lang())


@app.route("/lang/<code>")
def set_lang(code):
    code = i18n.norm(code)
    if current_user.is_authenticated:
        db().x("UPDATE users SET lang=%s WHERE id=%s", (code, current_user.id))
    nxt = request.args.get("next") or request.referrer or "/"
    if not nxt.startswith("/") or nxt.startswith("//"):
        from urllib.parse import urlparse
        u = urlparse(nxt)
        nxt = (u.path or "/") + (("?" + u.query) if u.query else "")
    resp = redirect(nxt)
    resp.set_cookie(LANG_COOKIE, code, max_age=365 * 86400, samesite="Lax", secure=request.is_secure, httponly=True)
    return resp


_APPJS = {}


@app.route("/app.<lang>.js")
def app_js(lang):
    lang = i18n.norm(lang)
    path = os.path.join(app.static_folder, "app.js")
    mt = os.path.getmtime(path)
    if _APPJS.get(lang, (None,))[0] != mt:
        with open(path, encoding="utf-8") as f:
            _APPJS[lang] = (mt, i18n.js(f.read(), lang))
    resp = Response(_APPJS[lang][1], mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


def _translate_response(resp):
    if request.endpoint in ("static", "app_js") or resp.direct_passthrough or resp.is_streamed:
        return resp
    try:
        lang = get_lang()
    except Exception:
        return resp
    if lang == "tr":
        return resp
    ct = resp.mimetype or ""
    if ct == "text/html":
        resp.set_data(i18n.html(resp.get_data(as_text=True), lang))
    elif ct == "application/json":
        resp.set_data(i18n.json_bytes(resp.get_data(), lang))
    return resp


@app.after_request
def _headers(resp):
    resp = _translate_response(resp)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


def audit(action, target, detail="", result="OK"):
    try:
        db().x("INSERT INTO audit_log (ts, username, ip, action, target, detail, result) "
               "VALUES (UTC_TIMESTAMP(), %s, %s, %s, %s, %s, %s)",
               (current_user.username if current_user.is_authenticated else None,
                request.remote_addr, action, target, detail, str(result)[:255]))
    except Exception:
        pass


def local(dt, fmt="%d.%m.%Y %H:%M:%S"):
    if not dt:
        return "-"
    if isinstance(dt, str):
        dt = datetime.strptime(dt, "%Y-%m-%d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc).astimezone(TZ).strftime(fmt)


def num(v, d=1):
    try:
        v = float(v)
    except Exception:
        return "-"
    s = f"{v:,.{d}f}"
    try:
        if get_lang() == "en":
            return s
    except Exception:
        pass
    return s.replace(",", "X").replace(".", ",").replace("X", ".")


app.jinja_env.filters["local"] = local
app.jinja_env.filters["num"] = num


def _vc_label():
    try:
        rows = db().q("SELECT name FROM vcenters WHERE enabled=1 ORDER BY id")
    except Exception:
        return ""
    if len(rows) == 1:
        return rows[0]["name"]
    return f"{len(rows)} vCenter" if rows else "vCenter tanımlı değil"


def vc_names():
    return {r["id"]: r["name"] for r in db().q("SELECT id, name FROM vcenters ORDER BY id")}


def _vc_ctx():
    try:
        names = vc_names() if current_user.is_authenticated else {}
    except Exception:
        names = {}
    hp = pp = None
    try:
        if current_user.is_authenticated and current_user.can("admin"):
            st = hostctl.status()
            hp = st.get("pending")
            pp = (st.get("web") or {}).get("pending")
            if pp and pp.get("state") != "pending":
                pp = None
    except Exception:
        hp = pp = None
    return {"VCS": names, "MULTI_VC": len(names) > 1, "HOST_PENDING": hp, "PORT_PENDING": pp}


@app.context_processor
def _ctx():
    status = {}
    if current_user.is_authenticated:
        d = db()
        last_ok = d.get_setting("collector_last_ok")
        status = {
            "last_ok": local(last_ok) if last_ok else None,
            "error": d.get_setting("collector_last_error") or "",
            "open_alarms": d.one("SELECT COUNT(*) n FROM alarms WHERE resolved_at IS NULL")["n"],
            "dev_bad": d.one("SELECT COUNT(DISTINCT c.device_id) n FROM device_checks c JOIN devices v ON v.id=c.device_id "
                             "WHERE v.enabled=1 AND c.enabled=1 AND c.status='crit'")["n"],
            "lic_bad": d.one("SELECT (SELECT COUNT(*) FROM licenses WHERE status IN ('warn','crit')) + "
                             "(SELECT COUNT(*) FROM device_checks c JOIN devices v ON v.id=c.device_id WHERE v.enabled=1 "
                             "AND c.enabled=1 AND c.type IN ('cert','forti_lic') AND c.status IN ('warn','crit')) n")["n"],
        }
        if last_ok:
            age = (datetime.now(timezone.utc).replace(tzinfo=None)
                   - datetime.strptime(last_ok, "%Y-%m-%d %H:%M:%S")).total_seconds()
            status["stale"] = age > 120
    return {"csrf_token": csrf_token, "LANG": get_lang(), "LANG_NAMES": i18n.LANG_NAMES, "ROLES": ROLES, "SEVERITY": SEVERITY,
            "ENTITY_LABELS": ENTITY_LABELS, "LABELS": LABELS, "status": status,
            "vcenter": _vc_label(), **_vc_ctx()}


def latest(table, cols):
    rows = db().q(
        f"SELECT m.moid, {', '.join('m.' + c for c in cols)}, m.ts FROM {table} m JOIN "
        f"(SELECT moid, MAX(ts) mts FROM {table} WHERE ts > UTC_TIMESTAMP() - INTERVAL 3 MINUTE "
        f"GROUP BY moid) l ON m.moid=l.moid AND m.ts=l.mts")
    return {r["moid"]: r for r in rows}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        row = db().one("SELECT * FROM users WHERE username=%s AND active=1", (u,))
        if row and check_password_hash(row["password_hash"], p):
            session.clear()
            session.permanent = True
            remember = request.form.get("remember") == "1"
            ck = request.cookies.get(LANG_COOKIE)
            if ck in i18n.LANGS:
                row["lang"] = ck
            login_user(User(row), remember=remember)
            db().x("UPDATE users SET last_login=UTC_TIMESTAMP(), lang=COALESCE(%s, lang) WHERE id=%s",
                   (ck if ck in i18n.LANGS else None, row["id"]))
            audit("login", u, "beni hatırla (7 gün)" if remember else "")
            if setup_required():
                return redirect(url_for("setup_page"))
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        audit("login_failed", u, result="FAIL")
        flash("Kullanıcı adı veya şifre hatalı.", "error")
    return render_template("login.html", first_run=setup_required())


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("logout", current_user.username)
    session.clear()
    logout_user()
    return redirect(url_for("login"))


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    if request.method == "POST":
        row = db().one("SELECT * FROM users WHERE id=%s", (current_user.id,))
        cur, new, new2 = (request.form.get(k, "") for k in ("current", "new", "new2"))
        if not check_password_hash(row["password_hash"], cur):
            flash("Mevcut şifre hatalı.", "error")
        elif len(new) < 8:
            flash("Yeni şifre en az 8 karakter olmalı.", "error")
        elif new != new2:
            flash("Yeni şifreler eşleşmiyor.", "error")
        else:
            db().x("UPDATE users SET password_hash=%s WHERE id=%s",
                   (generate_password_hash(new), current_user.id))
            audit("password_change", current_user.username)
            flash("Şifreniz değiştirildi.", "ok")
            return redirect(url_for("account"))
    return render_template("account.html")


@app.route("/")
@login_required
def dashboard():
    d = db()
    vms = d.q("SELECT moid, name, power_state, num_cpu FROM vms WHERE present=1 AND is_template=0")
    vm_names = {v["moid"]: v["name"] for v in vms}
    counts = {
        "vms": len(vms),
        "on": sum(1 for v in vms if v["power_state"] == "poweredOn"),
        "vcpu": sum(v["num_cpu"] or 0 for v in vms if v["power_state"] == "poweredOn"),
    }
    hosts = d.q("SELECT * FROM hosts WHERE present=1 ORDER BY cluster, name")
    hl = latest("host_metrics", HOST_COLS)
    for h in hosts:
        h["m"] = hl.get(h["moid"], {})
    dss = d.q("SELECT * FROM datastores WHERE present=1 ORDER BY name")
    for ds in dss:
        ds["used_pct"] = ((ds["capacity_gb"] - ds["free_gb"]) / ds["capacity_gb"] * 100) if ds["capacity_gb"] else 0
    tops = {}
    for key in ("ready_pct", "cpu_pct", "disk_lat_ms", "mem_pct", "balloon_mb", "net_rx_kbps"):
        rows = d.q(f"SELECT moid, AVG({key}) v FROM vm_metrics WHERE ts > UTC_TIMESTAMP() - INTERVAL 5 MINUTE "
                   f"GROUP BY moid HAVING v IS NOT NULL ORDER BY v DESC LIMIT 10")
        tops[key] = [{"moid": r["moid"], "name": vm_names.get(r["moid"], r["moid"]), "v": r["v"]} for r in rows]
    alarms = d.q(f"SELECT {A_COLS} FROM alarms a LEFT JOIN alarm_rules r ON r.id=a.rule_id "
                 "WHERE a.resolved_at IS NULL ORDER BY COALESCE(r.severity, a.severity)='critical' DESC, "
                 "a.started_at DESC LIMIT 15")
    devs = _dev_list(d)
    dsum = {k: sum(1 for x in devs if (x["worst"] or "pending") == k) for k in ("crit", "warn", "ok", "unknown", "pending", "off")}
    bad = sorted([x for x in devs if x["worst"] in ("crit", "warn")], key=lambda x: (x["worst"] != "crit", x["name"]))
    vm_list = [{"moid": v["moid"], "name": v["name"]} for v in sorted(vms, key=lambda v: (v["name"] or "").lower())]
    host_list = [{"moid": h["moid"], "name": h["name"]} for h in hosts]
    upd = hostctl.update_state() if current_user.can("admin") else None
    upd_fail = upd if upd and upd.get("state") == "failed" and not upd.get("ack") else None
    return render_template("dashboard.html", upd_fail=upd_fail, counts=counts, hosts=hosts, dss=dss, tops=tops, alarms=alarms,
                           favs=favorite_vms(d), fav_devs=[x for x in devs if x["fav"]], dev_n=len(devs), dsum=dsum,
                           dev_bad=bad[:10], vm_list=vm_list, host_list=host_list, LAYOUT=dash_layout(d),
                           CATALOG=DASH_WIDGETS, DEV_ST={"crit": "Kritik", "warn": "Uyarı", "unknown": "Bilinmiyor",
                                                         "pending": "Bekliyor", "ok": "Normal", "off": "İzleme kapalı"})


DASH_WIDGETS = {
    "stat_vms": ("Sanal makine", 3, 2, False), "stat_vcpu": ("Açık VM vCPU", 3, 2, False),
    "stat_hosts": ("Host", 3, 2, False), "stat_alarms": ("Aktif alarm", 3, 2, False),
    "hosts": ("Host'lar", 6, 5, False), "datastores": ("Datastore'lar", 6, 5, False),
    "alarms": ("Aktif alarmlar", 12, 4, False),
    "top_ready_pct": ("CPU Ready", 4, 5, False), "top_cpu_pct": ("CPU kullanımı", 4, 5, False),
    "top_disk_lat_ms": ("Disk gecikmesi", 4, 5, False), "top_mem_pct": ("RAM kullanımı", 4, 5, False),
    "top_balloon_mb": ("Ballooning", 4, 5, False), "top_net_rx_kbps": ("Ağ alınan", 4, 5, False),
    "fav_vms": ("Favori sanal makineler", 12, 4, False), "fav_devs": ("Favori cihazlar", 12, 4, False),
    "dev_summary": ("Cihaz durum özeti", 4, 5, False),
    "chart_total": ("Toplam CPU / RAM", 6, 5, False), "chart_entity": ("VM / host grafiği", 4, 5, True),
}
DASH_DEFAULT = [
    ("stat_vms", 0, 0), ("stat_vcpu", 3, 0), ("stat_hosts", 6, 0), ("stat_alarms", 9, 0),
    ("hosts", 0, 2), ("datastores", 6, 2), ("alarms", 0, 7),
    ("top_ready_pct", 0, 11), ("top_cpu_pct", 4, 11), ("top_disk_lat_ms", 8, 11),
    ("top_mem_pct", 0, 16), ("top_balloon_mb", 4, 16), ("top_net_rx_kbps", 8, 16), ("fav_vms", 0, 21),
]


def _dash_default():
    return [{"i": t, "t": t, "x": x, "y": y, "w": DASH_WIDGETS[t][1], "h": DASH_WIDGETS[t][2]} for t, x, y in DASH_DEFAULT]


def _dash_clean(items):
    if not isinstance(items, list) or len(items) > 60:
        raise ValueError("Geçersiz panel düzeni")
    out, seen, types = [], set(), set()
    for it in items:
        if not isinstance(it, dict):
            continue
        t = it.get("t")
        if t not in DASH_WIDGETS or (t in types and not DASH_WIDGETS[t][3]):
            continue
        i = str(it.get("i") or t)[:40]
        if not re.match(r"^[\w-]+$", i) or i in seen:
            continue
        try:
            x, y, w, h = (max(0, min(int(it.get(k, 0)), 200)) for k in ("x", "y", "w", "h"))
        except (TypeError, ValueError):
            continue
        w, h, x = max(1, min(w, 12)), max(1, min(h, 30)), min(x, 11)
        c = None
        if t == "chart_entity":
            cfg = it.get("c") or {}
            if cfg.get("et") in ("vm", "host") and isinstance(cfg.get("moid"), str) and 0 < len(cfg["moid"]) <= 64:
                c = {"et": cfg["et"], "moid": cfg["moid"], "name": str(cfg.get("name") or "")[:255]}
        out.append({"i": i, "t": t, "x": x, "y": y, "w": w, "h": h, **({"c": c} if c else {})})
        seen.add(i)
        types.add(t)
    return out


def dash_layout(d):
    raw = d.get_setting("dash_layout")
    if raw:
        try:
            return _dash_clean(json.loads(raw))
        except ValueError:
            pass
    return _dash_default()


@app.route("/api/dashboard/layout", methods=["POST"])
@require("admin")
def api_dash_layout():
    body = request.get_json(silent=True) or {}
    d = db()
    if body.get("reset"):
        d.x("DELETE FROM settings WHERE k='dash_layout'")
        audit("dashboard_layout", "varsayılan")
        return jsonify(ok=True, layout=_dash_default())
    try:
        items = _dash_clean(body.get("layout"))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    d.set_setting("dash_layout", json.dumps(items, ensure_ascii=False))
    return jsonify(ok=True, layout=items)


@app.route("/api/update")
@require("admin")
def api_update():
    d = db()
    info = updater.latest(d)
    st = hostctl.status()
    return jsonify(current=updater.current(), latest=info, available=updater.available(d),
                   agent=st.get("online"), agent_version=st.get("agent"), state=hostctl.update_state())


@app.route("/api/update/check", methods=["POST"])
@require("admin")
def api_update_check():
    d = db()
    try:
        info = updater.check(d)
    except RuntimeError as e:
        return jsonify(error=str(e)), 502
    audit("update_check", info.get("tag") or "-")
    return jsonify(ok=True, latest=info, available=updater.available(d), current=updater.current())


@app.route("/api/update/apply", methods=["POST"])
@require("admin")
def api_update_apply():
    d = db()
    info = updater.latest(d)
    if not updater.available(d):
        return jsonify(error="Kurulacak yeni bir sürüm yok"), 400
    st = hostctl.status()
    if st.get("online") and updater.vtuple(st.get("agent")) < (1, 3):
        return jsonify(error="Sunucu yardımcı servisi (vmmon-hostagent) bu özellik için eski; önce güncellenmeli"), 400
    try:
        rid = hostctl.send("update_apply", {"tag": info["tag"]})
    except RuntimeError as e:
        return jsonify(error=str(e)), 400
    r = hostctl.wait_result(rid, timeout=30)
    if not r:
        return jsonify(error="Sunucu yardımcı servisi yanıt vermedi"), 504
    if r.get("state") == "error":
        return jsonify(error=r.get("message")), 400
    audit("update_apply", info["tag"], f"{updater.current()} -> {info['tag']}")
    return jsonify(ok=True, message=r.get("message"))


@app.route("/api/update/ack", methods=["POST"])
@require("admin")
def api_update_ack():
    try:
        hostctl.send("update_ack")
    except RuntimeError as e:
        return jsonify(error=str(e)), 400
    return jsonify(ok=True)


@app.route("/api/feedback", methods=["POST"])
@login_required
def api_feedback():
    if (request.content_length or 0) > 1_600_000:
        return jsonify(error="Ekran görüntüsü en fazla 1 MB olabilir"), 413
    data = request.get_json(silent=True) or {}
    try:
        f, img, img_name = feedback.clean(data)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    d = db()
    page = str(data.get("page") or "")[:500]
    fid = d.x("INSERT INTO feedback (user_id, username, name, email, phone, category, priority, subject, message, page, server, "
        "image, image_name) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (current_user.id, current_user.username, f["name"], f["email"], f["phone"] or None, f["category"], f["priority"],
         f["subject"], f["message"], page, request.host, img, img_name))
    row = d.one("SELECT * FROM feedback WHERE id=%s", (fid,))
    try:
        feedback.send_row(d, row)
        d.x("UPDATE feedback SET sent_at=UTC_TIMESTAMP(), image=NULL WHERE id=%s", (fid,))
        audit("feedback", f["subject"], feedback.CATS[f["category"]])
        return jsonify(ok=True, sent=True)
    except Exception as e:
        d.x("UPDATE feedback SET tries=1, error=%s WHERE id=%s", (str(e)[:500], fid))
        audit("feedback", f["subject"], f"kaydedildi, gönderilemedi: {e}", result="HATA")
        return jsonify(ok=True, sent=False)


@app.route("/api/dashboard/total")
@login_required
def api_dash_total():
    rng = request.args.get("range", "1h")
    minutes, suffix, bucket = {"1h": (60, "", 60), "6h": (360, "", 180), "24h": (1440, "", 600),
                               "7d": (10080, "_5m", 3600)}.get(rng, (60, "", 60))
    rows = db().q(
        f"SELECT FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(m.ts)/{bucket})*{bucket}) t, "
        f"SUM(m.cpu_pct * h.cpu_cores * h.cpu_mhz) / NULLIF(SUM(CASE WHEN m.cpu_pct IS NULL THEN 0 ELSE h.cpu_cores * h.cpu_mhz END), 0) cpu, "
        f"SUM(m.mem_pct * h.mem_mb) / NULLIF(SUM(CASE WHEN m.mem_pct IS NULL THEN 0 ELSE h.mem_mb END), 0) mem "
        f"FROM host_metrics{suffix} m JOIN hosts h ON h.moid=m.moid AND h.present=1 "
        f"WHERE m.ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE GROUP BY 1 ORDER BY 1", (minutes,))
    return jsonify(ts=[epoch_ms(r["t"]) for r in rows],
                   series={"cpu_pct": [None if r["cpu"] is None else round(float(r["cpu"]), 2) for r in rows],
                           "mem_pct": [None if r["mem"] is None else round(float(r["mem"]), 2) for r in rows]})


@app.route("/vms")
@login_required
def vms_page():
    hosts = db().q("SELECT moid, name FROM hosts WHERE present=1 ORDER BY name")
    d = db()
    return render_template("vms.html", hosts=hosts, GUAC=guac.enabled(d) and current_user.can("operator"),
                           GUAC_MODE=d.get_setting("guac_mode", "tab") or "tab")


@app.route("/api/vms")
@login_required
def api_vms():
    d = db()
    vms = d.q("SELECT v.*, h.name host_name, s.muted FROM vms v LEFT JOIN hosts h ON h.moid=v.host_moid "
              "LEFT JOIN vm_alarm_settings s ON s.moid=v.moid WHERE v.present=1 ORDER BY v.name")
    lm = latest("vm_metrics", VM_COLS)
    open_al = d.q("SELECT moid, MAX(COALESCE(r.severity, a.severity)='critical') crit, COUNT(*) n FROM alarms a "
                  "LEFT JOIN alarm_rules r ON r.id=a.rule_id WHERE a.resolved_at IS NULL AND a.entity_type='vm' "
                  "GROUP BY moid")
    al = {r["moid"]: r for r in open_al}
    vcn = vc_names()
    favs = {r["moid"] for r in d.q("SELECT moid FROM vm_favorites WHERE user_id=%s", (current_user.id,))}
    mon = {r["moid"]: r for r in d.q(
        "SELECT moid, COUNT(*) n, SUM(status='ok') ok, SUM(status='warn') warn, SUM(status='crit') crit "
        "FROM vm_checks WHERE enabled=1 GROUP BY moid")}
    out = []
    for v in vms:
        m = lm.get(v["moid"], {})
        a = al.get(v["moid"])
        out.append({
            "moid": v["moid"], "name": v["name"], "power": v["power_state"], "host": v["host_name"],
            "host_moid": v["host_moid"], "vcid": v["vcenter_id"], "vc": vcn.get(v["vcenter_id"], ""), "cpu": v["num_cpu"], "mem_mb": v["mem_mb"], "ip": v["ip"],
            "os": v["guest_os"], "tools": v["tools_status"], "template": v["is_template"],
            "disk_gb": v["committed_gb"], "folder": v.get("folder") or "",
            "alarm": (2 if a and a["crit"] else 1) if a else 0, "muted": bool(v["muted"]), "fav": v["moid"] in favs,
            "mon": ({k: int(mon[v["moid"]][k] or 0) for k in ("n", "ok", "warn", "crit")} if v["moid"] in mon else None),
            **{c: m.get(c) for c in VM_COLS},
        })
    return jsonify(vms=out, multi_vc=len(vcn) > 1)


@app.route("/api/vms/<moid>/favorite", methods=["POST"])
@login_required
def api_vm_favorite(moid):
    d = db()
    if not d.one("SELECT moid FROM vms WHERE moid=%s", (moid,)):
        abort(404)
    on = bool((request.get_json(silent=True) or {}).get("on"))
    if on:
        d.x("INSERT IGNORE INTO vm_favorites (user_id, moid) VALUES (%s,%s)", (current_user.id, moid))
    else:
        d.x("DELETE FROM vm_favorites WHERE user_id=%s AND moid=%s", (current_user.id, moid))
    return jsonify(ok=True, fav=on)


def favorite_vms(d):
    rows = d.q("SELECT v.moid, v.name, v.power_state, v.num_cpu, v.mem_mb, v.ip, v.guest_os, h.name host_name "
               "FROM vm_favorites f JOIN vms v ON v.moid=f.moid AND v.present=1 LEFT JOIN hosts h ON h.moid=v.host_moid "
               "WHERE f.user_id=%s ORDER BY v.name", (current_user.id,))
    if not rows:
        return []
    lm = latest("vm_metrics", VM_COLS)
    al = {r["moid"]: r for r in d.q(
        "SELECT moid, MAX(COALESCE(r.severity, a.severity)='critical') crit, COUNT(*) n FROM alarms a "
        "LEFT JOIN alarm_rules r ON r.id=a.rule_id WHERE a.resolved_at IS NULL AND a.entity_type='vm' GROUP BY moid")}
    mon = {r["moid"]: r for r in d.q(
        "SELECT moid, COUNT(*) n, SUM(status='ok') ok, SUM(status='warn') warn, SUM(status='crit') crit "
        "FROM vm_checks WHERE enabled=1 GROUP BY moid")}
    for v in rows:
        v["m"] = lm.get(v["moid"], {})
        a = al.get(v["moid"])
        v["alarm"] = (2 if a["crit"] else 1) if a else 0
        v["alarm_n"] = a["n"] if a else 0
        c = mon.get(v["moid"])
        v["mon"] = {k: int(c[k] or 0) for k in ("n", "ok", "warn", "crit")} if c else None
    return rows


@app.route("/vm/<moid>")
@login_required
def vm_page(moid):
    vm = db().one("SELECT v.*, h.name host_name FROM vms v LEFT JOIN hosts h ON h.moid=v.host_moid "
                  "WHERE v.moid=%s", (moid,))
    if not vm:
        abort(404)
    alarms = db().q(f"SELECT {A_COLS} FROM alarms a LEFT JOIN alarm_rules r ON r.id=a.rule_id "
                    "WHERE a.moid=%s ORDER BY a.started_at DESC LIMIT 20", (moid,))
    m = latest("vm_metrics", VM_COLS).get(moid, {})
    return render_template("vm.html", vm=vm, alarms=alarms, m=m, ACTIONS=ACTIONS)


@app.route("/hosts")
@login_required
def hosts_page():
    hosts = db().q("SELECT * FROM hosts WHERE present=1 ORDER BY cluster, name")
    hl = latest("host_metrics", HOST_COLS)
    for h in hosts:
        h["m"] = hl.get(h["moid"], {})
    return render_template("hosts.html", hosts=hosts)


@app.route("/host/<moid>")
@login_required
def host_page(moid):
    host = db().one("SELECT * FROM hosts WHERE moid=%s", (moid,))
    if not host:
        abort(404)
    m = latest("host_metrics", HOST_COLS).get(moid, {})
    vms = db().q("SELECT moid, name, power_state, num_cpu, mem_mb FROM vms WHERE host_moid=%s AND present=1 "
                 "ORDER BY name", (moid,))
    lm = latest("vm_metrics", VM_COLS)
    for v in vms:
        v["m"] = lm.get(v["moid"], {})
    return render_template("host.html", host=host, m=m, vms=vms)


@app.route("/datastores")
@login_required
def datastores_page():
    dss = db().q("SELECT * FROM datastores WHERE present=1 ORDER BY name")
    for ds in dss:
        ds["used_pct"] = ((ds["capacity_gb"] - ds["free_gb"]) / ds["capacity_gb"] * 100) if ds["capacity_gb"] else 0
    return render_template("datastores.html", dss=dss)


@app.route("/api/<etype>/<moid>/metrics")
@login_required
def api_metrics(etype, moid):
    rng = request.args.get("range", "1h")
    if rng not in RANGES:
        rng = "1h"
    minutes, suffix, bucket = RANGES[rng]
    if etype == "datastore":
        cols, table, suffix, bucket = ["used_pct", "free_gb"], "ds_metrics", "", 0
        if minutes > 43200:
            bucket = 21600
    elif etype == "vm":
        cols, table = VM_COLS, "vm_metrics"
    elif etype == "host":
        cols, table = HOST_COLS, "host_metrics"
    else:
        abort(404)
    table += suffix
    if bucket:
        sel = ", ".join(f"AVG({c}) {c}" for c in cols)
        rows = db().q(f"SELECT FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(ts)/{bucket})*{bucket}) ts, {sel} FROM {table} "
                      f"WHERE moid=%s AND ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE "
                      f"GROUP BY 1 ORDER BY 1", (moid, minutes))
    else:
        rows = db().q(f"SELECT ts, {', '.join(cols)} FROM {table} WHERE moid=%s "
                      f"AND ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE ORDER BY ts", (moid, minutes))
    return jsonify(
        range=rng, resolution=("20 sn" if not suffix and etype != "datastore" else
                               ("5 dk" if not bucket else f"{bucket // 60} dk")),
        ts=[epoch_ms(r["ts"]) for r in rows],
        series={c: [None if r[c] is None else round(float(r[c]), 3) for r in rows] for c in cols},
    )


def _report():
    period = request.args.get("period", "day")
    rep = report.build(db(), period, include_empty=request.args.get("empty") == "1")
    rep["vms"] = report.sort_rows(rep["vms"], request.args.get("sort", "cpu_p95"),
                                  request.args.get("dir", "desc") == "desc")
    return rep


@app.route("/reports")
@login_required
def reports_page():
    return render_template("reports.html", periods=report.PERIODS)


@app.route("/api/report")
@login_required
def api_report():
    return jsonify(_report())


def _fname(rep, ext):
    return f"{'volnetup-report' if get_lang() == 'en' else 'volnetup-rapor'}-{rep['period']}-{datetime.now(TZ):%Y%m%d-%H%M}.{ext}"


@app.route("/reports/export.csv")
@login_required
def report_csv():
    rep = _report()
    audit("report_csv", rep["label"])
    return Response(report.to_csv(rep, lang=get_lang()), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(rep, "csv")}"'})


@app.route("/reports/export.pdf")
@login_required
def report_pdf():
    rep = _report()
    audit("report_pdf", rep["label"])
    names = ", ".join(r["name"] for r in db().q("SELECT name FROM vcenters WHERE enabled=1 ORDER BY id"))
    return Response(report.to_pdf(rep, names, lang=get_lang()), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(rep, "pdf")}"'})


@app.route("/api/export/xlsx", methods=["POST"])
@login_required
def api_export_xlsx():
    data = request.get_json(silent=True) or {}
    headers = data.get("headers") or []
    rows = data.get("rows") or []
    if not headers or not isinstance(rows, list) or len(headers) > 100:
        return jsonify(error="Aktarılacak veri yok"), 400
    title = str(data.get("title") or "vmmon")
    body = xlsx_export.build(title, headers, rows, sheet=title)
    audit("export_xlsx", title, f"{len(rows)} satır")
    fn = xlsx_export.filename(title)
    from urllib.parse import quote
    return Response(body, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename=\"vmmon.xlsx\"; filename*=UTF-8''{quote(fn)}"})


def _vm_or_404(moid):
    vm = db().one("SELECT moid, name, power_state FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    return vm


@app.route("/api/vm/<moid>/snapshots")
@login_required
def api_snapshots(moid):
    _vm_or_404(moid)
    try:
        c, raw = vc.conn_for(moid)
        return jsonify(snapshots=vc.snapshots(c.get(), raw))
    except Exception as e:
        vc.conn_for(moid)[0].drop()
        return jsonify(error=f"vCenter hatası: {vc.fault_message(e)}"), 502


@app.route("/api/vm/<moid>/action", methods=["POST"])
@require("operator")
def api_vm_action(moid):
    vm = _vm_or_404(moid)
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if action not in ACTIONS:
        return jsonify(error="Geçersiz işlem"), 400
    params = {}
    detail = ACTIONS[action]
    if action == "snapshot_create":
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify(error="Snapshot adı gerekli"), 400
        params = {"name": name[:80], "description": (data.get("description") or "")[:500],
                  "memory": bool(data.get("memory")), "quiesce": bool(data.get("quiesce"))}
        detail += f": {params['name']}"
    elif action in ("snapshot_revert", "snapshot_delete"):
        params = {"snapshot_id": data.get("snapshot_id"), "remove_children": bool(data.get("remove_children"))}
        detail += f": {data.get('snapshot_name') or data.get('snapshot_id')}"
    try:
        c, raw = vc.conn_for(moid)
        task = vc.vm_action(c.get(), raw, action, params)
        task = vc.gid(vc.split(moid)[0], task) if task else None
        audit(action, vm["name"], detail, "Görev başlatıldı" if task else "Komut gönderildi")
        if action in ("power_on", "power_off", "reset", "suspend", "shutdown_guest", "reboot_guest"):
            db().set_setting("refresh_inventory", "1")
        return jsonify(ok=True, task=task)
    except Exception as e:
        msg = vc.fault_message(e)
        audit(action, vm["name"], detail, f"HATA: {msg}")
        if "NotAuthenticated" in type(e).__name__:
            vc.conn_for(moid)[0].drop()
        return jsonify(error=msg), 400 if isinstance(e, ValueError) else 502


@app.route("/api/task/<task_moid>")
@require("operator")
def api_task(task_moid):
    try:
        c, raw = vc.conn_for(task_moid)
        info = vc.task_info(c.get(), raw)
        if info["state"] in ("success", "error"):
            db().set_setting("refresh_inventory", "1")
        return jsonify(info)
    except Exception as e:
        return jsonify(error=vc.fault_message(e)), 502


@app.route("/api/refresh", methods=["POST"])
@require("operator")
def api_refresh():
    db().set_setting("refresh_inventory", "1")
    return jsonify(ok=True)


@app.route("/alarms")
@login_required
def alarms_page():
    d = db()
    active = d.q(f"SELECT {A_COLS}, r.metric, r.op, COALESCE(a.threshold, r.threshold) rule_threshold FROM alarms a "
                 "LEFT JOIN alarm_rules r ON r.id=a.rule_id WHERE a.resolved_at IS NULL "
                 "ORDER BY COALESCE(r.severity, a.severity)='critical' DESC, a.started_at DESC")
    history = d.q(f"SELECT {A_COLS} FROM alarms a LEFT JOIN alarm_rules r ON r.id=a.rule_id "
                  "WHERE a.resolved_at IS NOT NULL ORDER BY a.resolved_at DESC LIMIT 200")
    rules = d.q("SELECT r.*, (SELECT COUNT(*) FROM alarm_rule_targets t WHERE t.rule_id=r.id) n_targets, "
                "(SELECT COUNT(*) FROM alarm_overrides o WHERE o.rule_id=r.id AND o.threshold IS NOT NULL) n_thr, "
                "(SELECT COUNT(*) FROM alarm_overrides o WHERE o.rule_id=r.id AND o.disabled=1) n_off "
                "FROM alarm_rules r ORDER BY entity_type, metric, threshold")
    return render_template("alarms.html", active=active, history=history, rules=rules)


def _rule_form():
    f = request.form
    et = f.get("entity_type")
    metric = f.get("metric")
    if et not in LABELS or metric not in LABELS[et]:
        raise ValueError("Geçersiz nesne türü / metrik")
    op = f.get("op") if f.get("op") in (">", "<") else ">"
    sev = f.get("severity") if f.get("severity") in SEVERITY else "warning"
    return (
        (f.get("name") or "").strip()[:128] or LABELS[et][metric],
        et, metric, op,
        float(f.get("threshold", "0").replace(",", ".")),
        max(0, int(f.get("duration_min") or 0)),
        sev, 1 if f.get("enabled") else 0, 1 if f.get("notify") else 0,
    )


@app.route("/alarms/rules", methods=["POST"])
@require("admin")
def rule_create():
    try:
        vals = _rule_form()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("alarms_page") + "#kurallar")
    db().x("INSERT INTO alarm_rules (name, entity_type, metric, op, threshold, duration_min, severity, enabled, notify) "
           "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", vals)
    audit("rule_create", vals[0], str(vals))
    flash("Kural eklendi.", "ok")
    return redirect(url_for("alarms_page") + "#kurallar")


@app.route("/alarms/rules/<int:rid>", methods=["POST"])
@require("admin")
def rule_update(rid):
    try:
        vals = _rule_form()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("alarms_page") + "#kurallar")
    old = db().one("SELECT entity_type FROM alarm_rules WHERE id=%s", (rid,))
    db().x("UPDATE alarm_rules SET name=%s, entity_type=%s, metric=%s, op=%s, threshold=%s, duration_min=%s, "
           "severity=%s, enabled=%s, notify=%s WHERE id=%s", vals + (rid,))
    if old and old["entity_type"] != vals[1]:
        db().x("DELETE FROM alarm_rule_targets WHERE rule_id=%s", (rid,))
        db().x("DELETE FROM alarm_overrides WHERE rule_id=%s", (rid,))
        db().x("UPDATE alarm_rules SET scope='all' WHERE id=%s", (rid,))
    db().x("UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE rule_id=%s AND resolved_at IS NULL", (rid,))
    audit("rule_update", vals[0], str(vals))
    flash("Kural güncellendi.", "ok")
    return redirect(url_for("alarms_page") + "#kurallar")


@app.route("/alarms/rules/<int:rid>/delete", methods=["POST"])
@require("admin")
def rule_delete(rid):
    r = db().one("SELECT name FROM alarm_rules WHERE id=%s", (rid,))
    for t in ("alarms", "alarm_rule_targets", "alarm_overrides"):
        db().x(f"DELETE FROM {t} WHERE rule_id=%s", (rid,))
    db().x("DELETE FROM alarm_rules WHERE id=%s", (rid,))
    audit("rule_delete", r["name"] if r else str(rid))
    flash("Kural silindi.", "ok")
    return redirect(url_for("alarms_page") + "#kurallar")


EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
ENTITY_SQL = {
    "vm": "SELECT v.moid, v.name, h.name info, v.power_state state FROM vms v LEFT JOIN hosts h ON h.moid=v.host_moid "
          "WHERE v.present=1 AND v.is_template=0 ORDER BY v.name",
    "host": "SELECT moid, name, cluster info, connection_state state FROM hosts WHERE present=1 ORDER BY name",
    "datastore": "SELECT moid, name, type info, '' state FROM datastores WHERE present=1 ORDER BY name",
}


def _num_or_none(v):
    if v is None or str(v).strip() == "":
        return None
    return float(str(v).replace(",", "."))


def _set_rule_entity(d, rule, moid, apply, threshold):
    if rule["scope"] == "selected":
        if apply:
            d.x("INSERT IGNORE INTO alarm_rule_targets (rule_id, moid) VALUES (%s,%s)", (rule["id"], moid))
        else:
            d.x("DELETE FROM alarm_rule_targets WHERE rule_id=%s AND moid=%s", (rule["id"], moid))
        disabled = 0
    else:
        disabled = 0 if apply else 1
    if threshold is None and not disabled:
        d.x("DELETE FROM alarm_overrides WHERE rule_id=%s AND moid=%s", (rule["id"], moid))
    else:
        d.x("REPLACE INTO alarm_overrides (rule_id, moid, threshold, disabled) VALUES (%s,%s,%s,%s)",
            (rule["id"], moid, threshold, disabled))


def _rule_entity_state(d, rule):
    targets = {r["moid"] for r in d.q("SELECT moid FROM alarm_rule_targets WHERE rule_id=%s", (rule["id"],))}
    ov = {r["moid"]: r for r in d.q("SELECT * FROM alarm_overrides WHERE rule_id=%s", (rule["id"],))}

    def state(moid):
        o = ov.get(moid)
        applies = (moid in targets) if rule["scope"] == "selected" else not (o and o["disabled"])
        return applies, (o["threshold"] if o else None)
    return state


@app.route("/api/rules/<int:rid>/scope")
@login_required
def api_rule_scope(rid):
    d = db()
    rule = d.one("SELECT * FROM alarm_rules WHERE id=%s", (rid,))
    if not rule:
        abort(404)
    state = _rule_entity_state(d, rule)
    muted = {r["moid"] for r in d.q("SELECT moid FROM vm_alarm_settings WHERE muted=1")}
    ents = []
    for e in d.q(ENTITY_SQL[rule["entity_type"]]):
        applies, th = state(e["moid"])
        ents.append({"moid": e["moid"], "name": e["name"], "info": e["info"] or "", "state": e["state"] or "",
                     "apply": applies, "threshold": th, "muted": e["moid"] in muted})
    return jsonify(rule={k: rule[k] for k in ("id", "name", "entity_type", "metric", "op", "threshold", "scope")},
                   metric_label=LABELS[rule["entity_type"]].get(rule["metric"], rule["metric"]), entities=ents)


@app.route("/api/rules/<int:rid>/scope", methods=["POST"])
@require("admin")
def api_rule_scope_save(rid):
    d = db()
    rule = d.one("SELECT * FROM alarm_rules WHERE id=%s", (rid,))
    if not rule:
        abort(404)
    data = request.get_json(silent=True) or {}
    scope = "selected" if data.get("scope") == "selected" else "all"
    try:
        rows = [(str(r["moid"]), bool(r.get("apply")), _num_or_none(r.get("threshold"))) for r in data.get("rows", [])]
    except (ValueError, KeyError, TypeError):
        return jsonify(error="Geçersiz eşik değeri"), 400
    d.x("UPDATE alarm_rules SET scope=%s WHERE id=%s", (scope, rid))
    d.x("DELETE FROM alarm_rule_targets WHERE rule_id=%s", (rid,))
    d.x("DELETE FROM alarm_overrides WHERE rule_id=%s", (rid,))
    rule["scope"] = scope
    for moid, apply, th in rows:
        if apply or th is not None or scope == "all":
            _set_rule_entity(d, rule, moid, apply, th)
    n_apply = sum(1 for r in rows if r[1])
    audit("rule_scope", rule["name"], f"kapsam={scope}, uygulanan={n_apply}, özel eşik={sum(1 for r in rows if r[2] is not None)}")
    return jsonify(ok=True)


@app.route("/api/vm/<moid>/alarm-settings")
@login_required
def api_vm_alarm_settings(moid):
    d = db()
    _vm_or_404(moid)
    s = d.one("SELECT * FROM vm_alarm_settings WHERE moid=%s", (moid,)) or {}
    out = []
    for rule in d.q("SELECT * FROM alarm_rules WHERE entity_type='vm' ORDER BY metric, threshold"):
        applies, th = _rule_entity_state(d, rule)(moid)
        out.append({"id": rule["id"], "name": rule["name"], "metric": LABELS["vm"].get(rule["metric"], rule["metric"]),
                    "op": rule["op"], "threshold": rule["threshold"], "duration_min": rule["duration_min"],
                    "severity": rule["severity"], "enabled": bool(rule["enabled"]), "scope": rule["scope"],
                    "apply": applies, "own_threshold": th})
    return jsonify(muted=bool(s.get("muted")), extra_emails=s.get("extra_emails") or "", rules=out)


@app.route("/api/vm/<moid>/alarm-settings", methods=["POST"])
@require("admin")
def api_vm_alarm_settings_save(moid):
    d = db()
    vm = _vm_or_404(moid)
    data = request.get_json(silent=True) or {}
    emails = [a.strip() for a in str(data.get("extra_emails", "")).replace(";", ",").replace("\n", ",").split(",")
              if a.strip()]
    bad = [a for a in emails if not EMAIL_RE.match(a)]
    if bad:
        return jsonify(error="Geçersiz e-posta adresi: " + ", ".join(bad)), 400
    try:
        items = [(int(r["id"]), bool(r.get("apply")), _num_or_none(r.get("own_threshold")))
                 for r in data.get("rules", [])]
    except (ValueError, KeyError, TypeError):
        return jsonify(error="Geçersiz eşik değeri"), 400
    d.x("REPLACE INTO vm_alarm_settings (moid, muted, extra_emails) VALUES (%s,%s,%s)",
        (moid, 1 if data.get("muted") else 0, ", ".join(emails)))
    for rid, apply, th in items:
        rule = d.one("SELECT * FROM alarm_rules WHERE id=%s AND entity_type='vm'", (rid,))
        if rule:
            _set_rule_entity(d, rule, moid, apply, th)
    audit("vm_alarm_settings", vm["name"],
          f"alarmlar {'kapalı' if data.get('muted') else 'açık'}; ek alıcı: {', '.join(emails) or '-'}")
    return jsonify(ok=True)


@app.route("/settings", methods=["GET", "POST"])
@require("admin")
def settings_page():
    d = db()
    if request.method == "POST":
        for k in mailer.SMTP_KEYS:
            if k == "smtp_pass" and not request.form.get(k):
                continue
            d.set_setting(k, request.form.get(k, "").strip())
        d.set_setting("smtp_enabled", "1" if request.form.get("smtp_enabled") else "0")
        d.set_setting("smtp_verify", "1" if request.form.get("smtp_verify") else "0")
        audit("settings_update", "smtp")
        flash("E-posta ayarları kaydedildi.", "ok")
        return redirect(url_for("settings_page") + "#eposta")
    cfg = mailer.smtp_config(d)
    info = {
        "raw_days": os.environ.get("RETENTION_RAW_DAYS", "7"),
        "rollup_days": os.environ.get("RETENTION_ROLLUP_DAYS", "365"),
        "interval": os.environ.get("COLLECT_INTERVAL", "20"),
        "counts": d.get_setting("collector_counts", "-"),
        "mail_error": d.get_setting("mail_last_error", ""),
        "db_size": d.one("SELECT ROUND(SUM(data_length+index_length)/1024/1024,1) mb FROM information_schema.tables "
                         "WHERE table_schema=DATABASE()")["mb"],
    }
    info["monitor_interval"] = d.get_setting("monitor_interval_min", "5")
    info["system_lang"] = mailer.system_lang(d)
    info["version"] = updater.current()
    info["monitor_last_loop"] = d.get_setting("monitor_last_loop")
    if request.host_url and d.get_setting("panel_url") != request.host_url.rstrip("/"):
        d.set_setting("panel_url", request.host_url.rstrip("/"))
    info["teams"] = {"enabled": d.get_setting("teams_enabled", "0") == "1", "has_url": bool(d.get_setting("teams_url_enc")),
                     "error": d.get_setting("teams_last_error", "")}
    sc = summary.config(d)
    if sc["last"]:
        sc["last_text"] = datetime.fromtimestamp(float(sc["last"]), TZ).strftime("%d.%m.%Y %H:%M")
    info["summary"] = sc
    gc = {k: d.get_setting(k, "") for k in ("guac_url", "guac_public_url", "guac_user", "guac_mode", "guac_kbd", "guac_verify")}
    gc["has_pass"] = bool(d.get_setting("guac_pass_enc"))
    info["guac"] = gc
    credlist = d.q("SELECT c.id, c.name, c.kind, c.username, c.notes, c.secret_enc IS NOT NULL has_pw, "
                   "c.key_enc IS NOT NULL has_key, c.updated_at, c.created_at, "
                   "(SELECT COUNT(*) FROM vm_monitor m WHERE m.credential_id=c.id) used, "
                   "(SELECT COUNT(*) FROM devices v WHERE v.cred_id=c.id OR v.snmp_cred_id=c.id OR v.api_cred_id=c.id) used_dev "
                   "FROM credentials c ORDER BY c.name")
    vclist = d.q("SELECT v.*, (SELECT COUNT(*) FROM vms m WHERE m.vcenter_id=v.id AND m.present=1) n_vms "
                 "FROM vcenters v ORDER BY v.id")
    return render_template("settings.html", cfg=cfg, info=info, credlist=credlist, vclist=vclist,
                           CRED_KINDS=devplus.CRED_KINDS, GUAC_KBD=guac.KEYBOARDS)


def _vc_test(host, port, user, pw):
    si = vc.connect_raw(host, user, pw, port)
    try:
        from pyVmomi import vim as _vim
        hosts = vc.collect(si, _vim.HostSystem, ["name"])
        vms = vc.collect(si, _vim.VirtualMachine, ["name"])
        return {"product": si.content.about.fullName, "hosts": len(hosts), "vms": len(vms)}
    finally:
        try:
            from pyVim.connect import Disconnect
            Disconnect(si)
        except Exception:
            pass


def _vc_form(existing=None):
    f = request.form
    name, host, user = f.get("name", "").strip(), f.get("host", "").strip(), f.get("username", "").strip()
    pw = f.get("password", "")
    try:
        port = int(f.get("port") or 443)
    except ValueError:
        raise ValueError("Geçersiz port")
    if not name or not host or not user:
        raise ValueError("Ad, adres ve kullanıcı adı gerekli")
    if existing is None and not pw:
        raise ValueError("Parola gerekli")
    return name[:128], host[:255], port, user[:255], pw, 1 if f.get("enabled") else 0


@app.route("/api/vcenters/test", methods=["POST"])
@require("admin")
def api_vcenter_test():
    data = request.get_json(silent=True) or {}
    host, user, pw = (data.get("host") or "").strip(), (data.get("username") or "").strip(), data.get("password") or ""
    try:
        port = int(data.get("port") or 443)
    except ValueError:
        return jsonify(error="Geçersiz port"), 400
    if not pw and str(data.get("id") or "").isdigit():
        r = db().one("SELECT password_enc FROM vcenters WHERE id=%s", (int(data["id"]),))
        pw = creds.decrypt(r["password_enc"]) if r else ""
    if not host or not user or not pw:
        return jsonify(error="Adres, kullanıcı adı ve parola gerekli"), 400
    try:
        return jsonify(_vc_test(host, port, user, pw))
    except Exception as e:
        return jsonify(error=f"Bağlanılamadı: {vc.fault_message(e)}"), 400


@app.route("/settings/vcenters", methods=["POST"])
@require("admin")
def vcenter_create():
    d = db()
    try:
        name, host, port, user, pw, enabled = _vc_form()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("settings_page") + "#vcenter")
    if not request.form.get("force"):
        try:
            _vc_test(host, port, user, pw)
        except Exception as e:
            flash(f"vCenter'a bağlanılamadı, kaydedilmedi: {vc.fault_message(e)}. "
                  f"Yine de kaydetmek için 'Bağlantı testi başarısız olsa da kaydet' kutusunu işaretleyin.", "error")
            return redirect(url_for("settings_page") + "#vcenter")
    d.x("INSERT INTO vcenters (name, host, port, username, password_enc, enabled, updated_at) "
        "VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP(6))", (name, host, port, user, creds.encrypt(pw), enabled))
    d.set_setting("refresh_inventory", "1")
    audit("vcenter_create", name, f"{host}:{port} / {user}")
    flash(f"'{name}' eklendi; envanter birkaç saniye içinde gelir.", "ok")
    return redirect(url_for("settings_page") + "#vcenter")


@app.route("/settings/vcenters/<int:vid>", methods=["POST"])
@require("admin")
def vcenter_update(vid):
    d = db()
    row = d.one("SELECT * FROM vcenters WHERE id=%s", (vid,))
    if not row:
        abort(404)
    try:
        name, host, port, user, pw, enabled = _vc_form(row)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("settings_page") + "#vcenter")
    test_pw = pw or creds.decrypt(row["password_enc"])
    if enabled and not request.form.get("force"):
        try:
            _vc_test(host, port, user, test_pw)
        except Exception as e:
            flash(f"vCenter'a bağlanılamadı, değişiklik kaydedilmedi: {vc.fault_message(e)}. "
                  f"Yine de kaydetmek için 'Bağlantı testi başarısız olsa da kaydet' kutusunu işaretleyin.", "error")
            return redirect(url_for("settings_page") + "#vcenter")
    d.x("UPDATE vcenters SET name=%s, host=%s, port=%s, username=%s, enabled=%s, last_error=NULL, "
        "updated_at=UTC_TIMESTAMP(6) WHERE id=%s", (name, host, port, user, enabled, vid))
    if pw:
        d.x("UPDATE vcenters SET password_enc=%s WHERE id=%s", (creds.encrypt(pw), vid))
    d.set_setting("refresh_inventory", "1")
    audit("vcenter_update", name, f"{host}:{port} / {user}" + (" · parola değişti" if pw else "")
          + ("" if enabled else " · kapalı"))
    flash(f"'{name}' güncellendi.", "ok")
    return redirect(url_for("settings_page") + "#vcenter")


@app.route("/settings/vcenters/<int:vid>/delete", methods=["POST"])
@require("admin")
def vcenter_delete(vid):
    d = db()
    row = d.one("SELECT name FROM vcenters WHERE id=%s", (vid,))
    if row:
        d.x("DELETE FROM vcenters WHERE id=%s", (vid,))
        for t in ("vms", "hosts", "datastores"):
            d.x(f"UPDATE {t} SET present=0 WHERE vcenter_id=%s", (vid,))
        d.x("UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE resolved_at IS NULL AND moid IN "
            "(SELECT moid FROM vms WHERE vcenter_id=%s UNION SELECT moid FROM hosts WHERE vcenter_id=%s "
            "UNION SELECT moid FROM datastores WHERE vcenter_id=%s)", (vid, vid, vid))
        vc.conn(vid).drop()
        audit("vcenter_delete", row["name"])
        flash(f"'{row['name']}' kaldırıldı.", "ok")
    return redirect(url_for("settings_page") + "#vcenter")


@app.route("/settings/monitor", methods=["POST"])
@require("admin")
def settings_monitor():
    try:
        n = int(request.form.get("monitor_interval_min", "5"))
        if not 1 <= n <= 1440:
            raise ValueError
    except ValueError:
        flash("İzleme aralığı 1 ile 1440 dakika arasında olmalı.", "error")
        return redirect(url_for("settings_page") + "#izleme")
    db().set_setting("monitor_interval_min", str(n))
    audit("settings_update", "izleme aralığı", f"{n} dk")
    flash(f"VM izleme aralığı {n} dakika olarak kaydedildi.", "ok")
    return redirect(url_for("settings_page") + "#izleme")


def _guac_form():
    f = request.form
    url = f.get("guac_url", "").strip().rstrip("/")
    pub = f.get("guac_public_url", "").strip().rstrip("/")
    for u in (url, pub):
        if u and not re.match(r"^https?://(\{host\}|[\w.\-\[\]]+)(:\d{1,5})?(/[\w.\-/~%]*)?$", u):
            raise ValueError(f"Geçersiz adres: {u}")
    cfg = {"url": url, "public_url": pub or url, "user": f.get("guac_user", "").strip(),
           "pass": f.get("guac_pass") or (guac.config(db())["pass"]), "mode": "popup" if f.get("guac_mode") == "popup" else "tab",
           "kbd": f.get("guac_kbd") if f.get("guac_kbd") in guac.KEYBOARDS else "tr-tr-qwerty",
           "verify": bool(f.get("guac_verify"))}
    return cfg


@app.route("/settings/guacamole", methods=["POST"])
@require("admin")
def settings_guac():
    d = db()
    try:
        cfg = _guac_form()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("settings_page") + "#guac")
    if request.form.get("action") == "test":
        try:
            msg, base = guac.test(cfg)
            if base != cfg["url"] and d.get_setting("guac_url") == cfg["url"]:
                d.set_setting("guac_url", base)
                msg += " (adres düzeltildi ve kaydedildi)"
            flash("Guacamole: " + msg, "ok")
        except guac.GuacError as e:
            flash(f"Guacamole testi başarısız: {e}", "error")
        return redirect(url_for("settings_page") + "#guac")
    if request.form.get("action") == "clear":
        for k in ("guac_url", "guac_public_url", "guac_user", "guac_pass_enc"):
            d.x("DELETE FROM settings WHERE k=%s", (k,))
        audit("settings_update", "guacamole", "kaldırıldı")
        flash("Guacamole ayarları kaldırıldı.", "ok")
        return redirect(url_for("settings_page") + "#guac")
    if not cfg["url"] or not cfg["user"] or not cfg["pass"]:
        flash("Guacamole adresi, kullanıcı adı ve parola gerekli.", "error")
        return redirect(url_for("settings_page") + "#guac")
    d.set_setting("guac_url", cfg["url"])
    d.set_setting("guac_public_url", "" if cfg["public_url"] == cfg["url"] else cfg["public_url"])
    d.set_setting("guac_user", cfg["user"])
    if request.form.get("guac_pass"):
        d.set_setting("guac_pass_enc", creds.encrypt(request.form["guac_pass"]))
    d.set_setting("guac_mode", cfg["mode"])
    d.set_setting("guac_kbd", cfg["kbd"])
    d.set_setting("guac_verify", "1" if cfg["verify"] else "0")
    audit("settings_update", "guacamole", cfg["url"])
    flash("Guacamole ayarları kaydedildi.", "ok")
    return redirect(url_for("settings_page") + "#guac")


@app.route("/api/vm/<moid>/console", methods=["POST"])
@require("operator")
def api_vm_console(moid):
    d = db()
    vm = d.one("SELECT moid, name, ip, guest_os, power_state FROM vms WHERE moid=%s AND present=1", (moid,))
    if not vm:
        abort(404)
    if vm["power_state"] != "poweredOn":
        return jsonify(error="VM kapalı"), 400
    if not guac.enabled(d):
        return jsonify(error="Guacamole ayarlanmamış (Ayarlar → Guacamole)"), 400
    try:
        r = guac.open_vm(d, vm)
    except guac.GuacError as e:
        audit("vm_console", vm["name"], str(e), result="HATA")
        return jsonify(error=str(e)), 502
    audit("vm_console", vm["name"], f"{r['protocol'].upper()} {r['address']}" + (f" · {r['cred']}" if r["cred"] else ""))
    return jsonify(ok=True, url=r["url"], mode=r["mode"])


def _cred_form(existing=None):
    f = request.form
    name, kind, user = f.get("name", "").strip(), f.get("kind"), f.get("username", "").strip()
    pw, key = f.get("password", ""), f.get("private_key", "").strip()
    if not name or kind not in devplus.CRED_KINDS:
        raise ValueError("Ad ve tür gerekli")
    if kind in ("windows", "linux", "device", "snmp3") and not user:
        raise ValueError("Kullanıcı adı gerekli")
    if kind in ("snmp2", "apitoken"):
        user = ""
    if key and kind != "linux":
        raise ValueError("SSH anahtarı sadece Linux kimlik bilgilerinde kullanılabilir")
    secret = pw or None
    if kind == "snmp3":
        old = devplus.snmp3_secret(existing) if existing and existing["kind"] == "snmp3" else {}
        ap, pp = f.get("auth_proto", "").upper(), f.get("priv_proto", "").upper()
        if ap and ap not in devices.snmp.AUTH or pp and pp not in devices.snmp.PRIV:
            raise ValueError("Geçersiz SNMPv3 protokolü")
        auth, priv = f.get("auth_pass", "") or old.get("auth", ""), f.get("priv_pass", "") or old.get("priv", "")
        if ap and len(auth) < 8:
            raise ValueError("SNMPv3 doğrulama parolası en az 8 karakter olmalı")
        if pp and not ap:
            raise ValueError("Şifreleme için önce doğrulama protokolü seçin")
        if pp and len(priv) < 8:
            raise ValueError("SNMPv3 şifreleme parolası en az 8 karakter olmalı")
        secret = json.dumps({"auth_proto": ap, "auth": auth if ap else "", "priv_proto": pp, "priv": priv if pp else ""})
    elif existing is None and not pw and not key:
        raise ValueError({"snmp2": "SNMP community gerekli", "apitoken": "API anahtarı gerekli"}.get(kind, "Parola veya SSH anahtarı gerekli"))
    return name[:128], kind, user[:255], secret, key, f.get("notes", "").strip()[:255]


@app.route("/settings/credentials", methods=["POST"])
@require("admin")
def cred_create():
    try:
        name, kind, user, pw, key, notes = _cred_form()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("settings_page") + "#kimlik")
    db().x("INSERT INTO credentials (name, kind, username, secret_enc, key_enc, notes, updated_at) "
           "VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP())", (name, kind, user, creds.encrypt(pw), creds.encrypt(key), notes))
    audit("cred_create", name, f"{kind} / {user or '-'}")
    flash("Kimlik bilgisi eklendi.", "ok")
    return redirect(url_for("settings_page") + "#kimlik")


@app.route("/settings/credentials/<int:cid>", methods=["POST"])
@require("admin")
def cred_update(cid):
    d = db()
    row = d.one("SELECT * FROM credentials WHERE id=%s", (cid,))
    if not row:
        abort(404)
    try:
        name, kind, user, pw, key, notes = _cred_form(row)
        if kind != row["kind"] and (d.one("SELECT COUNT(*) n FROM vm_monitor WHERE credential_id=%s", (cid,))["n"] or d.one(
                "SELECT COUNT(*) n FROM devices WHERE cred_id=%s OR snmp_cred_id=%s OR api_cred_id=%s", (cid, cid, cid))["n"]):
            raise ValueError("Kullanımdaki bir kimlik bilgisinin türü değiştirilemez")
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("settings_page") + "#kimlik")
    d.x("UPDATE credentials SET name=%s, kind=%s, username=%s, notes=%s, updated_at=UTC_TIMESTAMP() WHERE id=%s",
        (name, kind, user, notes, cid))
    if pw:
        d.x("UPDATE credentials SET secret_enc=%s WHERE id=%s", (creds.encrypt(pw), cid))
    if key:
        d.x("UPDATE credentials SET key_enc=%s WHERE id=%s", (creds.encrypt(key), cid))
    if request.form.get("clear_key"):
        d.x("UPDATE credentials SET key_enc=NULL WHERE id=%s", (cid,))
    audit("cred_update", name, "parola değişti" if pw and kind != "snmp3" else "")
    flash("Kimlik bilgisi güncellendi.", "ok")
    return redirect(url_for("settings_page") + "#kimlik")


@app.route("/settings/credentials/<int:cid>/delete", methods=["POST"])
@require("admin")
def cred_delete(cid):
    d = db()
    row = d.one("SELECT name FROM credentials WHERE id=%s", (cid,))
    used = d.one("SELECT COUNT(*) n FROM vm_monitor WHERE credential_id=%s", (cid,))["n"]
    used_dev = d.one("SELECT COUNT(*) n FROM devices WHERE cred_id=%s OR snmp_cred_id=%s OR api_cred_id=%s",
                     (cid, cid, cid))["n"]
    if used:
        flash(f"Bu kimlik bilgisi {used} VM'de kullanılıyor; önce o VM'lerin izleme ayarlarını değiştirin.", "error")
    elif used_dev:
        flash(f"Bu kimlik bilgisi {used_dev} cihazda kullanılıyor; önce o cihazların ayarlarını değiştirin.", "error")
    elif row:
        d.x("DELETE FROM credentials WHERE id=%s", (cid,))
        audit("cred_delete", row["name"])
        flash("Kimlik bilgisi silindi.", "ok")
    return redirect(url_for("settings_page") + "#kimlik")


@app.route("/api/host/status")
@require("admin")
def api_host_status():
    return jsonify(status=hostctl.status(), result=hostctl.result())


def _host_cmd(action, config=None, label=""):
    try:
        rid = hostctl.send(action, config)
    except RuntimeError as e:
        return jsonify(error=str(e)), 400
    r = hostctl.wait_result(rid, timeout=120)
    if not r:
        audit("host_" + action, "sunucu", label, "Yanıt alınamadı")
        return jsonify(error="Sunucu yardımcı servisi zamanında yanıt vermedi"), 504
    audit("host_" + action, "sunucu", label, r.get("state", "") + (": " + r["message"] if r.get("message") else ""))
    if r.get("state") == "error":
        return jsonify(error=r.get("message"), steps=r.get("steps")), 400
    return jsonify(r)


@app.route("/api/host/apply", methods=["POST"])
@require("admin")
def api_host_apply():
    c = request.get_json(silent=True) or {}
    label = ", ".join(f"{k}={v}" for k, v in c.items() if v not in (None, "", [], False))
    return _host_cmd("apply", c, label[:900])


@app.route("/api/host/confirm", methods=["POST"])
@require("admin")
def api_host_confirm():
    return _host_cmd("confirm")


@app.route("/api/host/cancel", methods=["POST"])
@require("admin")
def api_host_cancel():
    return _host_cmd("cancel")


@app.route("/api/webserver")
@require("admin")
def api_webserver():
    d = db()
    st = hostctl.status()
    tables = d.q("SELECT table_name name, table_rows n, data_length+index_length size, data_free free "
                 "FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY data_length+index_length DESC")
    total = sum(int(t["size"] or 0) for t in tables)
    ver = d.one("SELECT VERSION() v")["v"]
    oldest = d.one("SELECT MIN(ts) t FROM vm_metrics_5m")
    import shutil
    try:
        u = shutil.disk_usage("/")
        local_disk = {"total": u.total, "used": u.used, "free": u.free, "pct": round(u.used / (u.used + u.free) * 100, 1)}
    except OSError:
        local_disk = None
    return jsonify(agent_online=st.get("online", False), web=st.get("web") or {}, sys=st.get("sys") or {},
                   current_port=request.host.rsplit(":", 1)[1] if ":" in request.host else "443",
                   db={"version": ver, "total": total, "tables": [{"name": t["name"], "rows": t["n"],
                                                                     "size": int(t["size"] or 0)} for t in tables[:12]],
                       "n_tables": len(tables), "oldest": local(oldest["t"]) if oldest and oldest["t"] else None},
                   container_disk=local_disk, result=hostctl.result())


@app.route("/api/webserver/port", methods=["POST"])
@require("admin")
def api_webserver_port():
    c = request.get_json(silent=True) or {}
    return _host_cmd("port_apply", {"port": c.get("port"), "timeout": c.get("timeout")}, f"port={c.get('port')}")


@app.route("/api/webserver/port/confirm", methods=["POST"])
@require("admin")
def api_webserver_port_confirm():
    return _host_cmd("port_confirm")


@app.route("/api/webserver/port/cancel", methods=["POST"])
@require("admin")
def api_webserver_port_cancel():
    return _host_cmd("port_cancel")


def _guess_os(vm):
    return "windows" if "windows" in (vm.get("guest_os") or "").lower() else "linux"


def _monitor_cfg(d, vm):
    m = d.one("SELECT * FROM vm_monitor WHERE moid=%s", (vm["moid"],))
    if not m:
        m = {"moid": vm["moid"], "enabled": 1, "os_type": _guess_os(vm), "method": "none", "credential_id": None,
             "address": None, "port": None, "use_https": 0, "last_run": None, "last_error": None,
             "last_info": None, "new": True}
    return m


@app.route("/vm/<moid>/monitor")
@login_required
def vm_monitor_page(moid):
    vm = db().one("SELECT v.*, h.name host_name FROM vms v LEFT JOIN hosts h ON h.moid=v.host_moid WHERE v.moid=%s",
                  (moid,))
    if not vm:
        abort(404)
    return render_template("vm_monitor.html", vm=vm, CHECK_LABELS=roles.CHECK_LABELS,
                           THRESHOLDS=roles.DEFAULT_THRESHOLDS)


@app.route("/api/vm/<moid>/monitor")
@login_required
def api_vm_monitor(moid):
    d = db()
    vm = d.one("SELECT * FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    m = _monitor_cfg(d, vm)
    checks = d.q("SELECT * FROM vm_checks WHERE moid=%s ORDER BY FIELD(type,'ping','tcp','service','disk','cpu','mem'), "
                 "target", (moid,))
    hist = {}
    if checks:
        ids = [c["id"] for c in checks]
        ph = ",".join(["%s"] * len(ids))
        for r in d.q(f"SELECT check_id, ts, status, value FROM vm_check_results WHERE check_id IN ({ph}) "
                      f"AND ts > UTC_TIMESTAMP() - INTERVAL 24 HOUR ORDER BY ts", ids):
            hist.setdefault(r["check_id"], []).append([epoch_ms(r["ts"]), r["status"], r["value"]])
    out = []
    for c in checks:
        out.append({"id": c["id"], "type": c["type"], "target": c["target"], "warn": c["warn"], "crit": c["crit"],
                    "enabled": bool(c["enabled"]), "status": c["status"], "value": c["value"], "message": c["message"],
                    "last_run": epoch_ms(c["last_run"]), "last_change": epoch_ms(c["last_change"]),
                    "history": hist.get(c["id"], [])})
    credlist = d.q("SELECT id, name, kind, username FROM credentials ORDER BY name")
    info = {}
    try:
        info = json.loads(m.get("last_info") or "{}")
    except ValueError:
        pass
    return jsonify(
        config={k: m.get(k) for k in ("enabled", "os_type", "method", "credential_id", "address", "port", "use_https")},
        is_new=bool(m.get("new")), last_run=epoch_ms(m.get("last_run")), last_error=m.get("last_error"), info=info,
        vm_ip=vm["ip"], tools=vm["tools_status"], checks=out, credentials=credlist,
        interval=int(d.get_setting("monitor_interval_min", "5") or 5),
        source_ip=d.get_setting("vmmon_source_ip") or request.host.split(":")[0],
        roles=roles.suggestions(m["os_type"]))


def _cfg_from_body(data, vm):
    method = data.get("method") if data.get("method") in ("none", "winrm", "vmtools", "ssh") else "none"
    os_type = data.get("os_type") if data.get("os_type") in ("windows", "linux") else _guess_os(vm)
    port = data.get("port")
    port = int(port) if str(port or "").strip().isdigit() else None
    cid = data.get("credential_id")
    cid = int(cid) if str(cid or "").isdigit() else None
    addr = (data.get("address") or "").strip()[:255] or None
    return {"method": method, "os_type": os_type, "port": port, "credential_id": cid, "address": addr,
            "use_https": 1 if data.get("use_https") else 0, "enabled": 0 if data.get("enabled") is False else 1}


@app.route("/api/vm/<moid>/monitor/config", methods=["POST"])
@require("admin")
def api_vm_monitor_save(moid):
    d = db()
    vm = d.one("SELECT * FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    c = _cfg_from_body(request.get_json(silent=True) or {}, vm)
    if c["credential_id"]:
        cr = d.one("SELECT kind FROM credentials WHERE id=%s", (c["credential_id"],))
        if not cr:
            return jsonify(error="Kimlik bilgisi bulunamadı"), 400
        if cr["kind"] != c["os_type"]:
            return jsonify(error="Seçilen kimlik bilgisi bu işletim sistemi türüne ait değil"), 400
    d.x("INSERT INTO vm_monitor (moid, enabled, os_type, method, credential_id, address, port, use_https, run_now, "
        "updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE enabled=VALUES(enabled), "
        "os_type=VALUES(os_type), method=VALUES(method), credential_id=VALUES(credential_id), address=VALUES(address), "
        "port=VALUES(port), use_https=VALUES(use_https), run_now=1, updated_at=UTC_TIMESTAMP()",
        (moid, c["enabled"], c["os_type"], c["method"], c["credential_id"], c["address"], c["port"], c["use_https"]))
    audit("monitor_config", vm["name"], f"yöntem={c['method']}, os={c['os_type']}, izleme={'açık' if c['enabled'] else 'kapalı'}")
    return jsonify(ok=True)


@app.route("/api/vm/<moid>/monitor/discover", methods=["POST"])
@require("operator")
def api_vm_monitor_discover(moid):
    d = db()
    vm = d.one("SELECT * FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    c = _cfg_from_body(request.get_json(silent=True) or {}, vm)
    addr = c["address"] or vm["ip"]
    try:
        cred = creds.get(d, c["credential_id"])
        data = guest.collect(c["method"], c["os_type"], addr, c["port"], bool(c["use_https"]), cred,
                             services="all", disks=True, perf=True, conn=vc.conn_for(moid)[0],
                             moid=vc.split(moid)[1])
    except (guest.GuestError, RuntimeError) as e:
        audit("monitor_test", vm["name"], c["method"], f"HATA: {e}")
        return jsonify(error=str(e)), 400
    except Exception as e:
        audit("monitor_test", vm["name"], c["method"], f"HATA: {e}")
        return jsonify(error=f"Bağlantı hatası: {e}"), 400
    audit("monitor_test", vm["name"], c["method"], "OK")
    svcs = sorted(data.get("services") or [], key=lambda s: (s["status"] != "running", (s["display"] or s["name"]).lower()))
    return jsonify(hostname=data.get("hostname"), os=data.get("os"), services=svcs, disks=data.get("disks") or [],
                   perf=data.get("perf"), roles=roles.suggestions(c["os_type"], svcs))


@app.route("/api/vm/<moid>/checks", methods=["POST"])
@require("admin")
def api_vm_checks_add(moid):
    d = db()
    vm = d.one("SELECT * FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    items = (request.get_json(silent=True) or {}).get("checks") or []
    added = 0
    for it in items:
        t = it.get("type")
        target = str(it.get("target") or "").strip()[:255]
        if t not in roles.CHECK_LABELS:
            continue
        if t == "tcp" and not (target.isdigit() and 0 < int(target) < 65536):
            return jsonify(error=f"Geçersiz port: {target}"), 400
        if t == "service" and not guest.SAFE_SVC.match(target):
            return jsonify(error=f"Geçersiz servis adı: {target}"), 400
        if t == "disk":
            target = target or "*"
        if t in ("ping", "cpu", "mem"):
            target = ""
        w, c = roles.DEFAULT_THRESHOLDS.get(t, (None, None))
        try:
            w = float(it["warn"]) if it.get("warn") not in (None, "") else w
            c = float(it["crit"]) if it.get("crit") not in (None, "") else c
        except ValueError:
            return jsonify(error="Geçersiz eşik değeri"), 400
        added += d.x("INSERT IGNORE INTO vm_checks (moid, type, target, warn, crit) VALUES (%s,%s,%s,%s,%s)",
                     (moid, t, target, w, c)) and 1 or 0
    if not d.one("SELECT moid FROM vm_monitor WHERE moid=%s", (moid,)):
        d.x("INSERT INTO vm_monitor (moid, os_type, method, run_now) VALUES (%s,%s,'none',1)", (moid, _guess_os(vm)))
    else:
        d.x("UPDATE vm_monitor SET run_now=1 WHERE moid=%s", (moid,))
    audit("monitor_checks_add", vm["name"], ", ".join(f"{i.get('type')}:{i.get('target', '')}" for i in items)[:900])
    return jsonify(ok=True, added=added)


@app.route("/api/vm/<moid>/checks/<int:cid>", methods=["POST"])
@require("admin")
def api_vm_check_update(moid, cid):
    d = db()
    c = d.one("SELECT * FROM vm_checks WHERE id=%s AND moid=%s", (cid, moid))
    if not c:
        abort(404)
    data = request.get_json(silent=True) or {}
    try:
        warn = float(str(data["warn"]).replace(",", ".")) if data.get("warn") not in (None, "") else None
        crit = float(str(data["crit"]).replace(",", ".")) if data.get("crit") not in (None, "") else None
    except ValueError:
        return jsonify(error="Geçersiz eşik değeri"), 400
    enabled = 1 if data.get("enabled", True) else 0
    d.x("UPDATE vm_checks SET warn=%s, crit=%s, enabled=%s WHERE id=%s", (warn, crit, enabled, cid))
    if not enabled:
        d.x("UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE check_id=%s AND entity_type='vm' AND resolved_at IS NULL", (cid,))
    d.x("UPDATE vm_monitor SET run_now=1 WHERE moid=%s", (moid,))
    return jsonify(ok=True)


@app.route("/api/vm/<moid>/checks/<int:cid>/delete", methods=["POST"])
@require("admin")
def api_vm_check_delete(moid, cid):
    d = db()
    c = d.one("SELECT * FROM vm_checks WHERE id=%s AND moid=%s", (cid, moid))
    if not c:
        abort(404)
    d.x("UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE check_id=%s AND entity_type='vm' AND resolved_at IS NULL", (cid,))
    d.x("DELETE FROM vm_check_results WHERE check_id=%s", (cid,))
    d.x("DELETE FROM vm_checks WHERE id=%s", (cid,))
    if not d.one("SELECT id FROM vm_checks WHERE moid=%s AND enabled=1 LIMIT 1", (moid,)):
        d.x("UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE moid=%s AND entity_type='vm' AND check_id=0 AND resolved_at IS NULL", (moid,))
    vm = d.one("SELECT name FROM vms WHERE moid=%s", (moid,))
    audit("monitor_check_delete", vm["name"] if vm else moid, f"{c['type']}:{c['target']}")
    return jsonify(ok=True)


@app.route("/api/vm/<moid>/monitor/enable-winrm", methods=["POST"])
@require("admin")
def api_vm_enable_winrm(moid):
    d = db()
    vm = d.one("SELECT * FROM vms WHERE moid=%s", (moid,))
    if not vm:
        abort(404)
    data = request.get_json(silent=True) or {}
    allow_ip = str(data.get("allow_ip") or "").strip()
    cid = data.get("credential_id")
    cr = d.one("SELECT kind FROM credentials WHERE id=%s", (cid,)) if str(cid or "").isdigit() else None
    if not cr:
        return jsonify(error="Bir Windows kimlik bilgisi seçin"), 400
    if cr["kind"] != "windows":
        return jsonify(error="Seçilen kimlik bilgisi Windows türünde değil"), 400
    if vm["power_state"] != "poweredOn":
        return jsonify(error="VM kapalı"), 400
    try:
        cred = creds.get(d, int(cid))
        c, raw = vc.conn_for(moid)
        res = guest.enable_winrm(c, raw, cred, allow_ip)
    except (guest.GuestError, RuntimeError) as e:
        audit("winrm_enable", vm["name"], f"izin verilen IP: {allow_ip}", f"HATA: {e}")
        return jsonify(error=str(e)), 400
    d.set_setting("vmmon_source_ip", allow_ip)
    if not res["ok"]:
        audit("winrm_enable", vm["name"], f"izin verilen IP: {allow_ip}", f"HATA: {res['error']}")
        return jsonify(error=f"VM içinde hata: {res['error']}", steps=res["steps"]), 400

    mon = d.one("SELECT address FROM vm_monitor WHERE moid=%s", (moid,))
    addr = (mon and mon["address"]) or vm["ip"]
    test, test_err = False, None
    if addr:
        time.sleep(2)
        try:
            guest.collect("winrm", "windows", addr, None, False, cred, services=["WinRM"], disks=False, perf=False)
            test = True
        except guest.GuestError as e:
            test_err = str(e)
    else:
        test_err = "VM'in IP adresi bilinmiyor; WinRM bağlantısı test edilemedi"
    switched = False
    if test and data.get("set_method"):
        d.x("INSERT INTO vm_monitor (moid, os_type, method, credential_id, run_now, updated_at) "
            "VALUES (%s,'windows','winrm',%s,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE os_type='windows', "
            "method='winrm', credential_id=VALUES(credential_id), port=NULL, use_https=0, run_now=1, "
            "updated_at=UTC_TIMESTAMP()", (moid, int(cid)))
        switched = True
    audit("winrm_enable", vm["name"], f"izin verilen IP: {allow_ip}",
          "OK, bağlantı testi başarılı" if test else f"Etkinleştirildi; bağlantı testi başarısız: {test_err}")
    return jsonify(ok=True, steps=res["steps"], test=test, test_error=test_err, switched=switched, address=addr)


@app.route("/api/vm/<moid>/monitor/run", methods=["POST"])
@require("operator")
def api_vm_monitor_run(moid):
    d = db()
    if not d.one("SELECT moid FROM vm_monitor WHERE moid=%s", (moid,)):
        return jsonify(error="Bu VM için izleme yapılandırılmamış"), 400
    d.x("UPDATE vm_monitor SET run_now=1 WHERE moid=%s", (moid,))
    return jsonify(ok=True)


ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,253}$")
OID_RE = re.compile(r"^\.?\d+(\.\d+)+$")
STATUS_RANK = {"crit": 4, "warn": 3, "unknown": 2, "pending": 1, "ok": 0}


def _dev_or_404(did):
    dev = db().one("SELECT * FROM devices WHERE id=%s", (did,))
    if not dev:
        abort(404)
    return dev


def _dev_public(dev):
    out = {k: dev[k] for k in ("id", "name", "dtype", "address", "location", "notes", "ssh_port", "web_url",
                               "cred_user", "snmp_version", "snmp_port", "snmp_user", "snmp_auth_proto",
                               "snmp_priv_proto")}
    for k in ("enabled", "ping_enabled", "ssh_enabled", "web_enabled", "has_creds"):
        out[k] = bool(dev[k])
    out["has_password"] = bool(dev["cred_secret_enc"])
    out["has_community"] = bool(dev["snmp_community_enc"])
    out["has_auth"] = bool(dev["snmp_auth_enc"])
    out["has_priv"] = bool(dev["snmp_priv_enc"])
    out["cred_id"], out["snmp_cred_id"], out["api_cred_id"] = dev.get("cred_id"), dev.get("snmp_cred_id"), dev.get("api_cred_id")
    out["api_enabled"] = bool(dev.get("api_enabled"))
    out["has_api_token"] = bool(dev.get("api_token_enc"))
    return out


def dev_kind(t):
    t = (t or "").lower()
    for k, rx in (("firewall", r"firewall|güvenlik duvar|forti|palo|sophos|utm"), ("switch", r"switch|anahtar"),
                  ("router", r"router|yönlendir|modem"), ("printer", r"yazıcı|printer|mfp|tarayıcı"), ("ups", r"ups|güç"),
                  ("storage", r"\bsan\b|depolama sistemi|powerstore|unity|powervault|powerscale|isilon|data ?domain|"
                              r"\bmsa\b|nimble|alletra|primera|3par|storeonce"),
                  ("nas", r"nas|depolama|storage|san"), ("ap", r"access|wifi|wi-fi|kablosuz|ap$"),
                  ("server", r"sunucu|server|idrac|ilo"), ("camera", r"kamera|nvr|dvr|camera")):
        if re.search(rx, t):
            return k
    return "other"


def _dev_input(data, existing=None):
    g_ = lambda k, dflt="": str(data.get(k) if data.get(k) is not None else dflt).strip()
    p = {"name": g_("name")[:128], "dtype": g_("dtype")[:64] or "Diğer", "address": g_("address")[:255],
         "location": g_("location")[:255] or None, "notes": g_("notes")[:1000] or None,
         "enabled": bool(data.get("enabled", True)), "ping_enabled": bool(data.get("ping_enabled")),
         "ssh_enabled": bool(data.get("ssh_enabled")), "web_enabled": bool(data.get("web_enabled")),
         "web_url": g_("web_url")[:512] or None, "has_creds": bool(data.get("has_creds")),
         "cred_user": g_("cred_user")[:255] or None, "cred_password": str(data.get("cred_password") or ""),
         "snmp_version": g_("snmp_version", "none"), "snmp_community": str(data.get("snmp_community") or ""),
         "snmp_user": g_("snmp_user")[:128] or None, "snmp_auth_proto": g_("snmp_auth_proto").upper() or None,
         "snmp_auth": str(data.get("snmp_auth") or ""), "snmp_priv_proto": g_("snmp_priv_proto").upper() or None,
         "snmp_priv": str(data.get("snmp_priv") or ""),
         "cred_id": int(data["cred_id"]) if str(data.get("cred_id") or "").isdigit() else None,
         "snmp_cred_id": int(data["snmp_cred_id"]) if str(data.get("snmp_cred_id") or "").isdigit() else None,
         "api_enabled": bool(data.get("api_enabled")), "api_token": str(data.get("api_token") or "").strip(),
         "api_cred_id": int(data["api_cred_id"]) if str(data.get("api_cred_id") or "").isdigit() else None,
         "inet_target": g_("inet_target")[:255], "stor_vendor": g_("stor_vendor")[:32]}
    if not p["has_creds"]:
        p["cred_id"] = None
    if p["snmp_version"] == "none":
        p["snmp_cred_id"] = None
    if not p["api_enabled"]:
        p["api_cred_id"], p["api_token"] = None, ""
    if not p["name"]:
        return None, "Cihaz adı girin"
    if not ADDR_RE.match(p["address"]):
        return None, "Geçerli bir IP adresi ya da DNS adı girin"
    try:
        p["ssh_port"] = int(data.get("ssh_port") or 22)
        p["snmp_port"] = int(data.get("snmp_port") or 161)
        assert 0 < p["ssh_port"] < 65536 and 0 < p["snmp_port"] < 65536
    except (ValueError, AssertionError):
        return None, "Geçersiz port numarası"
    if p["web_enabled"]:
        if not p["web_url"]:
            p["web_url"] = f"https://{p['address']}"
        if not re.match(r"^https?://[^\s/$.?#][^\s]*$", p["web_url"], re.I):
            return None, "Web adresi http:// ya da https:// ile başlamalı"
    if p["snmp_version"] not in ("none", "1", "2c", "3"):
        return None, "Geçersiz SNMP sürümü"
    if p["snmp_auth_proto"] and p["snmp_auth_proto"] not in devices.snmp.AUTH:
        return None, "Geçersiz SNMPv3 doğrulama protokolü"
    if p["snmp_priv_proto"] and p["snmp_priv_proto"] not in devices.snmp.PRIV:
        return None, "Geçersiz SNMPv3 şifreleme protokolü"
    try:
        devplus.apply_saved(db(), p)
    except ValueError as e:
        return None, str(e)
    if existing:
        if p["api_enabled"] and not p["api_cred_id"] and not p["api_token"] and existing.get("api_token_enc"):
            p["api_token"] = creds.decrypt(existing["api_token_enc"])
        if p["has_creds"] and not p["cred_id"] and not p["cred_password"] and existing["cred_secret_enc"]:
            p["cred_password"] = creds.decrypt(existing["cred_secret_enc"])
        if not p["snmp_community"] and existing["snmp_community_enc"]:
            p["snmp_community"] = creds.decrypt(existing["snmp_community_enc"])
        if not p["snmp_auth"] and existing["snmp_auth_enc"]:
            p["snmp_auth"] = creds.decrypt(existing["snmp_auth_enc"])
        if not p["snmp_priv"] and existing["snmp_priv_enc"]:
            p["snmp_priv"] = creds.decrypt(existing["snmp_priv_enc"])
    if p["has_creds"] and not p["cred_user"]:
        return None, "Yönetici kullanıcı adını girin"
    if p["api_enabled"] and not p["api_token"]:
        return None, "FortiGate API anahtarını girin ya da Ayarlar'dan seçin"
    if p["snmp_version"] in ("1", "2c") and not p["snmp_community"]:
        return None, "SNMP community değerini girin"
    if p["snmp_version"] == "3":
        if not p["snmp_user"]:
            return None, "SNMPv3 kullanıcı adını girin"
        if p["snmp_auth_proto"] and len(p["snmp_auth"]) < 8:
            return None, "SNMPv3 doğrulama parolası en az 8 karakter olmalı"
        if p["snmp_priv_proto"] and len(p["snmp_priv"]) < 8:
            return None, "SNMPv3 şifreleme parolası en az 8 karakter olmalı"
    return p, None


def _dev_checks_input(items, p):
    out = []
    for it in items or []:
        t = it.get("type")
        if t not in devices.CHECKS:
            continue
        target = str(it.get("target") or "").strip()[:255]
        if t == "tcp" and not (target.isdigit() and 0 < int(target) < 65536):
            raise ValueError(f"Geçersiz port: {target}")
        if t == "ssh":
            target = str(p["ssh_port"])
        if t in ("http", "cert"):
            target = target or p["web_url"] or ""
            if not re.match(r"^https?://", target, re.I):
                raise ValueError("Web kontrolü için geçerli bir adres gerekli")
        if t in ("snmp_if", "snmp_disk") and not target.isdigit():
            raise ValueError("Geçersiz arabirim/disk numarası")
        if t == "printer_supply":
            target = target or "*"
            if target != "*" and not target.isdigit():
                raise ValueError("Geçersiz sarf malzemesi numarası")
        if t == "snmp_oid":
            if not OID_RE.match(target):
                raise ValueError(f"Geçersiz OID: {target}")
            target = target.lstrip(".")
        if t in ("ping", "snmp_uptime", "snmp_cpu", "snmp_mem", "ups_source", "ups_battery", "ups_charge",
                 "ups_runtime", "printer_status"):
            target = ""
        if t == "inet_ssh":
            if not (p["has_creds"] and p["ssh_enabled"]):
                raise ValueError("İnternet erişimi kontrolü için SSH erişimi ve cihaz kimlik bilgisi gerekli")
            v, hosts = devplus.parse_inet_target(target)
            target = f"{v}:{','.join(hosts)}"
        if t in ("forti_wan", "forti_sdwan"):
            if not p["api_enabled"]:
                raise ValueError("FortiGate API kontrolleri için API anahtarı gerekli")
            target = target or "*"
        if t == "forti_if":
            if not p["api_enabled"]:
                raise ValueError("FortiGate API kontrolleri için API anahtarı gerekli")
            if not re.match(r"^[\w.\-:]{1,35}$", target):
                raise ValueError(f"Geçersiz arabirim adı: {target}")
        if t in ("forti_vpn", "forti_ha", "forti_fw", "forti_lic"):
            if not p["api_enabled"]:
                raise ValueError("FortiGate API kontrolleri için API anahtarı gerekli")
            if t == "forti_vpn" and not re.match(r"^[\w.\-: ]{1,35}$", target):
                raise ValueError(f"Geçersiz tünel adı: {target}")
            if t != "forti_vpn":
                target = "*"
        if t in devices.STOR_TYPES:
            if target not in devices.storage.VENDORS:
                raise ValueError("Depolama sistemi markası / modeli seçin")
            if target in devices.storage.SNMP_ONLY:
                if p["snmp_version"] == "none":
                    raise ValueError("Data Domain kontrolleri için SNMP gerekli")
            elif not p["has_creds"]:
                raise ValueError("Depolama sistemi kontrolleri için yönetici kullanıcı adı ve parola gerekli")
        if t in ("nas_raid", "nas_disk", "nas_temp"):
            if p["snmp_version"] == "none" and not p["has_creds"]:
                raise ValueError("NAS kontrolleri için SNMP ya da NAS web girişi (kimlik bilgisi) gerekli")
            target = "*"
        if t == "hw_health" and target not in devplus.HW_PARTS:
            target = "overall"
        _, dw, dc, _, needs = devices.CHECKS[t]
        if needs and p["snmp_version"] == "none":
            continue
        try:
            w = float(str(it["warn"]).replace(",", ".")) if it.get("warn") not in (None, "") else (None if "warn" in it else dw)
            c = float(str(it["crit"]).replace(",", ".")) if it.get("crit") not in (None, "") else (None if "crit" in it else dc)
        except ValueError:
            raise ValueError("Geçersiz eşik değeri")
        out.append({"type": t, "target": target, "label": str(it.get("label") or "").strip()[:255] or None,
                    "warn": w, "crit": c, "enabled": 1 if it.get("enabled", True) else 0})
    uniq = {}
    for c in out:
        uniq[(c["type"], c["target"])] = c
    return list(uniq.values())


def _dev_save(d, p, did=None):
    enc = lambda v: creds.encrypt(v) if v else None
    cols = {"name": p["name"], "dtype": p["dtype"], "address": p["address"], "location": p["location"],
            "notes": p["notes"], "enabled": int(p["enabled"]), "ping_enabled": int(p["ping_enabled"]),
            "ssh_enabled": int(p["ssh_enabled"]), "ssh_port": p["ssh_port"], "web_enabled": int(p["web_enabled"]),
            "web_url": p["web_url"], "has_creds": int(p["has_creds"]),
            "cred_user": p["cred_user"] if p["has_creds"] else None,
            "cred_secret_enc": enc(p["cred_password"]) if p["has_creds"] else None,
            "snmp_version": p["snmp_version"], "snmp_port": p["snmp_port"],
            "snmp_community_enc": enc(p["snmp_community"]) if p["snmp_version"] in ("1", "2c") else None,
            "snmp_user": p["snmp_user"] if p["snmp_version"] == "3" else None,
            "snmp_auth_proto": p["snmp_auth_proto"] if p["snmp_version"] == "3" else None,
            "snmp_auth_enc": enc(p["snmp_auth"]) if p["snmp_version"] == "3" and p["snmp_auth_proto"] else None,
            "snmp_priv_proto": p["snmp_priv_proto"] if p["snmp_version"] == "3" else None,
            "snmp_priv_enc": enc(p["snmp_priv"]) if p["snmp_version"] == "3" and p["snmp_priv_proto"] else None,
            "cred_id": p["cred_id"], "snmp_cred_id": p["snmp_cred_id"], "api_enabled": int(p["api_enabled"]),
            "api_cred_id": p["api_cred_id"],
            "api_token_enc": enc(p["api_token"]) if p["api_enabled"] and not p["api_cred_id"] else None,
            "run_now": 1}
    if p["cred_id"]:
        cols.update(cred_user=None, cred_secret_enc=None)
    if p["snmp_cred_id"]:
        cols.update(snmp_community_enc=None, snmp_user=None, snmp_auth_proto=None, snmp_auth_enc=None,
                    snmp_priv_proto=None, snmp_priv_enc=None)
    if did:
        d.x("UPDATE devices SET " + ", ".join(f"{k}=%s" for k in cols) + ", updated_at=UTC_TIMESTAMP() WHERE id=%s",
            list(cols.values()) + [did])
        return did
    return d.x("INSERT INTO devices (" + ", ".join(cols) + ") VALUES (" + ", ".join(["%s"] * len(cols)) + ")",
               list(cols.values()))


def _dev_resolve(d, did, check_ids=None):
    sql = "UPDATE alarms SET resolved_at=UTC_TIMESTAMP() WHERE entity_type='device' AND moid=%s AND resolved_at IS NULL"
    args = [f"dev:{did}"]
    if check_ids is not None:
        if not check_ids:
            return
        sql += " AND check_id IN (" + ",".join(["%s"] * len(check_ids)) + ")"
        args += list(check_ids)
    d.x(sql, args)


def _dev_list(d):
    devs = d.q("SELECT * FROM devices ORDER BY name")
    stats = {}
    for r in d.q("SELECT device_id, status, COUNT(*) n FROM device_checks WHERE enabled=1 GROUP BY device_id, status"):
        stats.setdefault(r["device_id"], {})[r["status"]] = r["n"]
    alarms_n = {r["moid"]: r["n"] for r in d.q(
        "SELECT moid, COUNT(*) n FROM alarms WHERE entity_type='device' AND resolved_at IS NULL GROUP BY moid")}
    favs = {r["device_id"] for r in d.q("SELECT device_id FROM device_favorites WHERE user_id=%s", (current_user.id,))}
    out = []
    for v in devs:
        st = stats.get(v["id"], {})
        worst = max(st, key=lambda k: STATUS_RANK.get(k, 0)) if st else None
        info = {}
        try:
            info = json.loads(v["last_info"] or "{}")
        except ValueError:
            pass
        out.append({"id": v["id"], "name": v["name"], "dtype": v["dtype"], "address": v["address"],
                    "location": v["location"], "enabled": bool(v["enabled"]), "worst": worst if v["enabled"] else "off",
                    "counts": st, "n_checks": sum(st.values()), "alarms": alarms_n.get(f"dev:{v['id']}", 0),
                    "snmp": v["snmp_version"], "ssh": bool(v["ssh_enabled"]), "web": bool(v["web_enabled"]),
                    "web_url": v["web_url"], "sysname": info.get("name"),
                    "uptime": devices.snmp.uptime_text(info.get("uptime")) if info.get("uptime") else None,
                    "last_run": epoch_ms(v["last_run"]), "last_error": v["last_error"], "fav": v["id"] in favs})
    return out


@app.route("/devices")
@login_required
def devices_page():
    return render_template("devices.html", fav_only=False)


@app.route("/licenses")
@login_required
def licenses_page():
    return render_template("licenses.html")


@app.route("/api/licenses")
@login_required
def api_licenses():
    d = db()
    today = datetime.now(TZ).date()
    lic = []
    for r in d.q("SELECT * FROM licenses ORDER BY expires"):
        days = (r["expires"] - today).days
        st = "crit" if days <= (r["crit_days"] if r["crit_days"] is not None else 7) else \
            "warn" if days <= (r["warn_days"] if r["warn_days"] is not None else 30) else "ok"
        lic.append({"id": r["id"], "name": r["name"], "vendor": r["vendor"], "expires": r["expires"].isoformat(),
                    "warn_days": r["warn_days"], "crit_days": r["crit_days"], "notes": r["notes"], "status": st, "days_left": days})
    fg = []
    for c in d.q("SELECT c.device_id, c.warn, c.crit, v.name FROM device_checks c JOIN devices v ON v.id=c.device_id "
                 "WHERE c.type='forti_lic' AND c.enabled=1 ORDER BY v.name"):
        try:
            items = json.loads(d.get_setting(f"fg_lic:{c['device_id']}") or "{}").get("items") or []
        except ValueError:
            items = []
        for it in items:
            days = int((it["expires"] - time.time()) // 86400)
            st = "crit" if days <= (c["crit"] if c["crit"] is not None else 7) else "warn" if days <= (c["warn"] if c["warn"] is not None else 30) else "ok"
            fg.append({"device_id": c["device_id"], "device": c["name"], "label": it["label"], "status": st, "days": days,
                       "expires": datetime.fromtimestamp(it["expires"], TZ).date().isoformat()})
    fg.sort(key=lambda x: x["days"])
    certs = [{"device_id": c["device_id"], "device": c["name"], "url": c["target"], "status": c["status"] or "unknown",
              "days": c["value"], "message": c["message"], "last_run": epoch_ms(c["last_run"])}
             for c in d.q("SELECT c.*, v.name FROM device_checks c JOIN devices v ON v.id=c.device_id "
                          "WHERE c.type='cert' AND c.enabled=1 ORDER BY c.value IS NULL, c.value")]
    return jsonify(licenses=lic, fortiguard=fg, certs=certs)


@app.route("/api/licenses", methods=["POST"])
@app.route("/api/licenses/<int:lid>", methods=["POST"])
@require("admin")
def api_license_save(lid=None):
    f = request.get_json(silent=True) or {}
    name, vendor = str(f.get("name") or "").strip()[:255], str(f.get("vendor") or "").strip()[:128] or None
    notes = str(f.get("notes") or "").strip()[:1000] or None
    if not name:
        return jsonify(error="Lisans adını girin"), 400
    try:
        exp = datetime.strptime(str(f.get("expires") or ""), "%Y-%m-%d").date()
    except ValueError:
        return jsonify(error="Geçerli bir bitiş tarihi seçin"), 400
    try:
        w = int(f["warn_days"]) if str(f.get("warn_days") or "").strip() != "" else None
        c = int(f["crit_days"]) if str(f.get("crit_days") or "").strip() != "" else None
        assert (w is None or 0 <= w <= 3650) and (c is None or 0 <= c <= 3650)
    except (ValueError, AssertionError):
        return jsonify(error="Geçersiz gün sayısı"), 400
    d = db()
    if lid:
        if not d.one("SELECT id FROM licenses WHERE id=%s", (lid,)):
            abort(404)
        d.x("UPDATE licenses SET name=%s, vendor=%s, expires=%s, warn_days=%s, crit_days=%s, notes=%s WHERE id=%s",
            (name, vendor, exp, w, c, notes, lid))
    else:
        d.x("INSERT INTO licenses (name, vendor, expires, warn_days, crit_days, notes) VALUES (%s,%s,%s,%s,%s,%s)",
            (name, vendor, exp, w, c, notes))
    d.set_setting("licenses_changed", "1")
    audit("license_update" if lid else "license_create", name, f"{exp:%d.%m.%Y}")
    return jsonify(ok=True)


@app.route("/api/licenses/<int:lid>/delete", methods=["POST"])
@require("admin")
def api_license_delete(lid):
    d = db()
    r = d.one("SELECT name FROM licenses WHERE id=%s", (lid,))
    if not r:
        abort(404)
    d.x("DELETE FROM licenses WHERE id=%s", (lid,))
    d.set_setting("licenses_changed", "1")
    audit("license_delete", r["name"])
    return jsonify(ok=True)


@app.route("/favorites")
@login_required
def favorites_page():
    return render_template("devices.html", fav_only=True, favs=favorite_vms(db()))


@app.route("/api/devices/<int:did>/favorite", methods=["POST"])
@login_required
def api_device_favorite(did):
    d = db()
    _dev_or_404(did)
    on = bool((request.get_json(silent=True) or {}).get("on"))
    if on:
        d.x("INSERT IGNORE INTO device_favorites (user_id, device_id) VALUES (%s,%s)", (current_user.id, did))
    else:
        d.x("DELETE FROM device_favorites WHERE user_id=%s AND device_id=%s", (current_user.id, did))
    return jsonify(ok=True, fav=on)


@app.route("/api/devices")
@login_required
def api_devices():
    d = db()
    return jsonify(devices=_dev_list(d), interval=int(d.get_setting("monitor_interval_min", "5") or 5))


@app.route("/devices/new")
@app.route("/devices/<int:did>/edit")
@require("admin")
def device_wizard(did=None):
    dev = _dev_or_404(did) if did else None
    checks = db().q("SELECT type, target, label, warn, crit, enabled FROM device_checks WHERE device_id=%s",
                    (did,)) if did else []
    credlist = db().q("SELECT id, name, kind, username FROM credentials WHERE kind IN "
                      "('device','linux','snmp2','snmp3','apitoken') ORDER BY name")
    return render_template("device_wizard.html", dev=_dev_public(dev) if dev else None, checks=checks,
                           TYPES=devices.DEVICE_TYPES, CREDS=credlist, NEEDS=devices.NEEDS, VENDORS=devplus.VENDORS,
                           HW_PARTS=devplus.HW_PARTS, STOR_VENDORS=devices.storage.VENDORS, CHECKS={k: {"label": v[0], "warn": v[1], "crit": v[2],
                                                                   "inv": v[3], "snmp": v[4]}
                                                               for k, v in devices.CHECKS.items()})


@app.route("/devices/<int:did>")
@login_required
def device_page(did):
    dev = _dev_or_404(did)
    fav = bool(db().one("SELECT 1 x FROM device_favorites WHERE user_id=%s AND device_id=%s", (current_user.id, did)))
    return render_template("device.html", dev=_dev_public(dev), fav=fav,
                           CHECKS={k: {"label": v[0], "inv": v[3], "thr": v[1] is not None or k in ("snmp_oid", "snmp_disk", "cert", "snmp_cpu", "snmp_mem", "printer_supply")} for k, v in devices.CHECKS.items()})


@app.route("/api/devices/<int:did>")
@login_required
def api_device(did):
    d = db()
    dev = _dev_or_404(did)
    checks = d.q("SELECT * FROM device_checks WHERE device_id=%s ORDER BY FIELD(type,'ping','tcp','ssh','http','cert',"
                 "'inet_ssh','forti_wan','forti_sdwan','forti_ha','forti_fw','forti_lic','forti_vpn','forti_if',"
                 "'stor_health','stor_cap','stor_disk','stor_hw','snmp_uptime','snmp_cpu','snmp_mem','hw_health','ups_source',"
                 "'ups_battery','ups_charge','ups_runtime','nas_raid','nas_disk','nas_temp','snmp_disk','printer_status',"
                 "'printer_supply','snmp_if','snmp_oid'), "
                 "CAST(target AS UNSIGNED), target", (did,))
    info = {}
    try:
        info = json.loads(dev["last_info"] or "{}")
    except ValueError:
        pass
    if info.get("uptime"):
        info["uptime_text"] = devices.snmp.uptime_text(info["uptime"])
    out = [{"id": c["id"], "type": c["type"], "target": c["target"], "title": devices.check_title(c),
            "warn": c["warn"], "crit": c["crit"], "enabled": bool(c["enabled"]), "status": c["status"],
            "value": c["value"], "message": c["message"], "last_run": epoch_ms(c["last_run"]),
            "last_change": epoch_ms(c["last_change"])} for c in checks]
    alarms_open = d.q(f"SELECT {A_COLS} FROM alarms a LEFT JOIN alarm_rules r ON r.id=a.rule_id "
                      "WHERE a.entity_type='device' AND a.moid=%s AND a.resolved_at IS NULL ORDER BY a.started_at DESC",
                      (f"dev:{did}",))
    return jsonify(device=_dev_public(dev), info=info, checks=out, last_run=epoch_ms(dev["last_run"]),
                   last_error=dev["last_error"], run_now=bool(dev["run_now"]),
                   interval=int(d.get_setting("monitor_interval_min", "5") or 5),
                   alarms=[{"title": a["rule_name"], "severity": a["severity"], "detail": a["detail"],
                            "started": epoch_ms(a["started_at"])} for a in alarms_open])


@app.route("/api/devices/test", methods=["POST"])
@require("admin")
def api_device_test():
    data = request.get_json(silent=True) or {}
    existing = None
    if str(data.get("id") or "").isdigit():
        existing = db().one("SELECT * FROM devices WHERE id=%s", (int(data["id"]),))
    p, err = _dev_input(data, existing)
    if err:
        return jsonify(error=err), 400
    res = devices.discover(p, dev_kind(p["dtype"]))
    ok = [k for k in ("ping", "ssh", "web", "snmp") if k in res and res[k].get("ok")]
    audit("device_test", p["name"], f"{p['address']}", "OK: " + ", ".join(ok) if ok else "Yanıt yok")
    return jsonify(res)


@app.route("/api/devices", methods=["POST"])
@app.route("/api/devices/<int:did>", methods=["POST"])
@require("admin")
def api_device_save(did=None):
    d = db()
    existing = _dev_or_404(did) if did else None
    data = request.get_json(silent=True) or {}
    p, err = _dev_input(data, existing)
    if err:
        return jsonify(error=err), 400
    try:
        checks = _dev_checks_input(data.get("checks"), p)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    if not checks:
        return jsonify(error="En az bir kontrol seçin"), 400
    did = _dev_save(d, p, did)
    cur = {(c["type"], c["target"]): c for c in d.q("SELECT * FROM device_checks WHERE device_id=%s", (did,))}
    keep = set()
    for c in checks:
        key = (c["type"], c["target"])
        if key in cur:
            keep.add(cur[key]["id"])
            d.x("UPDATE device_checks SET label=%s, warn=%s, crit=%s, enabled=%s WHERE id=%s",
                (c["label"], c["warn"], c["crit"], c["enabled"], cur[key]["id"]))
            if not c["enabled"]:
                _dev_resolve(d, did, [cur[key]["id"]])
        else:
            d.x("INSERT INTO device_checks (device_id, type, target, label, warn, crit, enabled) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)", (did, c["type"], c["target"], c["label"], c["warn"], c["crit"],
                                                  c["enabled"]))
    gone = [c["id"] for k, c in cur.items() if c["id"] not in keep]
    if gone:
        _dev_resolve(d, did, gone)
        d.x("DELETE FROM device_checks WHERE id IN (" + ",".join(["%s"] * len(gone)) + ")", gone)
    if not p["enabled"]:
        _dev_resolve(d, did)
    audit("device_update" if existing else "device_create", p["name"],
          f"{p['dtype']} · {p['address']} · {len(checks)} kontrol")
    return jsonify(ok=True, id=did)


@app.route("/api/devices/<int:did>/run", methods=["POST"])
@require("operator")
def api_device_run(did):
    _dev_or_404(did)
    db().x("UPDATE devices SET run_now=1 WHERE id=%s", (did,))
    return jsonify(ok=True)


@app.route("/api/devices/<int:did>/checks/<int:cid>", methods=["POST"])
@require("admin")
def api_device_check_update(did, cid):
    d = db()
    c = d.one("SELECT * FROM device_checks WHERE id=%s AND device_id=%s", (cid, did))
    if not c:
        abort(404)
    data = request.get_json(silent=True) or {}
    try:
        warn = float(str(data["warn"]).replace(",", ".")) if data.get("warn") not in (None, "") else None
        crit = float(str(data["crit"]).replace(",", ".")) if data.get("crit") not in (None, "") else None
    except ValueError:
        return jsonify(error="Geçersiz eşik değeri"), 400
    enabled = 1 if data.get("enabled", True) else 0
    d.x("UPDATE device_checks SET warn=%s, crit=%s, enabled=%s WHERE id=%s", (warn, crit, enabled, cid))
    if not enabled:
        _dev_resolve(d, did, [cid])
    d.x("UPDATE devices SET run_now=1 WHERE id=%s", (did,))
    return jsonify(ok=True)


@app.route("/api/devices/<int:did>/checks/<int:cid>/delete", methods=["POST"])
@require("admin")
def api_device_check_delete(did, cid):
    d = db()
    dev = _dev_or_404(did)
    c = d.one("SELECT * FROM device_checks WHERE id=%s AND device_id=%s", (cid, did))
    if not c:
        abort(404)
    _dev_resolve(d, did, [cid])
    d.x("DELETE FROM device_checks WHERE id=%s", (cid,))
    audit("device_check_delete", dev["name"], devices.check_title(c))
    return jsonify(ok=True)


@app.route("/api/devices/<int:did>/delete", methods=["POST"])
@require("admin")
def api_device_delete(did):
    d = db()
    dev = _dev_or_404(did)
    _dev_resolve(d, did)
    d.x("DELETE FROM device_checks WHERE device_id=%s", (did,))
    d.x("DELETE FROM device_favorites WHERE device_id=%s", (did,))
    d.x("DELETE FROM devices WHERE id=%s", (did,))
    audit("device_delete", dev["name"], dev["address"])
    return jsonify(ok=True)


@app.route("/settings/lang", methods=["POST"])
@require("admin")
def settings_lang():
    lang = i18n.norm(request.form.get("system_lang"))
    db().set_setting("system_lang", lang)
    audit("settings_update", "system_lang", lang)
    flash("Sistem dili kaydedildi.", "ok")
    return redirect(url_for("settings_page") + "#eposta")


@app.route("/settings/test-mail", methods=["POST"])
@require("admin")
def test_mail():
    try:
        mailer.send(db(), "[VMMON] Test e-postası",
                    "<p>VMware izleme panelinden test e-postası. SMTP ayarları çalışıyor.</p>")
        flash("Test e-postası gönderildi.", "ok")
        audit("test_mail", "smtp")
    except Exception as e:
        flash(f"E-posta gönderilemedi: {e}", "error")
        audit("test_mail", "smtp", result=f"HATA: {e}")
    return redirect(url_for("settings_page") + "#eposta")


@app.route("/api/settings/teams", methods=["POST"])
@require("admin")
def api_settings_teams():
    f = request.get_json(silent=True) or {}
    d = db()
    url = str(f.get("url") or "").strip()
    if url:
        if not re.match(r"^https://[^\s]+$", url):
            return jsonify(error="Webhook adresi https:// ile başlamalı"), 400
        d.set_setting("teams_url_enc", creds.encrypt(url))
    if f.get("remove"):
        d.set_setting("teams_url_enc", "")
        d.set_setting("teams_enabled", "0")
        audit("settings_update", "teams", "kaldırıldı")
        return jsonify(ok=True)
    on = bool(f.get("enabled"))
    if on and not d.get_setting("teams_url_enc"):
        return jsonify(error="Önce Teams webhook adresini girin"), 400
    d.set_setting("teams_enabled", "1" if on else "0")
    audit("settings_update", "teams", "açık" if on else "kapalı")
    return jsonify(ok=True)


@app.route("/api/settings/teams/test", methods=["POST"])
@require("admin")
def api_settings_teams_test():
    d = db()
    url = notify.teams_url(d)
    if not url:
        return jsonify(error="Önce Teams webhook adresini kaydedin"), 400
    try:
        lang = mailer.system_lang(d)
        T = lambda s: i18n.text(s, lang)
        base = d.get_setting("panel_url") or ""
        notify.post_card(url, T("Volnetup test mesajı"),
                         [(T("Teams bildirimleri çalışıyor"), "Good",
                           [(T("Gönderen"), current_user.username), (T("Zaman"), datetime.now(TZ).strftime("%d.%m.%Y %H:%M:%S"))])],
                         [{"type": "Action.OpenUrl", "title": T("Paneli aç"), "url": base}] if base else [])
        d.set_setting("teams_last_error", "")
    except Exception as e:
        audit("teams_test", "teams", result=f"HATA: {e}")
        return jsonify(error=f"Gönderilemedi: {e}"), 502
    audit("teams_test", "teams")
    return jsonify(ok=True)


@app.route("/api/settings/summary", methods=["POST"])
@require("admin")
def api_settings_summary():
    f = request.get_json(silent=True) or {}
    d = db()
    days = sorted({int(x) for x in f.get("days") or [] if str(x).isdigit() and 0 <= int(x) <= 6})
    tm = str(f.get("time") or "17:00").strip()
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", tm):
        return jsonify(error="Saat SS:DD biçiminde olmalı (örn. 17:00)"), 400
    to = str(f.get("to") or "").strip()[:1000]
    bad = [a for a in alarms.split_emails(to) if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", a)]
    if bad:
        return jsonify(error=f"Geçersiz e-posta adresi: {bad[0]}"), 400
    if f.get("enabled") and not days:
        return jsonify(error="En az bir gün seçin"), 400
    d.set_setting("summary_enabled", "1" if f.get("enabled") else "0")
    d.set_setting("summary_days", ",".join(str(x) for x in days) or "0,4")
    d.set_setting("summary_time", tm)
    d.set_setting("summary_to", to)
    audit("settings_update", "özet raporu", f"{'açık' if f.get('enabled') else 'kapalı'} · {','.join(summary.DAYS_TR[x] for x in days)} {tm}")
    return jsonify(ok=True)


@app.route("/api/settings/summary/send", methods=["POST"])
@require("admin")
def api_settings_summary_send():
    d = db()
    try:
        to = summary.recipients(d)
        summary.send(d)
    except Exception as e:
        audit("summary_send", "özet raporu", result=f"HATA: {e}")
        return jsonify(error=f"Gönderilemedi: {e}"), 502
    audit("summary_send", ", ".join(to))
    return jsonify(ok=True, to=to)


@app.route("/users", methods=["GET", "POST"])
@require("admin")
def users_page():
    d = db()
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        role = request.form.get("role")
        if not u or role not in ROLES:
            flash("Kullanıcı adı ve rol gerekli.", "error")
        elif len(p) < 8:
            flash("Şifre en az 8 karakter olmalı.", "error")
        elif d.one("SELECT id FROM users WHERE username=%s", (u,)):
            flash("Bu kullanıcı adı zaten var.", "error")
        else:
            d.x("INSERT INTO users (username, password_hash, role) VALUES (%s,%s,%s)",
                (u, generate_password_hash(p), role))
            audit("user_create", u, role)
            flash("Kullanıcı eklendi.", "ok")
        return redirect(url_for("users_page"))
    users = d.q("SELECT id, username, role, active, created_at, last_login FROM users ORDER BY username")
    return render_template("users.html", users=users)


@app.route("/users/<int:uid>", methods=["POST"])
@require("admin")
def user_update(uid):
    d = db()
    row = d.one("SELECT * FROM users WHERE id=%s", (uid,))
    if not row:
        abort(404)
    op = request.form.get("op")
    admins = d.one("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1")["n"]
    last_admin = row["role"] == "admin" and row["active"] and admins <= 1
    if op == "role":
        role = request.form.get("role")
        if role in ROLES:
            if last_admin and role != "admin":
                flash("Son aktif yöneticinin rolü değiştirilemez.", "error")
            else:
                d.x("UPDATE users SET role=%s WHERE id=%s", (role, uid))
                audit("user_role", row["username"], role)
                flash("Rol güncellendi.", "ok")
    elif op == "toggle":
        if last_admin:
            flash("Son aktif yönetici pasif yapılamaz.", "error")
        elif str(uid) == current_user.id:
            flash("Kendi hesabınızı pasif yapamazsınız.", "error")
        else:
            d.x("UPDATE users SET active=1-active WHERE id=%s", (uid,))
            audit("user_toggle", row["username"])
            flash("Durum güncellendi.", "ok")
    elif op == "password":
        p = request.form.get("password", "")
        if len(p) < 8:
            flash("Şifre en az 8 karakter olmalı.", "error")
        else:
            d.x("UPDATE users SET password_hash=%s WHERE id=%s", (generate_password_hash(p), uid))
            audit("user_password", row["username"])
            flash("Şifre değiştirildi.", "ok")
    elif op == "delete":
        if last_admin or str(uid) == current_user.id:
            flash("Bu kullanıcı silinemez.", "error")
        else:
            d.x("DELETE FROM users WHERE id=%s", (uid,))
            audit("user_delete", row["username"])
            flash("Kullanıcı silindi.", "ok")
    return redirect(url_for("users_page"))


@app.route("/audit")
@require("admin")
def audit_page():
    rows = db().q("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500")
    return render_template("audit.html", rows=rows, ACTIONS=ACTIONS)


def _setup_admin():
    if not setup_required():
        abort(404)


@app.route("/setup")
def setup_page():
    if not setup_required():
        return redirect(url_for("login"))
    _setup_admin()
    import zoneinfo
    zones = sorted(z for z in zoneinfo.available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/", "US/")))
    return render_template("setup.html", zones=zones)


@app.route("/api/setup/info")
def api_setup_info():
    _setup_admin()
    st = hostctl.status()
    return jsonify(agent_online=st.get("online", False), hostname=st.get("hostname"), gateway=st.get("gateway"),
                   interfaces=st.get("interfaces") or [], web=st.get("web") or {}, appliance=st.get("appliance") or {},
                   current_host=request.host.split(":")[0])


def _agent(action, config):
    try:
        rid = hostctl.send(action, config)
    except RuntimeError as e:
        return None, str(e)
    r = hostctl.wait_result(rid, timeout=120)
    if not r:
        return None, "Sunucu yardımcı servisi zamanında yanıt vermedi"
    if r.get("state") == "error":
        return None, r.get("message")
    return r, None


@app.route("/api/setup/port", methods=["POST"])
def api_setup_port():
    _setup_admin()
    r, err = _agent("port_check", {"port": (request.get_json(silent=True) or {}).get("port")})
    return (jsonify(error=err), 400) if err else jsonify(ok=True, message=r.get("message"))


@app.route("/api/setup/check", methods=["POST"])
def api_setup_check():
    _setup_admin()
    r, err = _agent("setup_check", (request.get_json(silent=True) or {}).get("system") or {})
    return (jsonify(error=err), 400) if err else jsonify(ok=True)


def _smtp_from_body(m):
    return {"smtp_host": str(m.get("host") or "").strip(), "smtp_port": str(m.get("port") or "587").strip(),
            "smtp_security": m.get("security") if m.get("security") in ("starttls", "ssl", "none") else "starttls",
            "smtp_user": str(m.get("user") or "").strip(), "smtp_pass": str(m.get("password") or ""),
            "smtp_from": str(m.get("sender") or "").strip(), "smtp_to": str(m.get("to") or "").strip(),
            "smtp_verify": "1" if m.get("verify") else "0"}


@app.route("/api/setup/vcenter-test", methods=["POST"])
def api_setup_vcenter_test():
    _setup_admin()
    data = request.get_json(silent=True) or {}
    host, user, pw = (data.get("host") or "").strip(), (data.get("username") or "").strip(), data.get("password") or ""
    try:
        port = int(data.get("port") or 443)
    except ValueError:
        return jsonify(error="Geçersiz port"), 400
    if not host or not user or not pw:
        return jsonify(error="Adres, kullanıcı adı ve parola gerekli"), 400
    try:
        return jsonify(_vc_test(host, port, user, pw))
    except Exception as e:
        return jsonify(error=f"Bağlanılamadı: {vc.fault_message(e)}"), 400


@app.route("/api/setup/smtp-test", methods=["POST"])
def api_setup_smtp_test():
    _setup_admin()
    cfg = _smtp_from_body(request.get_json(silent=True) or {})
    try:
        mailer.send(db(), "[Volnetup] Test e-postası", "<p>Volnetup ilk kurulum sihirbazından test e-postası. "
                    "SMTP ayarları çalışıyor.</p>", cfg=cfg, lang=get_lang())
    except Exception as e:
        return jsonify(error=f"E-posta gönderilemedi: {e}"), 400
    return jsonify(ok=True)


@app.route("/api/setup/finish", methods=["POST"])
def api_setup_finish():
    _setup_admin()
    if not setup_required():
        return jsonify(error="İlk kurulum zaten tamamlanmış"), 400
    d = db()
    data = request.get_json(silent=True) or {}
    pw, pw2 = data.get("password") or "", data.get("password2") or ""
    if len(pw) < 8:
        return jsonify(error="Yeni parola en az 8 karakter olmalı", step=1), 400
    if pw != pw2:
        return jsonify(error="Parolalar eşleşmiyor", step=1), 400
    if pw == "Volans":
        return jsonify(error="Varsayılan parolayı kullanamazsınız", step=1), 400
    osp = data.get("os_password") or pw
    vcd = data.get("vcenter") or None
    if vcd:
        name, host, user = (str(vcd.get(k) or "").strip() for k in ("name", "host", "username"))
        try:
            vport = int(vcd.get("port") or 443)
        except ValueError:
            return jsonify(error="Geçersiz vCenter portu", step=2), 400
        if not host or not user or not vcd.get("password"):
            return jsonify(error="vCenter adresi, kullanıcı adı ve parolası gerekli", step=2), 400
    smtp = _smtp_from_body(data["smtp"]) if data.get("smtp") else None
    if smtp and (not smtp["smtp_host"] or not smtp["smtp_to"]):
        return jsonify(error="E-posta için SMTP sunucusu ve alıcı gerekli", step=5), 400
    system = dict(data.get("system") or {})
    system["os_password"] = osp
    r, err = _agent("setup_check", system)
    if err:
        return jsonify(error=err), 400
    d.x("INSERT INTO users (username, password_hash, role, active) VALUES ('admin',%s,'admin',1) "
        "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), role='admin', active=1",
        (generate_password_hash(pw),))
    if vcd:
        d.x("INSERT INTO vcenters (name, host, port, username, password_enc, enabled, updated_at) "
            "VALUES (%s,%s,%s,%s,%s,1,UTC_TIMESTAMP(6))",
            ((name or host)[:128], host[:255], vport, user[:255], creds.encrypt(vcd["password"])))
        d.set_setting("refresh_inventory", "1")
    if smtp:
        for k, v in smtp.items():
            d.set_setting(k, v)
        d.set_setting("smtp_enabled", "1")
    r, err = _agent("setup_apply", system)
    if err:
        audit("setup_finish", "sunucu", "", f"HATA: {err}")
        return jsonify(error=f"Uygulama ayarları kaydedildi ancak sunucu ayarları uygulanamadı: {err}"), 400
    d.set_setting("system_lang", get_lang())
    d.set_setting("setup_required", "0")
    audit("setup_finish", "sunucu", f"vCenter: {'evet' if vcd else 'hayır'}, e-posta: {'evet' if smtp else 'hayır'}, "
                                    f"port: {r.get('port')}")
    return jsonify(ok=True, steps=r.get("steps"), port=r.get("port"))


@app.route("/favicon.ico")
def favicon():
    return app.send_static_file("favicon.ico")


@app.route("/healthz")
def healthz():
    db().q("SELECT 1")
    return "ok"


@app.errorhandler(403)
def e403(_e):
    return render_template("error.html", code=403, msg="Bu sayfa için yetkiniz yok."), 403


@app.errorhandler(404)
def e404(_e):
    return render_template("error.html", code=404, msg="Sayfa bulunamadı."), 404
