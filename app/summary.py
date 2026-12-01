import html
import json
import os
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import alarms
import mailer
from metrics import ENTITY_LABELS

TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Europe/Istanbul"))
DAYS_TR = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"]
H = html.escape


def config(db):
    days = [int(x) for x in (db.get_setting("summary_days", "0,4") or "").split(",") if x.strip().isdigit()]
    return {"enabled": db.get_setting("summary_enabled", "1") == "1", "days": days or [0, 4],
            "time": db.get_setting("summary_time", "17:00") or "17:00", "to": db.get_setting("summary_to", "") or "",
            "last": db.get_setting("summary_last_sent", ""), "error": db.get_setting("summary_last_error", "")}


def _n(v, d=1):
    if v is None:
        return "-"
    return f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def _bar(pct):
    pct = max(0, min(100, pct or 0))
    color = "#c0392b" if pct >= 95 else "#d68910" if pct >= 85 else "#2e86c1"
    return (f"<div style='background:#e8ecf1;border-radius:3px;width:120px;height:9px;display:inline-block;vertical-align:middle'>"
            f"<div style='background:{color};width:{pct * 1.2:.0f}px;height:9px;border-radius:3px'></div></div> %{_n(pct)}")


def _table(head, rows, empty="Kayıt yok"):
    if not rows:
        return f"<p style='color:#6b7686;margin:4px 0 14px'>{H(empty)}</p>"
    th = "".join(f"<th style='text-align:left;background:#f2f4f7;padding:6px 8px;border-bottom:1px solid #dde2e8'>{H(h)}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td style='padding:5px 8px;border-bottom:1px solid #eef0f3'>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table cellspacing='0' style='border-collapse:collapse;font-size:13px;margin:4px 0 16px;min-width:60%'><tr>{th}</tr>{tr}</table>"


def _sev(s):
    return ("<b style='color:#c0392b'>Kritik</b>" if s in ("critical", "crit") else
            "<b style='color:#d68910'>Uyarı</b>" if s in ("warning", "warn") else H(s or "-"))


def build(db, since):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    hours = max(1, (now - since).total_seconds() / 3600)
    loc = lambda dt: dt.replace(tzinfo=timezone.utc).astimezone(TZ).strftime("%d.%m.%Y %H:%M") if dt else "-"
    out = []

    open_rows = db.q("SELECT a.*, COALESCE(r.name, a.rule_name) rname, COALESCE(r.severity, a.severity) sev FROM alarms a "
                     "LEFT JOIN alarm_rules r ON r.id=a.rule_id WHERE a.resolved_at IS NULL ORDER BY sev='critical' DESC, a.started_at")
    n_crit = sum(1 for a in open_rows if a["sev"] == "critical")
    period = db.q("SELECT a.entity_type, a.entity_name, COALESCE(r.name, a.rule_name) rname, COALESCE(r.severity, a.severity) sev "
                  "FROM alarms a LEFT JOIN alarm_rules r ON r.id=a.rule_id WHERE a.started_at >= %s", (since,))
    n_closed = db.one("SELECT COUNT(*) n FROM alarms WHERE resolved_at >= %s", (since,))["n"]
    devs = db.one("SELECT COUNT(*) n, SUM(enabled) en FROM devices") or {}
    vmc = db.one("SELECT COUNT(*) n, SUM(power_state='poweredOn') pon FROM vms WHERE present=1 AND is_template=0") or {}
    box = lambda label, val, color="#1b2232": (f"<td style='padding:10px 16px;border:1px solid #e3e7ed;border-radius:6px'>"
                                               f"<div style='font-size:12px;color:#6b7686'>{H(label)}</div>"
                                               f"<div style='font-size:22px;font-weight:700;color:{color}'>{val}</div></td>")
    out.append("<table cellspacing='8' style='margin:6px -8px 10px'><tr>"
               + box("Aktif alarm", len(open_rows), "#c0392b" if n_crit else "#d68910" if open_rows else "#1e8449")
               + box("Kritik", n_crit, "#c0392b" if n_crit else "#1b2232")
               + box("Dönemde açılan", len(period)) + box("Dönemde kapanan", n_closed)
               + box("Sanal makine", f"{vmc.get('pon') or 0} / {vmc.get('n') or 0}")
               + box("Cihaz", int(devs.get("en") or 0)) + "</tr></table>")
    out.append("<h3>Aktif alarmlar</h3>")
    out.append(_table(["Seviye", "Nesne", "Tür", "Kural / ayrıntı", "Başlangıç"],
                      [[_sev(a["sev"]), f"<b>{H(a['entity_name'] or a['moid'])}</b>", H(ENTITY_LABELS.get(a["entity_type"], a["entity_type"])),
                        H((a["rname"] or "") + (f" · {a['detail']}" if a["detail"] else ""))[:300], loc(a["started_at"])]
                       for a in open_rows[:40]], "Aktif alarm yok."))
    if len(open_rows) > 40:
        out.append(f"<p style='color:#6b7686'>... ve {len(open_rows) - 40} alarm daha</p>")
    cnt = {}
    for a in period:
        k = (a["entity_type"], a["entity_name"])
        c = cnt.setdefault(k, {"n": 0, "crit": 0, "rules": set()})
        c["n"] += 1
        c["crit"] += a["sev"] == "critical"
        c["rules"].add(a["rname"] or "")
    top = sorted(cnt.items(), key=lambda x: (-x[1]["n"], -x[1]["crit"]))[:10]
    out.append("<h3>Dönemde en çok alarm veren nesneler</h3>")
    out.append(_table(["Nesne", "Tür", "Alarm", "Kritik", "Kurallar"],
                      [[f"<b>{H(k[1] or '-')}</b>", H(ENTITY_LABELS.get(k[0], k[0])), v["n"], v["crit"], H(", ".join(sorted(v["rules"]))[:200])]
                       for k, v in top], "Bu dönemde alarm açılmadı."))

    for title, table, names, cols in (("En çok CPU kullanan sanal makineler", "vm_metrics_5m", "vms", "cpu_pct"),
                                      ("En çok RAM kullanan sanal makineler", "vm_metrics_5m", "vms", "mem_pct")):
        rows = db.q(f"SELECT m.moid, v.name, AVG(m.{cols}) av, MAX(m.{cols}) mx FROM {table} m JOIN {names} v ON v.moid=m.moid "
                    f"WHERE m.ts >= %s AND v.present=1 GROUP BY m.moid, v.name ORDER BY av DESC LIMIT 10", (since,))
        out.append(f"<h3>{H(title)}</h3>")
        out.append(_table(["Sanal makine", "Ortalama", "En yüksek (5 dk)"],
                          [[f"<b>{H(r['name'])}</b>", _bar(r["av"]), f"%{_n(r['mx'])}"] for r in rows if r["av"] is not None],
                          "Bu dönem için performans verisi yok."))
    rows = db.q("SELECT m.moid, h.name, AVG(m.cpu_pct) cpu, MAX(m.cpu_pct) cpux, AVG(m.mem_pct) mem, MAX(m.mem_pct) memx "
                "FROM host_metrics_5m m JOIN hosts h ON h.moid=m.moid WHERE m.ts >= %s AND h.present=1 "
                "GROUP BY m.moid, h.name ORDER BY cpu DESC", (since,))
    out.append("<h3>Hostlar</h3>")
    out.append(_table(["Host", "CPU ortalama", "CPU en yüksek", "RAM ortalama", "RAM en yüksek"],
                      [[f"<b>{H(r['name'])}</b>", _bar(r["cpu"]), f"%{_n(r['cpux'])}", _bar(r["mem"]), f"%{_n(r['memx'])}"] for r in rows],
                      "Bu dönem için host verisi yok."))

    ds_rows = []
    for d in db.q("SELECT moid, name, capacity_gb, free_gb FROM datastores WHERE present=1 AND capacity_gb>0 "
                  "ORDER BY (capacity_gb-free_gb)/capacity_gb DESC"):
        pct = (d["capacity_gb"] - d["free_gb"]) / d["capacity_gb"] * 100
        first = db.one("SELECT ts, capacity_gb, free_gb FROM ds_metrics WHERE moid=%s AND ts >= %s ORDER BY ts LIMIT 1", (d["moid"], since))
        trend, full = "-", "-"
        if first and first["capacity_gb"]:
            used0 = first["capacity_gb"] - first["free_gb"]
            used1 = d["capacity_gb"] - d["free_gb"]
            delta = used1 - used0
            span_days = max(0.5, (now - first["ts"]).total_seconds() / 86400)
            trend = ("+" if delta >= 0 else "") + f"{_n(delta, 0)} GB"
            per_day = delta / span_days
            if per_day > 0.5:
                days = d["free_gb"] / per_day
                full = f"<b style='color:{'#c0392b' if days < 30 else '#d68910' if days < 90 else '#1b2232'}'>~{_n(days, 0)} gün</b>"
            else:
                full = "artış yok"
        ds_rows.append([f"<b>{H(d['name'])}</b>", _bar(pct), f"{_n(d['free_gb'], 0)} GB", f"{_n(d['capacity_gb'], 0)} GB", trend, full])
    out.append("<h3>Datastore doluluk ve eğilim</h3>")
    out.append(_table(["Datastore", "Doluluk", "Boş", "Kapasite", "Dönemdeki değişim", "Bu hızla dolmasına"], ds_rows, "Datastore yok."))

    st_rows = [[f"<b>{H(c['name'])}</b>", _sev(c["status"]) if c["status"] in ("warn", "crit") else "Normal", H((c["message"] or "")[:300])]
               for c in db.q("SELECT v.name, c.status, c.message FROM device_checks c JOIN devices v ON v.id=c.device_id "
                             "WHERE c.type IN ('stor_cap','nas_raid') AND c.enabled=1 AND v.enabled=1 ORDER BY v.name")]
    if st_rows:
        out.append("<h3>Depolama sistemleri</h3>")
        out.append(_table(["Cihaz", "Durum", "Havuzlar"], st_rows))

    snaps = db.q("SELECT name, snap_count, snap_oldest, snap_size_gb FROM vms WHERE present=1 AND snap_count>0 "
                 "ORDER BY snap_oldest")
    out.append("<h3>Snapshot'ı olan sanal makineler</h3>")
    out.append(_table(["Sanal makine", "Snapshot", "En eskisi", "Yaşı", "Boyut"],
                      [[f"<b>{H(s['name'])}</b>", s["snap_count"], loc(s["snap_oldest"]),
                        (lambda d: f"<b style='color:{'#c0392b' if d > 7 else '#d68910' if d > 3 else '#1b2232'}'>{_n(d, 0)} gün</b>")(
                            (now - s["snap_oldest"]).total_seconds() / 86400) if s["snap_oldest"] else "-",
                        f"{_n(s['snap_size_gb'])} GB" if s["snap_size_gb"] is not None else "-"] for s in snaps],
                      "Snapshot'ı olan sanal makine yok."))

    exp = []
    for r in db.q("SELECT name, vendor, expires FROM licenses ORDER BY expires"):
        days = (r["expires"] - datetime.now(TZ).date()).days
        if days <= 30:
            exp.append((days, "Lisans", r["name"] + (f" ({r['vendor']})" if r["vendor"] else ""), r["expires"].strftime("%d.%m.%Y")))
    for c in db.q("SELECT v.name, c.target, c.value FROM device_checks c JOIN devices v ON v.id=c.device_id "
                  "WHERE c.type='cert' AND c.enabled=1 AND c.value IS NOT NULL AND c.value <= 30"):
        exp.append((int(c["value"]), "SSL sertifikası", f"{c['name']} · {c['target']}", "-"))
    for c in db.q("SELECT c.device_id, v.name FROM device_checks c JOIN devices v ON v.id=c.device_id WHERE c.type='forti_lic' AND c.enabled=1"):
        try:
            items = json.loads(db.get_setting(f"fg_lic:{c['device_id']}") or "{}").get("items") or []
        except ValueError:
            items = []
        for it in items:
            days = int((it["expires"] - time.time()) // 86400)
            if days <= 30:
                exp.append((days, "FortiGuard", f"{c['name']} · {it['label']}",
                             datetime.fromtimestamp(it["expires"], TZ).strftime("%d.%m.%Y")))
    exp.sort()
    out.append("<h3>30 gün içinde süresi dolacaklar</h3>")
    out.append(_table(["Kalan", "Tür", "Ad", "Bitiş"],
                      [[f"<b style='color:{'#c0392b' if d <= 7 else '#d68910'}'>{d} gün</b>" if d >= 0 else "<b style='color:#c0392b'>Doldu</b>",
                        H(t), H(n), H(e)] for d, t, n, e in exp], "30 gün içinde süresi dolan lisans / sertifika yok."))

    bad = db.q("SELECT v.id, v.name, v.dtype, c.status, c.type, c.target, c.label, c.message FROM device_checks c "
               "JOIN devices v ON v.id=c.device_id WHERE v.enabled=1 AND c.enabled=1 AND c.status IN ('warn','crit') "
               "ORDER BY c.status='crit' DESC, v.name LIMIT 50")
    if bad:
        import devices
        out.append("<h3>Sorunlu cihaz kontrolleri</h3>")
        out.append(_table(["Seviye", "Cihaz", "Kontrol", "Ayrıntı"],
                          [[_sev(b["status"]), f"<b>{H(b['name'])}</b> <span style='color:#6b7686'>{H(b['dtype'])}</span>",
                            H(devices.check_title(b)), H((b["message"] or "")[:250])] for b in bad]))

    start_l = since.replace(tzinfo=timezone.utc).astimezone(TZ)
    end_l = now.replace(tzinfo=timezone.utc).astimezone(TZ)
    subject = (f"[Volnetup] Özet raporu {end_l:%d.%m.%Y} - " + (f"{len(open_rows)} aktif alarm" if open_rows else "aktif alarm yok")
               + (f" ({n_crit} kritik)" if n_crit else ""))
    body = ("<div style='font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1b2232;max-width:1100px'>"
            f"<h2 style='margin:0 0 4px'>Volnetup özet raporu</h2>"
            f"<div style='color:#6b7686;margin-bottom:8px'>Dönem: {start_l:%d.%m.%Y %H:%M} - {end_l:%d.%m.%Y %H:%M} ({_n(hours / 24, 1)} gün)</div>"
            + "".join(out).replace("<h3>", "<h3 style='margin:18px 0 4px;font-size:16px'>")
            + (f"<p style='margin-top:20px'><a href='{H(db.get_setting('panel_url'))}'>Paneli aç</a></p>" if db.get_setting("panel_url") else "")
            + "<p style='font-size:12px;color:#8a94a6'>Bu rapor Ayarlar &gt; E-posta ve Teams sayfasından yönetilir.</p></div>")
    return subject, body


def recipients(db):
    cfg = config(db)
    to = alarms.split_emails(cfg["to"]) or alarms.split_emails(mailer.smtp_config(db).get("smtp_to"))
    if not to:
        raise RuntimeError("Rapor alıcısı yok (Ayarlar > E-posta: alıcılar ya da rapor alıcıları)")
    return to


def send(db, since=None):
    if since is None:
        last = db.get_setting("summary_last_sent", "")
        since = datetime.fromtimestamp(float(last), timezone.utc).replace(tzinfo=None) if last else None
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if not since or (now - since).days > 7:
            since = now - timedelta(days=7)
    subject, body = build(db, since)
    mailer.send(db, subject, body, to=recipients(db))


def maybe_send(db):
    cfg = config(db)
    if not cfg["enabled"]:
        return
    now = datetime.now(TZ)
    if now.weekday() not in cfg["days"]:
        return
    try:
        hh, mm = (int(x) for x in cfg["time"].split(":"))
    except ValueError:
        hh, mm = 17, 0
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if now < due or now - due > timedelta(hours=6):
        return
    today = now.strftime("%Y-%m-%d")
    if db.get_setting("summary_last_date") == today:
        return
    db.set_setting("summary_last_date", today)
    try:
        send(db)
        db.set_setting("summary_last_sent", str(time.time()))
        db.set_setting("summary_last_error", "")
        print(f"[özet] rapor gönderildi ({today})", flush=True)
    except Exception as e:
        db.set_setting("summary_last_error", f"{now:%d.%m.%Y %H:%M}: {e}")
        print(f"[özet] rapor gönderilemedi: {e}", flush=True)
