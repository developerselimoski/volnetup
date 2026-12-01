import json
import signal
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import alarms
import creds
import devices
import devplus
import feedback
import notify
import summary
import updater
import guest
import vc
from db import DB, wait_for_db
from roles import CHECK_LABELS

MAX_WORKERS = 12
running = True


def stop(*_):
    global running
    running = False


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def log(msg):
    print(f"[{utcnow():%Y-%m-%d %H:%M:%S}] {msg}", flush=True)


def fmt_bytes(b):
    gb = (b or 0) / 1024 ** 3
    return f"{gb:,.1f} GB".replace(",", "X").replace(".", ",").replace("X", ".")


def fmt(v, d=1):
    return "-" if v is None else f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def fmt_uptime(s):
    d, s = divmod(int(s or 0), 86400)
    h, s = divmod(s, 3600)
    return f"{d} gün {h} saat" if d else f"{h} saat {s // 60} dk"


def level(value, warn, crit):
    if value is None:
        return "unknown"
    if crit is not None and value >= crit:
        return "crit"
    if warn is not None and value >= warn:
        return "warn"
    return "ok"


def evaluate_check(c, addr, data, err):
    t = c["type"]
    if t == "ping":
        if not addr:
            return "unknown", None, "IP adresi bilinmiyor"
        recv, sent, rtt = guest.ping(addr)
        if recv == 0:
            time.sleep(3)
            recv, sent, rtt = guest.ping(addr)
        if recv == 0:
            return "crit", None, f"{addr} ping'e cevap vermiyor"
        if recv < sent:
            return "warn", rtt, f"{addr}: %{round((sent - recv) / sent * 100)} paket kaybı, ort. {fmt(rtt)} ms"
        return "ok", rtt, f"{addr}: ort. {fmt(rtt)} ms"
    if t == "tcp":
        if not addr:
            return "unknown", None, "IP adresi bilinmiyor"
        try:
            ms = guest.tcp(addr, c["target"])
        except guest.GuestError:
            time.sleep(3)
            try:
                ms = guest.tcp(addr, c["target"])
            except guest.GuestError as e:
                return "crit", None, str(e)
        return "ok", ms, f"Port {c['target']} açık ({fmt(ms)} ms)"

    if err:
        return "unknown", None, err
    if t == "service":
        svcs = {s["name"].lower(): s for s in (data.get("services") or [])}
        s = svcs.get(c["target"].lower())
        if not s or s["status"] == "notfound":
            return "crit", 0, f"'{c['target']}' servisi bulunamadı"
        disp = f" ({s['display']})" if s.get("display") else ""
        if s["status"] == "running":
            return "ok", 1, f"Çalışıyor{disp}"
        return "crit", 0, f"Durum: {s['status']}{disp}" + (f", başlangıç: {s['start']}" if s.get("start") else "")
    if t == "disk":
        disks = data.get("disks") or []
        if c["target"] in ("*", ""):
            if not disks:
                return "unknown", None, "Disk bilgisi alınamadı"
            worst = max(disks, key=lambda d: d["used_pct"])
            st = level(worst["used_pct"], c["warn"], c["crit"])
            parts = ", ".join(f"{d['name']} %{fmt(d['used_pct'], 0)}" for d in sorted(disks, key=lambda d: d["name"]))
            return st, worst["used_pct"], f"En dolu: {worst['name']} %{fmt(worst['used_pct'])} · {parts}"
        d = next((x for x in disks if x["name"].lower().rstrip("\\") == c["target"].lower().rstrip("\\")), None)
        if not d:
            return "unknown", None, f"'{c['target']}' diski bulunamadı"
        return (level(d["used_pct"], c["warn"], c["crit"]), d["used_pct"],
                f"%{fmt(d['used_pct'])} dolu · boş {fmt_bytes(d['free'])} / {fmt_bytes(d['size'])}")
    if t in ("cpu", "mem"):
        p = data.get("perf") or {}
        if t == "cpu":
            v = p.get("cpu")
            return level(v, c["warn"], c["crit"]), v, f"CPU %{fmt(v)} · çalışma süresi {fmt_uptime(p.get('uptime_s'))}"
        v = p.get("mem_pct")
        return (level(v, c["warn"], c["crit"]), v,
                f"RAM %{fmt(v)} · {fmt(p.get('mem_used_mb', 0) / 1024)} / {fmt(p.get('mem_total_mb', 0) / 1024)} GB")
    return "unknown", None, "Bilinmeyen kontrol türü"


def check_title(c):
    if c["type"] == "service":
        return f"Servis: {c['target']}"
    if c["type"] == "tcp":
        return f"TCP port {c['target']}"
    if c["type"] == "disk":
        return "Disk doluluk: " + ("tüm diskler" if c["target"] in ("*", "") else c["target"])
    return CHECK_LABELS.get(c["type"], c["type"])


def sync_alarms(db, etype, moid, name, checks, results, conn_err, now, skip, muted, title_fn, conn_title, skip_msg):
    open_rows = {a["check_id"]: a for a in db.q(
        "SELECT * FROM alarms WHERE moid=%s AND entity_type=%s AND check_id IS NOT NULL AND resolved_at IS NULL",
        (moid, etype))}
    want = {}
    if not skip and not muted:
        for c in checks:
            st, val, msg = results.get(c["id"], ("unknown", None, ""))
            if st in ("warn", "crit"):
                want[c["id"]] = ("critical" if st == "crit" else "warning", title_fn(c), msg or "", val)
        if conn_err:
            want[0] = ("warning", conn_title, conn_err, None)
    events = []
    for cid, (sev, title, detail, val) in want.items():
        a = open_rows.get(cid)
        if a and a["severity"] == sev:
            db.x("UPDATE alarms SET cur_value=%s, detail=%s WHERE id=%s", (val, detail[:1000], a["id"]))
            continue
        if a:
            db.x("UPDATE alarms SET resolved_at=%s WHERE id=%s", (now, a["id"]))
        db.x("INSERT INTO alarms (rule_id, check_id, entity_type, moid, entity_name, value, cur_value, "
             "rule_name, severity, detail, started_at) VALUES (0,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
             (cid, etype, moid, name, val, val, title, sev, detail[:1000], now))
        events.append(("open", {"name": title, "severity": sev, "entity_type": etype, "metric": "",
                                "op": "", "threshold": None, "notify": 1},
                       {"moid": moid, "entity_name": name, "value": val, "cond": detail}))
    enabled_ids = {c["id"] for c in checks} | {0}
    for cid, a in open_rows.items():
        if cid in want:
            continue
        if not skip and not muted and cid in enabled_ids and cid != 0 and \
                results.get(cid, ("unknown",))[0] == "unknown":
            continue
        db.x("UPDATE alarms SET resolved_at=%s WHERE id=%s", (now, a["id"]))
        events.append(("close", {"name": a["rule_name"] or "", "severity": a["severity"] or "warning",
                                 "entity_type": etype, "metric": "", "op": "", "threshold": None, "notify": 1},
                       {"moid": moid, "entity_name": name, "value": None,
                        "cond": skip_msg if skip or muted else "Normale döndü"}))
    if events:
        notify.dispatch(db, events)


class Monitor:
    def __init__(self):
        self.db = wait_for_db()
        self.busy = set()
        self.lock = threading.Lock()
        self.last_maint = 0

    def run_vm(self, moid):
        db = DB()
        try:
            self._run_vm(db, moid)
        except Exception as e:
            log(f"{moid}: beklenmeyen hata: {e}")
            traceback.print_exc()
            try:
                db.x("UPDATE vm_monitor SET last_run=%s, run_now=0, last_error=%s WHERE moid=%s",
                     (utcnow(), f"Beklenmeyen hata: {e}"[:1000], moid))
            except Exception:
                pass
        finally:
            db.close()
            with self.lock:
                self.busy.discard(moid)

    def _run_vm(self, db, moid):
        mon = db.one("SELECT * FROM vm_monitor WHERE moid=%s", (moid,))
        vm = db.one("SELECT v.*, s.muted FROM vms v LEFT JOIN vm_alarm_settings s ON s.moid=v.moid WHERE v.moid=%s",
                    (moid,))
        checks = db.q("SELECT * FROM vm_checks WHERE moid=%s AND enabled=1", (moid,))
        now = utcnow()
        if not mon or not vm:
            return
        if vm["power_state"] != "poweredOn" or not vm["present"]:
            for c in checks:
                self._save(db, c, "unknown", None, "VM kapalı", now)
            db.x("UPDATE vm_monitor SET last_run=%s, run_now=0, last_error=%s WHERE moid=%s",
                 (now, "VM kapalı; kontroller atlandı", moid))
            self._alarms(db, vm, checks, {}, None, now, skip=True)
            return

        addr = (mon["address"] or vm["ip"] or "").strip()
        guest_checks = [c for c in checks if c["type"] in ("service", "disk", "cpu", "mem")]
        data, err = {}, None
        if guest_checks:
            services = sorted({c["target"] for c in guest_checks if c["type"] == "service"})
            try:
                cred = creds.get(db, mon["credential_id"])
                data = guest.collect(mon["method"], mon["os_type"], addr, mon["port"], bool(mon["use_https"]), cred,
                                     services=services or None,
                                     disks=any(c["type"] == "disk" for c in guest_checks),
                                     perf=any(c["type"] in ("cpu", "mem") for c in guest_checks),
                                     conn=vc.conn_for(moid)[0], moid=vc.split(moid)[1])
            except (guest.GuestError, RuntimeError) as e:
                err = str(e)
            except Exception as e:
                err = f"Bağlantı hatası: {e}"

        results = {}
        for c in checks:
            try:
                st, val, msg = evaluate_check(c, addr, data, err)
            except guest.GuestError as e:
                st, val, msg = "unknown", None, str(e)
            results[c["id"]] = (st, val, msg)
            self._save(db, c, st, val, msg, now)

        info = {}
        if data:
            p = data.get("perf") or {}
            info = {"hostname": data.get("hostname"), "os": data.get("os"), "uptime_s": p.get("uptime_s"),
                    "time": now.strftime("%Y-%m-%d %H:%M:%S")}
        db.x("UPDATE vm_monitor SET last_run=%s, run_now=0, last_error=%s"
             + (", last_info=%s" if info else "") + " WHERE moid=%s",
             (now, err, json.dumps(info), moid) if info else (now, err, moid))
        self._alarms(db, vm, checks, results, err if guest_checks else None, now)

    def _save(self, db, c, st, val, msg, now):
        changed = st != c["status"]
        db.x("UPDATE vm_checks SET status=%s, value=%s, message=%s, last_run=%s"
             + (", last_change=%s" if changed else "") + " WHERE id=%s",
             (st, val, (msg or "")[:1000], now, now, c["id"]) if changed else (st, val, (msg or "")[:1000], now, c["id"]))
        db.x("INSERT IGNORE INTO vm_check_results (ts, check_id, status, value) VALUES (%s,%s,%s,%s)",
             (now, c["id"], st, val))

    def _alarms(self, db, vm, checks, results, conn_err, now, skip=False):
        sync_alarms(db, "vm", vm["moid"], vm["name"], checks, results, conn_err, now, skip=skip,
                    muted=bool(vm["muted"]), title_fn=check_title, conn_title="VM izleme bağlantı hatası",
                    skip_msg="VM kapalı / alarmlar kapalı")

    def run_device(self, did):
        db = DB()
        try:
            self._run_device(db, did)
        except Exception as e:
            log(f"cihaz {did}: beklenmeyen hata: {e}")
            traceback.print_exc()
            try:
                db.x("UPDATE devices SET last_run=%s, run_now=0, last_error=%s WHERE id=%s",
                     (utcnow(), f"Beklenmeyen hata: {e}"[:1000], did))
            except Exception:
                pass
        finally:
            db.close()
            with self.lock:
                self.busy.discard(f"dev:{did}")

    def _run_device(self, db, did):
        dev = db.one("SELECT * FROM devices WHERE id=%s", (did,))
        if not dev:
            return
        dev = devplus.resolve(db, dev)
        checks = db.q("SELECT * FROM device_checks WHERE device_id=%s AND enabled=1", (did,))
        now = utcnow()
        ctx, results = {}, {}
        checks.sort(key=lambda c: 0 if c["type"] == "snmp_uptime" else 1)
        for c in checks:
            try:
                st, val, msg = devices.evaluate(dev, c, ctx)
            except guest.GuestError as e:
                st, val, msg = "unknown", None, str(e)
            except Exception as e:
                st, val, msg = "unknown", None, f"Hata: {e}"
            results[c["id"]] = (st, val, msg)
            changed = st != c["status"]
            db.x("UPDATE device_checks SET status=%s, value=%s, message=%s, last_run=%s"
                 + (", last_change=%s" if changed else "") + " WHERE id=%s",
                 (st, val, (msg or "")[:1000], now, now, c["id"]) if changed else (st, val, (msg or "")[:1000], now, c["id"]))
        info = None
        if ctx.get("sys"):
            s = ctx["sys"]
            info = json.dumps({"name": s.get("name"), "descr": s.get("descr"), "location": s.get("location"),
                               "uptime": s.get("uptime"), "time": now.strftime("%Y-%m-%d %H:%M:%S")})
        db.x("UPDATE devices SET last_run=%s, run_now=0, last_error=%s" + (", last_info=%s" if info else "")
             + " WHERE id=%s", (now, ctx.get("snmp_err"), info, did) if info else (now, ctx.get("snmp_err"), did))
        if ctx.get("forti_lic") is not None:
            db.set_setting(f"fg_lic:{did}", json.dumps({"time": time.time(), "items": ctx["forti_lic"]}))
        sync_alarms(db, "device", f"dev:{did}", dev["name"], checks, results, None, now,
                    skip=not dev["enabled"], muted=False, title_fn=devices.check_title, conn_title="",
                    skip_msg="Cihaz izlemesi kapatıldı")

    def check_licenses(self):
        db, now = self.db, utcnow()
        rows = db.q("SELECT * FROM licenses")
        today = datetime.now(alarms.TZ).date()
        for r in rows:
            days = (r["expires"] - today).days
            st = "crit" if days <= (r["crit_days"] if r["crit_days"] is not None else 7) else \
                "warn" if days <= (r["warn_days"] if r["warn_days"] is not None else 30) else "ok"
            msg = (f"Süresi doldu ({r['expires']:%d.%m.%Y})" if days < 0 else
                   f"Bitiş {r['expires']:%d.%m.%Y} · {days} gün kaldı") + (f" · {r['vendor']}" if r["vendor"] else "")
            db.x("UPDATE licenses SET status=%s, days_left=%s, message=%s WHERE id=%s", (st, days, msg, r["id"]))
            chk = {"id": 1, "type": "license"}
            sync_alarms(db, "license", f"lic:{r['id']}", r["name"], [chk], {1: (st, days, msg)}, None, now,
                        skip=False, muted=False, title_fn=lambda c: "Lisans süresi", conn_title="", skip_msg="")
        ids = {f"lic:{r['id']}" for r in rows}
        for a in db.q("SELECT DISTINCT moid, entity_name FROM alarms WHERE entity_type='license' AND resolved_at IS NULL"):
            if a["moid"] not in ids:
                sync_alarms(db, "license", a["moid"], a["entity_name"], [], {}, None, now, skip=True, muted=False,
                            title_fn=lambda c: "Lisans süresi", conn_title="", skip_msg="Lisans kaydı silindi")

    def maintenance(self):
        if time.time() - self.last_maint < 3600:
            return
        self.db.x("DELETE FROM vm_check_results WHERE ts < UTC_TIMESTAMP() - INTERVAL 90 DAY LIMIT 50000")
        self.db.x("DELETE FROM vm_checks WHERE moid NOT IN (SELECT moid FROM vms)")
        self.db.x("DELETE FROM device_checks WHERE device_id NOT IN (SELECT id FROM devices)")
        self.last_maint = time.time()

    def loop(self):
        log("VM izleme servisi başladı")
        pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        while running:
            try:
                interval = max(1, int(self.db.get_setting("monitor_interval_min", "5") or 5))
                due = self.db.q(
                    "SELECT m.moid FROM vm_monitor m JOIN vms v ON v.moid=m.moid "
                    "WHERE m.enabled=1 AND v.present=1 AND (m.run_now=1 OR m.last_run IS NULL "
                    "OR m.last_run <= UTC_TIMESTAMP() - INTERVAL %s MINUTE) "
                    "AND EXISTS (SELECT 1 FROM vm_checks c WHERE c.moid=m.moid AND c.enabled=1)", (interval,))
                for r in due:
                    with self.lock:
                        if r["moid"] in self.busy:
                            continue
                        self.busy.add(r["moid"])
                    pool.submit(self.run_vm, r["moid"])
                for r in self.db.q(
                        "SELECT d.id FROM devices d WHERE d.enabled=1 AND (d.run_now=1 OR d.last_run IS NULL "
                        "OR d.last_run <= UTC_TIMESTAMP() - INTERVAL %s MINUTE) "
                        "AND EXISTS (SELECT 1 FROM device_checks c WHERE c.device_id=d.id AND c.enabled=1)", (interval,)):
                    key = f"dev:{r['id']}"
                    with self.lock:
                        if key in self.busy:
                            continue
                        self.busy.add(key)
                    pool.submit(self.run_device, r["id"])
                self.db.set_setting("monitor_last_loop", utcnow().strftime("%Y-%m-%d %H:%M:%S"))
                self.maintenance()
                if time.time() - getattr(self, "last_lic", 0) > 3600 or self.db.get_setting("licenses_changed") == "1":
                    self.last_lic = time.time()
                    self.db.set_setting("licenses_changed", "0")
                    self.check_licenses()
                if time.time() - getattr(self, "last_sum", 0) > 60:
                    self.last_sum = time.time()
                    summary.maybe_send(self.db)
                if time.time() - getattr(self, "last_upd", 0) > 3600:
                    self.last_upd = time.time()
                    updater.maybe_check(self.db)
                if time.time() - getattr(self, "last_fb", 0) > 600:
                    self.last_fb = time.time()
                    feedback.retry_pending(self.db)
            except Exception as e:
                log(f"HATA: {e}")
                traceback.print_exc()
            for _ in range(10):
                if not running:
                    break
                time.sleep(1)
        pool.shutdown(wait=False, cancel_futures=True)
        log("VM izleme servisi durdu")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    Monitor().loop()
