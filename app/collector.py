import os
import signal
import sys
import time
import traceback
from datetime import datetime, timezone

import alarms
import vc
from db import wait_for_db
from metrics import VM_COUNTERS, HOST_COUNTERS, VM_COLS, HOST_COLS

INTERVAL = int(os.environ.get("COLLECT_INTERVAL", "20"))
INVENTORY_EVERY = int(os.environ.get("INVENTORY_INTERVAL", "300"))
RAW_DAYS = int(os.environ.get("RETENTION_RAW_DAYS", "7"))
ROLLUP_DAYS = int(os.environ.get("RETENTION_ROLLUP_DAYS", "365"))

running = True


def stop(*_):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)


def to_utc(ts):
    return ts.astimezone(timezone.utc).replace(tzinfo=None) if ts.tzinfo else ts


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def log(msg):
    print(f"[{utcnow():%Y-%m-%d %H:%M:%S}] {msg}", flush=True)


def counter_names(spec):
    names = set()
    for counter, _, _ in spec.values():
        if isinstance(counter, tuple):
            names.update(counter)
        else:
            names.add(counter)
    return sorted(names)


def build_row(spec, vals, interval_s, num_cpu=1):
    row = {}
    for col, (counter, how, scale) in spec.items():
        if isinstance(counter, tuple):
            parts = [vc.aggregate(vals, c, how) for c in counter]
            parts = [p for p in parts if p is not None]
            v = max(parts) if parts else None
        else:
            v = vc.aggregate(vals, counter, how)
        if v is None:
            row[col] = None
            continue
        if scale is None:
            v = v / (interval_s * 1000.0) * 100.0 / max(1, num_cpu or 1)
        else:
            v = v * scale
        row[col] = round(float(v), 3)
    return row


class VCState:
    def __init__(self, vcid):
        self.vcid = vcid
        self.conn = vc.conn(vcid)
        self.perf = None
        self.hosts, self.vms = [], []
        self.last_inv = 0
        self.errors = 0
        self.next_try = 0

    def reset(self):
        self.conn.drop()
        self.perf = None
        self.last_inv = 0


class Collector:
    def __init__(self):
        self.db = wait_for_db()
        self.states = {}
        self.last_maint = 0
        self.vm_names = counter_names(VM_COUNTERS)
        self.host_names = counter_names(HOST_COUNTERS)

    def sync_inventory(self, st, si):
        hosts, vms, dss = vc.inventory(si)
        g = lambda m: vc.gid(st.vcid, m) if m is not None else None
        now = utcnow().replace(microsecond=0)
        db = self.db
        db.many("REPLACE INTO hosts (moid,vcenter_id,name,cluster,connection_state,power_state,cpu_cores,cpu_mhz,"
                "mem_mb,version,model,vm_count,present,updated_at) VALUES "
                "(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s)",
                [(g(h["moid"]), st.vcid, h["name"], h["cluster"], h["connection_state"], h["power_state"],
                  h["cpu_cores"], h["cpu_mhz"], h["mem_mb"], h["version"], h["model"],
                  h["vm_count"], now) for h in hosts])
        db.many("REPLACE INTO vms (moid,vcenter_id,name,power_state,host_moid,num_cpu,mem_mb,guest_os,ip,"
                "tools_status,committed_gb,uncommitted_gb,is_template,annotation,snap_count,snap_oldest,snap_size_gb,folder,"
                "present,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s)",
                [(g(v["moid"]), st.vcid, v["name"], v["power_state"], g(v["host_moid"]), v["num_cpu"], v["mem_mb"],
                  v["guest_os"], v["ip"], v["tools_status"], v["committed_gb"], v["uncommitted_gb"],
                  v["is_template"], v["annotation"], v["snap_count"], v["snap_oldest"], v["snap_size_gb"], v["folder"], now)
                 for v in vms])
        db.many("REPLACE INTO datastores (moid,vcenter_id,name,type,capacity_gb,free_gb,uncommitted_gb,is_accessible,"
                "present,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,%s)",
                [(g(d["moid"]), st.vcid, d["name"], d["type"], d["capacity_gb"], d["free_gb"],
                  d["uncommitted_gb"], d["is_accessible"], now) for d in dss])
        db.many("INSERT IGNORE INTO ds_metrics (ts,moid,capacity_gb,free_gb,used_pct) VALUES (%s,%s,%s,%s,%s)",
                [(now, g(d["moid"]), d["capacity_gb"], d["free_gb"],
                  round((d["capacity_gb"] - d["free_gb"]) / d["capacity_gb"] * 100, 2) if d["capacity_gb"] else None)
                 for d in dss])
        for t in ("hosts", "vms", "datastores"):
            db.x(f"UPDATE {t} SET present=0 WHERE vcenter_id=%s AND updated_at < %s", (st.vcid, now))
        st.hosts, st.vms = hosts, vms
        st.last_inv = time.time()
        try:
            product = si.content.about.fullName
        except Exception:
            product = None
        db.x("UPDATE vcenters SET product=%s WHERE id=%s", (product, st.vcid))
        log(f"[vc{st.vcid}] envanter: {len(hosts)} host, {len(vms)} VM, {len(dss)} datastore")

    def collect_perf(self, st, si):
        if st.perf is None:
            st.perf = vc.Perf(si)
        now = int(time.time())
        stamp = datetime.fromtimestamp(now - now % INTERVAL, timezone.utc).replace(tzinfo=None)
        on_vms = [v for v in st.vms if v["power_state"] == "poweredOn" and not v["is_template"]]
        cpu_by = {v["moid"]: v["num_cpu"] for v in on_vms}
        res = st.perf.query([v["obj"] for v in on_vms], self.vm_names, INTERVAL)
        rows = []
        for moid, (ts, vals) in res.items():
            r = build_row(VM_COUNTERS, vals, 20, cpu_by.get(moid, 1))
            rows.append([stamp, vc.gid(st.vcid, moid)] + [r[c] for c in VM_COLS])
        cols = ",".join(VM_COLS)
        ph = ",".join(["%s"] * (len(VM_COLS) + 2))
        self.db.many(f"INSERT IGNORE INTO vm_metrics (ts,moid,{cols}) VALUES ({ph})", rows)

        on_hosts = [h for h in st.hosts if h["connection_state"] == "connected"]
        hres = st.perf.query([h["obj"] for h in on_hosts], self.host_names, INTERVAL)
        hrows = []
        for moid, (ts, vals) in hres.items():
            r = build_row(HOST_COUNTERS, vals, 20)
            hrows.append([stamp, vc.gid(st.vcid, moid)] + [r[c] for c in HOST_COLS])
        hcols = ",".join(HOST_COLS)
        hph = ",".join(["%s"] * (len(HOST_COLS) + 2))
        self.db.many(f"INSERT IGNORE INTO host_metrics (ts,moid,{hcols}) VALUES ({hph})", hrows)
        return len(rows), len(hrows)

    def maintenance(self):
        db = self.db
        now = int(time.time())
        bucket_end = now - now % 300
        start = bucket_end - 1800
        for table, cols in (("vm_metrics", VM_COLS), ("host_metrics", HOST_COLS)):
            avgs = ",".join(f"AVG({c})" for c in cols)
            db.x(f"REPLACE INTO {table}_5m (ts,moid,{','.join(cols)}) "
                 f"SELECT FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(ts)/300)*300) b, moid, {avgs} FROM {table} "
                 f"WHERE ts >= FROM_UNIXTIME(%s) AND ts < FROM_UNIXTIME(%s) GROUP BY b, moid",
                 (start, bucket_end))
        if time.time() - self.last_maint > 3600:
            for table, days in (("vm_metrics", RAW_DAYS), ("host_metrics", RAW_DAYS),
                                ("vm_metrics_5m", ROLLUP_DAYS), ("host_metrics_5m", ROLLUP_DAYS),
                                ("ds_metrics", ROLLUP_DAYS)):
                while True:
                    n = db.x(f"DELETE FROM {table} WHERE ts < UTC_TIMESTAMP() - INTERVAL %s DAY LIMIT 20000",
                             (days,))
                    if not n or n < 20000:
                        break
            db.x("DELETE FROM alarms WHERE resolved_at IS NOT NULL AND resolved_at < UTC_TIMESTAMP() - INTERVAL 365 DAY")
            db.x("DELETE FROM audit_log WHERE ts < UTC_TIMESTAMP() - INTERVAL 730 DAY")
            db.x("DELETE FROM vms WHERE present=0 AND updated_at < UTC_TIMESTAMP() - INTERVAL 30 DAY")
            db.x("DELETE FROM hosts WHERE present=0 AND updated_at < UTC_TIMESTAMP() - INTERVAL 30 DAY")
            db.x("DELETE FROM datastores WHERE present=0 AND updated_at < UTC_TIMESTAMP() - INTERVAL 30 DAY")
            self.last_maint = time.time()

    def cycle(self):
        db = self.db
        vcs = db.q("SELECT id, name, enabled FROM vcenters ORDER BY id")
        enabled = [v for v in vcs if v["enabled"]]
        known = {v["id"] for v in vcs}
        off = [v["id"] for v in vcs if not v["enabled"]]
        for t in ("hosts", "vms", "datastores"):
            if off:
                db.x(f"UPDATE {t} SET present=0 WHERE vcenter_id IN ({','.join(['%s'] * len(off))})", off)
            if known:
                db.x(f"UPDATE {t} SET present=0 WHERE vcenter_id NOT IN ({','.join(['%s'] * len(known))})",
                     list(known))
        for vid in list(self.states):
            if vid not in {v["id"] for v in enabled}:
                self.states.pop(vid).reset()

        refresh = db.get_setting("refresh_inventory") == "1"
        if refresh:
            db.set_setting("refresh_inventory", "0")
        ok_any, errs, nv, nh = False, [], 0, 0
        inv_done = False
        for v in enabled:
            st = self.states.setdefault(v["id"], VCState(v["id"]))
            if time.time() < st.next_try:
                errs.append(f"{v['name']}: bağlantı bekleniyor")
                continue
            try:
                si = st.conn.get()
                if refresh or time.time() - st.last_inv > INVENTORY_EVERY:
                    self.sync_inventory(st, si)
                    inv_done = True
                a, b = self.collect_perf(st, si)
                nv, nh = nv + a, nh + b
                st.errors, st.next_try = 0, 0
                ok_any = True
                db.x("UPDATE vcenters SET last_ok=UTC_TIMESTAMP(), last_error=NULL, counts=%s WHERE id=%s",
                     (f"{a} VM, {b} host", v["id"]))
            except Exception as e:
                st.errors += 1
                st.next_try = time.time() + min(300, 15 * st.errors)
                msg = vc.fault_message(e)
                log(f"[vc{v['id']}] HATA: {msg}")
                traceback.print_exc()
                errs.append(f"{v['name']}: {msg}")
                db.x("UPDATE vcenters SET last_error=%s WHERE id=%s",
                     (f"{utcnow():%Y-%m-%d %H:%M:%S} UTC: {msg}"[:1000], v["id"]))
                st.reset()
        if inv_done:
            self.maintenance()
        if ok_any:
            alarms.evaluate(db)
            db.set_setting("collector_last_ok", utcnow().strftime("%Y-%m-%d %H:%M:%S"))
        db.set_setting("collector_last_error", "; ".join(errs)[:1000])
        db.set_setting("collector_counts", f"{nv} VM, {nh} host")
        if not enabled:
            db.set_setting("collector_last_error", "Tanımlı vCenter yok; Ayarlar > vCenter sekmesinden ekleyin")

    def run(self):
        log(f"toplayıcı başladı: aralık={INTERVAL}s")
        while running:
            t0 = time.time()
            try:
                self.cycle()
            except Exception as e:
                log(f"HATA: {e}")
                traceback.print_exc()
                try:
                    self.db.set_setting("collector_last_error", f"{utcnow():%Y-%m-%d %H:%M:%S} UTC: {e}"[:1000])
                except Exception:
                    pass
            end = time.time() + max(1, INTERVAL - (time.time() - t0))
            while running and time.time() < end:
                time.sleep(0.5)
        log("toplayıcı durdu")


if __name__ == "__main__":
    Collector().run()
    sys.exit(0)
