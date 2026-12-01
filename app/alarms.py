import html
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import mailer
from metrics import VM_COLS, HOST_COLS, LABELS, ENTITY_LABELS, INVENTORY_METRICS

TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Europe/Istanbul"))
SEV_TR = {"warning": "Uyarı", "critical": "Kritik"}


def _cmp(v, op, th):
    return v > th if op == ">" else v < th


def _values(db, rule):
    et, metric = rule["entity_type"], rule["metric"]
    if et == "datastore":
        rows = db.q("SELECT moid, name, capacity_gb, free_gb FROM datastores "
                    "WHERE present=1 AND is_accessible=1 AND capacity_gb > 0")
        vals, names = {}, {}
        for r in rows:
            names[r["moid"]] = r["name"]
            if metric == "used_pct":
                vals[r["moid"]] = (r["capacity_gb"] - r["free_gb"]) / r["capacity_gb"] * 100
        return vals, set(vals), names, set(names)

    if et == "vm" and metric in INVENTORY_METRICS:
        rows = db.q("SELECT moid, name, snap_count, snap_size_gb, "
                    "TIMESTAMPDIFF(SECOND, snap_oldest, UTC_TIMESTAMP()) / 86400 age FROM vms "
                    "WHERE present=1 AND is_template=0")
        vals, names = {}, {}
        for r in rows:
            names[r["moid"]] = r["name"]
            if r["snap_count"]:
                v = r["age"] if metric == "snap_age_days" else r["snap_size_gb"]
                if v is not None:
                    vals[r["moid"]] = float(v)
            else:
                vals[r["moid"]] = 0.0
        return vals, set(vals), names, set(names)

    if et == "vm":
        cols, table = VM_COLS, "vm_metrics"
        inv = db.q("SELECT moid, name, present=1 AND power_state='poweredOn' alive FROM vms")
    else:
        cols, table = HOST_COLS, "host_metrics"
        inv = db.q("SELECT moid, name, present=1 AND connection_state='connected' alive FROM hosts")
    if metric not in cols:
        return {}, set(), {}, set()
    names = {r["moid"]: r["name"] for r in inv}
    alive = {r["moid"] for r in inv if r["alive"]}
    dur = max(1, int(rule["duration_min"] or 1))
    need = max(1, int(dur * 3 * 0.6))
    rows = db.q(f"SELECT moid, AVG({metric}) v, COUNT({metric}) n FROM {table} "
                f"WHERE ts >= UTC_TIMESTAMP() - INTERVAL %s MINUTE GROUP BY moid", (dur,))
    vals, evaluated = {}, set()
    for r in rows:
        if r["v"] is None:
            continue
        evaluated.add(r["moid"])
        if r["n"] >= need:
            vals[r["moid"]] = float(r["v"])
    return vals, evaluated, names, alive


def _scope(db, rule):
    targets = None
    if rule.get("scope") == "selected":
        targets = {r["moid"] for r in db.q("SELECT moid FROM alarm_rule_targets WHERE rule_id=%s", (rule["id"],))}
    ov = {r["moid"]: r for r in db.q("SELECT moid, threshold, disabled FROM alarm_overrides WHERE rule_id=%s",
                                     (rule["id"],))}
    muted = set()
    if rule["entity_type"] == "vm":
        muted = {r["moid"] for r in db.q("SELECT moid FROM vm_alarm_settings WHERE muted=1")}

    def allowed(moid):
        if moid in muted:
            return False
        if targets is not None and moid not in targets:
            return False
        o = ov.get(moid)
        return not (o and o["disabled"])

    def threshold(moid):
        o = ov.get(moid)
        return o["threshold"] if o and o["threshold"] is not None else rule["threshold"]

    return allowed, threshold


def evaluate(db):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    events = []
    rules = db.q("SELECT * FROM alarm_rules WHERE enabled=1")
    for rule in rules:
        vals, evaluated, names, alive = _values(db, rule)
        allowed, threshold = _scope(db, rule)
        open_rows = db.q("SELECT * FROM alarms WHERE rule_id=%s AND resolved_at IS NULL", (rule["id"],))
        open_by = {a["moid"]: a for a in open_rows}
        breaching = {m: v for m, v in vals.items() if allowed(m) and _cmp(v, rule["op"], threshold(m))}

        for moid, v in breaching.items():
            if moid in open_by:
                db.x("UPDATE alarms SET cur_value=%s, threshold=%s WHERE id=%s",
                     (v, threshold(moid), open_by[moid]["id"]))
            else:
                name = names.get(moid, moid)
                db.x("INSERT INTO alarms (rule_id, entity_type, moid, entity_name, value, cur_value, threshold, "
                     "started_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                     (rule["id"], rule["entity_type"], moid, name, v, v, threshold(moid), now))
                events.append(("open", rule, {"moid": moid, "entity_name": name, "value": v,
                                              "threshold": threshold(moid)}))

        no_data = not evaluated and rule["entity_type"] != "datastore"
        for moid, a in open_by.items():
            if moid in breaching:
                continue
            excluded = not allowed(moid)
            if excluded or (not no_data and (moid in evaluated or moid not in alive)):
                db.x("UPDATE alarms SET resolved_at=%s, cur_value=%s WHERE id=%s",
                     (now, vals.get(moid, a["cur_value"]), a["id"]))
                events.append(("close", rule, {"moid": moid, "entity_name": a["entity_name"],
                                               "value": vals.get(moid), "threshold": threshold(moid),
                                               "note": "kapsam dışı bırakıldı" if excluded else ""}))

    notify_ev = [e for e in events if e[1]["notify"]]
    if notify_ev:
        import notify
        notify.dispatch(db, notify_ev)
    return events


def split_emails(text):
    return [a.strip() for a in (text or "").replace(";", ",").replace("\n", ",").split(",") if a.strip()]


def fmt(v):
    if v is None:
        return "-"
    return f"{v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def send_events(db, events):
    errors = []
    base = split_emails(mailer.smtp_config(db).get("smtp_to"))
    if base:
        try:
            _send(db, events, base)
        except Exception as ex:
            errors.append(str(ex))
    extra = {r["moid"]: split_emails(r["extra_emails"]) for r in
             db.q("SELECT moid, extra_emails FROM vm_alarm_settings WHERE extra_emails IS NOT NULL AND extra_emails<>''")}
    by_rcpt = {}
    for e in events:
        if e[1]["entity_type"] != "vm":
            continue
        for addr in extra.get(e[2]["moid"], []):
            if addr.lower() not in {b.lower() for b in base}:
                by_rcpt.setdefault(addr, []).append(e)
    groups = {}
    for addr, evs in by_rcpt.items():
        key = tuple(id(e) for e in evs)
        groups.setdefault(key, (evs, []))[1].append(addr)
    for evs, addrs in groups.values():
        try:
            _send(db, evs, addrs)
        except Exception as ex:
            errors.append(f"{', '.join(addrs)}: {ex}")
    if errors:
        raise RuntimeError(" | ".join(errors))


def _send(db, events, to):
    opened = [e for e in events if e[0] == "open"]
    closed = [e for e in events if e[0] == "close"]
    crit = any(e[1]["severity"] == "critical" for e in opened)
    parts = []
    if opened:
        parts.append(f"{len(opened)} yeni alarm")
    if closed:
        parts.append(f"{len(closed)} alarm kapandı")
    names = sorted({e[2]["entity_name"] or e[2]["moid"] for e in events})
    subject = ("[Volnetup] " + ("KRİTİK - " if crit else "") + ", ".join(parts)
               + (f" - {names[0]}" if len(names) == 1 else ""))

    rows = []
    for kind, rule, a in events:
        color = "#c0392b" if kind == "open" and rule["severity"] == "critical" else (
            "#d68910" if kind == "open" else "#1e8449")
        status = ("AÇILDI - " + SEV_TR[rule["severity"]]) if kind == "open" else "KAPANDI"
        if a.get("note"):
            status += f" ({a['note']})"
        label = LABELS.get(rule["entity_type"], {}).get(rule["metric"], rule["metric"])
        th = a.get("threshold", rule["threshold"])
        rows.append(
            f"<tr><td style='color:{color};font-weight:bold'>{html.escape(status)}</td>"
            f"<td>{html.escape(ENTITY_LABELS[rule['entity_type']])}</td>"
            f"<td><b>{html.escape(a['entity_name'] or a['moid'])}</b></td>"
            f"<td>{html.escape(rule['name'])}</td>"
            f"<td>{html.escape(a['cond']) if a.get('cond') else html.escape(label) + ' ' + rule['op'] + ' ' + fmt(th)}</td>"
            f"<td>{fmt(a['value'])}</td></tr>")
    when = datetime.now(TZ).strftime("%d.%m.%Y %H:%M:%S")
    body = (
        "<div style='font-family:Segoe UI,Arial,sans-serif;font-size:14px'>"
        f"<p>VMware izleme paneli alarm bildirimi ({when})</p>"
        "<table cellpadding='6' cellspacing='0' border='1' style='border-collapse:collapse;border-color:#ddd'>"
        "<tr style='background:#f2f2f2'><th>Durum</th><th>Tür</th><th>Nesne</th><th>Kural</th>"
        "<th>Koşul</th><th>Değer</th></tr>" + "".join(rows) + "</table></div>")
    mailer.send(db, subject, body, to=to)
