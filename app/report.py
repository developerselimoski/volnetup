import csv
import io
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import i18n

TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Europe/Istanbul"))
HERE = os.path.dirname(os.path.abspath(__file__))

PERIODS = {
    "now": ("Anlık (son 1 saat)", 60, "vm_metrics", "20 sn"),
    "day": ("Günlük (son 24 saat)", 1440, "vm_metrics", "20 sn"),
    "week": ("Haftalık (son 7 gün)", 10080, "vm_metrics_5m", "5 dk ortalama"),
    "month": ("Aylık (son 30 gün)", 43200, "vm_metrics_5m", "5 dk ortalama"),
}
SPARK_POINTS = 60

TH = {"ready": 5, "cpu_p95": 85, "mem_p95": 90, "lat": 20, "idle_cpu_p95": 10}

FIELDS = [
    ("name", "VM", None), ("host", "Host", None), ("power", "Durum", None),
    ("num_cpu", "vCPU", 0), ("mem_gb", "RAM (GB)", 1),
    ("cpu_avg", "CPU ort. %", 1), ("cpu_p95", "CPU %95 %", 1), ("cpu_max", "CPU maks %", 1),
    ("mhz_avg", "CPU ort. MHz", 0),
    ("ready_avg", "Ready ort. %", 2), ("ready_max", "Ready maks %", 2),
    ("mem_avg", "RAM ort. %", 1), ("mem_p95", "RAM %95 %", 1), ("mem_max", "RAM maks %", 1),
    ("balloon_max", "Balloon maks MB", 0), ("swap_max", "Swap maks MB", 0),
    ("lat_avg", "Disk gec. ort. ms", 1), ("lat_max", "Disk gec. maks ms", 1),
    ("iops_avg", "IOPS ort.", 0), ("iops_max", "IOPS maks", 0),
    ("disk_kbps_avg", "Disk ort. KB/s", 0), ("net_avg", "Ağ ort. KB/s", 0), ("net_max", "Ağ maks KB/s", 0),
    ("samples", "Örnek sayısı", 0), ("flags_text", "Değerlendirme", None),
]


def _p95(db, table, col, minutes):
    rows = db.q(
        f"SELECT moid, MIN(c) p FROM (SELECT moid, {col} c, "
        f"PERCENT_RANK() OVER (PARTITION BY moid ORDER BY {col}) pr FROM {table} "
        f"WHERE ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE AND {col} IS NOT NULL) x "
        f"WHERE pr >= 0.95 GROUP BY moid", (minutes,))
    return {r["moid"]: r["p"] for r in rows}


def build(db, period="day", include_empty=False):
    if period not in PERIODS:
        period = "day"
    label, minutes, table, res = PERIODS[period]

    multi = (db.one("SELECT COUNT(*) n FROM vcenters")["n"] or 0) > 1
    inv = db.q("SELECT v.moid, v.name, v.power_state, v.num_cpu, v.mem_mb, "
               + ("CONCAT(COALESCE(c.name,'?'), ' / ', COALESCE(h.name,'')) host " if multi else "h.name host ")
               + "FROM vms v LEFT JOIN hosts h ON h.moid=v.host_moid LEFT JOIN vcenters c ON c.id=v.vcenter_id "
               "WHERE v.present=1 AND v.is_template=0")
    agg = {r["moid"]: r for r in db.q(
        f"SELECT moid, AVG(cpu_pct) cpu_avg, MAX(cpu_pct) cpu_max, AVG(cpu_mhz) mhz_avg, "
        f"AVG(ready_pct) ready_avg, MAX(ready_pct) ready_max, AVG(mem_pct) mem_avg, MAX(mem_pct) mem_max, "
        f"MAX(balloon_mb) balloon_max, MAX(swapped_mb) swap_max, AVG(disk_lat_ms) lat_avg, MAX(disk_lat_ms) lat_max, "
        f"AVG(disk_read_iops + disk_write_iops) iops_avg, MAX(disk_read_iops + disk_write_iops) iops_max, "
        f"AVG(disk_read_kbps + disk_write_kbps) disk_kbps_avg, "
        f"AVG(net_rx_kbps + net_tx_kbps) net_avg, MAX(net_rx_kbps + net_tx_kbps) net_max, COUNT(*) samples "
        f"FROM {table} WHERE ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE GROUP BY moid", (minutes,))}
    p_cpu = _p95(db, table, "cpu_pct", minutes)
    p_mem = _p95(db, table, "mem_pct", minutes)

    now = int(time.time())
    bucket = max(20, minutes * 60 // SPARK_POINTS)
    k0 = (now - minutes * 60) // bucket
    spark = {}
    for r in db.q(f"SELECT moid, FLOOR(UNIX_TIMESTAMP(ts)/%s) k, AVG(cpu_pct) c, AVG(mem_pct) m FROM {table} "
                  f"WHERE ts > UTC_TIMESTAMP() - INTERVAL %s MINUTE GROUP BY moid, k", (bucket, minutes)):
        i = int(r["k"]) - k0
        if 0 <= i <= SPARK_POINTS:
            s = spark.setdefault(r["moid"], ([None] * (SPARK_POINTS + 1), [None] * (SPARK_POINTS + 1)))
            s[0][i] = None if r["c"] is None else round(float(r["c"]), 1)
            s[1][i] = None if r["m"] is None else round(float(r["m"]), 1)

    vms = []
    for v in inv:
        a = agg.get(v["moid"])
        if not a and not include_empty:
            continue
        row = {
            "moid": v["moid"], "name": v["name"], "host": v["host"] or "",
            "power": {"poweredOn": "Açık", "suspended": "Askıda"}.get(v["power_state"], "Kapalı"),
            "num_cpu": v["num_cpu"], "mem_gb": (v["mem_mb"] or 0) / 1024,
            "cpu_p95": p_cpu.get(v["moid"]), "mem_p95": p_mem.get(v["moid"]),
        }
        for k in ("cpu_avg", "cpu_max", "mhz_avg", "ready_avg", "ready_max", "mem_avg", "mem_max", "balloon_max",
                  "swap_max", "lat_avg", "lat_max", "iops_avg", "iops_max", "disk_kbps_avg", "net_avg", "net_max",
                  "samples"):
            val = a.get(k) if a else None
            row[k] = None if val is None else float(val)
        sp = spark.get(v["moid"])
        row["spark_cpu"], row["spark_mem"] = (sp[0], sp[1]) if sp else ([], [])
        row["flags"] = flags(row, period)
        row["flags_text"] = ", ".join(f[1] for f in row["flags"])
        vms.append(row)

    with_data = [r for r in vms if r["samples"]]

    def count(code):
        return sum(1 for r in vms if any(f[0] == code for f in r["flags"]))

    cpu_avgs = [r["cpu_avg"] for r in with_data if r["cpu_avg"] is not None]
    summary = {
        "vms": len(with_data),
        "cpu_avg": sum(cpu_avgs) / len(cpu_avgs) if cpu_avgs else None,
        "cpu": count("cpu"), "mem": count("mem"), "disk": count("disk"), "idle": count("idle"),
    }
    end = datetime.now(TZ)
    start = datetime.fromtimestamp(now - minutes * 60, TZ)
    return {"period": period, "label": label, "resolution": res, "start": start.strftime("%d.%m.%Y %H:%M"),
            "end": end.strftime("%d.%m.%Y %H:%M"), "bucket_s": bucket, "vms": vms, "summary": summary,
            "thresholds": TH}


def flags(r, period):
    out = []
    if (r["ready_avg"] or 0) >= TH["ready"] or (r["cpu_p95"] or 0) >= TH["cpu_p95"]:
        out.append(("cpu", "CPU baskısı"))
    if (r["mem_p95"] or 0) >= TH["mem_p95"] or (r["balloon_max"] or 0) > 0 or (r["swap_max"] or 0) > 0:
        out.append(("mem", "RAM baskısı"))
    if (r["lat_avg"] or 0) >= TH["lat"]:
        out.append(("disk", "Disk yavaş"))
    if period in ("week", "month") and r["cpu_p95"] is not None and r["cpu_p95"] < TH["idle_cpu_p95"] \
            and (r["num_cpu"] or 1) > 1:
        out.append(("idle", "Düşük CPU kullanımı"))
    return out


def sort_rows(rows, key, desc):
    valid = {f[0] for f in FIELDS}
    if key not in valid:
        key, desc = "name", False

    def k(r):
        v = r.get(key)
        if v is None:
            return (1, 0)
        return (0, v.lower() if isinstance(v, str) else (-v if desc else v))

    rows = sorted(rows, key=k)
    if desc and rows and isinstance(rows[0].get(key), str):
        rows.reverse()
    return rows


def _tr(v, d):
    if v is None:
        return ""
    if d is None:
        return str(v)
    return f"{v:.{d}f}".replace(".", ",")


def to_csv(rep, lang="tr"):
    buf = io.StringIO()
    buf.write("﻿")
    w = csv.writer(buf, delimiter=";")
    w.writerow([f"Volnetup VM özet raporu - {rep['label']} - {rep['start']} / {rep['end']} - çözünürlük {rep['resolution']}"])
    w.writerow([f[1] for f in FIELDS])
    for r in rep["vms"]:
        w.writerow([_tr(r.get(k), d) for k, _, d in FIELDS])
    return i18n.text(buf.getvalue(), lang)


def to_pdf(rep, vcenter="", lang="tr"):
    from reportlab.graphics.shapes import Drawing, PolyLine, Rect
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    try:
        pdfmetrics.getFont("DV")
    except KeyError:
        pdfmetrics.registerFont(TTFont("DV", os.path.join(HERE, "fonts", "DejaVuSansCondensed.ttf")))
        pdfmetrics.registerFont(TTFont("DVB", os.path.join(HERE, "fonts", "DejaVuSansCondensed-Bold.ttf")))

    ink, muted, line = colors.HexColor("#1d2533"), colors.HexColor("#6b7587"), colors.HexColor("#e3e7ee")
    warn_bg, crit_bg = colors.HexColor("#fdf1dc"), colors.HexColor("#fbe3e2")
    accent = colors.HexColor("#2f6fdf")

    st_t = ParagraphStyle("t", fontName="DVB", fontSize=15, leading=19, textColor=ink)
    st_s = ParagraphStyle("s", fontName="DV", fontSize=8.5, leading=11, textColor=muted)
    st_c = ParagraphStyle("c", fontName="DV", fontSize=7, leading=8.5, textColor=ink)
    st_cb = ParagraphStyle("cb", fontName="DVB", fontSize=7, leading=8.5, textColor=ink)

    def spark(series, w=28 * mm, h=7 * mm):
        d = Drawing(w, h)
        d.add(Rect(0, 0, w, h, fillColor=colors.HexColor("#f6f8fb"), strokeColor=None))
        for vals, color in series:
            n = len(vals)
            if n < 2:
                continue
            seg = []
            for i, v in enumerate(vals + [None]):
                if v is None:
                    if len(seg) >= 4:
                        d.add(PolyLine(seg, strokeColor=color, strokeWidth=0.8))
                    seg = []
                    continue
                seg += [i * w / (n - 1), 1 + min(100, max(0, v)) / 100 * (h - 2)]
        return d

    def T(x):
        return i18n.text(x, lang)

    def P(txt, st):
        return Paragraph(T(txt), st)

    def f(v, d=1):
        if lang == "en":
            return "-" if v is None else f"{v:,.{d}f}"
        return "-" if v is None else f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")

    s = rep["summary"]
    gen = datetime.now(TZ).strftime("%d.%m.%Y %H:%M")
    story = [
        P(f"VM Performans Özeti · {rep['label']}", st_t),
        P(f"Dönem: {rep['start']} – {rep['end']} · Çözünürlük: {rep['resolution']} · "
                  f"vCenter: {vcenter} · Oluşturulma: {gen}", st_s),
        Spacer(1, 4 * mm),
    ]
    kpi = Table([[
        P(f"<font name='DVB' size='13'>{s['vms']}</font><br/>VM (verisi olan)", st_c),
        P(f"<font name='DVB' size='13'>{f(s['cpu_avg'])}%</font><br/>Ortalama CPU", st_c),
        P(f"<font name='DVB' size='13' color='#c9302c'>{s['cpu']}</font><br/>CPU baskısı", st_c),
        P(f"<font name='DVB' size='13' color='#c9302c'>{s['mem']}</font><br/>RAM baskısı", st_c),
        P(f"<font name='DVB' size='13' color='#a76a07'>{s['disk']}</font><br/>Disk yavaş", st_c),
        P(f"<font name='DVB' size='13' color='#2f6fdf'>{s['idle']}</font><br/>Düşük CPU kullanımı", st_c),
    ]], colWidths=[45 * mm] * 6)
    kpi.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, line), ("INNERGRID", (0, 0), (-1, -1), 0.5, line),
                             ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story += [kpi, Spacer(1, 4 * mm)]

    head = ["VM", "Host", "vCPU", "RAM\nGB", "CPU %\nort.", "CPU %\n%95", "CPU %\nmaks", "Ready %\nort.",
            "Ready %\nmaks", "RAM %\nort.", "RAM %\n%95", "RAM %\nmaks", "Disk gec.\nort. ms", "Disk gec.\nmaks ms",
            "IOPS\nort.", "Ağ KB/s\nort.", "CPU / RAM trendi", "Değerlendirme"]
    data = [[P(T(h).replace("\n", "<br/>"), st_cb) for h in head]]
    styles = []
    for i, r in enumerate(rep["vms"], start=1):
        cell = spark([(r["spark_mem"], colors.HexColor("#e8590c")), (r["spark_cpu"], accent)])
        data.append([
            P(r["name"] or "", st_c), P(r["host"], st_c), str(r["num_cpu"] or "-"), f(r["mem_gb"]),
            f(r["cpu_avg"]), f(r["cpu_p95"]), f(r["cpu_max"]), f(r["ready_avg"], 2), f(r["ready_max"], 2),
            f(r["mem_avg"]), f(r["mem_p95"]), f(r["mem_max"]), f(r["lat_avg"]), f(r["lat_max"]),
            f(r["iops_avg"], 0), f(r["net_avg"], 0), cell, P(r["flags_text"] or "-", st_c),
        ])
        for col, val, w_, c_ in ((5, r["cpu_p95"], 75, 85), (7, r["ready_avg"], 2, 5), (10, r["mem_p95"], 80, 90),
                                 (12, r["lat_avg"], 10, 20)):
            if val is not None and val >= w_:
                styles.append(("BACKGROUND", (col, i), (col, i), crit_bg if val >= c_ else warn_bg))
        if i % 2 == 0:
            styles.append(("BACKGROUND", (0, i), (4, i), colors.HexColor("#fafbfc")))

    cw = [33, 21, 9, 10, 11, 11, 11, 13, 13, 11, 11, 11, 14, 14, 11, 14, 30, 29]
    t = Table(data, colWidths=[c * mm for c in cw], repeatRows=1)
    t.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, -1), "DV", 7),
        ("TEXTCOLOR", (0, 0), (-1, -1), ink),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, line),
        ("ALIGN", (2, 1), (15, -1), "RIGHT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ] + styles))
    story.append(t)
    th = rep["thresholds"]
    story += [Spacer(1, 3 * mm), P(
        f"Trend: mavi CPU %, turuncu RAM % (0–100). Değerlendirme eşikleri: CPU baskısı = Ready ort. ≥ %{th['ready']} "
        f"veya CPU %95 ≥ %{th['cpu_p95']}; RAM baskısı = RAM %95 ≥ %{th['mem_p95']} veya balloon/swap > 0; "
        f"Disk yavaş = ort. gecikme ≥ {th['lat']} ms; Düşük CPU kullanımı = haftalık/aylık CPU %95 < %{th['idle_cpu_p95']} "
        f"(vCPU sayısı azaltılabilir). Haftalık/aylık raporda maks değerleri 5 dakikalık ortalamaların maksimumudur.", st_s)]

    def page(canvas, doc):
        canvas.saveState()
        canvas.setFont("DV", 7)
        canvas.setFillColor(muted)
        canvas.drawString(12 * mm, 7 * mm, T(f"Volnetup · {rep['label']} · {gen}"))
        canvas.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, T(f"Sayfa {doc.page}"))
        canvas.restoreState()

    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=11 * mm, bottomMargin=13 * mm, title=T(f"Volnetup {rep['label']}"),
                            author="Volnetup")
    doc.build(story, onFirstPage=page, onLaterPages=page)
    return out.getvalue()
