import base64
import json
import re
import time

import creds
import guest
import snmp


CRED_KINDS = {
    "windows": "Windows", "linux": "Linux", "device": "Ağ cihazı (SSH / web girişi)",
    "snmp2": "SNMP v2c", "snmp3": "SNMP v3", "apitoken": "API anahtarı (FortiGate vb.)",
}
DEVICE_KINDS = ("device", "linux")


def cred_row(db, cid):
    return db.one("SELECT * FROM credentials WHERE id=%s", (cid,)) if cid else None


def snmp3_secret(row):
    try:
        return json.loads(creds.decrypt(row["secret_enc"]) or "{}")
    except ValueError:
        return {}


def apply_saved(db, p):
    if p.get("has_creds") and p.get("cred_id"):
        r = cred_row(db, p["cred_id"])
        if not r or r["kind"] not in DEVICE_KINDS:
            raise ValueError("Seçilen cihaz kimlik bilgisi bulunamadı")
        p["cred_user"], p["cred_password"] = r["username"], creds.decrypt(r["secret_enc"]) or ""
    if p.get("snmp_version") in ("2c", "3") and p.get("snmp_cred_id"):
        r = cred_row(db, p["snmp_cred_id"])
        if not r or r["kind"] not in ("snmp2", "snmp3"):
            raise ValueError("Seçilen SNMP kimlik bilgisi bulunamadı")
        if r["kind"] == "snmp2":
            p["snmp_version"], p["snmp_community"] = "2c", creds.decrypt(r["secret_enc"]) or ""
        else:
            s = snmp3_secret(r)
            p.update(snmp_version="3", snmp_user=r["username"], snmp_auth_proto=s.get("auth_proto") or None,
                     snmp_auth=s.get("auth") or "", snmp_priv_proto=s.get("priv_proto") or None, snmp_priv=s.get("priv") or "")
    if p.get("api_enabled") and p.get("api_cred_id"):
        r = cred_row(db, p["api_cred_id"])
        if not r or r["kind"] != "apitoken":
            raise ValueError("Seçilen API anahtarı bulunamadı")
        p["api_token"] = creds.decrypt(r["secret_enc"]) or ""
    return p


def resolve(db, dev):
    dev = dict(dev)
    user = pw = None
    if dev.get("has_creds"):
        r = cred_row(db, dev.get("cred_id"))
        if r:
            user, pw = r["username"], creds.decrypt(r["secret_enc"])
        else:
            user, pw = dev.get("cred_user"), creds.decrypt(dev.get("cred_secret_enc"))
    dev["_user"], dev["_pass"] = user, pw
    cfg = None
    if dev.get("snmp_version") in ("1", "2c", "3"):
        r = cred_row(db, dev.get("snmp_cred_id"))
        base = {"host": dev["address"], "port": dev.get("snmp_port") or 161}
        if r and r["kind"] == "snmp2":
            cfg = dict(base, version="2c", community=creds.decrypt(r["secret_enc"]))
        elif r and r["kind"] == "snmp3":
            s = snmp3_secret(r)
            cfg = dict(base, version="3", user=r["username"], auth_proto=s.get("auth_proto"), auth_pass=s.get("auth"),
                       priv_proto=s.get("priv_proto"), priv_pass=s.get("priv"))
        else:
            cfg = dict(base, version=dev["snmp_version"], community=creds.decrypt(dev.get("snmp_community_enc")),
                       user=dev.get("snmp_user"), auth_proto=dev.get("snmp_auth_proto"),
                       auth_pass=creds.decrypt(dev.get("snmp_auth_enc")), priv_proto=dev.get("snmp_priv_proto"),
                       priv_pass=creds.decrypt(dev.get("snmp_priv_enc")))
    dev["_snmp"] = cfg
    token = None
    if dev.get("api_enabled"):
        r = cred_row(db, dev.get("api_cred_id"))
        token = creds.decrypt(r["secret_enc"]) if r else creds.decrypt(dev.get("api_token_enc"))
    dev["_api"] = token
    return dev


def api_base(dev):
    url = (dev.get("web_url") or "").strip().rstrip("/")
    return url if url.lower().startswith(("http://", "https://")) else f"https://{dev['address']}"


def _http():
    import requests
    import urllib3
    urllib3.disable_warnings()
    return requests


PING_CMD = {
    "forti": "execute ping {h}",
    "mikrotik": "/ping {h} count=3",
    "cisco": "ping {h} repeat 3",
    "linux": "ping -c 3 -W 2 {h}",
}
VENDORS = {"forti": "FortiGate", "mikrotik": "MikroTik", "cisco": "Cisco IOS", "linux": "Linux / genel"}
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}$")


def parse_inet_target(t):
    vendor, _, hosts = (t or "").partition(":")
    if vendor not in PING_CMD:
        vendor, hosts = "linux", t or ""
    hl = [h.strip() for h in hosts.split(",") if h.strip()]
    return vendor, [h for h in hl if HOST_RE.match(h)][:4] or ["8.8.8.8", "1.1.1.1"]


def _parse_ping(out):
    m = re.search(r"(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received", out)
    if m:
        sent, recv = int(m.group(1)), int(m.group(2))
    else:
        m = re.search(r"Success rate is (\d+) percent \((\d+)/(\d+)\)", out)
        if m:
            recv, sent = int(m.group(2)), int(m.group(3))
        else:
            m = re.search(r"sent=(\d+)\s+received=(\d+)", out)
            if not m:
                return None
            sent, recv = int(m.group(1)), int(m.group(2))
    rtt = None
    m = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", out) or re.search(r"avg-rtt=([\d.]+)ms", out)
    if m:
        rtt = float(m.group(1))
    return sent, recv, rtt


def inet_check(addr, port, user, pw, target):
    if not user or not pw:
        return "unknown", None, "SSH kimlik bilgisi gerekli"
    import paramiko
    vendor, hosts = parse_inet_target(target)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(addr, port=int(port or 22), username=user, password=pw, timeout=10, banner_timeout=15,
                  auth_timeout=15, allow_agent=False, look_for_keys=False)
    except paramiko.AuthenticationException:
        return "unknown", None, "SSH kullanıcı adı/parola kabul edilmedi"
    except Exception as e:
        return "unknown", None, f"SSH bağlantı hatası: {e}"
    ok, failed, rtts, unparsed = [], [], [], []
    try:
        for h in hosts:
            try:
                _, so, se = c.exec_command(PING_CMD[vendor].format(h=h), timeout=25)
                out = so.read().decode("utf-8", "replace") + se.read().decode("utf-8", "replace")
            except Exception as e:
                unparsed.append(f"{h}: {e}")
                continue
            r = _parse_ping(out)
            if r is None:
                unparsed.append(f"{h}: {out.strip()[:120]}")
                continue
            sent, recv, rtt = r
            (ok if recv > 0 else failed).append(h)
            if rtt is not None and recv > 0:
                rtts.append(rtt)
    finally:
        c.close()
    avg = round(sum(rtts) / len(rtts), 1) if rtts else None
    if not ok and not failed:
        return "unknown", None, "Ping çıktısı okunamadı (" + "; ".join(unparsed)[:300] + ")"
    if not ok:
        return "crit", None, "İnternet erişimi yok: " + ", ".join(failed) + " adreslerine ulaşılamadı"
    msg = f"İnternet erişimi var ({', '.join(ok)}" + (f", ort. {avg:.1f} ms" if avg is not None else "") + ")"
    if failed:
        return "warn", avg, msg + " · ulaşılamayan: " + ", ".join(failed)
    return "ok", avg, msg


def forti_get(dev, path):
    rq = _http()
    try:
        r = rq.get(api_base(dev) + path, headers={"Authorization": f"Bearer {dev['_api']}"}, timeout=12, verify=False)
    except rq.exceptions.RequestException as e:
        raise guest.GuestError(f"FortiGate API'ye bağlanılamadı ({str(e)[:120]})")
    if r.status_code in (401, 403):
        raise guest.GuestError("FortiGate API anahtarı reddedildi (anahtarı ve 'Trusted hosts' ayarını kontrol edin)")
    if r.status_code >= 400:
        raise guest.GuestError(f"FortiGate API hatası: HTTP {r.status_code}")
    try:
        return r.json().get("results")
    except ValueError:
        raise guest.GuestError("FortiGate API geçersiz yanıt döndü")


def forti_wans(dev):
    cfg = forti_get(dev, "/api/v2/cmdb/system/interface?format=name|role|alias|status") or []
    wans = {i["name"]: i for i in cfg if i.get("role") == "wan" and i.get("status", "up") == "up"}
    mon = forti_get(dev, "/api/v2/monitor/system/interface") or {}
    out = []
    for name, i in wans.items():
        m = mon.get(name) or {}
        out.append({"name": name, "alias": i.get("alias") or "", "link": m.get("link"), "speed": m.get("speed"),
                    "ip": m.get("ip")})
    return out


IF_TYPES = ("physical", "hard-switch", "aggregate", "redundant", "switch")


def forti_ifaces(dev):
    cfg = forti_get(dev, "/api/v2/cmdb/system/interface?format=name|role|alias|status|type") or []
    mon = forti_get(dev, "/api/v2/monitor/system/interface") or {}
    out = []
    for i in cfg:
        if i.get("type", "physical") not in IF_TYPES:
            continue
        m = mon.get(i["name"]) or {}
        out.append({"name": i["name"], "alias": i.get("alias") or "", "role": i.get("role") or "",
                    "type": i.get("type") or "physical", "admin": i.get("status", "up") == "up",
                    "link": bool(m.get("link")), "speed": m.get("speed")})
    return out


def eval_forti_if(dev, ctx, name):
    if "forti_if" not in ctx:
        ctx["forti_if"] = {i["name"]: i for i in forti_ifaces(dev)}
    i = ctx["forti_if"].get(name)
    if not i:
        return "unknown", None, f"{name}: arabirim bulunamadı"
    lbl = name + (f" ({i['alias']})" if i["alias"] else "")
    if not i["admin"]:
        return "ok", 0, f"{lbl}: yönetimsel olarak kapalı"
    if i["link"]:
        sp = f" · {int(i['speed'])} Mbps" if i.get("speed") else ""
        return "ok", 1, f"{lbl}: bağlantı açık{sp}"
    return "crit", 0, f"{lbl}: bağlantı kapalı"


def forti_sdwan(dev):
    res = forti_get(dev, "/api/v2/monitor/virtual-wan/health-check") or {}
    out = []
    for hc, members in res.items():
        if not isinstance(members, dict):
            continue
        for m, v in members.items():
            if isinstance(v, dict):
                out.append({"hc": hc, "member": m, "status": v.get("status"), "latency": v.get("latency"),
                            "loss": v.get("packet_loss"), "jitter": v.get("jitter")})
    return out


def eval_forti_wan(dev, target):
    wans = forti_wans(dev)
    if target not in ("", "*"):
        wans = [w for w in wans if w["name"] == target]
    if not wans:
        return "unknown", None, "WAN rolünde arabirim bulunamadı"
    up = [w for w in wans if w["link"]]
    down = [w for w in wans if not w["link"]]
    txt = lambda ws: ", ".join(w["name"] + (f" ({w['alias']})" if w["alias"] else "") for w in ws)
    if not up:
        return "crit", 0, "Tüm WAN bağlantıları kapalı: " + txt(down)
    if down:
        return "warn", len(up), f"WAN açık: {txt(up)} · kapalı: {txt(down)}"
    return "ok", len(up), "WAN bağlantıları açık: " + txt(up)


def eval_forti_sdwan(dev, target):
    rows = forti_sdwan(dev)
    if target not in ("", "*"):
        rows = [r for r in rows if r["hc"] == target]
    if not rows:
        return "unknown", None, "SD-WAN sağlık kontrolü bulunamadı"
    by_hc = {}
    for r in rows:
        by_hc.setdefault(r["hc"], []).append(r)
    st, parts = "ok", []
    for hc, ms in by_hc.items():
        alive = [m for m in ms if (m["status"] or "").lower() == "up"]
        if not alive:
            st = "crit"
        elif len(alive) < len(ms) and st == "ok":
            st = "warn"
        det = ", ".join(f"{m['member']} {m['status'] or '?'}" + (f" {m['latency']:.0f} ms" if isinstance(m["latency"], (int, float)) and (m["status"] or "").lower() == "up" else "")
                        for m in ms)
        parts.append(f"{hc}: {det}")
    best = [m["latency"] for m in rows if isinstance(m["latency"], (int, float)) and (m["status"] or "").lower() == "up"]
    return st, (round(min(best), 1) if best else None), " · ".join(parts)[:900]


def _gb(b):
    b = b or 0
    return f"{b / 1024 ** 3:.1f} GB" if b >= 1024 ** 3 else f"{b / 1024 ** 2:.0f} MB"


def forti_vpns(dev):
    mon = forti_get(dev, "/api/v2/monitor/vpn/ipsec") or []
    out = {}
    for t in mon:
        if t.get("parent"):
            continue
        ps = t.get("proxyid") or []
        up = [p for p in ps if (p.get("status") or "").lower() == "up"]
        out[t.get("name")] = {"name": t.get("name"), "remote": t.get("rgwy") or "", "phase2": len(ps), "up": len(up),
                              "in": t.get("incoming_bytes") or sum(p.get("incoming_bytes") or 0 for p in ps),
                              "out": t.get("outgoing_bytes") or sum(p.get("outgoing_bytes") or 0 for p in ps),
                              "comment": t.get("comments") or ""}
    try:
        for p in forti_get(dev, "/api/v2/cmdb/vpn.ipsec/phase1-interface?format=name|type|remote-gw|comments") or []:
            if p.get("type") == "dynamic":
                out.pop(p.get("name"), None)
            elif p.get("name") in out and p.get("comments"):
                out[p["name"]]["comment"] = p["comments"]
    except guest.GuestError:
        pass
    return list(out.values())


def eval_forti_vpn(dev, ctx, name):
    if "forti_vpn" not in ctx:
        ctx["forti_vpn"] = {t["name"]: t for t in forti_vpns(dev)}
    t = ctx["forti_vpn"].get(name)
    if not t:
        return "crit", 0, f"{name}: tünel bulunamadı (silinmiş ya da adı değişmiş olabilir)"
    lbl = name + (f" ({t['comment']})" if t["comment"] else "") + (f" → {t['remote']}" if t["remote"] else "")
    traffic = f" · alınan {_gb(t['in'])}, gönderilen {_gb(t['out'])}" if t["in"] or t["out"] else ""
    if not t["phase2"] or not t["up"]:
        return "crit", 0, f"{lbl}: tünel kapalı"
    if t["up"] < t["phase2"]:
        return "warn", t["up"], f"{lbl}: {t['up']}/{t['phase2']} phase 2 açık" + traffic
    return "ok", t["up"], f"{lbl}: açık ({t['up']} phase 2)" + traffic


def eval_forti_ha(dev):
    cfg = forti_get(dev, "/api/v2/cmdb/system/ha") or {}
    if isinstance(cfg, list):
        cfg = cfg[0] if cfg else {}
    mode = cfg.get("mode") or "standalone"
    if mode == "standalone":
        return "ok", 0, "HA yapılandırılmamış (standalone)"
    peers = forti_get(dev, "/api/v2/monitor/system/ha-peer") or []
    n = len(peers)
    names = ", ".join(f"{p.get('hostname') or p.get('serial_no')}" + (" (primary)" if p.get("primary") or p.get("is_primary") else "")
                      for p in peers)
    if n < 2:
        return "crit", n, f"HA ({mode}): küme üyesi eksik, yalnız {n} cihaz görünüyor" + (f" · {names}" if names else "")
    sums = forti_get(dev, "/api/v2/monitor/system/ha-checksums") or []
    allsum = {str((s.get("checksum") or {}).get("all") or (s.get("checksum") or {}).get("global")) for s in sums if s.get("checksum")}
    if len(allsum) > 1:
        return "warn", n, f"HA ({mode}): {n} üye ama yapılandırma senkron değil · {names}"
    return "ok", n, f"HA ({mode}): {n} üye, senkron · {names}"


def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def eval_forti_fw(dev):
    fw = forti_get(dev, "/api/v2/monitor/system/firmware") or {}
    cur = fw.get("current") or {}
    cv = cur.get("version") or (f"v{cur.get('major')}.{cur.get('minor')}.{cur.get('patch')}" if cur.get("major") is not None else "")
    if not cv:
        return "unknown", None, "Firmware bilgisi alınamadı"
    ct = _ver(cv)
    build = f" (build {cur.get('build')})" if cur.get("build") else ""
    avail = [a for a in fw.get("available") or [] if a.get("version")]
    same = sorted({a["version"] for a in avail if _ver(a["version"])[:2] == ct[:2] and _ver(a["version"]) > ct}, key=_ver)
    newer = sorted({a["version"] for a in avail if _ver(a["version"])[:2] > ct[:2]}, key=_ver)
    val = float(".".join(str(x) for x in ct[:2])) if len(ct) >= 2 else None
    msg = f"FortiOS {cv}{build}"
    if same:
        return "warn", val, msg + f" · aynı dalda yeni sürüm var: {same[-1]}" + (f" · yeni dal: {newer[-1]}" if newer else "")
    if not avail:
        return "ok", val, msg + " · FortiGuard sürüm listesi alınamadı"
    return "ok", val, msg + " · bu dalın son sürümü" + (f" · yeni dal: {newer[-1]}" if newer else "")


FG_SERVICES = {"forticare": "FortiCare destek", "antivirus": "Antivirüs", "ips": "IPS", "appctrl": "Uygulama kontrolü",
               "web_filtering": "Web filtreleme", "antispam": "Antispam", "industrial_db": "Endüstriyel DB",
               "botnet_ip": "Botnet IP", "botnet_domain": "Botnet domain", "mobile_malware": "Mobil zararlı yazılım",
               "blacklist_certificates": "Kara liste sertifikaları", "security_rating": "Security Rating",
               "outbreak_prevention": "Outbreak Prevention", "fortiguard_ai": "FortiGuard AI", "sdwan_network_monitor": "SD-WAN Network Monitor",
               "fortiguard": "FortiGuard", "forticloud": "FortiCloud", "vdom": "VDOM", "forti_ems": "FortiClient EMS",
               "ai_malware_detection": "AI malware detection", "data_leak_prevention": "DLP", "internet_service_db": "Internet Service DB",
               "iot_detection": "IoT detection", "device_os_id": "Device/OS ID", "ot_detection": "OT detection",
               "ot_signature": "OT signatures", "ot_virtual_patching": "OT virtual patching", "dns_filter": "DNS filtre",
               "attack_surface_security": "Attack Surface Security", "fortitoken_cloud": "FortiToken Cloud"}


def forti_licenses(dev):
    res = forti_get(dev, "/api/v2/monitor/license/status") or {}
    out = []
    for k, v in res.items():
        if not isinstance(v, dict):
            continue
        exp = v.get("expires") or v.get("expiry_date")
        st = (v.get("status") or "").lower()
        if not isinstance(exp, (int, float)) or exp <= 0 or st in ("no_license", "unavailable", "disabled"):
            continue
        out.append({"service": k, "label": FG_SERVICES.get(k, k.replace("_", " ").title()), "status": st, "expires": exp})
    return sorted(out, key=lambda x: x["expires"])


def eval_forti_lic(dev, warn, crit, ctx=None):
    lic = forti_licenses(dev)
    if ctx is not None:
        ctx["forti_lic"] = lic
    if not lic:
        return "unknown", None, "Süresi olan FortiGuard lisansı bulunamadı"
    now = time.time()
    first = lic[0]
    days = (first["expires"] - now) / 86400
    st = "crit" if (crit is not None and days <= crit) or days < 0 else "warn" if warn is not None and days <= warn else "ok"
    fmt_d = lambda e: time.strftime("%d.%m.%Y", time.localtime(e))
    soon = [x for x in lic if (x["expires"] - now) / 86400 <= (warn or 30)]
    if days < 0:
        msg = "Süresi dolmuş: " + ", ".join(f"{x['label']} ({fmt_d(x['expires'])})" for x in lic if x["expires"] < now)
    elif soon:
        msg = "Yaklaşan bitiş: " + ", ".join(f"{x['label']} {fmt_d(x['expires'])} ({(x['expires'] - now) / 86400:.0f} gün)" for x in soon[:8])
    else:
        msg = f"En yakın bitiş: {first['label']} {fmt_d(first['expires'])} ({days:.0f} gün)"
    return st, round(days, 1), msg


SYNO = {"system": "1.3.6.1.4.1.6574.1.1.0", "temp": "1.3.6.1.4.1.6574.1.2.0",
        "disk_table": "1.3.6.1.4.1.6574.2.1.1", "raid_table": "1.3.6.1.4.1.6574.3.1.1"}
QNAP = {"systemp": "1.3.6.1.4.1.24681.1.2.6.0", "hd_table": "1.3.6.1.4.1.24681.1.2.11.1",
        "vol_table": "1.3.6.1.4.1.24681.1.2.17.1"}
SYNO_DISK = {1: "Normal", 2: "Initialized", 3: "NotInitialized", 4: "SystemPartitionFailed", 5: "Crashed"}
SYNO_RAID = {1: "Normal", 2: "Repairing", 3: "Migrating", 4: "Expanding", 5: "Deleting", 6: "Creating", 7: "RaidSyncing",
             8: "RaidParityChecking", 9: "RaidAssembling", 10: "Canceling", 11: "Degrade", 12: "Crashed",
             13: "DataScrubbing", 14: "RaidDeploying", 15: "RaidUnDeploying", 16: "RaidMountCache",
             17: "RaidUnmountCache", 18: "RaidExpandingUnfinishedSHR", 19: "RaidConvertSHRToPool",
             20: "RaidMigrateSHR1ToSHR2", 21: "RaidUnknownStatus"}


def _table(cfg, base):
    rows = {}
    for rest, v in snmp.walk(cfg, base).items():
        col, _, idx = rest.partition(".")
        if col.isdigit() and idx:
            rows.setdefault(idx, {})[int(col)] = v
    return rows


def _num(v):
    m = re.search(r"-?\d+(?:\.\d+)?", str(v if v is not None else ""))
    return float(m.group(0)) if m else None


def nas_snmp(cfg):
    try:
        if snmp.get(cfg, [SYNO["system"]]).get(SYNO["system"]) is not None:
            disks = [{"name": str(r.get(2) or i), "model": str(r.get(3) or ""), "status": SYNO_DISK.get(int(_num(r.get(5)) or 0), str(r.get(5))),
                      "ok": int(_num(r.get(5)) or 0) in (1, 2), "temp": _num(r.get(6))}
                     for i, r in _table(cfg, SYNO["disk_table"]).items()]
            vols = [{"name": str(r.get(2) or i), "status": SYNO_RAID.get(int(_num(r.get(3)) or 0), str(r.get(3))),
                     "ok": int(_num(r.get(3)) or 0) not in (11, 12, 21), "busy": int(_num(r.get(3)) or 0) not in (1, 11, 12, 21)}
                    for i, r in _table(cfg, SYNO["raid_table"]).items()]
            t = _num(snmp.get(cfg, [SYNO["temp"]]).get(SYNO["temp"]))
            return {"vendor": "synology", "source": "SNMP", "disks": disks, "volumes": vols, "temp": t}
    except snmp.SnmpError:
        raise
    except Exception:
        pass
    hd = _table(cfg, QNAP["hd_table"])
    if hd:
        disks = []
        for i, r in hd.items():
            st = int(_num(r.get(4)) or 0)
            if st == -5:
                continue
            smart = str(r.get(7) or "").strip()
            disks.append({"name": str(r.get(2) or f"HDD{i}"), "model": str(r.get(5) or ""),
                          "status": smart or ("Ready" if st == 0 else str(st)),
                          "ok": st == 0 and smart.lower() not in ("abnormal", "warning", "bad"), "temp": _num(r.get(3))})
        vols = [{"name": str(r.get(2) or i), "status": str(r.get(6) or ""),
                 "ok": str(r.get(6) or "").lower() in ("ready", "normal", "ok", "good")}
                for i, r in _table(cfg, QNAP["vol_table"]).items()]
        t = _num(snmp.get(cfg, [QNAP["systemp"]]).get(QNAP["systemp"]))
        return {"vendor": "qnap", "source": "SNMP", "disks": disks, "volumes": vols, "temp": t}
    return None


def nas_api(dev):
    user, pw = dev.get("_user"), dev.get("_pass")
    if not user or not pw:
        return None
    rq = _http()
    base = api_base(dev)
    try:
        r = rq.get(base + "/webapi/auth.cgi", params={"api": "SYNO.API.Auth", "version": 3, "method": "login",
                                                      "account": user, "passwd": pw, "session": "Volnetup", "format": "sid"},
                   timeout=12, verify=False)
        j = r.json() if r.headers.get("content-type", "").startswith(("application/json", "text/plain")) else None
    except (rq.exceptions.RequestException, ValueError):
        j = None
    if isinstance(j, dict) and "success" in j:
        if not j.get("success"):
            raise guest.GuestError(f"Synology girişi başarısız (hata kodu {(j.get('error') or {}).get('code')})")
        sid = j["data"]["sid"]
        try:
            s = rq.get(base + "/webapi/entry.cgi", params={"api": "SYNO.Storage.CGI.Storage", "version": 1,
                                                           "method": "load_info", "_sid": sid}, timeout=20, verify=False).json()
            data = s.get("data") or {}
            disks = [{"name": d.get("name") or d.get("id"), "model": d.get("model") or "", "status": d.get("status") or "",
                      "ok": (d.get("status") or "normal") in ("normal", "initialized") and (d.get("smart_status") or "normal") in ("normal", "safe", ""),
                      "temp": d.get("temp")} for d in data.get("disks") or []]
            vols = [{"name": v.get("display_name") or v.get("vol_path") or v.get("id"), "status": v.get("status") or "",
                     "ok": (v.get("status") or "normal") in ("normal", "background", "data_scrubbing")}
                    for v in (data.get("volumes") or [])]
            return {"vendor": "synology", "source": "API", "disks": disks, "volumes": vols, "temp": None}
        finally:
            try:
                rq.get(base + "/webapi/auth.cgi", params={"api": "SYNO.API.Auth", "version": 1, "method": "logout",
                                                          "session": "Volnetup", "_sid": sid}, timeout=5, verify=False)
            except Exception:
                pass
    try:
        r = rq.get(base + "/cgi-bin/authLogin.cgi", params={"user": user, "pwd": base64.b64encode(pw.encode()).decode(),
                                                            "remme": 0}, timeout=12, verify=False)
    except rq.exceptions.RequestException as e:
        raise guest.GuestError(f"NAS web arayüzüne bağlanılamadı ({str(e)[:100]})")
    x = r.text or ""
    if "<authSid>" not in x and "<authPassed>" not in x:
        return None
    m = re.search(r"<authSid><!\[CDATA\[([^\]]*)\]\]></authSid>", x)
    if not m or not m.group(1):
        raise guest.GuestError("QNAP girişi başarısız (kullanıcı adı / parola)")
    sid = m.group(1)
    info = rq.get(base + "/cgi-bin/management/manaRequest.cgi", params={"subfunc": "sysinfo", "hd": "no", "multivol": "no",
                                                                        "sid": sid}, timeout=15, verify=False).text
    temps = [float(t) for t in re.findall(r"<(?:sys_tempc|cpu_tempc)><!\[CDATA\[(-?\d+(?:\.\d+)?)\]\]>", info)]
    try:
        rq.get(base + "/cgi-bin/authLogout.cgi", params={"sid": sid}, timeout=5, verify=False)
    except Exception:
        pass
    return {"vendor": "qnap", "source": "API", "disks": [], "volumes": [], "temp": max(temps) if temps else None}


def nas_data(dev, ctx):
    if "nas" in ctx:
        return ctx["nas"]
    data, err = None, None
    if dev.get("_snmp"):
        try:
            data = nas_snmp(dev["_snmp"])
        except snmp.SnmpError as e:
            err = str(e)
    api = None
    try:
        api = nas_api(dev)
    except guest.GuestError as e:
        err = err or str(e)
    if api:
        if not data:
            data = api
        else:
            for k in ("disks", "volumes"):
                if not data[k] and api[k]:
                    data[k] = api[k]
            if data.get("temp") is None:
                data["temp"] = api.get("temp")
            data["source"] = "SNMP + API"
    ctx["nas"] = data
    ctx["nas_err"] = err
    return data


def eval_nas(dev, ctx, kind, warn, crit):
    d = nas_data(dev, ctx)
    if not d:
        return "unknown", None, ctx.get("nas_err") or "NAS bilgisi okunamadı (Synology/QNAP SNMP ya da web girişi gerekli)"
    src = f" [{d['source']}]"
    if kind == "nas_raid":
        vols = d["volumes"]
        if not vols:
            return "unknown", None, "Volume / RAID bilgisi bulunamadı" + src
        bad = [v for v in vols if not v["ok"]]
        busy = [v for v in vols if v.get("busy")]
        txt = ", ".join(f"{v['name']}: {v['status']}" for v in vols)
        return ("crit" if bad else "warn" if busy else "ok"), len(vols) - len(bad), txt + src
    if kind == "nas_disk":
        disks = d["disks"]
        if not disks:
            return "unknown", None, "Disk sağlık bilgisi bulunamadı" + src
        bad = [x for x in disks if not x["ok"]]
        if bad:
            return "crit", len(disks) - len(bad), "Sorunlu disk: " + ", ".join(f"{x['name']} ({x['status']})" for x in bad) + src
        return "ok", len(disks), f"{len(disks)} disk sağlıklı" + src
    if kind == "nas_temp":
        temps = [x["temp"] for x in d["disks"] if isinstance(x.get("temp"), (int, float))]
        t = d.get("temp") if isinstance(d.get("temp"), (int, float)) else None
        v = max([t] + temps if t is not None else temps) if (temps or t is not None) else None
        if v is None:
            return "unknown", None, "Sıcaklık bilgisi bulunamadı" + src
        st = "crit" if crit is not None and v >= crit else "warn" if warn is not None and v >= warn else "ok"
        return st, v, f"En yüksek sıcaklık {v:.0f} °C" + (f" (sistem {t:.0f} °C)" if t is not None else "") + src
    return "unknown", None, "Bilinmeyen NAS kontrolü"


UPS = {"bat_status": "1.3.6.1.2.1.33.1.2.1.0", "minutes": "1.3.6.1.2.1.33.1.2.3.0", "charge": "1.3.6.1.2.1.33.1.2.4.0",
       "source": "1.3.6.1.2.1.33.1.4.1.0"}
APC = {"out_status": "1.3.6.1.4.1.318.1.1.1.4.1.1.0", "bat_status": "1.3.6.1.4.1.318.1.1.1.2.1.1.0",
       "charge": "1.3.6.1.4.1.318.1.1.1.2.2.1.0", "runtime": "1.3.6.1.4.1.318.1.1.1.2.2.3.0"}
UPS_SOURCE = {1: "diğer", 2: "yok", 3: "şebeke (normal)", 4: "bypass", 5: "batarya", 6: "booster", 7: "reducer"}
APC_OUT = {1: "bilinmiyor", 2: "şebeke (online)", 3: "batarya", 4: "akıllı boost", 5: "zamanlı uyku", 6: "yazılım bypass",
           7: "kapalı", 8: "yeniden başlatılıyor", 9: "bypass", 10: "donanım bypass", 11: "uyku", 12: "akıllı trim"}
UPS_BAT = {1: "bilinmiyor", 2: "normal", 3: "düşük", 4: "tükendi"}


def ups_data(cfg, ctx):
    if "ups" in ctx:
        return ctx["ups"]
    v = snmp.get(cfg, list(UPS.values()))
    d = None
    if any(v.get(o) is not None for o in UPS.values()):
        src = _num(v.get(UPS["source"]))
        d = {"mib": "UPS-MIB", "bat": _num(v.get(UPS["bat_status"])), "minutes": _num(v.get(UPS["minutes"])),
             "charge": _num(v.get(UPS["charge"])), "source": src,
             "on_battery": src == 5, "source_text": UPS_SOURCE.get(int(src), str(src)) if src is not None else None}
    else:
        a = snmp.get(cfg, list(APC.values()))
        if any(a.get(o) is not None for o in APC.values()):
            out = _num(a.get(APC["out_status"]))
            rt = a.get(APC["runtime"])
            mins = (rt / 100 / 60) if isinstance(rt, (int, float)) else _num(rt)
            bat = _num(a.get(APC["bat_status"]))
            d = {"mib": "APC", "bat": {2: 2, 3: 3, 1: 1}.get(int(bat), bat) if bat is not None else None,
                 "minutes": round(mins, 1) if mins is not None else None, "charge": _num(a.get(APC["charge"])),
                 "source": out, "on_battery": out == 3,
                 "source_text": APC_OUT.get(int(out), str(out)) if out is not None else None}
    ctx["ups"] = d
    return d


def eval_ups(cfg, ctx, t, warn, crit):
    d = ups_data(cfg, ctx)
    if not d:
        return "unknown", None, "UPS bilgisi okunamadı (UPS-MIB ya da APC MIB desteklenmiyor)"
    if t == "ups_source":
        if d["source"] is None:
            return "unknown", None, "Güç kaynağı bilgisi yok"
        if d["on_battery"]:
            return "crit", 0, "Şebeke elektriği yok, UPS bataryadan çalışıyor"
        bad = d["mib"] == "UPS-MIB" and d["source"] in (1, 2) or d["mib"] == "APC" and d["source"] in (1, 7, 8)
        return ("warn" if bad or "bypass" in (d["source_text"] or "") else "ok"), 1, f"Çıkış: {d['source_text']}"
    if t == "ups_battery":
        b = d["bat"]
        if b is None:
            return "unknown", None, "Batarya durumu bilgisi yok"
        txt = UPS_BAT.get(int(b), str(b))
        return ("ok" if b == 2 else "crit" if b == 4 else "warn"), b, f"Batarya durumu: {txt}"
    if t == "ups_charge":
        v = d["charge"]
        if v is None:
            return "unknown", None, "Şarj bilgisi yok"
        st = "crit" if crit is not None and v <= crit else "warn" if warn is not None and v <= warn else "ok"
        return st, v, f"Batarya şarjı %{v:.0f}"
    if t == "ups_runtime":
        v = d["minutes"]
        if v is None:
            return "unknown", None, "Kalan süre bilgisi yok"
        st = "crit" if crit is not None and v <= crit else "warn" if warn is not None and v <= warn else "ok"
        return st, v, f"Tahmini kalan süre {v:.0f} dk"
    return "unknown", None, "Bilinmeyen UPS kontrolü"


PRN_DEV_STATUS = "1.3.6.1.2.1.25.3.2.1.5"
PRN_ERR = "1.3.6.1.2.1.25.3.5.1.2"
PRN_BITS = ["kağıt azaldı", "kağıt yok", "toner azaldı", "toner yok", "kapak açık", "kağıt sıkıştı", "çevrimdışı",
            "servis gerekiyor", "giriş tepsisi eksik", "çıkış tepsisi eksik", "sarf malzemesi eksik",
            "çıkış tepsisi dolmak üzere", "çıkış tepsisi dolu", "giriş tepsisi boş", "periyodik bakım zamanı geçti"]
SERIOUS = {"kağıt yok", "toner yok", "kapak açık", "kağıt sıkıştı", "çevrimdışı", "servis gerekiyor", "çıkış tepsisi dolu",
           "giriş tepsisi boş"}


def _bits(v):
    if v is None:
        return []
    if isinstance(v, (bytes, bytearray)):
        raw = bytes(v)
    else:
        s = str(v).strip().strip('"')
        m = re.match(r"^((?:[0-9A-Fa-f]{2}\s+)*[0-9A-Fa-f]{2})(?:\s|$)", s)
        if m and (" " in m.group(1) or len(s) == 2 or s != s.strip()):
            raw = bytes(int(h, 16) for h in m.group(1).split())
        else:
            raw = s.encode("latin-1", "replace")
    out = []
    for i, b in enumerate(raw[:2]):
        for bit in range(8):
            if b & (0x80 >> bit):
                n = i * 8 + bit
                if n < len(PRN_BITS):
                    out.append(PRN_BITS[n])
    return out


def eval_printer(cfg):
    errs = snmp.walk(cfg, PRN_ERR)
    if not errs:
        return "unknown", None, "Yazıcı durum bilgisi okunamadı"
    idx, val = sorted(errs.items())[0]
    flags = _bits(val)
    ds = _num(snmp.get(cfg, [f"{PRN_DEV_STATUS}.{idx}"]).get(f"{PRN_DEV_STATUS}.{idx}"))
    dtxt = {1: "bilinmiyor", 2: "çalışıyor", 3: "uyarı", 4: "test", 5: "arızalı"}.get(int(ds), "") if ds is not None else ""
    if any(f in SERIOUS for f in flags) or ds == 5:
        return "crit", ds, "Yazıcı sorunu: " + (", ".join(flags) or dtxt)
    if flags or ds == 3:
        return "warn", ds, "Yazıcı uyarısı: " + (", ".join(flags) or dtxt)
    return "ok", ds, "Yazıcı hazır" + (f" ({dtxt})" if dtxt else "")


DELL = {"overall": "1.3.6.1.4.1.674.10892.5.2.1.0", "storage": "1.3.6.1.4.1.674.10892.5.2.3.0",
        "psu": "1.3.6.1.4.1.674.10892.5.4.200.10.1.9.1", "fan": "1.3.6.1.4.1.674.10892.5.4.200.10.1.21.1",
        "temp": "1.3.6.1.4.1.674.10892.5.4.200.10.1.24.1"}
HPE = {"overall": "1.3.6.1.4.1.232.6.1.3.0", "storage": "1.3.6.1.4.1.232.3.1.3.0",
       "psu": "1.3.6.1.4.1.232.6.2.9.1.0", "fan": "1.3.6.1.4.1.232.6.2.6.4.0", "temp": "1.3.6.1.4.1.232.6.2.6.3.0"}
HW_PARTS = {"overall": "Genel sistem durumu", "psu": "Güç kaynakları", "fan": "Fanlar", "temp": "Sıcaklık",
            "storage": "Disk / RAID"}
DELL_ST = {1: ("unknown", "diğer"), 2: ("unknown", "bilinmiyor"), 3: ("ok", "normal"), 4: ("warn", "kritik olmayan sorun"),
           5: ("crit", "kritik"), 6: ("crit", "kurtarılamaz hata")}
HPE_ST = {1: ("unknown", "diğer"), 2: ("ok", "normal"), 3: ("warn", "bozulmuş"), 4: ("crit", "arızalı")}


def hw_vendor(sys_oid):
    s = str(sys_oid or "").lstrip(".")
    if s.startswith("1.3.6.1.4.1.674"):
        return "dell"
    if s.startswith("1.3.6.1.4.1.232"):
        return "hpe"
    return None


def eval_hw(cfg, ctx, part):
    sysinfo = ctx.get("sys") or snmp.sysinfo(cfg)
    ctx["sys"] = sysinfo
    vendor = hw_vendor(sysinfo.get("object_id"))
    if not vendor:
        v = snmp.get(cfg, [DELL["overall"], HPE["overall"]])
        vendor = "dell" if v.get(DELL["overall"]) is not None else "hpe" if v.get(HPE["overall"]) is not None else None
    if not vendor:
        return "unknown", None, "Donanım sağlık MIB'i bulunamadı (Dell iDRAC ya da HPE iLO SNMP gerekli)"
    oid = (DELL if vendor == "dell" else HPE)[part]
    v = _num(snmp.get(cfg, [oid]).get(oid))
    if v is None:
        return "unknown", None, f"{HW_PARTS[part]}: bilgi yok"
    st, txt = (DELL_ST if vendor == "dell" else HPE_ST).get(int(v), ("unknown", str(v)))
    return st, v, f"{HW_PARTS[part]}: {txt} ({'Dell iDRAC' if vendor == 'dell' else 'HPE iLO'})"


def discover_extra(p, kind, sys_oid=None):
    out = {}
    dev = {"address": p.get("address"), "web_url": p.get("web_url"), "_user": p.get("cred_user") if p.get("has_creds") else None,
           "_pass": p.get("cred_password") if p.get("has_creds") else None, "_api": p.get("api_token") if p.get("api_enabled") else None}
    if kind in ("firewall", "router") and p.get("has_creds") and p.get("ssh_enabled"):
        st, v, msg = inet_check(p["address"], p.get("ssh_port") or 22, dev["_user"], dev["_pass"],
                                p.get("inet_target") or "")
        out["inet"] = {"ok": st == "ok", "warn": st == "warn", "msg": msg}
    if dev["_api"]:
        try:
            out["forti"] = {"ok": True, "wans": forti_wans(dev)}
            try:
                out["forti"]["ifaces"] = forti_ifaces(dev)
            except guest.GuestError:
                out["forti"]["ifaces"] = []
            try:
                out["forti"]["sdwan"] = forti_sdwan(dev)
            except guest.GuestError:
                out["forti"]["sdwan"] = []
            for k, fn in (("vpns", lambda: forti_vpns(dev)), ("ha", lambda: eval_forti_ha(dev)[2]),
                          ("fw", lambda: eval_forti_fw(dev)[2]), ("lic", lambda: eval_forti_lic(dev, 30, 7)[2])):
                try:
                    out["forti"][k] = fn()
                except guest.GuestError as e:
                    out["forti"][k] = [] if k == "vpns" else str(e)
        except guest.GuestError as e:
            out["forti"] = {"ok": False, "msg": str(e)}
    cfg = None
    if p.get("snmp_version") in ("1", "2c", "3"):
        cfg = {"host": p["address"], "port": p.get("snmp_port") or 161, "version": p["snmp_version"],
               "community": p.get("snmp_community"), "user": p.get("snmp_user"), "auth_proto": p.get("snmp_auth_proto"),
               "auth_pass": p.get("snmp_auth"), "priv_proto": p.get("snmp_priv_proto"), "priv_pass": p.get("snmp_priv")}
    if kind == "storage":
        import storage
        dev["_snmp"] = cfg
        v = p.get("stor_vendor") or ""
        out["stor"] = storage.discover(dev, v) if v in storage.VENDORS else {"ok": False, "msg": "Marka / model seçin"}
    if kind == "nas":
        dev["_snmp"] = cfg
        ctx = {}
        d = nas_data(dev, ctx)
        out["nas"] = ({"ok": True, **d} if d else {"ok": False, "msg": ctx.get("nas_err") or "Synology / QNAP bilgisi okunamadı"})
    if cfg and kind == "ups":
        try:
            d = ups_data(cfg, {})
            out["ups"] = {"ok": bool(d), **(d or {}), "msg": None if d else "UPS-MIB / APC MIB yanıt vermedi"}
        except snmp.SnmpError as e:
            out["ups"] = {"ok": False, "msg": str(e)}
    if cfg and kind == "printer":
        try:
            st, v, msg = eval_printer(cfg)
            out["printer"] = {"ok": st != "unknown", "msg": msg}
        except snmp.SnmpError as e:
            out["printer"] = {"ok": False, "msg": str(e)}
    if cfg and kind == "server":
        try:
            st, v, msg = eval_hw(cfg, {"sys": {"object_id": sys_oid}} if sys_oid else {}, "overall")
            out["hw"] = {"ok": st != "unknown", "msg": msg}
        except snmp.SnmpError as e:
            out["hw"] = {"ok": False, "msg": str(e)}
    return out
