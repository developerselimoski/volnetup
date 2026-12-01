import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import creds
import devplus
import guest
import snmp
import storage

CHECKS = {
    "ping": ("Ping", None, None, False, False),
    "tcp": ("TCP port", None, None, False, False),
    "http": ("Web arayüzü", None, None, False, False),
    "cert": ("SSL sertifikası (kalan gün)", 30, 7, True, False),
    "ssh": ("SSH erişimi", None, None, False, False),
    "snmp_uptime": ("SNMP / çalışma süresi", None, None, False, True),
    "snmp_if": ("Arabirim durumu", None, None, False, True),
    "snmp_cpu": ("CPU", 80, 95, False, True),
    "snmp_mem": ("RAM", 85, 95, False, True),
    "snmp_disk": ("Disk doluluk", 85, 95, False, True),
    "printer_supply": ("Sarf malzemesi (toner/mürekkep)", 20, 5, True, True),
    "snmp_oid": ("Özel SNMP değeri", None, None, False, True),
    "inet_ssh": ("İnternet erişimi (cihazdan ping)", None, None, False, False),
    "forti_wan": ("FortiGate WAN bağlantıları", None, None, False, False),
    "forti_sdwan": ("FortiGate SD-WAN sağlık kontrolü", None, None, False, False),
    "forti_if": ("Port durumu (FortiGate API)", None, None, False, False),
    "nas_raid": ("NAS volume / RAID durumu", None, None, False, False),
    "nas_disk": ("NAS disk sağlığı", None, None, False, False),
    "nas_temp": ("NAS sıcaklık (°C)", 55, 65, False, False),
    "ups_source": ("UPS güç kaynağı (şebeke / batarya)", None, None, False, True),
    "ups_battery": ("UPS batarya durumu", None, None, False, True),
    "ups_charge": ("UPS batarya şarjı (%)", 50, 25, True, True),
    "ups_runtime": ("UPS tahmini kalan süre (dk)", 15, 5, True, True),
    "printer_status": ("Yazıcı durumu (kağıt, sıkışma, kapak)", None, None, False, True),
    "hw_health": ("Donanım sağlığı", None, None, False, True),
    "forti_vpn": ("IPsec VPN tüneli", None, None, False, False),
    "forti_ha": ("FortiGate HA durumu", None, None, False, False),
    "forti_fw": ("FortiOS firmware sürümü", None, None, False, False),
    "forti_lic": ("FortiGuard lisans süresi (gün)", 30, 7, True, False),
    "stor_health": ("Depolama: sistem sağlığı ve alarmlar", None, None, False, False),
    "stor_cap": ("Depolama: havuz doluluk", 85, 95, False, False),
    "stor_disk": ("Depolama: disk sağlığı", None, None, False, False),
    "stor_hw": ("Depolama: denetleyici / güç / fan", None, None, False, False),
}
STOR_TYPES = ("stor_health", "stor_cap", "stor_disk", "stor_hw")
FORTI_API = ("forti_wan", "forti_sdwan", "forti_if", "forti_vpn", "forti_ha", "forti_fw", "forti_lic")
NEEDS = {"inet_ssh": "ssh", "forti_wan": "api", "forti_sdwan": "api", "forti_if": "api", "forti_vpn": "api", "forti_ha": "api",
         "forti_fw": "api", "forti_lic": "api", "nas_raid": "nas", "nas_disk": "nas", "nas_temp": "nas",
         "stor_health": "stor", "stor_cap": "stor", "stor_disk": "stor", "stor_hw": "stor"}
DEVICE_TYPES = ["Firewall", "Switch", "Router", "Modem", "Yazıcı", "UPS", "NAS / Depolama", "SAN / Depolama sistemi", "Access Point",
                "Fiziksel sunucu", "Kamera / NVR", "Diğer"]


def fmt(v, d=1):
    return "-" if v is None else f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def snmp_cfg(dev, plain=None):
    if plain is not None:
        p = plain
        return {"host": p.get("address"), "port": p.get("snmp_port") or 161, "version": p.get("snmp_version"),
                "community": p.get("snmp_community"), "user": p.get("snmp_user"),
                "auth_proto": p.get("snmp_auth_proto"), "auth_pass": p.get("snmp_auth"),
                "priv_proto": p.get("snmp_priv_proto"), "priv_pass": p.get("snmp_priv")}
    return {"host": dev["address"], "port": dev["snmp_port"] or 161, "version": dev["snmp_version"],
            "community": creds.decrypt(dev["snmp_community_enc"]), "user": dev["snmp_user"],
            "auth_proto": dev["snmp_auth_proto"], "auth_pass": creds.decrypt(dev["snmp_auth_enc"]),
            "priv_proto": dev["snmp_priv_proto"], "priv_pass": creds.decrypt(dev["snmp_priv_enc"])}


def http_probe(url):
    import requests
    import urllib3
    urllib3.disable_warnings()
    t = time.time()
    try:
        r = requests.get(url, timeout=10, verify=False, allow_redirects=True,
                         headers={"User-Agent": "VMMON-monitor"})
    except requests.exceptions.SSLError as e:
        raise guest.GuestError(f"SSL hatası: {str(e)[:150]}")
    except requests.exceptions.ConnectionError:
        raise guest.GuestError(f"{url} adresine bağlanılamadı")
    except requests.exceptions.Timeout:
        raise guest.GuestError(f"{url} 10 saniyede yanıt vermedi")
    return r.status_code, (time.time() - t) * 1000


def cert_days(url):
    from cryptography import x509
    u = urlparse(url if "://" in url else "https://" + url)
    host, port = u.hostname, u.port or 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            der = ss.getpeercert(binary_form=True)
    except OSError as e:
        raise guest.GuestError(f"{host}:{port} TLS bağlantısı kurulamadı ({e})")
    c = x509.load_der_x509_certificate(der)
    exp = c.not_valid_after_utc
    days = (exp - datetime.now(timezone.utc)).total_seconds() / 86400
    cn = ""
    try:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except Exception:
        pass
    return days, exp.strftime("%d.%m.%Y"), cn


def ssh_probe(addr, port, user=None, password=None):
    t = time.time()
    if user and password:
        import paramiko
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c.connect(addr, port=port, username=user, password=password, timeout=10, banner_timeout=15,
                      auth_timeout=15, allow_agent=False, look_for_keys=False)
            banner = c.get_transport().remote_version
        except paramiko.AuthenticationException:
            raise guest.GuestError("SSH açık ama kullanıcı adı/parola kabul edilmedi")
        except Exception as e:
            raise guest.GuestError(f"SSH bağlantı hatası: {e}")
        finally:
            c.close()
        return (time.time() - t) * 1000, f"Oturum açıldı ({banner})"
    try:
        with socket.create_connection((addr, port), timeout=8) as s:
            s.settimeout(8)
            banner = s.recv(256).decode("latin-1", "replace").strip()
    except OSError as e:
        raise guest.GuestError(f"SSH portuna ({port}) bağlanılamadı ({e.strerror or e})")
    if not banner.startswith("SSH-"):
        raise guest.GuestError(f"Port {port} açık ama SSH yanıtı gelmedi")
    return (time.time() - t) * 1000, f"SSH yanıt veriyor ({banner[:60]})"


def discover(p, kind="other"):
    addr = (p.get("address") or "").strip()
    out = {"address": addr}
    if p.get("ping_enabled"):
        recv, sent, rtt = guest.ping(addr)
        out["ping"] = {"ok": recv > 0, "msg": f"ort. {fmt(rtt)} ms" if recv else "cevap yok"}
    if p.get("ssh_enabled"):
        try:
            ms, msg = ssh_probe(addr, int(p.get("ssh_port") or 22),
                                p.get("cred_user") if p.get("has_creds") else None,
                                p.get("cred_password") if p.get("has_creds") else None)
            out["ssh"] = {"ok": True, "msg": msg}
        except guest.GuestError as e:
            out["ssh"] = {"ok": False, "msg": str(e)}
    if p.get("web_enabled") and p.get("web_url"):
        url = p["web_url"]
        try:
            code, ms = http_probe(url)
            out["web"] = {"ok": code < 500, "msg": f"HTTP {code} · {fmt(ms, 0)} ms"}
        except guest.GuestError as e:
            out["web"] = {"ok": False, "msg": str(e)}
        if url.lower().startswith("https"):
            try:
                days, exp, cn = cert_days(url)
                out["cert"] = {"ok": True, "msg": f"{cn or 'sertifika'} · bitiş {exp} ({fmt(days, 0)} gün)"}
            except guest.GuestError as e:
                out["cert"] = {"ok": False, "msg": str(e)}
    if p.get("snmp_version") in ("2c", "3", "1"):
        cfg = snmp_cfg(None, p)
        s = {"ok": False}
        try:
            info = snmp.sysinfo(cfg)
            if not info.get("name") and not info.get("descr"):
                raise snmp.SnmpError("SNMP yanıtı boş")
            s.update(ok=True, sys={**info, "uptime_text": snmp.uptime_text(info.get("uptime"))})
            s["interfaces"] = snmp.interfaces(cfg)
            c, src = snmp.cpu(cfg)
            s["cpu"] = {"value": c, "source": src}
            m, msrc = snmp.mem(cfg)
            s["mem"] = {"value": m, "source": msrc}
            s["disks"] = snmp.disks(cfg)
            s["supplies"] = snmp.supplies(cfg)
            if str(info.get("object_id") or "").startswith(".1.3.6.1.4.1.12356"):
                sess = snmp.get(cfg, [snmp.FORTI["sessions"]])[snmp.FORTI["sessions"]]
                s["extra"] = [{"oid": snmp.FORTI["sessions"], "label": "FortiGate oturum sayısı", "value": sess}]
        except snmp.SnmpError as e:
            s["error"] = str(e)
        out["snmp"] = s
    sys_oid = ((out.get("snmp") or {}).get("sys") or {}).get("object_id")
    try:
        out["extra"] = devplus.discover_extra(p, kind, sys_oid)
    except Exception as e:
        out["extra"] = {"error": str(e)}
    return out


def _level(v, warn, crit, inverted):
    if v is None:
        return "unknown"
    if inverted:
        if crit is not None and v <= crit:
            return "crit"
        if warn is not None and v <= warn:
            return "warn"
        return "ok"
    if crit is not None and v >= crit:
        return "crit"
    if warn is not None and v >= warn:
        return "warn"
    return "ok"


def check_title(c):
    lbl = CHECKS.get(c["type"], (c["type"],))[0]
    if c.get("label"):
        return f"{lbl}: {c['label']}"
    if c["type"] == "tcp":
        return f"{lbl} {c['target']}"
    if c["type"] == "ssh":
        return f"{lbl} (port {c['target']})"
    if c["type"] in ("http", "cert"):
        return f"{lbl} ({c['target']})"
    if c["type"] == "inet_ssh":
        v, hosts = devplus.parse_inet_target(c["target"])
        return f"{lbl}: {', '.join(hosts)}"
    if c["type"] == "hw_health":
        return f"{lbl}: {devplus.HW_PARTS.get(c['target'], c['target'])}"
    if c["type"] in STOR_TYPES:
        return lbl
    if c["type"] in ("forti_ha", "forti_fw", "forti_lic"):
        return lbl
    if c["type"] in ("nas_raid", "nas_disk", "nas_temp", "ups_source", "ups_battery", "ups_charge", "ups_runtime",
                     "printer_status", "forti_wan", "forti_sdwan") and c["target"] in ("", "*"):
        return lbl
    if c["target"] and c["target"] != "*":
        return f"{lbl}: {c['target']}"
    return lbl


def evaluate(dev, c, ctx):
    t, addr = c["type"], dev["address"]
    _, _, _, inv, needs_snmp = CHECKS.get(t, ("", None, None, False, False))
    if t == "ping":
        recv, sent, rtt = guest.ping(addr)
        if recv == 0:
            time.sleep(3)
            recv, sent, rtt = guest.ping(addr)
        if recv == 0:
            return "crit", None, f"{addr} ping'e cevap vermiyor"
        if recv < sent:
            return "warn", rtt, f"%{round((sent - recv) / sent * 100)} paket kaybı, ort. {fmt(rtt)} ms"
        return "ok", rtt, f"ort. {fmt(rtt)} ms"
    if t == "tcp":
        try:
            ms = guest.tcp(addr, c["target"])
        except guest.GuestError:
            time.sleep(3)
            try:
                ms = guest.tcp(addr, c["target"])
            except guest.GuestError as e:
                return "crit", None, str(e)
        return "ok", ms, f"Port {c['target']} açık ({fmt(ms)} ms)"
    if t == "http":
        try:
            code, ms = http_probe(c["target"])
        except guest.GuestError as e:
            return "crit", None, str(e)
        if code >= 500:
            return "crit", ms, f"HTTP {code} (sunucu hatası)"
        return "ok", ms, f"HTTP {code} · {fmt(ms, 0)} ms"
    if t == "cert":
        try:
            days, exp, cn = cert_days(c["target"])
        except guest.GuestError as e:
            return "unknown", None, str(e)
        st = _level(days, c["warn"], c["crit"], True)
        return st, round(days, 1), (f"Süresi doldu ({exp})" if days < 0 else f"{cn or 'Sertifika'} · bitiş {exp}, {fmt(days, 0)} gün kaldı")
    if t == "ssh":
        try:
            if "_user" in dev:
                user, pw = dev["_user"], dev["_pass"]
            else:
                user = dev["cred_user"] if dev["has_creds"] else None
                pw = creds.decrypt(dev["cred_secret_enc"]) if dev["has_creds"] else None
            ms, msg = ssh_probe(addr, int(c["target"] or dev["ssh_port"] or 22), user, pw)
        except guest.GuestError as e:
            return "crit", None, str(e)
        return "ok", ms, msg
    if t == "inet_ssh":
        user, pw = (dev["_user"], dev["_pass"]) if "_user" in dev else (dev["cred_user"], creds.decrypt(dev["cred_secret_enc"]))
        return devplus.inet_check(addr, dev["ssh_port"] or 22, user, pw, c["target"])
    if t in ("forti_wan", "forti_sdwan"):
        if not dev.get("_api"):
            return "unknown", None, "FortiGate API anahtarı tanımlı değil"
        return (devplus.eval_forti_wan if t == "forti_wan" else devplus.eval_forti_sdwan)(dev, c["target"])
    if t == "forti_if":
        if not dev.get("_api"):
            return "unknown", None, "FortiGate API anahtarı tanımlı değil"
        return devplus.eval_forti_if(dev, ctx, c["target"])
    if t in ("nas_raid", "nas_disk", "nas_temp"):
        return devplus.eval_nas(dev, ctx, t, c["warn"], c["crit"])
    if t in ("forti_vpn", "forti_ha", "forti_fw", "forti_lic"):
        if not dev.get("_api"):
            return "unknown", None, "FortiGate API anahtarı tanımlı değil"
        if t == "forti_vpn":
            return devplus.eval_forti_vpn(dev, ctx, c["target"])
        if t == "forti_ha":
            return devplus.eval_forti_ha(dev)
        if t == "forti_fw":
            return devplus.eval_forti_fw(dev)
        return devplus.eval_forti_lic(dev, c["warn"], c["crit"], ctx)
    if t in STOR_TYPES:
        return storage.evaluate(dev, ctx, t, c["target"], c["warn"], c["crit"])

    if needs_snmp:
        if dev["snmp_version"] not in ("1", "2c", "3"):
            return "unknown", None, "SNMP yapılandırılmamış"
        if "snmp_err" in ctx:
            return "unknown", None, ctx["snmp_err"]
        cfg = ctx.setdefault("cfg", dev.get("_snmp") or snmp_cfg(dev))
        try:
            if t == "snmp_uptime":
                info = ctx.get("sys") or snmp.sysinfo(cfg)
                ctx["sys"] = info
                up = info.get("uptime")
                if not isinstance(up, int):
                    return "crit", None, "SNMP yanıt vermiyor"
                secs = up / 100
                prev = c.get("value")
                if prev is not None and secs + 60 < prev:
                    return "warn", secs, f"Cihaz yeniden başlamış · çalışma süresi {snmp.uptime_text(up)}"
                return "ok", secs, f"{info.get('name') or ''} · çalışma süresi {snmp.uptime_text(up)}"
            if t == "snmp_if":
                i = snmp.interface(cfg, c["target"])
                if i["oper"] is None:
                    return "unknown", None, f"Arabirim {c['target']} bulunamadı"
                name = i["name"] + (f" ({i['alias']})" if i.get("alias") else "")
                if i["admin"] == 2:
                    return "ok", 0, f"{name}: yönetimsel olarak kapalı"
                if i["oper"] == 1:
                    errs = (i.get("in_err") or 0) + (i.get("out_err") or 0)
                    return "ok", 1, f"{name}: up" + (f" · toplam hata {errs}" if errs else "")
                st = {2: "down", 3: "testing", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}.get(i["oper"], str(i["oper"]))
                return "crit", 0, f"{name}: {st}"
            if t == "snmp_cpu":
                v, src = snmp.cpu(cfg)
                return _level(v, c["warn"], c["crit"], False), v, (f"CPU %{fmt(v)}" if v is not None else "CPU bilgisi alınamadı")
            if t == "snmp_mem":
                v, src = snmp.mem(cfg)
                return _level(v, c["warn"], c["crit"], False), v, (f"RAM %{fmt(v)}" if v is not None else "RAM bilgisi alınamadı")
            if t == "snmp_disk":
                ds = ctx.get("disks")
                if ds is None:
                    ds = ctx["disks"] = snmp.disks(cfg)
                d = next((x for x in ds if str(x["index"]) == str(c["target"])), None)
                if not d:
                    return "unknown", None, f"Disk {c['target']} bulunamadı"
                return (_level(d["used_pct"], c["warn"], c["crit"], False), d["used_pct"],
                        f"{d['descr']}: %{fmt(d['used_pct'])} dolu · boş {fmt((d['size'] - d['used']) / 1024 ** 3)} GB")
            if t == "printer_supply":
                sp = ctx.get("supplies")
                if sp is None:
                    sp = ctx["supplies"] = snmp.supplies(cfg)
                items = sp if c["target"] in ("", "*") else [x for x in sp if str(x["index"]) == str(c["target"])]
                items = [x for x in items if x["pct"] is not None]
                if not items:
                    return "unknown", None, "Sarf malzemesi seviyesi okunamadı"
                worst = min(items, key=lambda x: x["pct"])
                msg = ", ".join(f"{x['name']} %{fmt(x['pct'], 0)}" for x in items)
                return _level(worst["pct"], c["warn"], c["crit"], True), worst["pct"], msg
            if t in ("ups_source", "ups_battery", "ups_charge", "ups_runtime"):
                return devplus.eval_ups(cfg, ctx, t, c["warn"], c["crit"])
            if t == "printer_status":
                return devplus.eval_printer(cfg)
            if t == "hw_health":
                return devplus.eval_hw(cfg, ctx, c["target"] if c["target"] in devplus.HW_PARTS else "overall")
            if t == "snmp_oid":
                v = snmp.get(cfg, [c["target"]])[c["target"]]
                if v is None:
                    return "unknown", None, f"{c['target']} değeri yok"
                if isinstance(v, (int, float)):
                    return _level(float(v), c["warn"], c["crit"], False), float(v), f"Değer: {fmt(float(v), 0)}"
                return "ok", None, f"Değer: {str(v)[:200]}"
        except snmp.SnmpError as e:
            ctx["snmp_err"] = str(e)
            return "crit" if t == "snmp_uptime" else "unknown", None, str(e)
    return "unknown", None, "Bilinmeyen kontrol türü"
