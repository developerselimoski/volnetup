#!/usr/bin/env python3
import copy
import glob
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.request

import yaml

VERSION = "1.3"
CTL = os.environ.get("VMMON_HOSTCTL", "/opt/vmmon/hostctl")
NETPLAN = os.environ.get("VMMON_NETPLAN_DIR", "/etc/netplan")
BACKUP = os.environ.get("VMMON_BACKUP_DIR", "/opt/vmmon/hostctl-backup")
CERTS = os.environ.get("VMMON_CERTS", "/opt/vmmon/certs")
HOSTS_FILE = os.environ.get("VMMON_HOSTS_FILE", "/etc/hosts")
CLOUD_CFG = os.environ.get("VMMON_CLOUD_CFG_DIR", "/etc/cloud/cloud.cfg.d")
DRY = os.environ.get("VMMON_DRYRUN") == "1"
APP_UID = 10001
STATE = os.path.join(BACKUP, "pending.json")
VMMON_DIR = os.environ.get("VMMON_DIR", os.path.dirname(os.path.abspath(CTL)))
ENV_FILE = os.path.join(VMMON_DIR, ".env")
PORT_STATE = os.path.join(BACKUP, "port_pending.json")
RESERVED_PORTS = {22, 25, 53, 111, 3306, 5432}
APP_ENV = os.path.join(VMMON_DIR, "app.env")
APPLIANCE_FLAG = os.path.join(VMMON_DIR, ".appliance")
SETUP_DONE = os.path.join(VMMON_DIR, ".setup-done")
FIRSTBOOT_DONE = os.path.join(VMMON_DIR, ".firstboot-done")
OS_USER = os.environ.get("VOLNETUP_OS_USER", "volans")
ISSUE = os.environ.get("VOLNETUP_ISSUE", "/etc/issue")
ZONEINFO = "/usr/share/zoneinfo"
UPDATE_REPO = os.environ.get("VOLNETUP_UPDATE_REPO", "developerselimoski/volnetup")
UPDATE_DIR = os.path.join(VMMON_DIR, "update-backup")
UPDATE_STATE = os.path.join(CTL, "update.json")
TAG_RE = re.compile(r"^v?\d+(\.\d+){1,3}$")
_update_lock = threading.Lock()
NTP_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$")
_issue_cache = {"t": 0, "text": None}
_sys_cache = {"t": 0, "data": None}
SKIP_IF = re.compile(r"^(lo|ifb\d*|docker\d*|veth.*|br-.*|virbr.*|cali.*|flannel.*|cni.*|tun.*|tap.*|wg.*)$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def run(cmd, check=True, timeout=90):
    if DRY:
        log("DRYRUN: " + " ".join(cmd))
        return ""
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:3])} hata: {(p.stderr or p.stdout).strip()[:400]}")
    return p.stdout


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, default=str)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def netplan_files():
    return sorted(glob.glob(os.path.join(NETPLAN, "*.yaml")) + glob.glob(os.path.join(NETPLAN, "*.yml")))


def load_netplan():
    docs = {}
    for f in netplan_files():
        try:
            with open(f, encoding="utf-8") as fh:
                docs[f] = yaml.safe_load(fh) or {}
        except Exception as e:
            log(f"netplan okunamadı {f}: {e}")
    return docs


def iface_config(docs):
    out = {}
    for f, d in docs.items():
        eth = ((d or {}).get("network") or {}).get("ethernets") or {}
        for name, c in eth.items():
            c = c or {}
            gw = c.get("gateway4")
            for r in c.get("routes") or []:
                if str(r.get("to")) in ("default", "0.0.0.0/0"):
                    gw = r.get("via")
            ns = c.get("nameservers") or {}
            cur = out.setdefault(name, {})
            cur.update({"file": os.path.basename(f), "dhcp4": bool(c.get("dhcp4", cur.get("dhcp4", False))),
                        "addresses": c.get("addresses", cur.get("addresses", [])) or [],
                        "gateway": gw or cur.get("gateway"),
                        "dns": ns.get("addresses", cur.get("dns", [])) or [],
                        "search": ns.get("search", cur.get("search", [])) or []})
    return out


def live_interfaces():
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True,
                                         timeout=10).stdout or "[]")
    except (ValueError, OSError, subprocess.SubprocessError):
        data = []
    out = []
    for i in data:
        name = i.get("ifname", "")
        if SKIP_IF.match(name):
            continue
        out.append({"name": name, "mac": i.get("address"), "state": i.get("operstate"),
                    "addresses": [f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", [])
                                  if a.get("family") == "inet"]})
    return out


def default_gw():
    try:
        r = json.loads(subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True,
                                      text=True).stdout or "[]")
        return r[0].get("gateway") if r else None
    except Exception:
        return None


def resolv(iface):
    def q(kind):
        try:
            out = subprocess.run(["resolvectl", kind, iface], capture_output=True, text=True, timeout=5).stdout
            return out.split(":", 1)[1].split() if ":" in out else []
        except Exception:
            return []
    return q("dns"), q("domain")


def status():
    docs = load_netplan()
    cfg = iface_config(docs)
    ifaces = []
    for i in live_interfaces():
        dns, search = resolv(i["name"])
        i.update({"configured": cfg.get(i["name"]), "dns_live": dns, "search_live": search})
        ifaces.append(i)
    return {"agent": VERSION, "time": time.time(), "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(), "gateway": default_gw(), "interfaces": ifaces,
            "netplan_files": [os.path.basename(f) for f in netplan_files()],
            "pending": read_json(STATE),
            "web": {"port": current_port(), "pending": read_json(PORT_STATE)},
            "appliance": {"enabled": os.path.exists(APPLIANCE_FLAG), "firstboot_done": os.path.exists(FIRSTBOOT_DONE),
                          "setup_done": os.path.exists(SETUP_DONE), "os_user": OS_USER, "timezone": timezone(),
                          "ntp": ntp_servers()},
            "sys": sysinfo()}


def current_port():
    try:
        with open(ENV_FILE, encoding="utf-8") as f:
            for line in f:
                if line.startswith("HTTPS_PORT="):
                    return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return 443 if os.path.exists(APPLIANCE_FLAG) else 8444


def set_env_port(port):
    with open(ENV_FILE, encoding="utf-8") as f:
        lines = f.read().splitlines()
    done = False
    for i, line in enumerate(lines):
        if line.startswith("HTTPS_PORT="):
            lines[i] = f"HTTPS_PORT={port}"
            done = True
    if not done:
        lines.insert(0, f"HTTPS_PORT={port}")
    tmp = ENV_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, ENV_FILE)


def port_user(port):
    try:
        out = subprocess.run(["ss", "-Htlnp", f"sport = :{port}"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    if out.strip():
        m = re.search(r'users:\(\("([^"]+)"', out)
        who = m.group(1) if m else "bir uygulama"
        if who == "docker-proxy":
            who = container_on_port(port) or "bir Docker konteyneri"
        return who
    c = container_on_port(port)
    return c


def container_on_port(port):
    try:
        out = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"], capture_output=True, text=True,
                             timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        name, _, ports = line.partition("\t")
        if re.search(rf"(^|[ ,:\]]){port}->", ports):
            return f"{name} konteyneri"
    return None


def compose_up_app():
    run(["docker", "compose", "--project-directory", VMMON_DIR, "-f", os.path.join(VMMON_DIR, "docker-compose.yml"),
         "up", "-d", "--no-build", "--pull", "never", "--no-deps", "app"], timeout=240)


def ufw_allow(port):
    try:
        st = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return
    if "Status: active" in st:
        run(["ufw", "allow", f"{port}/tcp"], check=False)


def port_switch(rid, old, new, timeout):
    write_json(PORT_STATE, {"id": rid, "old": old, "new": new, "deadline": time.time() + timeout + 60,
                            "timeout": timeout, "started": time.time(), "state": "switching"})
    try:
        set_env_port(new)
        ufw_allow(new)
        compose_up_app()
    except Exception as e:
        log(f"port değiştirilemedi, geri alınıyor: {e}")
        try:
            set_env_port(old)
            compose_up_app()
        except Exception as e2:
            log(f"geri alma hatası: {e2}")
        if os.path.exists(PORT_STATE):
            os.remove(PORT_STATE)
        write_json(os.path.join(CTL, "result.json"), {"id": rid, "state": "error", "time": time.time(),
                                                      "message": f"Port değiştirilemedi: {e} — panel {old} portunda kaldı"})
        return
    st = read_json(PORT_STATE) or {}
    st.update(state="pending", deadline=time.time() + timeout)
    write_json(PORT_STATE, st)
    log(f"panel portu {old} -> {new}; onay bekleniyor ({timeout} sn)")


def port_revert(reason):
    st = read_json(PORT_STATE)
    if not st:
        return
    log(f"panel portu geri alınıyor ({reason}): {st.get('new')} -> {st.get('old')}")
    try:
        set_env_port(st["old"])
        compose_up_app()
    except Exception as e:
        log(f"port geri alma hatası: {e}")
    if os.path.exists(PORT_STATE):
        os.remove(PORT_STATE)
    write_json(os.path.join(CTL, "result.json"), {"id": st.get("id"), "state": "reverted", "time": time.time(),
                                                  "message": f"{reason}; panel yeniden {st['old']} portunda"})


def _disk(path):
    try:
        u = shutil.disk_usage(path)
        return {"path": path, "total": u.total, "used": u.used, "free": u.free,
                "pct": round(u.used / (u.used + u.free) * 100, 1) if (u.used + u.free) else 0}
    except OSError:
        return None


def _mount_of(path):
    path = os.path.realpath(path)
    while not os.path.ismount(path):
        path = os.path.dirname(path)
    return path


def timezone():
    try:
        return os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
    except (IndexError, OSError):
        return None


def ntp_servers():
    try:
        with open("/etc/systemd/timesyncd.conf.d/volnetup.conf") as f:
            for line in f:
                if line.startswith("NTP="):
                    return line[4:].split()
    except OSError:
        pass
    return []


def sysinfo():
    if _sys_cache["data"] and time.time() - _sys_cache["t"] < 30:
        return _sys_cache["data"]
    d = {}
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mem[k] = int(v.split()[0]) * 1024
        d["mem_total"], d["mem_avail"] = mem.get("MemTotal"), mem.get("MemAvailable")
        d["swap_total"], d["swap_free"] = mem.get("SwapTotal"), mem.get("SwapFree")
        with open("/proc/loadavg") as f:
            d["load"] = [float(x) for x in f.read().split()[:3]]
        with open("/proc/uptime") as f:
            d["uptime_s"] = int(float(f.read().split()[0]))
        d["cpus"] = os.cpu_count()
        d["kernel"] = os.uname().release
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    d["os"] = line.split("=", 1)[1].strip().strip('"')
    except (OSError, ValueError):
        pass
    root = "/var/lib/docker"
    try:
        r = subprocess.run(["docker", "info", "-f", "{{.DockerRootDir}}|{{.ServerVersion}}"], capture_output=True,
                           text=True, timeout=15).stdout.strip()
        if "|" in r:
            root, d["docker"] = r.split("|", 1)
    except (OSError, subprocess.SubprocessError):
        pass
    disks, seen = [], set()
    for label, p in (("Sistem diski (/)", "/"), ("Docker verileri", root), ("VMMON klasörü", VMMON_DIR)):
        if not os.path.exists(p):
            continue
        m = _mount_of(p)
        if m in seen:
            continue
        seen.add(m)
        x = _disk(m)
        if x:
            x["label"], x["mount"] = label, m
            disks.append(x)
    d["disks"] = disks
    try:
        out = subprocess.run(["docker", "ps", "-a", "--filter", "name=vmmon-", "--format",
                              "{{.Names}}\t{{.Status}}\t{{.Image}}"], capture_output=True, text=True, timeout=15).stdout
        d["containers"] = [dict(zip(("name", "status", "image"), l.split("\t"))) for l in out.splitlines() if l.strip()]
    except (OSError, subprocess.SubprocessError):
        d["containers"] = []
    _sys_cache.update(t=time.time(), data=d)
    return d


def set_env_value(path, key, value):
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        lines = []
    done = False
    for i, line in enumerate(lines):
        if line.startswith(key + "="):
            lines[i] = f"{key}={value}"
            done = True
    if not done:
        lines.append(f"{key}={value}")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def validate_setup(c):
    out = {}
    net = validate({k: c.get(k) for k in ("hostname", "iface", "mode", "address", "gateway", "dns", "search")}
                   | {"timeout": 60}) if (c.get("hostname") or c.get("iface")) else {}
    out.update(net)
    tz = str(c.get("timezone") or "").strip()
    if tz:
        if not re.match(r"^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)*$", tz) or not os.path.isfile(os.path.join(ZONEINFO, tz)):
            raise ValueError(f"Geçersiz saat dilimi: {tz}")
        out["timezone"] = tz
    ntp = []
    for x in c.get("ntp") or []:
        x = str(x).strip()
        if not NTP_RE.match(x):
            raise ValueError(f"Geçersiz NTP sunucusu: {x}")
        ntp.append(x)
    if len(ntp) > 4:
        raise ValueError("En fazla 4 NTP sunucusu girilebilir")
    out["ntp"] = ntp
    if c.get("port") not in (None, ""):
        try:
            port = int(c["port"])
        except (TypeError, ValueError):
            raise ValueError("Geçersiz port")
        if not 1 <= port <= 65535 or port in RESERVED_PORTS:
            raise ValueError(f"{port} portu kullanılamaz")
        if port != current_port():
            who = port_user(port)
            if who:
                raise ValueError(f"{port} portu sunucuda kullanımda: {who}")
        out["port"] = port
    pw = c.get("os_password")
    if pw:
        pw = str(pw)
        if len(pw) < 8 or "\n" in pw or ":" in pw:
            raise ValueError("İşletim sistemi parolası en az 8 karakter olmalı ve ':' içermemeli")
        out["os_password"] = pw
    return out


def set_ntp(servers):
    if DRY:
        log(f"DRYRUN: ntp {servers}")
        return
    d = "/etc/systemd/timesyncd.conf.d"
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "volnetup.conf")
    if servers:
        with open(path, "w") as f:
            f.write("[Time]\nNTP=" + " ".join(servers) + "\n")
    elif os.path.exists(path):
        os.remove(path)
    run(["timedatectl", "set-ntp", "true"], check=False)


def setup_apply(c):
    steps = []
    path = backup_now()
    steps.append(f"Yedek alındı: {path}")
    if c.get("iface"):
        set_network(c)
        steps.append(f"Ağ ayarı yazıldı ({c['iface']}: {'DHCP' if c['mode'] == 'dhcp' else c.get('address')})")
    if c.get("hostname") and c["hostname"] != socket.gethostname():
        set_hostname(c["hostname"])
        steps.append(f"Hostname: {c['hostname']}")
    if c.get("timezone"):
        run(["timedatectl", "set-timezone", c["timezone"]], check=False)
        set_env_value(APP_ENV, "DISPLAY_TZ", c["timezone"])
        steps.append(f"Saat dilimi: {c['timezone']}")
    set_ntp(c.get("ntp") or [])
    steps.append("NTP: " + (", ".join(c["ntp"]) if c.get("ntp") else "varsayılan sunucular"))
    if c.get("port"):
        set_env_port(c["port"])
        ufw_allow(c["port"])
        steps.append(f"Panel portu: {c['port']}")
    if c.get("os_password"):
        p = subprocess.run(["true" if DRY else "chpasswd"], input=f"{OS_USER}:{c['os_password']}\n",
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"İşletim sistemi parolası değiştirilemedi: {p.stderr.strip()[:200]}")
        steps.append(f"İşletim sistemi kullanıcısı '{OS_USER}' parolası değiştirildi")
    ips = [c["address"].split("/")[0]] if c.get("mode") == "static" and c.get("address") else \
        [i.split("/")[0] for x in live_interfaces() for i in x["addresses"]]
    try:
        regen_cert(c.get("hostname") or socket.gethostname(), ips, restart=False)
        steps.append("Panel sertifikası yeni hostname/IP ile yenilendi")
    except Exception as e:
        steps.append(f"Sertifika yenilenemedi: {e}")
    with open(SETUP_DONE, "w") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "\n")
    return steps


def reboot_later():
    log("ilk kurulum tamamlandı, sunucu yeniden başlatılıyor")
    time.sleep(4)
    run(["docker", "compose", "--project-directory", VMMON_DIR, "-f", os.path.join(VMMON_DIR, "docker-compose.yml"),
         "up", "-d", "--no-build", "--pull", "never"], check=False, timeout=300)
    run(["systemctl", "reboot"], check=False)


def update_issue(force=False):
    if not os.path.exists(APPLIANCE_FLAG):
        return
    if not force and time.time() - _issue_cache["t"] < 20:
        return
    _issue_cache["t"] = time.time()
    ips = [a.split("/")[0] for i in live_interfaces() for a in i["addresses"]]
    ip = ips[0] if ips else None
    port = current_port()
    url = f"https://{ip}{'' if port == 443 else ':' + str(port)}" if ip else None
    if not os.path.exists(FIRSTBOOT_DONE):
        body = "  Ilk acilis hazirligi yapiliyor, lutfen bekleyin (1-3 dakika)...\n"
    elif not url:
        body = "  IP adresi alinamadi - ag baglantisini kontrol edin.\n"
    elif not os.path.exists(SETUP_DONE):
        body = (f"  Kurulum icin tarayicida su adresi acin:\n\n      {url}\n\n"
                "  (Ilk kurulum sihirbazi acilir; kullanici adi/parola sorulmaz.)\n")
    else:
        body = f"  Web arayuzu : {url}\n"
    text = ("\033[H\033[2J"
            "\n  ============================================================\n"
            "   Volnetup Monitoring Tool  -  Volans Yazilim\n"
            "  ============================================================\n\n"
            + body + f"\n  Hostname    : {socket.gethostname()}\n\n"
            "  Ag erisimi yoksa konsolda giris yapip: sudo volnetup-dhcp\n\n")
    if text == _issue_cache["text"]:
        return
    _issue_cache["text"] = text
    try:
        with open(ISSUE, "w") as f:
            f.write(text)
        run(["agetty", "--reload"], check=False, timeout=10)
    except OSError as e:
        log(f"/etc/issue yazılamadı: {e}")


def validate(c):
    out = {}
    if c.get("hostname"):
        h = str(c["hostname"]).strip()
        if not HOSTNAME_RE.match(h):
            raise ValueError("Geçersiz hostname (harf, rakam ve '-' kullanılabilir; en fazla 63 karakter)")
        out["hostname"] = h
    if c.get("iface"):
        iface = str(c["iface"])
        names = {i["name"] for i in live_interfaces()}
        if iface not in names:
            raise ValueError(f"Ağ kartı bulunamadı: {iface}")
        out["iface"] = iface
        mode = c.get("mode")
        if mode not in ("dhcp", "static"):
            raise ValueError("Mod dhcp veya static olmalı")
        out["mode"] = mode
        if mode == "static":
            try:
                ipi = ipaddress.IPv4Interface(str(c.get("address", "")).strip())
            except ValueError:
                raise ValueError("Geçersiz IP adresi/maske (örn. 10.35.40.100/24)")
            if ipi.network.prefixlen in (0, 32) or ipi.ip in (ipi.network.network_address, ipi.network.broadcast_address):
                raise ValueError("IP adresi ağ veya yayın adresi olamaz")
            out["address"] = str(ipi)
            gw = str(c.get("gateway") or "").strip()
            if gw:
                try:
                    g = ipaddress.IPv4Address(gw)
                except ValueError:
                    raise ValueError("Geçersiz gateway")
                if g not in ipi.network:
                    raise ValueError(f"Gateway {g}, {ipi.network} ağında değil")
                out["gateway"] = str(g)
        dns = []
        for x in c.get("dns") or []:
            try:
                dns.append(str(ipaddress.ip_address(str(x).strip())))
            except ValueError:
                raise ValueError(f"Geçersiz DNS sunucusu: {x}")
        if len(dns) > 3:
            raise ValueError("En fazla 3 DNS sunucusu girilebilir")
        out["dns"] = dns
        search = []
        for x in c.get("search") or []:
            x = str(x).strip()
            if not DOMAIN_RE.match(x):
                raise ValueError(f"Geçersiz arama domaini: {x}")
            search.append(x)
        out["search"] = search
    out["regen_cert"] = bool(c.get("regen_cert"))
    try:
        out["timeout"] = max(60, min(900, int(c.get("timeout") or 180)))
    except ValueError:
        out["timeout"] = 180
    if not out.get("hostname") and not out.get("iface"):
        raise ValueError("Değiştirilecek bir ayar yok")
    return out


def backup_now():
    path = os.path.join(BACKUP, time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(path, exist_ok=True)
    shutil.copytree(NETPLAN, os.path.join(path, "netplan"), dirs_exist_ok=True)
    if os.path.exists(HOSTS_FILE):
        shutil.copy2(HOSTS_FILE, os.path.join(path, "hosts"))
    with open(os.path.join(path, "hostname"), "w") as f:
        f.write(socket.gethostname())
    return path


def set_hostname(new):
    old = socket.gethostname()
    run(["hostnamectl", "set-hostname", new])
    try:
        with open(HOSTS_FILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
        done = False
        for i, line in enumerate(lines):
            parts = line.split()
            if parts and parts[0] == "127.0.1.1":
                lines[i] = f"127.0.1.1\t{new}"
                done = True
            elif old and old != new and old in parts[1:] and parts[0] not in ("127.0.0.1", "::1"):
                lines[i] = " ".join(new if p == old else p for p in parts)
        if not done:
            lines.append(f"127.0.1.1\t{new}")
        with open(HOSTS_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError as e:
        log(f"/etc/hosts güncellenemedi: {e}")
    if os.path.isdir(CLOUD_CFG):
        with open(os.path.join(CLOUD_CFG, "99-vmmon-hostname.cfg"), "w") as f:
            f.write("preserve_hostname: true\n")


def set_network(c):
    docs = load_netplan()
    iface = c["iface"]
    target = None
    for f, d in docs.items():
        if iface in ((((d or {}).get("network") or {}).get("ethernets")) or {}):
            target = f
    if target is None:
        target = os.path.join(NETPLAN, "90-vmmon.yaml")
        docs[target] = {"network": {"version": 2, "ethernets": {}}}
    d = docs[target]
    d.setdefault("network", {}).setdefault("version", 2)
    eth = d["network"].setdefault("ethernets", {})
    ic = copy.deepcopy(eth.get(iface) or {})
    for k in ("gateway4", "addresses", "routes", "nameservers", "dhcp4", "dhcp4-overrides"):
        ic.pop(k, None)
    if c["mode"] == "dhcp":
        ic["dhcp4"] = True
        if c.get("dns") or c.get("search"):
            ic["dhcp4-overrides"] = {"use-dns": False}
    else:
        ic["dhcp4"] = False
        ic["addresses"] = [c["address"]]
        if c.get("gateway"):
            ic["routes"] = [{"to": "default", "via": c["gateway"]}]
    ns = {}
    if c.get("dns"):
        ns["addresses"] = c["dns"]
    if c.get("search"):
        ns["search"] = c["search"]
    if ns:
        ic["nameservers"] = ns
    eth[iface] = ic
    with open(target, "w", encoding="utf-8") as f:
        yaml.safe_dump(d, f, default_flow_style=False, sort_keys=False)
    os.chmod(target, 0o600)
    if os.path.basename(target).startswith("50-cloud-init") and os.path.isdir(CLOUD_CFG):
        with open(os.path.join(CLOUD_CFG, "99-disable-network-config.cfg"), "w") as f:
            f.write("network: {config: disabled}\n")
    run(["netplan", "generate"])
    return os.path.basename(target)


def restore(path):
    for f in netplan_files():
        os.remove(f)
    shutil.copytree(os.path.join(path, "netplan"), NETPLAN, dirs_exist_ok=True)
    if os.path.exists(os.path.join(path, "hosts")):
        shutil.copy2(os.path.join(path, "hosts"), HOSTS_FILE)
    try:
        with open(os.path.join(path, "hostname")) as f:
            old = f.read().strip()
        if old and old != socket.gethostname():
            run(["hostnamectl", "set-hostname", old], check=False)
    except OSError:
        pass
    run(["netplan", "apply"], check=False)


def regen_cert(hostname, ips, restart=True):
    san = [f"DNS:{hostname}"] + [f"IP:{ip}" for ip in ips]
    os.makedirs(CERTS, exist_ok=True)
    key, crt = os.path.join(CERTS, "vmmon.key"), os.path.join(CERTS, "vmmon.crt")
    run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650", "-keyout", key + ".new",
         "-out", crt + ".new", "-subj", f"/CN={hostname}", "-addext", "subjectAltName=" + ",".join(san)])
    if not DRY:
        for f in (key, crt):
            if os.path.exists(f):
                os.chmod(f, 0o600)
            os.replace(f + ".new", f)
            os.chown(f, APP_UID, -1)
        os.chmod(key, 0o400)
    if restart:
        run(["docker", "restart", "vmmon-app"], check=False)


def update_state(**kw):
    st = read_json(UPDATE_STATE) or {}
    st.update(kw, time=time.time())
    write_json(UPDATE_STATE, st)
    if kw.get("message"):
        log("güncelleme: " + kw["message"])


def compose(*args, timeout=900):
    return run(["docker", "compose", "--project-directory", VMMON_DIR, "-f", os.path.join(VMMON_DIR, "docker-compose.yml"),
                *args], timeout=timeout)


def app_healthy(wait=180):
    end = time.time() + wait
    stable = None
    while time.time() < end:
        try:
            out = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.RestartCount}}",
                                  "vmmon-app"], capture_output=True, text=True, timeout=15).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            out = ""
        state, health, restarts = (out.split("|") + ["", "", ""])[:3]
        if health == "healthy":
            return True
        if not health and state == "running":
            stable = stable or (time.time(), restarts)
            if restarts != stable[1]:
                stable = None
            elif time.time() - stable[0] > 30:
                return True
        else:
            stable = None
        time.sleep(5)
    return False


def read_version(app_dir):
    try:
        with open(os.path.join(app_dir, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "?"


def do_update(tag):
    app_dir = os.path.join(VMMON_DIR, "app")
    old = read_version(app_dir)
    os.makedirs(UPDATE_DIR, mode=0o700, exist_ok=True)
    backup = os.path.join(UPDATE_DIR, f"app-{old}-{time.strftime('%Y%m%d-%H%M%S')}")
    tmp = tempfile.mkdtemp(prefix="volnetup-update-")
    replaced = False
    try:
        update_state(state="downloading", tag=tag, old=old, message=f"{tag} sürümü indiriliyor")
        url = f"https://api.github.com/repos/{UPDATE_REPO}/tarball/{tag}"
        req = urllib.request.Request(url, headers={"User-Agent": "volnetup-updater", "Accept": "application/vnd.github+json"})
        tgz = os.path.join(tmp, "src.tar.gz")
        with urllib.request.urlopen(req, timeout=120) as r, open(tgz, "wb") as f:
            shutil.copyfileobj(r, f)
        src = os.path.join(tmp, "src")
        os.makedirs(src)
        with tarfile.open(tgz) as t:
            for m in t.getmembers():
                if m.name.startswith("/") or ".." in m.name.split("/") or m.issym() or m.islnk():
                    raise RuntimeError(f"pakette geçersiz dosya: {m.name}")
            t.extractall(src)
        tops = os.listdir(src)
        new_app = os.path.join(src, tops[0], "app") if len(tops) == 1 else ""
        if not os.path.isfile(os.path.join(new_app, "web.py")):
            raise RuntimeError("indirilen pakette app/ klasörü bulunamadı")
        new_ver = read_version(new_app)
        update_state(state="installing", new=new_ver, message=f"{old} → {new_ver} kuruluyor")
        n = 1
        while os.path.exists(backup):
            n += 1
            backup = os.path.join(UPDATE_DIR, f"app-{old}-{time.strftime('%Y%m%d-%H%M%S')}-{n}")
        shutil.copytree(app_dir, backup, symlinks=True)
        shutil.rmtree(app_dir)
        shutil.copytree(new_app, app_dir, symlinks=True)
        replaced = True
        update_state(state="restarting", message="Uygulama yeniden derleniyor ve başlatılıyor")
        compose("up", "-d", "--build")
        if not app_healthy():
            raise RuntimeError("yeni sürüm 3 dakika içinde sağlıklı başlamadı")
        for old_b in sorted(glob.glob(os.path.join(UPDATE_DIR, "app-*")))[:-3]:
            shutil.rmtree(old_b, ignore_errors=True)
        update_state(state="done", ok=True, ack=False, version=new_ver,
                     message=f"Güncelleme tamamlandı: {old} → {new_ver}")
    except Exception as e:
        msg = str(e)[:400]
        if replaced:
            try:
                shutil.rmtree(app_dir, ignore_errors=True)
                shutil.copytree(backup, app_dir, symlinks=True)
                compose("up", "-d", "--build")
                app_healthy()
                msg += f"; eski sürüm ({old}) geri yüklendi"
            except Exception as e2:
                msg += f"; geri yükleme de başarısız: {e2}. Yedek: {backup}"
        update_state(state="failed", ok=False, ack=False, message=f"Güncelleme tamamlanamadı: {msg}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        _update_lock.release()


def handle(req):
    rid, action = req.get("id"), req.get("action")
    pend = read_json(STATE)
    if action == "apply":
        if pend:
            return {"id": rid, "state": "error", "message": "Onay bekleyen bir değişiklik var; önce onaylayın veya geri alın"}
        try:
            c = validate(req.get("config") or {})
        except ValueError as e:
            return {"id": rid, "state": "error", "message": str(e)}
        path = backup_now()
        steps = [f"Yedek alındı: {path}"]
        try:
            if c.get("iface"):
                f = set_network(c)
                steps.append(f"Netplan güncellendi ({f}) ve doğrulandı")
            if c.get("hostname") and c["hostname"] != socket.gethostname():
                set_hostname(c["hostname"])
                steps.append(f"Hostname: {c['hostname']}")
            if c.get("iface"):
                run(["netplan", "apply"])
                steps.append("netplan apply çalıştırıldı")
        except Exception as e:
            log(f"uygulama hatası, geri alınıyor: {e}")
            restore(path)
            return {"id": rid, "state": "error", "message": f"{e} — eski ayarlar geri yüklendi", "steps": steps}
        deadline = time.time() + c["timeout"]
        write_json(STATE, {"id": rid, "backup": path, "deadline": deadline, "config": c, "steps": steps,
                           "started": time.time()})
        log(f"değişiklik uygulandı, onay bekleniyor ({c['timeout']} sn)")
        return {"id": rid, "state": "pending", "deadline": deadline, "steps": steps, "config": c}
    if action == "confirm":
        if not pend:
            return {"id": rid, "state": "error", "message": "Onay bekleyen değişiklik yok"}
        os.remove(STATE)
        msg = "Değişiklik onaylandı ve kalıcı hale getirildi"
        c = pend.get("config") or {}
        if c.get("regen_cert"):
            ips = [i.split("/")[0] for x in live_interfaces() for i in x["addresses"]]
            try:
                regen_cert(socket.gethostname(), ips)
                msg += "; panel sertifikası yenilendi, panel birkaç saniye içinde yeniden başlıyor"
            except Exception as e:
                msg += f"; sertifika yenilenemedi: {e}"
        log(msg)
        return {"id": rid, "state": "confirmed", "message": msg}
    if action == "cancel":
        if not pend:
            return {"id": rid, "state": "error", "message": "Geri alınacak değişiklik yok"}
        restore(pend["backup"])
        os.remove(STATE)
        log("değişiklik kullanıcı isteğiyle geri alındı")
        return {"id": rid, "state": "reverted", "message": "Eski ayarlar geri yüklendi"}
    if action == "port_apply":
        if pend or read_json(PORT_STATE):
            return {"id": rid, "state": "error", "message": "Onay bekleyen başka bir değişiklik var; önce onu tamamlayın"}
        c = req.get("config") or {}
        try:
            new = int(c.get("port"))
        except (TypeError, ValueError):
            return {"id": rid, "state": "error", "message": "Geçersiz port numarası"}
        old = current_port()
        if not 1 <= new <= 65535:
            return {"id": rid, "state": "error", "message": "Port 1 ile 65535 arasında olmalı"}
        if new == old:
            return {"id": rid, "state": "error", "message": f"Panel zaten {new} portunda"}
        if new in RESERVED_PORTS:
            return {"id": rid, "state": "error", "message": f"{new} sistem servislerine ayrılmış bir port, başka bir port seçin"}
        who = port_user(new)
        if who:
            return {"id": rid, "state": "error", "message": f"{new} portu sunucuda kullanımda: {who}"}
        try:
            timeout = max(60, min(900, int(c.get("timeout") or 180)))
        except ValueError:
            timeout = 180
        return {"id": rid, "state": "switching", "old": old, "new": new, "timeout": timeout,
                "message": f"Panel {old} portundan {new} portuna taşınıyor",
                "_after": lambda: port_switch(rid, old, new, timeout)}
    if action == "port_check":
        try:
            p_ = int((req.get("config") or {}).get("port"))
        except (TypeError, ValueError):
            return {"id": rid, "state": "error", "message": "Geçersiz port"}
        if not 1 <= p_ <= 65535 or p_ in RESERVED_PORTS:
            return {"id": rid, "state": "error", "message": f"{p_} portu kullanılamaz (sistem servislerine ayrılmış ya da geçersiz)"}
        who = None if p_ == current_port() else port_user(p_)
        if who:
            return {"id": rid, "state": "error", "message": f"{p_} portu sunucuda kullanımda: {who}"}
        return {"id": rid, "state": "ok", "message": f"{p_} portu kullanılabilir"}
    if action == "setup_check":
        try:
            validate_setup(req.get("config") or {})
        except ValueError as e:
            return {"id": rid, "state": "error", "message": str(e)}
        return {"id": rid, "state": "ok", "message": "Ayarlar geçerli"}
    if action == "setup_apply":
        if not os.path.exists(APPLIANCE_FLAG):
            return {"id": rid, "state": "error", "message": "Bu sunucu Volnetup appliance kurulumu değil"}
        try:
            c = validate_setup(req.get("config") or {})
        except ValueError as e:
            return {"id": rid, "state": "error", "message": str(e)}
        try:
            steps = setup_apply(c)
        except Exception as e:
            log(f"ilk kurulum hatası: {e}")
            return {"id": rid, "state": "error", "message": str(e)}
        return {"id": rid, "state": "rebooting", "steps": steps, "port": c.get("port") or current_port(),
                "message": "Ayarlar uygulandı, sunucu yeniden başlatılıyor", "_after": reboot_later}
    if action == "update_apply":
        tag = str((req.get("config") or {}).get("tag") or "")
        if not TAG_RE.match(tag):
            return {"id": rid, "state": "error", "message": "Geçersiz sürüm etiketi"}
        if not _update_lock.acquire(blocking=False):
            return {"id": rid, "state": "error", "message": "Bir güncelleme zaten sürüyor"}
        write_json(UPDATE_STATE, {"state": "starting", "tag": tag, "time": time.time(), "message": f"{tag} güncellemesi başlıyor"})
        threading.Thread(target=do_update, args=(tag,), daemon=True).start()
        return {"id": rid, "state": "started", "message": f"{tag} güncellemesi başladı"}
    if action == "update_ack":
        st = read_json(UPDATE_STATE)
        if st:
            st["ack"] = True
            write_json(UPDATE_STATE, st)
        return {"id": rid, "state": "ok", "message": "tamam"}
    if action == "port_confirm":
        st = read_json(PORT_STATE)
        if not st:
            return {"id": rid, "state": "error", "message": "Onay bekleyen port değişikliği yok"}
        os.remove(PORT_STATE)
        log(f"panel portu {st.get('new')} onaylandı")
        return {"id": rid, "state": "confirmed", "message": f"Panel portu {st.get('new')} olarak kalıcı hale getirildi"}
    if action == "port_cancel":
        if not read_json(PORT_STATE):
            return {"id": rid, "state": "error", "message": "Geri alınacak port değişikliği yok"}
        st = read_json(PORT_STATE)
        return {"id": rid, "state": "reverting", "old": st.get("old"),
                "message": f"Panel {st.get('old')} portuna geri alınıyor",
                "_after": lambda: port_revert("Kullanıcı isteğiyle geri alındı")}
    return {"id": rid, "state": "error", "message": "Bilinmeyen işlem"}


def check_timeout():
    st = read_json(PORT_STATE)
    if st and time.time() > st.get("deadline", 0):
        port_revert("Süre içinde onaylanmadığı için port değişikliği geri alındı")
    pend = read_json(STATE)
    if pend and time.time() > pend.get("deadline", 0):
        log("onay süresi doldu, eski ayarlar geri yükleniyor")
        restore(pend["backup"])
        os.remove(STATE)
        write_json(os.path.join(CTL, "result.json"),
                   {"id": pend.get("id"), "state": "reverted", "time": time.time(),
                    "message": "Süre içinde onaylanmadığı için eski ayarlar otomatik geri yüklendi"})


def main():
    os.makedirs(CTL, exist_ok=True)
    os.makedirs(BACKUP, mode=0o700, exist_ok=True)
    try:
        os.chown(CTL, APP_UID, -1)
        os.chmod(CTL, 0o755)
    except OSError:
        pass
    log(f"VMMON host ajanı {VERSION} başladı (hostctl={CTL}{', DRYRUN' if DRY else ''})")
    last_status = 0
    req_path = os.path.join(CTL, "request.json")
    while True:
        try:
            if os.path.exists(req_path):
                req = read_json(req_path) or {}
                os.remove(req_path)
                log(f"istek: {req.get('action')} ({req.get('id')})")
                res = handle(req)
                after = res.pop("_after", None)
                res["time"] = time.time()
                write_json(os.path.join(CTL, "result.json"), res)
                if after:
                    time.sleep(2)
                    after()
                last_status = 0
            check_timeout()
            update_issue()
            if time.time() - last_status > 5:
                write_json(os.path.join(CTL, "status.json"), status())
                last_status = time.time()
        except Exception as e:
            log(f"HATA: {e}")
            traceback.print_exc()
        time.sleep(1)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--status":
        print(json.dumps(status(), indent=1, ensure_ascii=False, default=str))
    else:
        main()
