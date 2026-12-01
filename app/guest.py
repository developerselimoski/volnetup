import base64
import json
import re
import socket
import subprocess
import threading
import time

SAFE_SVC = re.compile(r"^[A-Za-z0-9@._:\-$ ]{1,128}$")


class GuestError(Exception):
    pass


def ping(addr, count=3, timeout=2):
    try:
        p = subprocess.run(["ping", "-n", "-c", str(count), "-i", "0.3", "-W", str(timeout), addr],
                           capture_output=True, text=True, timeout=count * (timeout + 1) + 5)
    except FileNotFoundError:
        raise GuestError("ping komutu bulunamadı")
    except subprocess.TimeoutExpired:
        return 0, count, None
    out = p.stdout
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    sent, recv = (int(m.group(1)), int(m.group(2))) if m else (count, 0)
    m = re.search(r"= [\d.]+/([\d.]+)/", out)
    return recv, sent, float(m.group(1)) if m else None


def tcp(addr, port, timeout=3):
    t = time.time()
    try:
        with socket.create_connection((addr, int(port)), timeout=timeout):
            return (time.time() - t) * 1000
    except OSError as e:
        raise GuestError(f"{addr}:{port} bağlantı kurulamadı ({e.strerror or e})")


def _ps_quote(s):
    return "'" + s.replace("'", "''") + "'"


def windows_script(services="all", disks=True, perf=True, out_file=None):
    lines = [
        "$ErrorActionPreference='SilentlyContinue'",
        "$r=[ordered]@{}",
        "$r.hostname=$env:COMPUTERNAME",
        "$os=Get-CimInstance Win32_OperatingSystem",
        "$r.os=[string]$os.Caption",
    ]
    if services == "all":
        lines.append("$r.services=@(Get-Service | ForEach-Object {[ordered]@{name=$_.Name;display=$_.DisplayName;"
                     "status=[string]$_.Status;start=[string]$_.StartType}})")
    elif services:
        names = ",".join(_ps_quote(n) for n in services if SAFE_SVC.match(n))
        lines.append(f"$names=@({names})")
        lines.append("$r.services=@(foreach($n in $names){$s=Get-Service -Name $n; if($s){foreach($x in @($s)){"
                     "[ordered]@{name=$x.Name;display=$x.DisplayName;status=[string]$x.Status;start=[string]$x.StartType}}}"
                     "else{[ordered]@{name=$n;status='NotFound'}}})")
    if disks:
        lines.append("$r.disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object "
                     "{[ordered]@{name=$_.DeviceID;label=$_.VolumeName;size=[double]$_.Size;free=[double]$_.FreeSpace}})")
    if perf:
        lines += [
            "$null=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\"",
            "Start-Sleep -Milliseconds 1200",
            "$c=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\").PercentProcessorTime",
            "$r.perf=[ordered]@{cpu=[double]$c;mem_total_kb=[double]$os.TotalVisibleMemorySize;"
            "mem_free_kb=[double]$os.FreePhysicalMemory;uptime_s=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds}",
        ]
    lines.append("$j=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($r | ConvertTo-Json -Depth 4 -Compress)))")
    if out_file:
        lines.append(f"Set-Content -Path {_ps_quote(out_file)} -Value ('@@VMMON@@'+$j) -Encoding ASCII")
    else:
        lines.append("Write-Output ('@@VMMON@@'+$j)")
    return "\n".join(lines)


def linux_script(services="all", disks=True, perf=True):
    parts = ['export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"',
             'echo "@@HOST"; hostname',
             'echo "@@OS"; (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr']
    if services == "all":
        parts.append('echo "@@SVCALL"; systemctl list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null')
    elif services:
        names = " ".join(n for n in services if SAFE_SVC.match(n) and "$" not in n and " " not in n)
        parts.append(f'for s in {names}; do echo "@@SVC $s"; '
                     'systemctl show "$s" -p LoadState -p ActiveState -p SubState -p UnitFileState -p Description 2>/dev/null; done')
    if disks:
        parts.append('echo "@@DISK"; df -PkT -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | tail -n +2')
    if perf:
        parts += ['echo "@@STAT1"; head -1 /proc/stat', 'sleep 1', 'echo "@@STAT2"; head -1 /proc/stat',
                  'echo "@@MEM"; grep -E "^(MemTotal|MemAvailable):" /proc/meminfo',
                  'echo "@@UP"; cut -d" " -f1 /proc/uptime']
    parts.append('echo "@@END"')
    return "\n".join(parts) + "\n"


WIN_STATUS = {"running": "running", "stopped": "stopped", "notfound": "notfound"}


def parse_windows(text):
    m = re.search(r"@@VMMON@@([A-Za-z0-9+/=]+)", text or "")
    if not m:
        raise GuestError("Sunucudan beklenen çıktı alınamadı: " + (text or "").strip()[:300])
    d = json.loads(base64.b64decode(m.group(1)).decode("utf-8"))

    def as_list(v):
        if v is None:
            return []
        return v if isinstance(v, list) else [v]

    out = {"hostname": d.get("hostname"), "os": d.get("os"), "services": None, "disks": None, "perf": None}
    if "services" in d:
        out["services"] = [{"name": s.get("name"), "display": s.get("display") or "",
                            "status": WIN_STATUS.get(str(s.get("status", "")).lower(), str(s.get("status", "")).lower()),
                            "start": s.get("start") or ""} for s in as_list(d["services"]) if s]
    if "disks" in d:
        disks = []
        for x in as_list(d["disks"]):
            size, free = float(x.get("size") or 0), float(x.get("free") or 0)
            if size > 0:
                disks.append({"name": x.get("name"), "label": x.get("label") or "", "size": size, "free": free,
                              "used_pct": round((size - free) / size * 100, 2)})
        out["disks"] = disks
    if d.get("perf"):
        p = d["perf"]
        tot, free = float(p.get("mem_total_kb") or 0), float(p.get("mem_free_kb") or 0)
        out["perf"] = {"cpu": float(p.get("cpu") or 0),
                       "mem_total_mb": round(tot / 1024), "mem_used_mb": round((tot - free) / 1024),
                       "mem_pct": round((tot - free) / tot * 100, 2) if tot else None,
                       "uptime_s": int(p.get("uptime_s") or 0)}
    return out


def parse_linux(text):
    if "@@HOST" not in (text or ""):
        raise GuestError("Sunucudan beklenen çıktı alınamadı: " + (text or "").strip()[:300])
    sec, cur = {}, None
    for line in text.splitlines():
        if line.startswith("@@"):
            cur = line[2:].strip()
            sec.setdefault(cur, [])
            continue
        if cur:
            sec[cur].append(line)
    out = {"hostname": (sec.get("HOST") or [""])[0].strip(), "os": (sec.get("OS") or [""])[0].strip(),
           "services": None, "disks": None, "perf": None}
    if "SVCALL" in sec:
        svcs = []
        for line in sec["SVCALL"]:
            f = line.split(None, 4)
            if len(f) >= 4 and f[0].endswith(".service"):
                act = f[2]
                svcs.append({"name": f[0][:-8], "display": f[4] if len(f) > 4 else "",
                             "status": "running" if act == "active" else ("failed" if act == "failed" else "stopped"),
                             "start": f[3]})
        out["services"] = svcs
    svc_keys = [k for k in sec if k.startswith("SVC ")]
    if svc_keys:
        svcs = []
        for k in svc_keys:
            kv = dict(line.split("=", 1) for line in sec[k] if "=" in line)
            name = k[4:]
            if kv.get("LoadState") in (None, "not-found"):
                st = "notfound"
            else:
                a = kv.get("ActiveState", "")
                st = "running" if a == "active" else ("failed" if a == "failed" else ("stopped" if a == "inactive" else a))
            svcs.append({"name": name, "display": kv.get("Description", ""), "status": st,
                         "start": kv.get("UnitFileState", "")})
        out["services"] = svcs
    if "DISK" in sec:
        disks, seen = [], set()
        for line in sec["DISK"]:
            f = line.split()
            if len(f) >= 7 and f[2].isdigit():
                used, avail = int(f[3]) * 1024, int(f[4]) * 1024
                size = int(f[2]) * 1024
                mount = " ".join(f[6:])
                if size <= 0 or mount in seen:
                    continue
                seen.add(mount)
                disks.append({"name": mount, "label": f"{f[0]} ({f[1]})", "size": size, "free": avail,
                              "used_pct": round(used / (used + avail) * 100, 2) if used + avail else 0})
        out["disks"] = disks
    if "STAT1" in sec and "STAT2" in sec:
        def cpu(line):
            v = [int(x) for x in line.split()[1:]]
            idle = v[3] + (v[4] if len(v) > 4 else 0)
            return sum(v), idle
        try:
            t1, i1 = cpu(sec["STAT1"][0])
            t2, i2 = cpu(sec["STAT2"][0])
            c = round((1 - (i2 - i1) / (t2 - t1)) * 100, 2) if t2 > t1 else 0.0
        except (IndexError, ValueError):
            c = None
        mem = {}
        for line in sec.get("MEM", []):
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0])
        tot, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        up = sec.get("UP") or ["0"]
        out["perf"] = {"cpu": c, "mem_total_mb": round(tot / 1024), "mem_used_mb": round((tot - avail) / 1024),
                       "mem_pct": round((tot - avail) / tot * 100, 2) if tot else None,
                       "uptime_s": int(float(up[0] or 0))}
    return out


def _winrm(addr, port, https, cred, script):
    import winrm
    from winrm.exceptions import InvalidCredentialsError, WinRMTransportError
    scheme = "https" if https else "http"
    port = port or (5986 if https else 5985)
    try:
        s = winrm.Session(f"{scheme}://{addr}:{port}/wsman", auth=(cred["username"], cred["password"]),
                          transport="ntlm", server_cert_validation="ignore",
                          read_timeout_sec=70, operation_timeout_sec=60)
        r = s.run_ps(script)
    except InvalidCredentialsError:
        raise GuestError("WinRM kimlik doğrulaması başarısız (kullanıcı adı/parola veya yetki)")
    except WinRMTransportError as e:
        raise GuestError(f"WinRM hatası: {e}")
    except Exception as e:
        msg = str(e)
        if "Connection refused" in msg or "Max retries" in msg or "timed out" in msg.lower():
            raise GuestError(f"WinRM'e bağlanılamadı ({addr}:{port}). WinRM açık mı, firewall izin veriyor mu?")
        raise GuestError(f"WinRM hatası: {msg[:300]}")
    out = r.std_out.decode("utf-8", "replace")
    if "@@VMMON@@" not in out:
        err = r.std_err.decode("utf-8", "replace")
        err = re.sub(r"<[^>]+>", " ", err).replace("_x000D__x000A_", " ")
        raise GuestError(f"PowerShell hatası (kod {r.status_code}): {' '.join(err.split())[:300]}")
    return out


def _ssh(addr, port, cred, script):
    import io
    import paramiko
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kw = {"hostname": addr, "port": port or 22, "username": cred["username"], "timeout": 10,
          "banner_timeout": 15, "auth_timeout": 15, "allow_agent": False, "look_for_keys": False}
    if cred.get("private_key"):
        key = None
        for kcls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try:
                key = kcls.from_private_key(io.StringIO(cred["private_key"]), password=cred.get("password") or None)
                break
            except Exception:
                continue
        if key is None:
            raise GuestError("SSH özel anahtarı okunamadı")
        kw["pkey"] = key
    else:
        kw["password"] = cred.get("password")
    try:
        c.connect(**kw)
        _, stdout, stderr = c.exec_command("/bin/sh -s", timeout=60)
        stdout.channel.sendall(script.encode())
        stdout.channel.shutdown_write()
        out = stdout.read().decode("utf-8", "replace")
        return out
    except paramiko.AuthenticationException:
        raise GuestError("SSH kimlik doğrulaması başarısız")
    except (socket.timeout, TimeoutError):
        raise GuestError(f"SSH zaman aşımı ({addr}:{port or 22})")
    except (paramiko.SSHException, OSError) as e:
        raise GuestError(f"SSH bağlantı hatası ({addr}:{port or 22}): {e}")
    finally:
        c.close()


_TOOLS_LOCK = threading.Lock()


def _tools_run(conn, moid, os_type, cred, build_script, timeout=90):
    import requests
    import urllib3
    from pyVmomi import vim
    urllib3.disable_warnings()
    with _TOOLS_LOCK:
        si = conn.get()
        gom = si.content.guestOperationsManager
        auth = vim.vm.guest.NamePasswordAuthentication(username=cred["username"], password=cred["password"])
        vm = vim.VirtualMachine(moid, si._stub)
        pm, fm = gom.processManager, gom.fileManager
        try:
            if vm.guest.toolsRunningStatus != "guestToolsRunning":
                raise GuestError("VMware Tools bu VM'de çalışmıyor")
            tmp = fm.CreateTemporaryFileInGuest(vm, auth, prefix="vmmon", suffix=".txt")
            script = build_script(tmp)
            if os_type == "windows":
                enc = base64.b64encode(script.encode("utf-16-le")).decode()
                spec = vim.vm.guest.ProcessManager.ProgramSpec(
                    programPath=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    arguments=f"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}")
            else:
                enc = base64.b64encode(script.encode()).decode()
                spec = vim.vm.guest.ProcessManager.ProgramSpec(
                    programPath="/bin/sh", arguments=f"-c 'echo {enc} | base64 -d | /bin/sh > {tmp} 2>&1'")
            pid = pm.StartProgramInGuest(vm, auth, spec)
            deadline = time.time() + timeout
            while True:
                procs = pm.ListProcessesInGuest(vm, auth, [pid])
                if procs and procs[0].endTime is not None:
                    break
                if time.time() > deadline:
                    raise GuestError(f"VM içindeki komut {timeout} saniyede tamamlanmadı")
                time.sleep(1)
            fti = fm.InitiateFileTransferFromGuest(vm, auth, tmp)
            url = fti.url
            if "://*" in url:
                url = url.replace("://*", "://" + vm.runtime.host.name)
            resp = requests.get(url, verify=False, timeout=30)
            try:
                fm.DeleteFileInGuest(vm, auth, tmp)
            except Exception:
                pass
            if resp.status_code != 200:
                raise GuestError(f"Sonuç dosyası okunamadı (ESXi HTTP {resp.status_code}); "
                                 f"Ubuntu sunucusu ESXi'ye 443 portundan erişebiliyor mu?")
            return resp.content.decode("utf-8", "replace")
        except vim.fault.InvalidGuestLogin:
            raise GuestError("VMware Tools: VM içi kullanıcı adı/parola hatalı")
        except vim.fault.GuestOperationsUnavailable:
            raise GuestError("VMware Tools guest operations kullanılamıyor (Tools çalışmıyor ya da güncel değil)")
        except vim.fault.NoPermission:
            raise GuestError("vCenter kullanıcısının 'Guest operations' yetkisi yok")
        except GuestError:
            raise
        except Exception as e:
            msg = getattr(e, "msg", None) or str(e)
            if "NotAuthenticated" in type(e).__name__:
                conn.drop()
            raise GuestError(f"VMware Tools hatası: {msg[:300]}")


def _vmtools(conn, moid, os_type, cred, services, disks, perf):
    if os_type == "windows":
        text = _tools_run(conn, moid, os_type, cred, lambda tmp: windows_script(services, disks, perf, out_file=tmp))
        return parse_windows(text)
    text = _tools_run(conn, moid, os_type, cred, lambda tmp: linux_script(services, disks, perf))
    return parse_linux(text)


def winrm_enable_script(allow_ip, out_file):
    ip = _ps_quote(allow_ip)
    return "\n".join([
        "$ErrorActionPreference='Stop'",
        "$r=[ordered]@{ok=$false;steps=@();error=$null}",
        "try {",
        "  $before=@(Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue | "
        "Select-Object Name,@{n='En';e={[string]$_.Enabled}})",
        "  Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null; $r.steps+='Enable-PSRemoting tamam'",
        "  Set-Service -Name WinRM -StartupType Automatic; Start-Service WinRM; $r.steps+='WinRM servisi otomatik ve çalışıyor'",
        "  foreach($b in $before){ if($b.En -ne 'True'){ Disable-NetFirewallRule -Name $b.Name; "
        "$r.steps+=('Varsayılan kural kapalı tutuldu: '+$b.Name) } else { $r.steps+=('Önceden açık kural korundu: '+$b.Name) } }",
        "  Get-NetFirewallRule -Name 'VMMON-WinRM-In' -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
        f"  New-NetFirewallRule -Name 'VMMON-WinRM-In' -DisplayName 'VMMON WinRM (5985)' -Direction Inbound -Protocol TCP "
        f"-LocalPort 5985 -RemoteAddress {ip} -Action Allow -Profile Any | Out-Null",
        f"  $r.steps+=('Firewall: 5985 sadece '+{ip}+' adresine açıldı')",
        "  $r.listeners=@(Get-ChildItem WSMan:\\localhost\\Listener | ForEach-Object {($_.Keys -join ',')})",
        "  $r.ok=$true",
        "} catch { $r.error=$_.Exception.Message }",
        "$j=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($r | ConvertTo-Json -Depth 4 -Compress)))",
        f"Set-Content -Path {_ps_quote(out_file)} -Value ('@@VMMON@@'+$j) -Encoding ASCII",
    ])


def enable_winrm(conn, moid, cred, allow_ip):
    if not re.match(r"^[0-9a-fA-F.:/]{3,64}$", allow_ip or ""):
        raise GuestError("Geçersiz IP adresi")
    text = _tools_run(conn, moid, "windows", cred, lambda tmp: winrm_enable_script(allow_ip, tmp), timeout=120)
    m = re.search(r"@@VMMON@@([A-Za-z0-9+/=]+)", text or "")
    if not m:
        raise GuestError("Komut çıktısı alınamadı: " + (text or "").strip()[:300])
    d = json.loads(base64.b64decode(m.group(1)).decode("utf-8"))
    steps = d.get("steps") or []
    return {"ok": bool(d.get("ok")), "error": d.get("error"),
            "steps": steps if isinstance(steps, list) else [steps],
            "listeners": d.get("listeners") or []}


def collect(method, os_type, addr, port, https, cred, services="all", disks=True, perf=True, conn=None, moid=None):
    if method == "none":
        raise GuestError("VM içi bağlantı yöntemi seçilmedi")
    if not cred:
        raise GuestError("Kimlik bilgisi seçilmedi")
    if method == "vmtools":
        return _vmtools(conn, moid, os_type, cred, services, disks, perf)
    if not addr:
        raise GuestError("VM'in IP adresi bilinmiyor; izleme ayarlarına adres girin")
    if method == "winrm":
        if os_type != "windows":
            raise GuestError("WinRM sadece Windows VM'lerde kullanılabilir")
        return parse_windows(_winrm(addr, port, https, cred, windows_script(services, disks, perf)))
    if method == "ssh":
        if os_type != "linux":
            raise GuestError("SSH sadece Linux VM'lerde kullanılabilir")
        return parse_linux(_ssh(addr, port, cred, linux_script(services, disks, perf)))
    raise GuestError("Bilinmeyen bağlantı yöntemi")
