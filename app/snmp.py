import re
import subprocess


class SnmpError(Exception):
    pass


FLAGS = ["-On", "-Oq", "-Ot", "-Oe", "-r", "1", "-t", "3"]
NO_VALUE = ("No Such Object", "No Such Instance", "No more variables")
AUTH = {"MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
PRIV = {"DES", "AES", "AES-192", "AES-256"}


def _auth_args(cfg):
    v = str(cfg.get("version") or "2c")
    if v in ("2c", "1"):
        if not cfg.get("community"):
            raise SnmpError("SNMP community girilmedi")
        return ["-v" + v, "-c", cfg["community"]]
    if v != "3":
        raise SnmpError("Desteklenmeyen SNMP sürümü")
    user = cfg.get("user") or ""
    if not user:
        raise SnmpError("SNMPv3 kullanıcı adı girilmedi")
    args = ["-v3", "-u", user]
    ap, apw = (cfg.get("auth_proto") or "").upper(), cfg.get("auth_pass") or ""
    pp, ppw = (cfg.get("priv_proto") or "").upper(), cfg.get("priv_pass") or ""
    if ap and apw:
        if ap not in AUTH:
            raise SnmpError("Geçersiz SNMPv3 doğrulama protokolü")
        args += ["-a", ap, "-A", apw]
        if pp and ppw:
            if pp not in PRIV:
                raise SnmpError("Geçersiz SNMPv3 şifreleme protokolü")
            args += ["-l", "authPriv", "-x", pp, "-X", ppw]
        else:
            args += ["-l", "authNoPriv"]
    else:
        args += ["-l", "noAuthNoPriv"]
    return args


def _target(cfg):
    host = str(cfg.get("host") or "").strip()
    if not re.match(r"^[A-Za-z0-9.\-:\[\]]+$", host):
        raise SnmpError("Geçersiz cihaz adresi")
    return f"udp:{host}:{int(cfg.get('port') or 161)}"


def _run(tool, cfg, oids, timeout=40):
    cmd = [tool] + _auth_args(cfg) + FLAGS + ([] if tool != "snmpbulkwalk" else ["-Cr25"]) + [_target(cfg)] + list(oids)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise SnmpError("SNMP araçları kurulu değil")
    except subprocess.TimeoutExpired:
        raise SnmpError("SNMP sorgusu zaman aşımına uğradı")
    err = (p.stderr or "").strip()
    if "Timeout" in err:
        raise SnmpError("SNMP yanıt vermiyor (adres, community/kullanıcı ya da cihazdaki SNMP izinlerini kontrol edin)")
    if any(x in err for x in ("Authentication failure", "Unknown user name", "wrong digest", "Decryption error",
                               "authorizationError", "Unknown security name")):
        raise SnmpError("SNMPv3 kimlik doğrulaması başarısız: " + err.splitlines()[0][:200])
    if p.returncode != 0 and not p.stdout:
        raise SnmpError("SNMP hatası: " + (err.splitlines()[0][:200] if err else f"kod {p.returncode}"))
    return p.stdout


def _value(raw):
    raw = raw.strip()
    if not raw or any(raw.startswith(x) for x in NO_VALUE):
        return None
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1].replace('\\"', '"')
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return float(raw)
    return raw


def _parse(out):
    res = {}
    for line in out.splitlines():
        if not line.startswith("."):
            continue
        oid, _, val = line.partition(" ")
        v = _value(val)
        if v is None and res.get(oid[1:]) is not None:
            continue
        res[oid[1:]] = v
    return res


def get(cfg, oids):
    out = _parse(_run("snmpget", cfg, oids))
    return {o: out.get(o) for o in oids}


def walk(cfg, base):
    out = _parse(_run("snmpbulkwalk" if str(cfg.get("version")) != "1" else "snmpwalk", cfg, [base]))
    pre = base + "."
    return {k[len(pre):]: v for k, v in out.items() if k.startswith(pre) and v is not None}


SYS = {"descr": "1.3.6.1.2.1.1.1.0", "object_id": "1.3.6.1.2.1.1.2.0", "uptime": "1.3.6.1.2.1.1.3.0",
       "name": "1.3.6.1.2.1.1.5.0", "location": "1.3.6.1.2.1.1.6.0"}
IF_DESCR, IF_TYPE, IF_ADMIN, IF_OPER = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.7", "1.3.6.1.2.1.2.2.1.8"
IF_NAME, IF_ALIAS, IF_HSPEED = "1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.31.1.1.1.18", "1.3.6.1.2.1.31.1.1.1.15"
IF_IN_ERR, IF_OUT_ERR = "1.3.6.1.2.1.2.2.1.14", "1.3.6.1.2.1.2.2.1.20"
HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"
HR_ST_TYPE, HR_ST_DESCR, HR_ST_UNITS, HR_ST_SIZE, HR_ST_USED = ("1.3.6.1.2.1.25.2.3.1.2", "1.3.6.1.2.1.25.2.3.1.3",
                                                              "1.3.6.1.2.1.25.2.3.1.4", "1.3.6.1.2.1.25.2.3.1.5",
                                                              "1.3.6.1.2.1.25.2.3.1.6")
HR_RAM, HR_DISK = "1.3.6.1.2.1.25.2.1.2", "1.3.6.1.2.1.25.2.1.4"
PRT_DESCR, PRT_MAX, PRT_LEVEL = "1.3.6.1.2.1.43.11.1.1.6", "1.3.6.1.2.1.43.11.1.1.8", "1.3.6.1.2.1.43.11.1.1.9"
FORTI = {"cpu": "1.3.6.1.4.1.12356.101.4.1.3.0", "mem": "1.3.6.1.4.1.12356.101.4.1.4.0",
         "sessions": "1.3.6.1.4.1.12356.101.4.1.8.0"}
CISCO_CPU = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"
UCD_MEM = {"total": "1.3.6.1.4.1.2021.4.5.0", "avail": "1.3.6.1.4.1.2021.4.6.0",
           "buffer": "1.3.6.1.4.1.2021.4.14.0", "cached": "1.3.6.1.4.1.2021.4.15.0"}


def _num(v):
    return v if isinstance(v, (int, float)) else None


def sysinfo(cfg):
    r = get(cfg, list(SYS.values()))
    return {k: r.get(o) for k, o in SYS.items()}


def interfaces(cfg):
    descr = walk(cfg, IF_DESCR)
    if not descr:
        return []
    t, adm, opr = walk(cfg, IF_TYPE), walk(cfg, IF_ADMIN), walk(cfg, IF_OPER)
    name, alias, spd = walk(cfg, IF_NAME), walk(cfg, IF_ALIAS), walk(cfg, IF_HSPEED)
    out = []
    for idx, d in descr.items():
        out.append({"index": idx, "descr": str(d), "name": str(name.get(idx) or d), "alias": str(alias.get(idx) or ""),
                    "type": t.get(idx), "admin": adm.get(idx), "oper": opr.get(idx), "speed_mbps": spd.get(idx)})
    out.sort(key=lambda x: int(x["index"]) if str(x["index"]).isdigit() else 0)
    return out


def interface(cfg, idx):
    r = get(cfg, [f"{IF_DESCR}.{idx}", f"{IF_NAME}.{idx}", f"{IF_ALIAS}.{idx}", f"{IF_ADMIN}.{idx}",
                  f"{IF_OPER}.{idx}", f"{IF_IN_ERR}.{idx}", f"{IF_OUT_ERR}.{idx}"])
    vals = list(r.values())
    return {"descr": vals[0], "name": vals[1] or vals[0], "alias": vals[2], "admin": vals[3], "oper": vals[4],
            "in_err": vals[5], "out_err": vals[6]}


def cpu(cfg):
    try:
        v = _num(get(cfg, [FORTI["cpu"]])[FORTI["cpu"]])
        if v is not None:
            return float(v), "fortinet"
    except SnmpError:
        raise
    w = walk(cfg, CISCO_CPU)
    vals = [x for x in w.values() if _num(x) is not None]
    if vals:
        return sum(vals) / len(vals), "cisco"
    w = walk(cfg, HR_CPU)
    vals = [x for x in w.values() if _num(x) is not None]
    if vals:
        return sum(vals) / len(vals), "host-resources"
    v = _num(get(cfg, [UCD_CPU_IDLE])[UCD_CPU_IDLE])
    if v is not None:
        return 100.0 - v, "ucd"
    return None, None


def _storage(cfg):
    types = walk(cfg, HR_ST_TYPE)
    if not types:
        return []
    descr, units, size, used = (walk(cfg, HR_ST_DESCR), walk(cfg, HR_ST_UNITS), walk(cfg, HR_ST_SIZE),
                                walk(cfg, HR_ST_USED))
    out = []
    for idx, t in types.items():
        u, s, us = _num(units.get(idx)) or 1, _num(size.get(idx)), _num(used.get(idx))
        if not s:
            continue
        out.append({"index": idx, "type": str(t).lstrip("."), "descr": str(descr.get(idx) or idx),
                    "size": s * u, "used": (us or 0) * u, "used_pct": round((us or 0) / s * 100, 2)})
    return out


def mem(cfg):
    v = _num(get(cfg, [FORTI["mem"]])[FORTI["mem"]])
    if v is not None:
        return float(v), "fortinet"
    for s in _storage(cfg):
        if s["type"] == HR_RAM:
            return s["used_pct"], "host-resources"
    r = get(cfg, list(UCD_MEM.values()))
    tot, av = _num(r[UCD_MEM["total"]]), _num(r[UCD_MEM["avail"]])
    if tot:
        free = (av or 0) + (_num(r[UCD_MEM["buffer"]]) or 0) + (_num(r[UCD_MEM["cached"]]) or 0)
        return round(max(0, tot - free) / tot * 100, 2), "ucd"
    return None, None


def disks(cfg):
    return [s for s in _storage(cfg) if s["type"] == HR_DISK]


def supplies(cfg):
    d = walk(cfg, PRT_DESCR)
    if not d:
        return []
    mx, lv = walk(cfg, PRT_MAX), walk(cfg, PRT_LEVEL)
    out = []
    for idx, name in d.items():
        m, l = _num(mx.get(idx)), _num(lv.get(idx))
        pct = None
        if m and m > 0 and l is not None and l >= 0:
            pct = round(l / m * 100, 1)
        elif l == -3:
            pct = None
        out.append({"index": idx, "name": str(name), "max": m, "level": l, "pct": pct})
    return out


def uptime_text(ticks):
    if not isinstance(ticks, int):
        return "-"
    s = ticks // 100
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    return f"{d} gün {h} saat" if d else f"{h} saat {s // 60} dk"
