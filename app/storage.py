import base64
import hashlib
import re
import time
from urllib.parse import urlparse

import guest
import snmp

VENDORS = {
    "dell_unity": "Dell Unity / Unity XT",
    "dell_powerstore": "Dell PowerStore",
    "dell_me": "Dell PowerVault ME4 / ME5",
    "dell_powerscale": "Dell PowerScale (Isilon)",
    "dell_dd": "Dell Data Domain / PowerProtect DD (SNMP)",
    "hpe_msa": "HPE MSA",
    "hpe_nimble": "HPE Nimble / Alletra 5000-6000",
    "hpe_primera": "HPE Primera / Alletra 9000 / 3PAR",
    "hpe_storeonce": "HPE StoreOnce",
}
DEFAULT_PORT = {"hpe_nimble": 5392, "dell_powerscale": 8080}
SNMP_ONLY = {"dell_dd"}
PARTS = {"stor_health": "Sistem sağlığı ve alarmlar", "stor_cap": "Havuz doluluk", "stor_disk": "Disk sağlığı",
         "stor_hw": "Denetleyici / güç / fan"}
RANK = {"ok": 0, "unknown": 1, "warn": 2, "crit": 3}


def worst(*sts):
    sts = [s for s in sts if s]
    return max(sts, key=lambda s: RANK.get(s, 1)) if sts else "ok"


def tr(v, d=1):
    return f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def gb(b):
    if b is None:
        return "-"
    return f"{tr(b / 1024 ** 4, 2)} TB" if b >= 1024 ** 4 else f"{tr(b / 1024 ** 3, 0)} GB"


def _empty(vendor, source="REST API"):
    return {"vendor": vendor, "model": "", "name": "", "version": "", "source": source, "health": ("unknown", ""),
            "pools": [], "disks": [], "hw": [], "alerts": []}


class Api:

    def __init__(self, dev, vendor):
        import requests
        import urllib3
        urllib3.disable_warnings()
        self.rq = requests
        self.s = requests.Session()
        self.s.verify = False
        self.s.headers["User-Agent"] = "Volnetup"
        url = (dev.get("web_url") or "").strip().rstrip("/")
        u = urlparse(url if url.lower().startswith(("http://", "https://")) else "https://" + dev["address"])
        port = u.port or DEFAULT_PORT.get(vendor)
        self.base = f"{u.scheme}://{u.hostname}" + (f":{port}" if port else "")
        self.user, self.pw = dev.get("_user"), dev.get("_pass")
        if not self.user or not self.pw:
            raise guest.GuestError("Depolama sistemi için kullanıcı adı ve parola gerekli (cihaz kimlik bilgisi)")

    def req(self, method, path, ok=(200,), **kw):
        kw.setdefault("timeout", 25)
        try:
            r = self.s.request(method, self.base + path, **kw)
        except self.rq.exceptions.ConnectionError:
            raise guest.GuestError(f"{self.base} adresine bağlanılamadı")
        except self.rq.exceptions.Timeout:
            raise guest.GuestError(f"{self.base}{path} zaman aşımı")
        if r.status_code in (401, 403):
            raise guest.GuestError(f"Giriş reddedildi (HTTP {r.status_code}): kullanıcı adı / parola ya da yetki")
        if r.status_code not in ok:
            raise guest.GuestError(f"{path}: HTTP {r.status_code} {r.text[:150]}")
        return r

    def get(self, path, **kw):
        r = self.req("GET", path, **kw)
        try:
            return r.json()
        except ValueError:
            raise guest.GuestError(f"{path}: JSON olmayan yanıt ({r.text[:100]})")

    def tryget(self, path, **kw):
        try:
            return self.get(path, **kw)
        except guest.GuestError:
            return None


UNITY_H = {0: ("unknown", "bilinmiyor"), 5: ("ok", "OK"), 7: ("ok", "OK (bilgi)"), 10: ("warn", "Degraded"),
           15: ("warn", "Minor"), 20: ("crit", "Major"), 25: ("crit", "Critical"), 30: ("crit", "Non-recoverable")}


def _uh(h):
    v = (h or {}).get("value")
    st, txt = UNITY_H.get(v, ("unknown", str(v)))
    desc = ((h or {}).get("descriptions") or [""])[0]
    return st, (desc or txt)


def unity(dev):
    a = Api(dev, "dell_unity")
    a.s.auth = (a.user, a.pw)
    a.s.headers.update({"X-EMC-REST-CLIENT": "true", "Accept": "application/json"})

    def inst(t, fields):
        j = a.get(f"/api/types/{t}/instances", params={"fields": fields, "compact": "true", "per_page": 2000})
        return [e.get("content") or {} for e in j.get("entries") or []]

    out = _empty("dell_unity")
    sysr = (inst("system", "name,model,health") or [{}])[0]
    out.update(name=sysr.get("name") or "", model=sysr.get("model") or "")
    try:
        out["version"] = (inst("installedSoftwareVersion", "version") or [{}])[0].get("version") or ""
    except guest.GuestError:
        pass
    out["health"] = _uh(sysr.get("health"))
    for p in inst("pool", "name,sizeTotal,sizeUsed,health"):
        out["pools"].append({"name": p.get("name"), "total": p.get("sizeTotal"), "used": p.get("sizeUsed"),
                             "status": _uh(p.get("health"))[0]})
    for d in inst("disk", "name,health"):
        st, txt = _uh(d.get("health"))
        out["disks"].append({"name": d.get("name"), "status": st, "text": txt})
    for t, lbl in (("storageProcessor", "SP"), ("powerSupply", "PSU"), ("fan", "Fan"), ("battery", "Batarya"),
                   ("lcc", "LCC"), ("dae", "DAE")):
        try:
            for x in inst(t, "name,health"):
                st, txt = _uh(x.get("health"))
                out["hw"].append({"name": x.get("name") or lbl, "status": st, "text": txt})
        except guest.GuestError:
            pass
    try:
        for x in inst("alert", "severity,message,state,isAcknowledged"):
            sev = x.get("severity")
            if x.get("state") == 2 or x.get("isAcknowledged"):
                continue
            if sev is not None and sev <= 3:
                out["alerts"].append({"status": "crit", "text": x.get("message") or ""})
            elif sev == 4:
                out["alerts"].append({"status": "warn", "text": x.get("message") or ""})
    except guest.GuestError:
        pass
    return out


def powerstore(dev):
    a = Api(dev, "dell_powerstore")
    a.s.auth = (a.user, a.pw)
    a.s.headers["Accept"] = "application/json"
    out = _empty("dell_powerstore")
    r = a.req("GET", "/api/rest/login_session")
    tok = r.headers.get("DELL-EMC-TOKEN")
    if tok:
        a.s.headers["DELL-EMC-TOKEN"] = tok
    cl = a.tryget("/api/rest/cluster", params={"select": "id,name,state"}) or [{}]
    ap = a.tryget("/api/rest/appliance", params={"select": "id,name,model"}) or []
    out["name"] = (cl[0] or {}).get("name") or ""
    out["model"] = ", ".join(x.get("model") or "" for x in ap)
    sw = a.tryget("/api/rest/software_installed", params={"select": "release_version,is_cluster"}) or []
    out["version"] = next((x.get("release_version") for x in sw if x.get("is_cluster")), "") or \
        (sw[0].get("release_version") if sw else "")
    state = (cl[0] or {}).get("state") or ""
    out["health"] = ("ok" if state in ("Configured", "") else "warn", f"Cluster: {state or '-'}")
    for x in ap:
        try:
            m = a.req("POST", "/api/rest/metrics/generate", json={"entity": "space_metrics_by_appliance",
                                                                  "entity_id": x["id"], "interval": "Five_Mins"}).json()
            last = m[-1] if m else {}
            out["pools"].append({"name": x.get("name") or x["id"], "total": last.get("physical_total"),
                                 "used": last.get("physical_used"), "status": "ok"})
        except (guest.GuestError, ValueError, KeyError):
            pass
    hw = a.get("/api/rest/hardware", params={"select": "name,type,lifecycle_state", "limit": 2000})
    for h in hw:
        ls = h.get("lifecycle_state") or ""
        st = "ok" if ls in ("Healthy", "Empty", "Uninitialized") else "crit" if ls in ("Failed", "Disconnected",
                                                                                       "Prepare_Failed") else "warn"
        item = {"name": f"{h.get('type')}: {h.get('name')}", "status": st, "text": ls}
        if h.get("type") == "Drive":
            if ls != "Empty":
                out["disks"].append(item)
        elif h.get("type") in ("Node", "Fan", "Power_Supply", "Battery", "IO_Module", "Base_Enclosure",
                               "Expansion_Enclosure", "Expansion_Module", "DIMM"):
            out["hw"].append(item)
    al = a.tryget("/api/rest/alert", params={"select": "severity,description_l10n,state", "state": "eq.ACTIVE",
                                             "limit": 500}) or []
    for x in al:
        sev = x.get("severity")
        if sev in ("Critical", "Major"):
            out["alerts"].append({"status": "crit", "text": x.get("description_l10n") or ""})
        elif sev == "Minor":
            out["alerts"].append({"status": "warn", "text": x.get("description_l10n") or ""})
    return out


ME_H = {0: "ok", 1: "warn", 2: "crit", 3: "unknown", 4: "ok"}


def _me_login(a):
    a.s.headers["datatype"] = "json"
    tries = [("/api/login", {"Authorization": "Basic " + base64.b64encode(f"{a.user}:{a.pw}".encode()).decode()}),
             ("/api/login/" + hashlib.sha256(f"{a.user}_{a.pw}".encode()).hexdigest(), {}),
             ("/api/login/" + hashlib.md5(f"{a.user}_{a.pw}".encode()).hexdigest(), {})]
    last = None
    for path, hdr in tries:
        try:
            r = a.s.get(a.base + path, headers=hdr, timeout=20)
        except a.rq.exceptions.RequestException as e:
            raise guest.GuestError(f"{a.base} adresine bağlanılamadı ({str(e)[:80]})")
        key = None
        try:
            st = (r.json().get("status") or [{}])[0]
            if st.get("return-code") == 1 or st.get("response-type") == "Success":
                key = st.get("response")
            last = st.get("response")
        except (ValueError, AttributeError):
            m = re.search(r'name="response"[^>]*>([^<]+)<', r.text or "")
            rc = re.search(r'name="return-code"[^>]*>(-?\d+)<', r.text or "")
            if m and rc and rc.group(1) == "1":
                key = m.group(1)
        if key:
            a.s.headers["sessionKey"] = key
            a.s.cookies.set("wbisessionkey", key)
            return
    raise guest.GuestError(f"Giriş başarısız: {last or 'kullanıcı adı / parola'}")


def me_msa(dev, vendor):
    a = Api(dev, vendor)
    _me_login(a)
    out = _empty(vendor)

    def show(what, key):
        j = a.tryget(f"/api/show/{what}") or {}
        return j.get(key) or []

    s = (show("system", "system") or [{}])[0]
    out.update(name=s.get("system-name") or "", model=s.get("product-id") or "")
    ver = (show("versions", "versions") or [{}])[0]
    out["version"] = ver.get("bundle-version") or ver.get("sc-fw") or ""
    out["health"] = (ME_H.get(s.get("health-numeric"), "unknown"),
                     (s.get("health") or "") + (f" · {s.get('health-reason')}" if s.get("health-reason") else ""))
    pools = show("pools", "pools")
    if pools:
        for p in pools:
            tot, av = p.get("total-size-numeric"), p.get("total-avail-numeric")
            if tot is not None and av is not None:
                out["pools"].append({"name": p.get("name"), "total": int(tot) * 512, "used": (int(tot) - int(av)) * 512,
                                     "status": ME_H.get(p.get("health-numeric"), "ok")})
    else:
        for v in show("vdisks", "virtual-disks"):
            tot, fr = v.get("size-numeric"), v.get("freespace-numeric")
            if tot is not None and fr is not None:
                out["pools"].append({"name": v.get("name"), "total": int(tot) * 512, "used": (int(tot) - int(fr)) * 512,
                                     "status": ME_H.get(v.get("health-numeric"), "ok")})
    for d in show("disks", "drives"):
        out["disks"].append({"name": d.get("location") or d.get("durable-id"), "status": ME_H.get(d.get("health-numeric"), "unknown"),
                             "text": (d.get("health") or "") + (f" · {d.get('health-reason')}" if d.get("health-reason") else "")})
    for what, key, lbl in (("controllers", "controllers", "Denetleyici"), ("power-supplies", "power-supplies", "PSU"),
                           ("fans", "fan", "Fan"), ("enclosures", "enclosures", "Kasa")):
        for x in show(what, key):
            out["hw"].append({"name": f"{lbl} {x.get('durable-id') or x.get('name') or ''}".strip(),
                              "status": ME_H.get(x.get("health-numeric"), "unknown"), "text": x.get("health") or ""})
    return out


def powerscale(dev):
    a = Api(dev, "dell_powerscale")
    a.s.auth = (a.user, a.pw)
    out = _empty("dell_powerscale")
    cfg = a.get("/platform/1/cluster/config")
    out.update(name=cfg.get("name") or "", version=((cfg.get("onefs_version") or {}).get("release") or ""))
    out["model"] = "PowerScale / Isilon"
    for p in (a.tryget("/platform/1/storagepool/storagepools") or {}).get("storagepools") or []:
        u = p.get("usage") or {}
        tot, used = u.get("total_bytes") or u.get("usable_bytes"), u.get("used_bytes")
        if tot:
            out["pools"].append({"name": p.get("name"), "total": int(tot), "used": int(used or 0),
                                 "status": "warn" if p.get("health_flags") else "ok"})
    nodes = (a.tryget("/platform/3/cluster/nodes") or {}).get("nodes") or []
    bad_nodes = 0
    for n in nodes:
        lnn = n.get("lnn")
        st = n.get("status") or {}
        for d in n.get("drives") or []:
            ui = (d.get("ui_state") or "").upper()
            if ui in ("EMPTY", ""):
                continue
            dst = "ok" if ui in ("HEALTHY", "L3", "JOURNAL") else "warn" if ui in ("SMARTFAIL", "STALLED", "NEW", "PREPARING") else "crit"
            out["disks"].append({"name": f"Node {lnn} / bay {d.get('bay')}", "status": dst, "text": ui})
        for ps in (st.get("powersupplies") or {}).get("supplies") or []:
            ok = ps.get("good") in (True, "Good", "good")
            out["hw"].append({"name": f"Node {lnn} PSU {ps.get('id') or ''}", "status": "ok" if ok else "crit",
                              "text": ps.get("status") or ("Good" if ok else "Fault")})
        if (n.get("state") or {}).get("readonly", {}).get("enabled") or (n.get("state") or {}).get("smartfail", {}).get("smartfailed"):
            bad_nodes += 1
    h = a.tryget("/platform/1/statistics/current", params={"key": "cluster.health", "devid": "all"})
    hv = None
    try:
        hv = int(((h or {}).get("stats") or [{}])[0].get("value"))
    except (TypeError, ValueError):
        pass
    if hv is not None:
        out["health"] = ({0: "ok", 1: "warn", 2: "crit", 3: "warn"}.get(hv, "unknown"),
                         {0: "OK", 1: "Attention", 2: "Down", 3: "Read-only"}.get(hv, str(hv)))
    else:
        out["health"] = ("warn" if bad_nodes else "ok", f"{len(nodes)} node" + (f", {bad_nodes} sorunlu" if bad_nodes else ""))
    ev = a.tryget("/platform/3/event/eventgroup-occurrences", params={"resolved": "false", "ignore": "false", "limit": 200})
    for e in (ev or {}).get("eventgroups") or []:
        sev = (e.get("severity") or "").lower()
        if sev in ("critical", "emergency"):
            out["alerts"].append({"status": "crit", "text": e.get("message") or ""})
        elif sev == "warning":
            out["alerts"].append({"status": "warn", "text": e.get("message") or ""})
    return out


def nimble(dev):
    a = Api(dev, "hpe_nimble")
    r = a.req("POST", "/v1/tokens", ok=(200, 201), json={"data": {"username": a.user, "password": a.pw}})
    a.s.headers["X-Auth-Token"] = (r.json().get("data") or {}).get("session_token") or ""
    out = _empty("hpe_nimble")
    try:
        arrays = a.get("/v1/arrays/detail").get("data") or []
        grp = (a.tryget("/v1/groups/detail") or {}).get("data") or [{}]
        out.update(name=grp[0].get("name") or (arrays[0].get("name") if arrays else ""),
                   model=", ".join(x.get("extended_model") or x.get("model") or "" for x in arrays),
                   version=(arrays[0].get("version") if arrays else "") or grp[0].get("version_current") or "")
        bad = [x for x in arrays if (x.get("status") or "reachable") not in ("reachable", "ok")]
        out["health"] = ("crit" if bad else "ok", ", ".join(f"{x.get('name')}: {x.get('status')}" for x in arrays))
        for p in (a.tryget("/v1/pools/detail") or {}).get("data") or []:
            tot = p.get("capacity")
            used = p.get("usage") if p.get("usage") is not None else (tot - p.get("free_space")) if tot and p.get("free_space") is not None else None
            if tot:
                out["pools"].append({"name": p.get("name"), "total": tot, "used": used, "status": "ok"})
        for d in (a.tryget("/v1/disks/detail") or {}).get("data") or []:
            state, raid = (d.get("state") or "").lower(), (d.get("raid_state") or "").lower()
            if state in ("absent", "void", "empty"):
                continue
            st = "crit" if state in ("failed", "removed", "foreign") or raid in ("failed", "faulty") else \
                "warn" if raid in ("resynchronizing", "rebuilding", "degraded") else "ok"
            out["disks"].append({"name": f"{d.get('shelf_location') or ''} slot {d.get('slot')}".strip(), "status": st,
                                 "text": f"{state} / {raid}".strip(" /")})
        for sh in (a.tryget("/v1/shelves/detail") or {}).get("data") or []:
            for k, lbl in (("psu_overall_status", "PSU"), ("fan_overall_status", "Fan"), ("temp_overall_status", "Sıcaklık")):
                v = (sh.get(k) or "").lower()
                if v:
                    out["hw"].append({"name": f"{sh.get('serial') or 'Kasa'} {lbl}", "status": "ok" if v in ("ok", "normal") else "crit", "text": v})
            for c in sh.get("ctrlrs") or []:
                v = (c.get("ctrlr_state") or c.get("state") or "").lower()
                if v:
                    out["hw"].append({"name": f"Denetleyici {c.get('ctrlr_side') or ''}".strip(), "status": "ok" if v in ("active", "standby", "ok") else "crit", "text": v})
        for x in (a.tryget("/v1/alarms/detail") or {}).get("data") or []:
            if (x.get("status") or "open") != "open":
                continue
            sev = (x.get("severity") or "").lower()
            if sev == "critical":
                out["alerts"].append({"status": "crit", "text": x.get("activity") or x.get("description") or ""})
            elif sev == "warning":
                out["alerts"].append({"status": "warn", "text": x.get("activity") or x.get("description") or ""})
    finally:
        try:
            tok = a.s.headers.get("X-Auth-Token")
            if tok:
                a.s.delete(a.base + "/v1/tokens/" + tok, timeout=5)
        except Exception:
            pass
    return out


def primera(dev):
    a = Api(dev, "hpe_primera")
    try:
        r = a.req("POST", "/api/v1/credentials", ok=(200, 201), json={"user": a.user, "password": a.pw})
    except guest.GuestError as e:
        if "bağlanılamadı" in str(e) and not urlparse(a.base).port:
            a.base += ":8080"
            r = a.req("POST", "/api/v1/credentials", ok=(200, 201), json={"user": a.user, "password": a.pw})
        else:
            raise
    key = r.json().get("key")
    a.s.headers["X-HP3PAR-WSAPI-SessionKey"] = key
    out = _empty("hpe_primera")
    try:
        s = a.get("/api/v1/system")
        out.update(name=s.get("name") or "", model=s.get("model") or "", version=s.get("systemVersion") or "")
        tot, free = s.get("totalCapacityMiB"), s.get("freeCapacityMiB")
        failed = s.get("failedCapacityMiB") or 0
        cap = a.tryget("/api/v1/capacity") or {}
        allc = cap.get("allCapacity") or {}
        if allc.get("totalMiB"):
            tot, free, failed = allc.get("totalMiB"), allc.get("freeMiB"), allc.get("failedMiB") or failed
        if tot:
            out["pools"].append({"name": "Toplam fiziksel kapasite", "total": tot * 1024 ** 2,
                                 "used": (tot - (free or 0)) * 1024 ** 2, "status": "warn" if failed else "ok"})
        for k, lbl in (("FCCapacity", "FC diskler"), ("SSDCapacity", "SSD"), ("NLCapacity", "NL diskler")):
            c = cap.get(k) or {}
            if c.get("totalMiB") and k != "allCapacity" and len([x for x in ("FCCapacity", "SSDCapacity", "NLCapacity") if (cap.get(x) or {}).get("totalMiB")]) > 1:
                out["pools"].append({"name": lbl, "total": c["totalMiB"] * 1024 ** 2,
                                     "used": (c["totalMiB"] - (c.get("freeMiB") or 0)) * 1024 ** 2, "status": "ok"})
        nodes, online = s.get("clusterNodes") or [], s.get("onlineNodes") or []
        missing = [n for n in nodes if n not in online]
        out["health"] = ("crit" if missing else "ok",
                         f"{len(online)}/{len(nodes)} node çevrimiçi" + (f" · kapalı: {missing}" if missing else "") +
                         (f" · arızalı kapasite {gb(failed * 1024 ** 2)}" if failed else ""))
        for n in nodes:
            out["hw"].append({"name": f"Node {n}", "status": "ok" if n in online else "crit", "text": "online" if n in online else "offline"})
        PD = {1: ("ok", "normal"), 2: ("warn", "degraded"), 3: ("ok", "new"), 4: ("crit", "failed"), 99: ("unknown", "unknown")}
        for d in (a.tryget("/api/v1/disks") or {}).get("members") or []:
            st, txt = PD.get(d.get("state"), ("unknown", str(d.get("state"))))
            pos = d.get("position") or {}
            out["disks"].append({"name": f"{d.get('id')} ({pos.get('cage')}:{pos.get('magazine')}:{pos.get('diskPos')})"
                                 if pos else str(d.get("id")), "status": st, "text": txt})
    finally:
        try:
            a.s.delete(a.base + "/api/v1/credentials/" + key, timeout=5)
        except Exception:
            pass
    return out


def _walk(j, path=""):
    if isinstance(j, dict):
        for k, v in j.items():
            yield from _walk(v, f"{path}.{k}" if path else k)
    elif isinstance(j, list):
        for i, v in enumerate(j[:200]):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, j


def storeonce(dev):
    a = Api(dev, "hpe_storeonce")
    a.s.headers["Accept"] = "application/json"
    tok = None
    for body in ({"username": a.user, "password": a.pw, "grant_type": "password"}, {"username": a.user, "password": a.pw}):
        try:
            r = a.s.post(a.base + "/pml/login/authenticate", json=body, timeout=20)
            if r.status_code in (200, 201):
                tok = (r.json() or {}).get("access_token")
                if tok:
                    break
        except (a.rq.exceptions.RequestException, ValueError):
            pass
    if tok:
        a.s.headers["Authorization"] = "Bearer " + tok
    else:
        a.s.auth = (a.user, a.pw)
    out = _empty("hpe_storeonce")
    got = False
    info = a.tryget("/api/v1/management-services/system/information") or {}
    if info:
        got = True
        out.update(name=info.get("hostname") or info.get("name") or "", model=info.get("productName") or info.get("model") or "StoreOnce",
                   version=info.get("softwareVersion") or info.get("version") or "")
    for path in ("/api/v1/management-services/local-storage/overview", "/api/v1/data-services/cluster/capacity",
                 "/api/v1/management-services/storage/overview"):
        j = a.tryget(path)
        if not j:
            continue
        got = True
        flat = {k.split(".")[-1].lower(): v for k, v in _walk(j) if isinstance(v, (int, float))}
        tot = next((flat[k] for k in ("capacitybytes", "totalcapacitybytes", "totalbytes", "localcapacitybytes", "usablecapacitybytes") if flat.get(k)), None)
        free = next((flat[k] for k in ("freebytes", "freecapacitybytes", "freespacebytes", "localfreebytes") if flat.get(k) is not None), None)
        used = next((flat[k] for k in ("usedbytes", "usedcapacitybytes", "diskbytes") if flat.get(k) is not None), None)
        if tot:
            out["pools"].append({"name": "Yerel depolama", "total": tot, "used": used if used is not None else (tot - free if free is not None else None), "status": "ok"})
            break
    health = []
    for path in ("/api/v1/management-services/system/health", "/api/v1/management-services/hardware/health",
                 "/api/v1/data-services/cat/stores"):
        j = a.tryget(path)
        if not j:
            continue
        got = True
        for k, v in _walk(j):
            kl = k.lower()
            if isinstance(v, str) and (kl.endswith("healthlevel") or kl.endswith("health") or kl.endswith("status")):
                lv = v.lower()
                st = "crit" if lv in ("critical", "failed", "fault", "error", "major") else \
                    "warn" if lv in ("warning", "degraded", "minor") else None
                if st:
                    health.append((st, f"{k}: {v}"))
    if not got:
        raise guest.GuestError("StoreOnce REST API yanıt vermedi (StoreOnce 4.x ve yönetici hesabı gerekli)")
    if health:
        st = worst(*[h[0] for h in health])
        out["health"] = (st, "; ".join(h[1] for h in health[:5]))
    else:
        out["health"] = ("ok", "Sorun bildirilmedi")
    return out


DD = {"fs": "1.3.6.1.4.1.19746.1.3.2.1.1", "disk": "1.3.6.1.4.1.19746.1.6.1.1.1",
      "psu": "1.3.6.1.4.1.19746.1.1.1.1.1.1", "fan": "1.3.6.1.4.1.19746.1.1.3.1.1.1",
      "alerts": "1.3.6.1.4.1.19746.1.4.1.1.1", "model": "1.3.6.1.4.1.19746.1.13.1.4.0",
      "version": "1.3.6.1.4.1.19746.1.13.1.2.0"}
DD_DISK = {1: ("ok", "ok"), 2: ("unknown", "unknown"), 3: ("ok", "absent"), 4: ("crit", "failed"), 5: ("ok", "spare"),
           6: ("ok", "available"), 8: ("warn", "raid reconstruction"), 9: ("warn", "copy reconstruction"), 10: ("ok", "system")}


def _table(cfg, base):
    rows = {}
    for rest, v in snmp.walk(cfg, base).items():
        col, _, idx = rest.partition(".")
        if col.isdigit() and idx:
            rows.setdefault(idx, {})[int(col)] = v
    return rows


def _n(v):
    m = re.search(r"-?\d+(?:\.\d+)?", str(v if v is not None else ""))
    return float(m.group(0)) if m else None


def datadomain(dev):
    cfg = dev.get("_snmp")
    if not cfg:
        raise guest.GuestError("Data Domain için SNMP gerekli (3. adım)")
    out = _empty("dell_dd", "SNMP")
    info = snmp.sysinfo(cfg)
    out["name"] = info.get("name") or ""
    v = snmp.get(cfg, [DD["model"], DD["version"]])
    out["model"], out["version"] = str(v.get(DD["model"]) or "Data Domain"), str(v.get(DD["version"]) or "")
    fs = _table(cfg, DD["fs"])
    if not fs:
        raise guest.GuestError("DATA-DOMAIN-MIB yanıt vermedi (cihazda SNMP ve MIB erişimi açık olmalı)")
    for r in fs.values():
        name = str(r.get(3) or "")
        size, used = _n(r.get(4)), _n(r.get(5))
        if size and name.startswith("/data") and "post-comp" in name:
            out["pools"].append({"name": name, "total": size * 1024 ** 3, "used": (used or 0) * 1024 ** 3, "status": "ok"})
    if not out["pools"]:
        for r in fs.values():
            size, used = _n(r.get(4)), _n(r.get(5))
            if size:
                out["pools"].append({"name": str(r.get(3) or ""), "total": size * 1024 ** 3, "used": (used or 0) * 1024 ** 3, "status": "ok"})
    for idx, r in _table(cfg, DD["disk"]).items():
        st, txt = DD_DISK.get(int(_n(r.get(8)) or 2), ("unknown", str(r.get(8))))
        if txt == "absent":
            continue
        out["disks"].append({"name": f"{r.get(1) or ''}.{r.get(2) or idx}".strip("."), "status": st, "text": txt})
    for base, lbl, col, okv in ((DD["psu"], "PSU", 4, {1}), (DD["fan"], "Fan", 6, {1})):
        for idx, r in _table(cfg, base).items():
            sv = int(_n(r.get(col)) or 0)
            if sv == 0:
                continue
            out["hw"].append({"name": f"{lbl} {r.get(3) or idx}", "status": "ok" if sv in okv else "crit", "text": "ok" if sv in okv else f"durum {sv}"})
    for r in _table(cfg, DD["alerts"]).values():
        sev, txt = str(r.get(4) or "").upper(), str(r.get(3) or "")
        if sev in ("CRITICAL", "EMERGENCY", "ALERT"):
            out["alerts"].append({"status": "crit", "text": txt})
        elif sev in ("WARNING", "ERROR"):
            out["alerts"].append({"status": "warn", "text": txt})
    out["health"] = ("ok", "SNMP yanıt veriyor")
    return out


DRIVERS = {"dell_unity": unity, "dell_powerstore": powerstore, "dell_me": lambda d: me_msa(d, "dell_me"),
           "dell_powerscale": powerscale, "dell_dd": datadomain, "hpe_msa": lambda d: me_msa(d, "hpe_msa"),
           "hpe_nimble": nimble, "hpe_primera": primera, "hpe_storeonce": storeonce}


def data(dev, ctx, vendor):
    if "stor" in ctx:
        if ctx["stor"] is None:
            raise guest.GuestError(ctx["stor_err"])
        return ctx["stor"]
    if vendor not in DRIVERS:
        raise guest.GuestError("Depolama sistemi markası/modeli seçilmemiş")
    try:
        ctx["stor"] = DRIVERS[vendor](dev)
    except guest.GuestError as e:
        ctx["stor"], ctx["stor_err"] = None, str(e)
        raise
    except snmp.SnmpError as e:
        ctx["stor"], ctx["stor_err"] = None, str(e)
        raise guest.GuestError(str(e))
    except Exception as e:
        ctx["stor"], ctx["stor_err"] = None, f"{VENDORS.get(vendor)}: beklenmeyen yanıt ({e.__class__.__name__}: {str(e)[:120]})"
        raise guest.GuestError(ctx["stor_err"])
    return ctx["stor"]


def _items_eval(items, what):
    if not items:
        return "unknown", None, f"{what} bilgisi alınamadı"
    bad = [x for x in items if x["status"] in ("warn", "crit")]
    if not bad:
        return "ok", len(items), f"{len(items)} {what.lower()} sağlıklı"
    st = worst(*[x["status"] for x in bad])
    return st, len(items) - len(bad), f"Sorunlu {what.lower()}: " + ", ".join(f"{x['name']} ({x['text']})" for x in bad[:10]) + \
        (f" (+{len(bad) - 10})" if len(bad) > 10 else "")


def evaluate(dev, ctx, t, vendor, warn, crit):
    d = data(dev, ctx, vendor)
    tag = f" [{d['model'] or VENDORS.get(vendor)}]"
    if t == "stor_health":
        st, txt = d["health"]
        al = d["alerts"]
        if al:
            st = worst(st, *[x["status"] for x in al])
            txt = (txt + " · " if txt else "") + f"{len(al)} aktif alarm: " + "; ".join(x["text"][:120] for x in al[:3])
        return st, None, (txt or "OK") + tag
    if t == "stor_cap":
        pools = [p for p in d["pools"] if p.get("total")]
        if not pools:
            return "unknown", None, "Havuz/kapasite bilgisi alınamadı" + tag
        worst_pct, parts, st = None, [], "ok"
        for p in pools:
            pct = (p["used"] or 0) / p["total"] * 100
            worst_pct = pct if worst_pct is None else max(worst_pct, pct)
            lv = "crit" if crit is not None and pct >= crit else "warn" if warn is not None and pct >= warn else "ok"
            st = worst(st, lv, p.get("status") if p.get("status") in ("warn", "crit") else None)
            parts.append(f"{p['name']}: %{tr(pct)} ({gb(p['used'])} / {gb(p['total'])})")
        return st, round(worst_pct, 1), " · ".join(parts) + tag
    if t == "stor_disk":
        st, v, msg = _items_eval(d["disks"], "Disk")
        return st, v, msg + tag
    if t == "stor_hw":
        st, v, msg = _items_eval(d["hw"], "Donanım bileşeni")
        return st, v, msg + tag
    return "unknown", None, "Bilinmeyen depolama kontrolü"


def discover(dev, vendor):
    ctx = {}
    try:
        d = data(dev, ctx, vendor)
    except guest.GuestError as e:
        return {"ok": False, "msg": str(e)}
    pools = [p for p in d["pools"] if p.get("total")]
    return {"ok": True, "vendor": VENDORS.get(vendor), "name": d["name"], "model": d["model"], "version": d["version"],
            "health": d["health"][1] or d["health"][0], "alerts": len(d["alerts"]),
            "pools": [{"name": p["name"], "pct": round((p["used"] or 0) / p["total"] * 100, 1), "total": gb(p["total"])} for p in pools],
            "disks": len(d["disks"]), "bad_disks": len([x for x in d["disks"] if x["status"] in ("warn", "crit")]),
            "hw": len(d["hw"]), "bad_hw": len([x for x in d["hw"] if x["status"] in ("warn", "crit")])}
