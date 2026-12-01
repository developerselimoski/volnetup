import base64
import re
import secrets

import requests
import urllib3

import creds

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CONSOLE_USER = "volnetup-console"
PREFIX = "Volnetup - "
KEYBOARDS = {"tr-tr-qwerty": "Türkçe Q", "en-us-qwerty": "İngilizce (ABD)", "de-de-qwertz": "Almanca",
             "fr-fr-azerty": "Fransızca", "failsafe": "Unicode (failsafe)"}


class GuacError(Exception):
    pass


def config(db):
    g = lambda k, d="": db.get_setting(k, d) or d
    url = g("guac_url").strip().rstrip("/")
    return {"url": url, "public_url": (g("guac_public_url").strip().rstrip("/") or url), "user": g("guac_user"),
            "pass": creds.decrypt(g("guac_pass_enc")) if g("guac_pass_enc") else "", "mode": g("guac_mode", "tab"),
            "kbd": g("guac_kbd", "tr-tr-qwerty"), "verify": g("guac_verify", "0") == "1"}


def enabled(db):
    return bool(db.get_setting("guac_url") and db.get_setting("guac_user") and db.get_setting("guac_pass_enc"))


class Api:
    def __init__(self, cfg):
        if not cfg["url"]:
            raise GuacError("Guacamole adresi tanımlı değil (Ayarlar → Guacamole)")
        self.cfg, self.base = cfg, cfg["url"]
        self.s = requests.Session()
        self.s.verify = cfg["verify"]
        self.token, self.ds = None, None

    def _req(self, method, path, **kw):
        url = f"{self.base}/api{path}"
        try:
            r = self.s.request(method, url, params={"token": self.token} if self.token else None, timeout=15, **kw)
        except requests.RequestException as e:
            raise GuacError(f"Guacamole'e ulaşılamadı ({self.base}): {e.__class__.__name__}")
        if r.status_code >= 400:
            try:
                msg = r.json().get("message") or r.text[:200]
            except ValueError:
                msg = r.text[:200]
            raise GuacError(f"Guacamole hatası ({r.status_code}): {msg}")
        try:
            return r.json() if r.content else None
        except ValueError:
            raise GuacError(f"Guacamole yanıtı okunamadı. Adres doğru mu? (örn. http://sunucu:8092/guacamole)")

    def _candidates(self):
        b = self.base
        out = [b]
        if b.endswith("/guacamole"):
            out.append(b[:-len("/guacamole")])
        else:
            out.append(b + "/guacamole")
        return out

    def login(self, user, pw):
        tried, r = [], None
        for base in self._candidates():
            try:
                r = self.s.post(f"{base}/api/tokens", data={"username": user, "password": pw}, timeout=15)
            except requests.RequestException as e:
                raise GuacError(f"Guacamole'e ulaşılamadı ({base}): {e.__class__.__name__}")
            tried.append(f"{base} → {r.status_code}")
            if r.status_code == 404 or "json" not in (r.headers.get("Content-Type") or "") and r.status_code < 400:
                continue
            self.base = base
            break
        else:
            raise GuacError("Guacamole API bulunamadı (" + "; ".join(tried) + "). Ayarlar → Guacamole'deki adresi "
                            "Guacamole giriş sayfasının adresiyle aynı yazın, örn. http://172.16.9.230:8092/guacamole")
        if r.status_code in (401, 403):
            raise GuacError("Guacamole girişi başarısız: kullanıcı adı ya da parola hatalı")
        if r.status_code >= 400:
            raise GuacError(f"Guacamole hatası ({r.status_code}) · {self.base}/api/tokens")
        try:
            j = r.json()
        except ValueError:
            raise GuacError(f"Guacamole yanıtı okunamadı ({self.base}/api/tokens)")
        self.token = j["authToken"]
        avail = j.get("availableDataSources") or [j.get("dataSource")]
        self.ds = next((d for d in ("mysql", "postgresql", "sqlserver") if d in avail), j.get("dataSource"))
        return j

    def admin(self):
        return self.login(self.cfg["user"], self.cfg["pass"])


def _split_user(u):
    if "\\" in u:
        dom, usr = u.split("\\", 1)
        return usr, dom
    return u, ""


def _params(kind, address, cred, kbd):
    if kind == "windows":
        p = {"hostname": address, "port": "3389", "security": "any", "ignore-cert": "true",
             "resize-method": "display-update", "server-layout": kbd, "enable-font-smoothing": "true"}
        if cred:
            usr, dom = _split_user(cred["username"])
            p.update({"username": usr, "password": cred["password"] or ""})
            if dom:
                p["domain"] = dom
        return "rdp", p
    p = {"hostname": address, "port": "22", "font-size": "11"}
    if cred:
        p["username"] = cred["username"]
        if cred.get("private_key"):
            p["private-key"] = cred["private_key"]
        if cred.get("password"):
            p["password" if not cred.get("private_key") else "passphrase"] = cred["password"]
    return "ssh", p


def _ensure_console_user(db, api):
    pw = creds.decrypt(db.get_setting("guac_console_pass_enc")) if db.get_setting("guac_console_pass_enc") else ""
    try:
        api._req("GET", f"/session/data/{api.ds}/users/{CONSOLE_USER}")
        exists = True
    except GuacError:
        exists = False
    if not exists or not pw:
        pw = secrets.token_urlsafe(24)
        body = {"username": CONSOLE_USER, "password": pw, "attributes": {"disabled": "", "expired": ""}}
        if exists:
            api._req("PUT", f"/session/data/{api.ds}/users/{CONSOLE_USER}", json=body)
        else:
            api._req("POST", f"/session/data/{api.ds}/users", json=body)
        db.set_setting("guac_console_pass_enc", creds.encrypt(pw))
    return pw


def _find_conn(api, name):
    tree = api._req("GET", f"/session/data/{api.ds}/connectionGroups/ROOT/tree") or {}
    stack = [tree]
    while stack:
        g = stack.pop()
        for c in g.get("childConnections") or []:
            if c.get("name") == name:
                return c["identifier"]
        stack.extend(g.get("childConnectionGroups") or [])
    return None


def test(cfg):
    api = Api(cfg)
    j = api.admin()
    return f"Bağlantı başarılı · {api.base} · {j.get('username')} · veri kaynağı {api.ds}", api.base


def open_vm(db, vm):
    cfg = config(db)
    mon = db.one("SELECT * FROM vm_monitor WHERE moid=%s", (vm["moid"],)) or {}
    os_s = (vm.get("guest_os") or "").lower()
    kind = mon.get("os_type") or ("windows" if "windows" in os_s else "linux" if re.search(
        r"linux|ubuntu|debian|centos|red hat|rhel|rocky|alma|suse|fedora|photon|oracle", os_s) else None)
    if not kind:
        raise GuacError("VM'in işletim sistemi bilinmiyor (Windows ya da Linux olmalı)")
    address = (mon.get("address") or vm.get("ip") or "").strip()
    if not address:
        raise GuacError("VM'in IP adresi yok (VMware Tools çalışmıyor olabilir). VM izleme ayarlarından adres girebilirsiniz.")
    cred = creds.get(db, mon.get("credential_id")) if mon.get("credential_id") else None
    if cred and cred["kind"] not in (("windows",) if kind == "windows" else ("linux", "device")):
        cred = None
    proto, params = _params(kind, address, cred, cfg["kbd"])

    api = Api(cfg)
    api.admin()
    if api.base != cfg["url"]:
        if cfg["public_url"] == cfg["url"]:
            cfg["public_url"] = api.base
        db.set_setting("guac_url", api.base)
        cfg["url"] = api.base
    console_pw = _ensure_console_user(db, api)
    name = PREFIX + (vm["name"] or vm["moid"])[:100]
    body = {"parentIdentifier": "ROOT", "name": name, "protocol": proto, "parameters": params,
            "attributes": {"max-connections": "", "max-connections-per-user": ""}}
    row = db.one("SELECT conn_id FROM vm_console WHERE moid=%s", (vm["moid"],))
    cid = row["conn_id"] if row else None
    if cid:
        try:
            api._req("PUT", f"/session/data/{api.ds}/connections/{cid}", json=body)
        except GuacError:
            cid = None
    if not cid:
        cid = _find_conn(api, name)
        if cid:
            api._req("PUT", f"/session/data/{api.ds}/connections/{cid}", json=body)
        else:
            cid = api._req("POST", f"/session/data/{api.ds}/connections", json=body)["identifier"]
        db.x("REPLACE INTO vm_console (moid, conn_id, updated_at) VALUES (%s,%s,UTC_TIMESTAMP())", (vm["moid"], cid))
    perms = api._req("GET", f"/session/data/{api.ds}/users/{CONSOLE_USER}/permissions") or {}
    if "READ" not in (perms.get("connectionPermissions") or {}).get(str(cid), []):
        api._req("PATCH", f"/session/data/{api.ds}/users/{CONSOLE_USER}/permissions",
                 json=[{"op": "add", "path": f"/connectionPermissions/{cid}", "value": "READ"}])

    user_api = Api(cfg)
    user_api.login(CONSOLE_USER, console_pw)
    ident = base64.b64encode(f"{cid}\0c\0{api.ds}".encode()).decode()
    return {"url": f"{cfg['public_url']}/#/client/{ident}?token={user_api.token}", "mode": cfg["mode"],
            "protocol": proto, "address": address, "cred": cred["name"] if cred else None}
