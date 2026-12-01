import json
import os
import re
import time

import requests

REPO = os.environ.get("VOLNETUP_UPDATE_REPO", "developerselimoski/volnetup")
HERE = os.path.dirname(os.path.abspath(__file__))
CHECK_EVERY = 7 * 86400


def current():
    try:
        with open(os.path.join(HERE, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "?"


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4])


def check(db):
    try:
        r = requests.get(f"https://api.github.com/repos/{REPO}/releases/latest", timeout=20,
                         headers={"Accept": "application/vnd.github+json", "User-Agent": "volnetup"})
    except requests.RequestException as e:
        raise RuntimeError(f"GitHub'a ulaşılamadı: {e.__class__.__name__}")
    if r.status_code == 404:
        info = {"tag": None, "checked": time.time(), "error": None}
    elif r.status_code != 200:
        raise RuntimeError(f"GitHub yanıtı: HTTP {r.status_code}")
    else:
        j = r.json()
        info = {"tag": j.get("tag_name"), "name": j.get("name") or j.get("tag_name"), "notes": (j.get("body") or "")[:6000],
                "published": j.get("published_at"), "url": j.get("html_url"), "checked": time.time(), "error": None}
    db.set_setting("update_latest", json.dumps(info, ensure_ascii=False))
    return info


def latest(db):
    try:
        return json.loads(db.get_setting("update_latest") or "{}")
    except ValueError:
        return {}


def available(db):
    info = latest(db)
    return bool(info.get("tag")) and vtuple(info["tag"]) > vtuple(current())


def maybe_check(db):
    info = latest(db)
    if time.time() - float(info.get("checked") or 0) < CHECK_EVERY:
        return
    try:
        check(db)
    except Exception as e:
        info["checked"] = time.time()
        info["error"] = str(e)
        db.set_setting("update_latest", json.dumps(info, ensure_ascii=False))
