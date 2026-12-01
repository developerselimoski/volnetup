import json
import os
import time
import uuid

CTL = os.environ.get("VMMON_HOSTCTL", "/hostctl")


def _read(name):
    try:
        with open(os.path.join(CTL, name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def status():
    s = _read("status.json")
    if not s:
        return {"online": False}
    s["online"] = time.time() - float(s.get("time") or 0) < 30
    return s


def result():
    return _read("result.json")


def update_state():
    return _read("update.json")


def pending():
    s = _read("status.json")
    return (s or {}).get("pending")


def send(action, config=None):
    if not os.path.isdir(CTL):
        raise RuntimeError("Sunucu yardımcı servisi klasörü bağlı değil (kurulum betiğini yeniden çalıştırın)")
    s = status()
    if not s.get("online"):
        raise RuntimeError("Sunucu yardımcı servisi (vmmon-hostagent) çalışmıyor. Sunucuda: "
                           "sudo systemctl status vmmon-hostagent")
    if os.path.exists(os.path.join(CTL, "request.json")):
        raise RuntimeError("Önceki istek henüz işlenmedi, birkaç saniye sonra tekrar deneyin")
    rid = uuid.uuid4().hex
    tmp = os.path.join(CTL, f".req-{rid}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"id": rid, "action": action, "config": config or {}}, f)
    os.replace(tmp, os.path.join(CTL, "request.json"))
    return rid


def wait_result(rid, timeout=100):
    end = time.time() + timeout
    while time.time() < end:
        r = result()
        if r and r.get("id") == rid:
            return r
        time.sleep(0.5)
    return None
