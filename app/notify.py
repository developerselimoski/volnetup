from datetime import datetime, timezone

import creds
import i18n
import mailer
from metrics import ENTITY_LABELS, LABELS

SEV_TR = {"warning": "Uyarı", "critical": "Kritik"}


def teams_url(db):
    return creds.decrypt(db.get_setting("teams_url_enc") or "") or ""


def _fmt(v):
    if v is None:
        return "-"
    return f"{v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def _link(db, entity_type, moid):
    base = (db.get_setting("panel_url") or "").rstrip("/")
    if not base:
        return None
    if entity_type == "vm":
        return f"{base}/vm/{moid}"
    if entity_type == "host":
        return f"{base}/host/{moid}"
    if entity_type == "device" and str(moid).startswith("dev:"):
        return f"{base}/devices/{moid[4:]}"
    if entity_type == "license":
        return f"{base}/licenses"
    return f"{base}/alarms"


def post_card(url, title, facts_blocks, actions=None, color="default"):
    import requests
    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True, "color": color}]
    for heading, hcolor, facts in facts_blocks:
        body.append({"type": "TextBlock", "text": heading, "weight": "Bolder", "wrap": True, "color": hcolor,
                     "spacing": "Medium", "separator": True})
        body.append({"type": "FactSet", "facts": [{"title": str(k), "value": str(v)} for k, v in facts]})
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
            "msteams": {"width": "Full"}, "body": body, "actions": actions or []}
    payload = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                   "contentUrl": None, "content": card}]}
    r = requests.post(url, json=payload, timeout=20)
    if r.status_code >= 300:
        raise RuntimeError(f"Teams webhook yanıtı: HTTP {r.status_code} {r.text[:200]}")


def teams_events(db, events):
    url = teams_url(db)
    if not url:
        raise RuntimeError("Teams webhook adresi tanımlı değil")
    lang = mailer.system_lang(db)
    T = lambda s: i18n.text(s, lang)
    opened = [e for e in events if e[0] == "open"]
    closed = [e for e in events if e[0] == "close"]
    crit = any(e[1]["severity"] == "critical" for e in opened)
    parts = []
    if opened:
        parts.append(f"{len(opened)} yeni alarm")
    if closed:
        parts.append(f"{len(closed)} alarm kapandı")
    title = "Volnetup: " + ("KRİTİK - " if crit else "") + ", ".join(parts)
    blocks, actions = [], []
    for kind, rule, a in events[:20]:
        if kind == "open":
            head = f"AÇILDI - {SEV_TR.get(rule['severity'], '')}"
            color = "Attention" if rule["severity"] == "critical" else "Warning"
        else:
            head, color = "KAPANDI" + (f" ({a['note']})" if a.get("note") else ""), "Good"
        if a.get("cond"):
            cond = a["cond"]
        else:
            label = LABELS.get(rule["entity_type"], {}).get(rule["metric"], rule["metric"])
            cond = f"{label} {rule['op']} {_fmt(a.get('threshold', rule['threshold']))}"
        facts = [(T("Nesne"), f"{a['entity_name'] or a['moid']} ({T(ENTITY_LABELS.get(rule['entity_type'], rule['entity_type']))})"),
                 (T("Kural"), T(rule["name"])), (T("Koşul"), T(cond))]
        if a.get("value") is not None and not a.get("cond"):
            facts.append((T("Değer"), _fmt(a["value"])))
        blocks.append((T(head), color, facts))
        link = _link(db, rule["entity_type"], a["moid"])
        if link and len(actions) < 5 and not any(x["url"] == link for x in actions):
            actions.append({"type": "Action.OpenUrl", "title": T("Aç") + f": {a['entity_name'] or a['moid']}"[:40], "url": link})
    if len(events) > 20:
        blocks.append((T(f"... ve {len(events) - 20} olay daha"), "Default", []))
    post_card(url, T(title), blocks, actions, "Attention" if crit else "Default")


def dispatch(db, events):
    if not events:
        return
    stamp = f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC"
    if db.get_setting("smtp_enabled", "0") == "1":
        import alarms
        try:
            alarms.send_events(db, events)
            db.set_setting("mail_last_error", "")
        except Exception as ex:
            db.set_setting("mail_last_error", f"{stamp}: {ex}")
            print(f"[bildirim] e-posta gönderilemedi: {ex}", flush=True)
    if db.get_setting("teams_enabled", "0") == "1":
        try:
            teams_events(db, events)
            db.set_setting("teams_last_error", "")
        except Exception as ex:
            db.set_setting("teams_last_error", f"{stamp}: {ex}")
            print(f"[bildirim] Teams mesajı gönderilemedi: {ex}", flush=True)
