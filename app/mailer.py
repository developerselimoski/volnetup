import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import i18n

SMTP_KEYS = ["smtp_host", "smtp_port", "smtp_security", "smtp_user", "smtp_pass",
             "smtp_from", "smtp_to"]


def smtp_config(db):
    rows = db.q("SELECT k, v FROM settings WHERE k LIKE 'smtp_%%'")
    cfg = {r["k"]: r["v"] for r in rows}
    return cfg


def system_lang(db):
    try:
        return i18n.norm(db.get_setting("system_lang", "tr"))
    except Exception:
        return "tr"


def send(db, subject, html, text=None, to=None, cfg=None, lang=None, attachments=None, reply_to=None):
    cfg = cfg if cfg is not None else smtp_config(db)
    lang = i18n.norm(lang) if lang else system_lang(db)
    subject, html = i18n.text(subject, lang), i18n.html(html, lang)
    text = i18n.text(text or "Bu e-posta HTML formatındadır.", lang)
    host = (cfg.get("smtp_host") or "").strip()
    if to is None:
        to = [a.strip() for a in (cfg.get("smtp_to") or "").replace(";", ",").split(",") if a.strip()]
    if not host or not to:
        raise RuntimeError("SMTP ayarları eksik (sunucu veya alıcı yok)")
    port = int(cfg.get("smtp_port") or 587)
    security = cfg.get("smtp_security") or "starttls"
    sender = cfg.get("smtp_from") or cfg.get("smtp_user") or "vmmon@localhost"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="vmmon")
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    if reply_to:
        msg["Reply-To"] = reply_to
    for name, data in attachments or []:
        sub = "png" if name.lower().endswith(".png") else "jpeg"
        msg.add_attachment(data, maintype="image", subtype=sub, filename=name)

    ctx = ssl.create_default_context()
    if (cfg.get("smtp_verify") or "1") == "0":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if security == "ssl":
        s = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
    else:
        s = smtplib.SMTP(host, port, timeout=20)
    try:
        s.ehlo()
        if security == "starttls":
            s.starttls(context=ctx)
            s.ehlo()
        if cfg.get("smtp_user"):
            s.login(cfg["smtp_user"], cfg.get("smtp_pass") or "")
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:
            pass
