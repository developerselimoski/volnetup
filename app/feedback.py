import base64
import html
import os
import re
import socket

import mailer

CATS = {"feature": "Yeni özellik", "improve": "İyileştirme", "bug": "Hata", "question": "Soru"}
PRIOS = {"blocker": "İşimi engelliyor", "slows": "Sık kullanıyorum, işimi yavaşlatıyor", "nice": "Olsa güzel olur"}
MAX_IMG = 1024 * 1024
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^[0-9+()\-.\s]{5,25}$")
_T = "==QbvNmLslWYtdGQsl2ZtlGblNXY"


def _to():
    env = (os.environ.get("FEEDBACK_TO") or "").strip()
    return [env] if env else [base64.b64decode(_T[::-1]).decode()]


def image_type(b):
    if b.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if b.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    return None


def clean(data):
    g = lambda k, n: str(data.get(k) or "").strip()[:n]
    f = {"name": g("name", 120), "email": g("email", 190), "phone": g("phone", 25), "category": g("category", 16),
         "priority": g("priority", 16), "subject": g("subject", 200), "message": g("message", 8000)}
    if not f["name"]:
        raise ValueError("Ad soyad gerekli")
    if not EMAIL_RE.match(f["email"]):
        raise ValueError("Geçerli bir e-posta adresi girin")
    if f["phone"] and not PHONE_RE.match(f["phone"]):
        raise ValueError("Geçersiz telefon numarası")
    if f["category"] not in CATS:
        raise ValueError("Tür seçin")
    if f["priority"] not in PRIOS:
        raise ValueError("Önem seçin")
    if not f["subject"]:
        raise ValueError("Kısa başlık gerekli")
    if not f["message"]:
        raise ValueError("Açıklama gerekli")
    img, img_name = None, None
    raw = data.get("image")
    if raw:
        try:
            img = base64.b64decode(str(raw).split(",", 1)[-1], validate=True)
        except ValueError:
            raise ValueError("Ekran görüntüsü okunamadı")
        if len(img) > MAX_IMG:
            raise ValueError("Ekran görüntüsü en fazla 1 MB olabilir")
        kind = image_type(img)
        if not kind:
            raise ValueError("Ekran görüntüsü PNG ya da JPG olmalı")
        base = re.sub(r"[^\w.\-]", "_", str(data.get("image_name") or "ekran"))[:80].rsplit(".", 1)[0] or "ekran"
        img_name = f"{base}.{'png' if kind == 'png' else 'jpg'}"
    return f, img, img_name


def _row(k, v):
    return (f"<tr><td style='padding:6px 12px 6px 0;color:#6b7587;white-space:nowrap;vertical-align:top'>{k}</td>"
            f"<td style='padding:6px 0'>{v}</td></tr>")


def send_row(db, r):
    e = lambda s: html.escape(str(s or ""))
    page = r.get("page") or ""
    body = (f"<div style='font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1d2533'>"
            f"<h2 style='margin:0 0 4px'>{e(r['subject'])}</h2>"
            f"<p style='margin:0 0 14px;color:#6b7587'>{e(CATS.get(r['category']))} · {e(PRIOS.get(r['priority']))}</p>"
            f"<div style='white-space:pre-wrap;border-left:3px solid #2f6fdf;padding:8px 12px;background:#f4f6f9'>{e(r['message'])}</div>"
            f"<table style='margin-top:14px;border-collapse:collapse'>"
            + _row("Ad soyad", e(r["name"])) + _row("E-posta", f"<a href='mailto:{e(r['email'])}'>{e(r['email'])}</a>")
            + (_row("Telefon", e(r["phone"])) if r.get("phone") else "")
            + _row("Volnetup kullanıcısı", e(r.get("username")))
            + _row("Sayfa", e(page))
            + _row("Sunucu", e(r.get("server") or socket.gethostname()))
            + _row("Tarih (UTC)", e(r.get("created_at")))
            + (_row("Ekran görüntüsü", e(r["image_name"]) + " (ekte)") if r.get("image") else "")
            + "</table></div>")
    text = (f"{r['subject']}\n{CATS.get(r['category'])} / {PRIOS.get(r['priority'])}\n\n{r['message']}\n\n"
            f"Ad soyad: {r['name']}\nE-posta: {r['email']}\nTelefon: {r.get('phone') or '-'}\n"
            f"Kullanıcı: {r.get('username')}\nSayfa: {page}\n")
    att = [(r["image_name"], r["image"])] if r.get("image") else None
    mailer.send(db, f"[Volnetup Talep] {CATS.get(r['category'])}: {r['subject']}", body, text=text, to=_to(),
                lang="tr", attachments=att, reply_to=r["email"])


def retry_pending(db, limit=5):
    for r in db.q("SELECT * FROM feedback WHERE sent_at IS NULL AND tries < 20 ORDER BY id LIMIT %s", (limit,)):
        try:
            send_row(db, r)
            db.x("UPDATE feedback SET sent_at=UTC_TIMESTAMP(), error=NULL, image=NULL WHERE id=%s", (r["id"],))
        except Exception as ex:
            db.x("UPDATE feedback SET tries=tries+1, error=%s WHERE id=%s", (str(ex)[:500], r["id"]))
