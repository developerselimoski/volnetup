import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken


def _fernet():
    key = os.environ.get("SECRET_KEY", "")
    if not key:
        raise RuntimeError("SECRET_KEY tanımlı değil")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(("vmmon-creds:" + key).encode()).digest()))


def encrypt(text):
    if text is None or text == "":
        return None
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token):
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise RuntimeError("Kayıtlı şifre çözülemedi (SECRET_KEY değişmiş olabilir); kimlik bilgisini yeniden kaydedin")


def get(db, cred_id):
    if not cred_id:
        return None
    r = db.one("SELECT * FROM credentials WHERE id=%s", (cred_id,))
    if not r:
        return None
    return {"id": r["id"], "name": r["name"], "kind": r["kind"], "username": r["username"],
            "password": decrypt(r["secret_enc"]), "private_key": decrypt(r["key_enc"])}
