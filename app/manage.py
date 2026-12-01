import sys

from werkzeug.security import generate_password_hash

from db import wait_for_db


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "set-user" or sys.argv[3] not in ("admin", "operator", "viewer"):
        print("Kullanım: echo 'sifre' | python manage.py set-user <kullanici> <admin|operator|viewer>")
        sys.exit(2)
    user, role = sys.argv[2], sys.argv[3]
    pw = sys.stdin.readline().rstrip("\n")
    if len(pw) < 8:
        print("Şifre en az 8 karakter olmalı")
        sys.exit(1)
    db = wait_for_db()
    db.x("INSERT INTO users (username, password_hash, role, active) VALUES (%s,%s,%s,1) "
         "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), role=VALUES(role), active=1",
         (user, generate_password_hash(pw), role))
    print(f"Kullanıcı hazır: {user} ({role})")


if __name__ == "__main__":
    main()
