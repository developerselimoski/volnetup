#!/usr/bin/env bash
set -euo pipefail
DIR=${VMMON_DIR:-/opt/vmmon}
cd "$DIR"
GUAC_IMAGE=guacamole/guacamole:1.5.5
set -a; . ./.env; set +a
case ",${COMPOSE_PROFILES:-}," in *,guac,*) ;; *) echo "[guac] Guacamole bu kurulumda kapalı, atlanıyor"; exit 0;; esac
: "${GUAC_DB_PASSWORD:?GUAC_DB_PASSWORD .env içinde yok}"
GUAC_PORT=${GUAC_PORT:-8092}
mkdir -p guacamole; chmod 700 guacamole

if [ ! -s guacamole/initdb.sql ]; then
  echo "[guac] veritabanı şeması üretiliyor..."
  docker run --rm --pull never "$GUAC_IMAGE" /opt/guacamole/bin/initdb.sh --mysql > guacamole/initdb.sql.tmp 2>/dev/null \
    || docker run --rm "$GUAC_IMAGE" /opt/guacamole/bin/initdb.sh --mysql > guacamole/initdb.sql.tmp
  mv guacamole/initdb.sql.tmp guacamole/initdb.sql
fi

sqlroot() { docker compose exec -T -e MYSQL_PWD="$MYSQL_ROOT_PASSWORD" db mysql -uroot "$@"; }
for i in $(seq 1 60); do sqlroot -e "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done

sqlroot <<SQL
CREATE DATABASE IF NOT EXISTS guacamole_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'guacamole_user'@'%' IDENTIFIED BY '${GUAC_DB_PASSWORD}';
ALTER USER 'guacamole_user'@'%' IDENTIFIED BY '${GUAC_DB_PASSWORD}';
GRANT SELECT,INSERT,UPDATE,DELETE ON guacamole_db.* TO 'guacamole_user'@'%';
FLUSH PRIVILEGES;
SQL
N=$(sqlroot -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='guacamole_db' AND table_name='guacamole_user'" | tr -d '\r')
if [ "$N" = "0" ]; then
  echo "[guac] şema yükleniyor..."
  sqlroot guacamole_db < guacamole/initdb.sql
fi

docker compose up -d guacd guacamole >/dev/null 2>&1 || true
NEWPW=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)
OUT=$(docker compose exec -T -e NEWPW="$NEWPW" -e GUAC_PORT="$GUAC_PORT" app python - <<'PY'
import os, time, requests
import creds
from db import wait_for_db
d = wait_for_db()
base = "http://guacamole:8080/guacamole"
ok = False
for _ in range(60):
    try:
        r = requests.post(f"{base}/api/tokens", data={"username": "guacadmin", "password": "guacadmin"}, timeout=5)
        if r.status_code in (200, 401, 403):
            ok = True
            break
    except requests.RequestException:
        pass
    time.sleep(3)
if not ok:
    print("ERR Guacamole yanıt vermedi (docker logs vmmon-guacamole)")
    raise SystemExit(0)
if r.status_code == 200:
    j = r.json()
    tok, ds = j["authToken"], ("mysql" if "mysql" in (j.get("availableDataSources") or []) else j.get("dataSource"))
    pw = os.environ["NEWPW"]
    c = requests.put(f"{base}/api/session/data/{ds}/users/guacadmin/password", params={"token": tok},
                     json={"oldPassword": "guacadmin", "newPassword": pw}, timeout=10)
    if c.status_code >= 300:
        print(f"ERR guacadmin parolası değiştirilemedi ({c.status_code})")
        raise SystemExit(0)
    print("PW " + pw)
    if not d.get_setting("guac_url"):
        d.set_setting("guac_url", base)
        d.set_setting("guac_public_url", "http://{host}:" + os.environ["GUAC_PORT"] + "/guacamole")
        d.set_setting("guac_user", "guacadmin")
        d.set_setting("guac_pass_enc", creds.encrypt(pw))
        d.set_setting("guac_mode", d.get_setting("guac_mode") or "tab")
        d.set_setting("guac_kbd", d.get_setting("guac_kbd") or "tr-tr-qwerty")
        print("SET Volnetup Ayarlar > Guacamole dolduruldu")
else:
    print("OK guacadmin parolası daha önce değiştirilmiş, ayarlara dokunulmadı")
PY
) || true
echo "$OUT" | grep -v '^PW ' | sed 's/^/[guac] /'
PW=$(echo "$OUT" | sed -n 's/^PW //p')
if [ -n "$PW" ]; then
  printf 'Guacamole web arayüzü: http://<sunucu IP>:%s/guacamole\nKullanıcı: guacadmin\nParola: %s\n' "$GUAC_PORT" "$PW" > guacamole/guacadmin.txt
  chmod 600 guacamole/guacadmin.txt
  echo "[guac] guacadmin parolası: $DIR/guacamole/guacadmin.txt"
fi
echo "[guac] Guacamole hazır: http://$(hostname -I | awk '{print $1}'):$GUAC_PORT/guacamole"
