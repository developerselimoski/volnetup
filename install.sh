#!/usr/bin/env bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DIR=/opt/vmmon
APP_UID=10001

[ "$(id -u)" -eq 0 ] || { echo "Bu betik root olarak çalıştırılmalı: sudo bash $0"; exit 1; }
APPLIANCE=${VOLNETUP_APPLIANCE:-0}   # 1 = OVA şablonu hazırlanıyor (soru sorulmaz, ilk kurulum sihirbazı açılır)

echo "=== VMMON kurulumu ==="
FIRST=1
[ -f "$DIR/.env" ] && FIRST=0

if ! command -v docker >/dev/null 2>&1; then
  echo "[*] Docker kuruluyor..."
  curl -fsSL https://get.docker.com | sh
fi
docker compose version >/dev/null 2>&1 || { echo "docker compose eklentisi bulunamadı"; exit 1; }

mkdir -p "$DIR"/{certs,secrets}
chmod 700 "$DIR"
cp -r "$SRC/app" "$SRC/hostagent" "$SRC/guacamole" "$SRC/Dockerfile" "$SRC/docker-compose.yml" "$SRC/requirements.txt" "$SRC/install.sh" "$DIR/"
[ -d "$SRC/appliance" ] && cp -r "$SRC/appliance" "$DIR/"
rm -rf "$DIR/app/__pycache__"
cd "$DIR"

if [ ! -f secrets/vcenter.json ] && [ "$APPLIANCE" = 1 ]; then
  echo '{}' > secrets/vcenter.json      # vCenter ilk kurulum sihirbazında eklenir
fi
if [ ! -f secrets/vcenter.json ]; then
  read -rp "vCenter adresi (IP veya FQDN): " VC_HOST
  read -rp "vCenter kullanıcı adı (örn. vmmon@vsphere.local): " VC_USER
  read -rsp "vCenter şifresi: " VC_PASS; echo
  VC_HOST="$VC_HOST" VC_USER="$VC_USER" VC_PASS="$VC_PASS" python3 - <<'PY'
import json, os
json.dump({"host": os.environ["VC_HOST"].strip(), "port": 443,
           "user": os.environ["VC_USER"].strip(), "password": os.environ["VC_PASS"]},
          open("secrets/vcenter.json", "w"))
PY
fi
chown "$APP_UID" secrets/vcenter.json
chmod 400 secrets/vcenter.json

if [ "$FIRST" = 1 ]; then
  if [ "$APPLIANCE" = 1 ]; then
    PORT=443; RAW=7; ROLL=365
  else
    read -rp "Panel HTTPS portu [8444]: " PORT; PORT=${PORT:-8444}
    read -rp "Ham veri (20 sn) kaç gün saklansın? [7]: " RAW; RAW=${RAW:-7}
    read -rp "5 dakikalık özet kaç gün saklansın? [365]: " ROLL; ROLL=${ROLL:-365}
  fi
  DBP=$(openssl rand -hex 20); ROOTP=$(openssl rand -hex 20); SK=$(openssl rand -hex 32)
  cat > .env <<EOF
HTTPS_PORT=$PORT
MYSQL_DATABASE=vmmon
MYSQL_USER=vmmon
MYSQL_PASSWORD=$DBP
MYSQL_ROOT_PASSWORD=$ROOTP
EOF
  cat > app.env <<EOF
DB_NAME=vmmon
DB_USER=vmmon
DB_PASS=$DBP
SECRET_KEY=$SK
RETENTION_RAW_DAYS=$RAW
RETENTION_ROLLUP_DAYS=$ROLL
COLLECT_INTERVAL=20
DISPLAY_TZ=Europe/Istanbul
EOF
  chmod 600 app.env
  chmod 600 .env
fi
if ! grep -q '^COMPOSE_PROFILES=.*guac' .env; then
  printf 'COMPOSE_PROFILES=guac\nGUAC_PORT=8092\nGUAC_DB_PASSWORD=%s\n' "$(openssl rand -hex 20)" >> .env
fi
PORT=$(grep '^HTTPS_PORT=' .env | cut -d= -f2)
GUAC_ON=0; grep -q '^COMPOSE_PROFILES=.*guac' .env && GUAC_ON=1
GUAC_PORT=$(grep '^GUAC_PORT=' .env | cut -d= -f2 || true); GUAC_PORT=${GUAC_PORT:-8092}

if [ ! -f certs/vmmon.crt ]; then
  echo "[*] Self-signed sertifika oluşturuluyor..."
  IP=$(hostname -I | awk '{print $1}')
  openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
    -keyout certs/vmmon.key -out certs/vmmon.crt \
    -subj "/CN=$(hostname -f 2>/dev/null || hostname)" \
    -addext "subjectAltName=DNS:$(hostname),DNS:$(hostname -f 2>/dev/null || hostname),IP:$IP" >/dev/null 2>&1
fi
chown "$APP_UID" certs/vmmon.key certs/vmmon.crt
chmod 400 certs/vmmon.key

mkdir -p hostctl hostctl-backup
chown "$APP_UID" hostctl; chmod 755 hostctl; chmod 700 hostctl-backup
python3 -c "import yaml" 2>/dev/null || apt-get install -y python3-yaml >/dev/null
cat > /etc/systemd/system/vmmon-hostagent.service <<EOF
[Unit]
Description=VMMON host agent (hostname / network / panel port settings from the panel)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 $DIR/hostagent/vmmon-hostagent.py
Restart=always
RestartSec=5
Environment=VMMON_HOSTCTL=$DIR/hostctl VMMON_BACKUP_DIR=$DIR/hostctl-backup VMMON_CERTS=$DIR/certs VMMON_DIR=$DIR

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable vmmon-hostagent >/dev/null 2>&1
systemctl restart vmmon-hostagent
echo "[*] Sunucu yardımcı servisi (vmmon-hostagent) çalışıyor"

echo "[*] Konteynerler oluşturuluyor (ilk seferde birkaç dakika sürebilir)..."
docker compose build app
if [ "$GUAC_ON" = 1 ]; then echo "[*] Guacamole imajları indiriliyor..."; docker compose pull guacd guacamole; fi
docker compose up -d
echo "[*] Uygulamanın hazır olması bekleniyor..."
for i in $(seq 1 60); do
  st=$(docker inspect -f '{{.State.Health.Status}}' vmmon-app 2>/dev/null || echo none)
  [ "$st" = "healthy" ] && break
  sleep 5
done
[ "$st" = "healthy" ] || { echo "Uygulama başlamadı. Kontrol: docker logs vmmon-app"; exit 1; }
docker compose restart collector >/dev/null
if [ "$GUAC_ON" = 1 ]; then bash "$DIR/guacamole/guac-init.sh"; fi

USERS=$(docker compose exec -T app python -c "from db import DB; print(DB().one('SELECT COUNT(*) n FROM users')['n'])" | tr -d '\r')
if [ "$USERS" = "0" ] && [ "$APPLIANCE" = 1 ]; then
  bash "$DIR/appliance/volnetup-seed-admin.sh"
elif [ "$USERS" = "0" ]; then
  read -rp "Panel yönetici kullanıcı adı [admin]: " AU; AU=${AU:-admin}
  while true; do
    read -rsp "Panel yönetici şifresi (en az 8 karakter): " AP; echo
    [ ${#AP} -ge 8 ] && break
    echo "Şifre çok kısa."
  done
  printf '%s\n' "$AP" | docker compose exec -T app python manage.py set-user "$AU" admin
fi

[ "$APPLIANCE" = 1 ] || echo "[*] vCenter bağlantıları test ediliyor..."
[ "$APPLIANCE" = 1 ] || docker compose exec -T app python - <<'PY' || true
import vc
from db import DB
d = DB()
rows = d.q("SELECT id, name FROM vcenters WHERE enabled=1 ORDER BY id")
if not rows:
    print("!! Tanımlı vCenter yok. Panelde Ayarlar > vCenter sekmesinden ekleyin.")
for r in rows:
    try:
        print(f"vCenter OK: {r['name']} -> {vc.conn(r['id']).get().content.about.fullName}")
    except Exception as e:
        print(f"!! {r['name']}: bağlanılamadı ({vc.fault_message(e)}). Panelde Ayarlar > vCenter'dan düzeltin.")
PY

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null && echo "[*] UFW: $PORT/tcp izni eklendi"
  if [ "$GUAC_ON" = 1 ]; then ufw allow "$GUAC_PORT/tcp" >/dev/null && echo "[*] UFW: $GUAC_PORT/tcp (Guacamole) izni eklendi"; fi
fi

echo
echo "=== Kurulum tamamlandı ==="
echo "Panel: https://$(hostname -I | awk '{print $1}'):$PORT"
if [ "$GUAC_ON" = 1 ]; then echo "Guacamole: http://$(hostname -I | awk '{print $1}'):$GUAC_PORT/guacamole  (guacadmin parolası: $DIR/guacamole/guacadmin.txt)"; fi
echo "Loglar: docker logs -f vmmon-collector   |   docker logs -f vmmon-app"
