#!/usr/bin/env bash
set -uo pipefail
DIR=/opt/vmmon
LOG=/var/log/volnetup-firstboot.log
exec >>"$LOG" 2>&1
echo "=== $(date '+%F %T') ilk açılış başladı ==="
[ -f "$DIR/.firstboot-done" ] && { echo "zaten tamamlanmış"; exit 0; }

ssh-keygen -A && systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true

NIC=$(ls /sys/class/net | grep -Ev '^(lo|docker.*|veth.*|br-.*|virbr.*|tun.*|tap.*|wg.*)$' | head -n1)
if [ -n "$NIC" ]; then
  rm -f /etc/netplan/*.yaml
  cat > /etc/netplan/01-volnetup.yaml <<NP
network:
  version: 2
  ethernets:
    $NIC:
      dhcp4: true
NP
  chmod 600 /etc/netplan/01-volnetup.yaml
  netplan apply || true
  for i in $(seq 1 30); do ip -4 addr show "$NIC" | grep -q 'inet ' && break; sleep 2; done
  echo "ağ kartı: $NIC  IP: $(ip -4 -o addr show "$NIC" | awk '{print $4}')"
fi
hostnamectl set-hostname volnetup 2>/dev/null || true

cd "$DIR"
DBP=$(openssl rand -hex 20); ROOTP=$(openssl rand -hex 20); SK=$(openssl rand -hex 32)
cat > .env <<E1
HTTPS_PORT=443
MYSQL_DATABASE=vmmon
MYSQL_USER=vmmon
MYSQL_PASSWORD=$DBP
MYSQL_ROOT_PASSWORD=$ROOTP
COMPOSE_PROFILES=guac
GUAC_PORT=8092
GUAC_DB_PASSWORD=$(openssl rand -hex 20)
E1
cat > app.env <<E2
DB_NAME=vmmon
DB_USER=vmmon
DB_PASS=$DBP
SECRET_KEY=$SK
RETENTION_RAW_DAYS=7
RETENTION_ROLLUP_DAYS=365
COLLECT_INTERVAL=20
DISPLAY_TZ=Europe/Istanbul
E2
chmod 600 .env app.env
[ -f secrets/vcenter.json ] || echo '{}' > secrets/vcenter.json
chown 10001 secrets/vcenter.json; chmod 400 secrets/vcenter.json

IP=$(hostname -I | awk '{print $1}')
mkdir -p certs
openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -keyout certs/vmmon.key -out certs/vmmon.crt \
  -subj "/CN=volnetup" -addext "subjectAltName=DNS:volnetup${IP:+,IP:$IP}" >/dev/null 2>&1
chown 10001 certs/vmmon.key certs/vmmon.crt; chmod 400 certs/vmmon.key

docker compose down -v --remove-orphans >/dev/null 2>&1 || true
docker compose up -d --no-build --pull never
for i in $(seq 1 90); do
  st=$(docker inspect -f '{{.State.Health.Status}}' vmmon-app 2>/dev/null || echo none)
  [ "$st" = "healthy" ] && break
  sleep 4
done
echo "uygulama durumu: $st"
if [ "$st" != "healthy" ]; then
  echo "!! uygulama başlamadı; bir sonraki açılışta tekrar denenecek"
  exit 1
fi
bash "$DIR/appliance/volnetup-seed-admin.sh"
rm -f "$DIR/guacamole/guacadmin.txt"
bash "$DIR/guacamole/guac-init.sh" || echo "!! Guacamole hazırlanamadı (sonra: sudo bash $DIR/guacamole/guac-init.sh)"
rm -f "$DIR/.setup-done"
touch "$DIR/.firstboot-done"
echo "=== $(date '+%F %T') ilk açılış tamamlandı ==="
