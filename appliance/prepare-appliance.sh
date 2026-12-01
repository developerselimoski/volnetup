#!/usr/bin/env bash
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DIR=/opt/vmmon
OS_USER=volans
ZERO=0; [ "${1:-}" = "--zero" ] && ZERO=1

[ "$(id -u)" -eq 0 ] || { echo "root olarak çalıştırın: sudo bash $0"; exit 1; }
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] || { echo "Bu betik Ubuntu Server içindir"; exit 1; }
[ "${VERSION_ID:-}" = "24.04" ] || echo "!! Uyarı: Ubuntu 24.04 için hazırlandı, bu sürüm: ${VERSION_ID:-?}"
[ -f "$SRC/install.sh" ] || { echo "Paket klasörü bulunamadı ($SRC)"; exit 1; }

echo "=== Volnetup appliance hazırlanıyor ==="
echo "Bu makine OVA şablonu olarak mühürlenecek ve sonunda KAPANACAK."
read -rp "Devam edilsin mi? [e/H]: " ok; [ "${ok,,}" = "e" ] || exit 1

export DEBIAN_FRONTEND=noninteractive
echo "[1/8] Sistem güncelleniyor..."
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
apt-get -y -q install open-vm-tools python3-yaml openssl curl ca-certificates systemd-timesyncd lvm2 >/dev/null

echo "[2/8] Disk alanı genişletiliyor (LVM varsa)..."
if lvs ubuntu-vg/ubuntu-lv >/dev/null 2>&1; then
  lvextend -r -l +100%FREE ubuntu-vg/ubuntu-lv >/dev/null 2>&1 && echo "    kök bölüm tüm diske genişletildi" || echo "    genişletilecek boş alan yok"
fi

echo "[3/8] Docker kuruluyor..."
command -v docker >/dev/null 2>&1 || curl -fsSL https://get.docker.com | sh >/dev/null
systemctl enable --now docker >/dev/null

echo "[4/8] Sunucu kullanıcısı: $OS_USER / Volans"
id "$OS_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo "$OS_USER"
usermod -aG sudo "$OS_USER"
echo "$OS_USER:Volans" | chpasswd
for u in $(awk -F: '$3>=1000 && $3<60000 {print $1}' /etc/passwd); do
  [ "$u" = "$OS_USER" ] && continue
  usermod -L -e 1 "$u" && echo "    kurulum sırasında oluşturulan '$u' kullanıcısı kilitlendi (OVA'da kullanılamaz)"
done

echo "[5/8] Volnetup kuruluyor (imajlar derleniyor, birkaç dakika sürebilir)..."
hostnamectl set-hostname volnetup
grep -q "127.0.1.1" /etc/hosts && sed -i 's/^127\.0\.1\.1.*/127.0.1.1\tvolnetup/' /etc/hosts || echo -e "127.0.1.1\tvolnetup" >> /etc/hosts
if [ -f "$DIR/docker-compose.yml" ]; then
  (cd "$DIR" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
fi
rm -f "$DIR/.env" "$DIR/app.env" "$DIR/.firstboot-done" "$DIR/.setup-done"
VOLNETUP_APPLIANCE=1 bash "$SRC/install.sh"
touch "$DIR/.appliance"
install -m 755 "$DIR/appliance/volnetup-dhcp" /usr/local/sbin/volnetup-dhcp
install -m 644 "$DIR/appliance/volnetup-firstboot.service" /etc/systemd/system/volnetup-firstboot.service
systemctl daemon-reload
systemctl enable volnetup-firstboot >/dev/null 2>&1

echo "[6/8] Test: panel ve Guacamole yanıt veriyor mu?"
code=$(curl -skL -o /dev/null -w '%{http_code}' https://127.0.0.1/healthz || true)
[ "$code" = "200" ] || { echo "!! Panel yanıt vermedi (HTTP $code). Mühürleme yapılmadı. Kontrol: docker logs vmmon-app"; exit 1; }
echo "    panel çalışıyor (https://127.0.0.1/healthz -> HTTP 200)"
gcode=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8092/guacamole/ || true)
[ "$gcode" = "200" ] || { echo "!! Guacamole yanıt vermedi (HTTP $gcode). Mühürleme yapılmadı. Kontrol: docker logs vmmon-guacamole"; exit 1; }
echo "    Guacamole çalışıyor (http://127.0.0.1:8092/guacamole -> HTTP 200)"
GSET=$(cd "$DIR" && docker compose exec -T app python -c "from db import DB; print(DB().get_setting('guac_url') or '')" | tr -d '\r')
[ -n "$GSET" ] || { echo "!! Volnetup Guacamole ayarı yapılamadı. Mühürleme yapılmadı. Kontrol: sudo bash $DIR/guacamole/guac-init.sh"; exit 1; }
echo "    Volnetup -> Guacamole bağlantısı ayarlı ($GSET)"

echo "[7/8] Mühürleniyor (veritabanı, anahtarlar, loglar temizleniyor)..."
cd "$DIR"
systemctl stop vmmon-hostagent
docker compose down -v --remove-orphans >/dev/null       # veritabanı ilk açılışta boş olarak yeniden oluşur
docker image inspect vmmon:latest mysql:8.4 guacamole/guacd:1.5.5 guacamole/guacamole:1.5.5 >/dev/null    # imajlar OVA içinde kalır
[ -s guacamole/initdb.sql ] || { echo "!! Guacamole şeması (guacamole/initdb.sql) yok"; exit 1; }
rm -f guacamole/guacadmin.txt
rm -f .env app.env certs/vmmon.key certs/vmmon.crt .firstboot-done .setup-done
rm -f hostctl/*.json; rm -rf hostctl-backup/*
rm -f secrets/vcenter.json; echo '{}' > secrets/vcenter.json; chown 10001 secrets/vcenter.json; chmod 400 secrets/vcenter.json
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/01-volnetup.yaml <<NP
network:
  version: 2
  ethernets:
    lan:
      match: {name: "e*"}
      dhcp4: true
NP
chmod 600 /etc/netplan/01-volnetup.yaml
[ -d /etc/cloud ] && touch /etc/cloud/cloud-init.disabled
rm -f /etc/systemd/timesyncd.conf.d/volnetup.conf
timedatectl set-timezone Europe/Istanbul || true
printf '\033[H\033[2J\n  Volnetup Monitoring Tool - ilk acilis hazirligi yapiliyor, lutfen bekleyin...\n\n' > /etc/issue
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id; rm -f /var/lib/dbus/machine-id; ln -sf /etc/machine-id /var/lib/dbus/machine-id
apt-get -y -q autoremove >/dev/null; apt-get clean; rm -rf /var/lib/apt/lists/*
journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-time=1s >/dev/null 2>&1
find /var/log -type f \( -name "*.gz" -o -name "*.1" -o -name "*.old" \) -delete
find /var/log -type f -exec truncate -s 0 {} \;
rm -f /root/.bash_history /home/*/.bash_history /root/.lesshst /home/*/.lesshst
rm -rf /tmp/* /var/tmp/*
if [ "$ZERO" = 1 ]; then
  echo "    boş alan sıfırlanıyor (OVA'yı küçültür)..."
  dd if=/dev/zero of=/zero.fill bs=4M status=none 2>/dev/null || true; rm -f /zero.fill; sync
fi
fstrim -av >/dev/null 2>&1 || true

echo "[8/8] Hazır. Makine 10 saniye sonra kapanacak."
echo "     Sonraki adım: vCenter'da bu VM > Template > Export OVF Template (Format: OVA)"
history -c 2>/dev/null || true
sleep 10
poweroff
