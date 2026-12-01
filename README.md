# Volnetup

**Volnetup Monitoring Tool**: VMware vCenter/ESXi, Windows ve Linux sunucular ve ağ cihazları için ücretsiz, Türkçe/İngilizce izleme aracı. Volans Yazılım tarafından geliştirilmektedir.

Volnetup, vCenter'daki her sanal makinenin performansını 20 saniyede bir ölçer, sunucuların içindeki servisleri ve firewall, switch, NAS, UPS, yazıcı gibi cihazları düzenli olarak kontrol eder, sorun olduğunda e-posta ile alarm verir. Sunuculara ajan kurulmaz; veriler vCenter API'si, WinRM, SSH, SNMP ve marka API'leri ile toplanır.

Web sitesi: <https://volnetup.com>

---

## Özellikler

**VMware izleme**
- VM, host ve datastore için CPU, CPU Ready, RAM, ballooning, swap, disk gecikmesi, IOPS ve ağ trafiği (20 sn aralıkla)
- 1 saatten 1 yıla kadar grafikler; ham veri 7 gün, 5 dakikalık özet 1 yıl saklanır
- Birden fazla vCenter ya da tek başına ESXi host
- VM işlemleri: aç, kapat, yeniden başlat, askıya al, snapshot al / geri dön / sil
- Windows ve Linux logoları, Excel'e aktarma, filtre ve sıralama

**VM içi izleme**
- Windows: WinRM (5985/5986) ya da VMware Tools; Linux: SSH
- Servis, TCP port, disk doluluk, CPU ve RAM kontrolleri
- Sunucu rolüne göre (DC, DNS, SQL, IIS, RDS, Veeam, yazdırma, dosya…) hazır kontrol önerileri
- WinRM'i panelden uzaktan etkinleştirme

**Ağ cihazları ve hazır şablonlar**
- Sihirbazla cihaz ekleme: ping, TCP port, web arayüzü, SSL sertifika süresi, SSH, SNMP v2c/v3
- Cihaz türüne göre şablonlar:
  - Firewall: cihazdan internet erişimi (SSH ile ping), FortiGate WAN, SD-WAN ve her port için ayrı kontrol (FortiGate API ya da SNMP)
  - Switch / router: bağlı portlar, CPU, RAM, çalışma süresi
  - NAS: RAID / volume, disk sağlığı, sıcaklık (Synology ve QNAP; SNMP ve web API)
  - UPS: şebeke / batarya, batarya durumu, şarj, kalan süre (UPS-MIB, APC)
  - Yazıcı: kağıt, sıkışma, kapak, toner seviyesi
  - Fiziksel sunucu: Dell iDRAC ve HPE iLO donanım sağlığı
- Kimlik bilgileri Ayarlar'dan seçilebilir ya da cihaza özel girilebilir; giriş bilgisi gereken kontroller bilgi girilmeden eklenmez

**Panel ve kullanım**
- Sürükle-bırak widget'lı genel bakış ekranı: taşıma, köşeden boyutlandırma, widget ekleme/kaldırma; toplam CPU/RAM, VM/host grafiği, cihaz durum özeti
- VM ve cihaz favorileri, Favoriler sayfası
- **VM ekranına bağlanma**: Apache Guacamole ile tek tıkla Windows VM'lere RDP, Linux VM'lere SSH (yeni sekme ya da popup)
- Her sayfada **Talep** düğmesi: yeni özellik, iyileştirme, hata, soru; en fazla 1 MB ekran görüntüsü
- Alarm kuralları, VM bazında eşik / kapsam / sessize alma / ek alıcı; e-posta bildirimleri
- Günlük, haftalık, aylık raporlar; PDF, CSV, Excel
- Yönetici, operatör ve izleyici rolleri; işlem kayıtları
- Türkçe ve İngilizce arayüz (kullanıcı başına), açık ve koyu tema

**Sanal cihaz (OVA)**
- Ubuntu Server 24.04 LTS + Docker; ilk açılışta tarayıcıdan 7 adımlı kurulum sihirbazı
- Hostname, IP, DNS, NTP, saat dilimi, web portu ve e-posta ayarları panelden yönetilir; yanlış ağ ayarı onaylanmazsa otomatik geri alınır

---

## Mimari

```
                     ┌──────────────────────────── Volnetup sunucusu (Docker) ───────────────────────────┐
 Tarayıcı ──HTTPS──▶ │ vmmon-app        Flask + gunicorn, web paneli (8443 → HTTPS_PORT, varsayılan 443)  │
 Tarayıcı ──HTTP───▶ │ vmmon-guacamole  Apache Guacamole web (8080 → GUAC_PORT, varsayılan 8092)          │
                     │ vmmon-guacd      Guacamole bağlantı servisi (RDP / SSH)                            │
                     │ vmmon-collector  vCenter envanter ve performans toplayıcı, alarmlar, e-posta       │
                     │ vmmon-monitor    VM içi ve ağ cihazı kontrolleri                                   │
                     │ vmmon-db         MySQL 8.4 (vmmon ve guacamole_db veritabanları)                   │
                     └───────────────────────────────────────────────────────────────────────────────────┘
                       vmmon-hostagent (systemd, host üzerinde): hostname / IP / port / NTP değişiklikleri
```

| Volnetup'tan çıkan | Port | Ne için |
|---|---|---|
| vCenter / ESXi | TCP 443 | Envanter, performans, VM işlemleri, VMware Tools |
| Windows VM'ler | TCP 5985 / 5986, 3389 | WinRM ile VM içi izleme; RDP ile VM ekranı |
| Linux VM'ler | TCP 22 | SSH ile VM içi izleme ve VM ekranı |
| Ağ cihazları | UDP 161, TCP 22 / 443 | SNMP, SSH, FortiGate / Synology / QNAP API |
| E-posta sunucusu | TCP 587 / 465 / 25 | Alarm bildirimleri |
| NTP sunucusu | UDP 123 | Saat eşitleme |

| Volnetup'a gelen | Port | Ne için |
|---|---|---|
| Yöneticiler | TCP 443 (değiştirilebilir) | Web paneli |
| Yöneticiler | TCP 8092 | VM ekranı (Guacamole) |

---

## Gereksinimler

- VMware vSphere (vCenter Server ya da tek başına ESXi; vSphere 7.0 ile test edildi)
- Sanal makine: 2 vCPU, 4 GB RAM, 40 GB disk, 1 ağ kartı (VMXNET3)
- Ubuntu Server 24.04 LTS (OVA'da hazır gelir)
- vCenter kullanıcısı: sadece izleme için **Read-only** yeterli. VM işlemleri için güç ve snapshot yetkileri, VMware Tools ile VM içi izleme için **Guest operations** yetkisi gerekir.

---

## Kurulum

### OVA ile (önerilen)

1. vSphere Client → **Deploy OVF Template** ile OVA'yı içe aktarın ve VM'i açın.
2. İlk açılışta Volnetup bu kopyaya özel parolaları, gizli anahtarı ve sertifikayı üretir (1-3 dk). Konsol ekranında web adresi görünür.
3. Tarayıcıda `https://<IP adresi>` açın; kurulum sihirbazı başlar (varsayılan giriş `admin` / `Volans`, sihirbazda değiştirilir).
4. Sihirbaz bitince sunucu yeniden başlar ve seçilen IP ve portla açılır.

Ağa ulaşılamazsa VM konsolunda `volans` kullanıcısıyla giriş yapıp `sudo volnetup-dhcp` çalıştırın; ağ kartı DHCP'ye döner.

### Mevcut bir Ubuntu sunucusuna

```
tar xzf volnetup-<sürüm>.tar.gz
sudo bash vmmon/install.sh
```

Betik Docker'ı (yoksa) kurar, dosyaları `/opt/vmmon` altına kopyalar, parolaları ve self-signed sertifikayı üretir, Guacamole'ü hazırlar, yönetici hesabını oluşturur ve vCenter bağlantısını test eder.

### OVA şablonu hazırlama

Boş bir Ubuntu Server 24.04 VM'inde (internet erişimi olan):

```
cd /tmp && rm -rf vmmon && tar xzf volnetup-<sürüm>.tar.gz && sudo bash vmmon/appliance/prepare-appliance.sh
```

Betik uygulamayı kurar, paneli ve Guacamole'ü test eder, makineyi mühürler ve kapatır. Ardından vCenter'da **Export OVF Template → OVA** ile dışa aktarılır. Ayrıntılar: [`appliance/OKU-BENI.txt`](appliance/OKU-BENI.txt)

---

## Güncelleme

Yeni paketi sunucuya kopyalayıp:

```
sudo bash vmmon/install.sh
```

Veriler, parolalar ve kullanıcılar korunur. Sadece uygulama kodunu değiştirmek için `/opt/vmmon/app` klasörünü yenisiyle değiştirip `sudo docker compose up -d --build` çalıştırmak da yeterlidir (kod imajın içine kopyalanır).

---

## Klasör yapısı

```
vmmon/
├── app/                    Uygulama (Flask)
│   ├── web.py              Web paneli ve API
│   ├── collector.py        vCenter toplayıcı (envanter, performans, alarmlar)
│   ├── monitor.py          VM içi ve cihaz kontrolleri
│   ├── vc.py, guest.py     vCenter, WinRM, SSH, VMware Tools bağlantıları
│   ├── devices.py, devplus.py, snmp.py   Ağ cihazları, şablonlar, SNMP
│   ├── guac.py             Guacamole entegrasyonu
│   ├── alarms.py, mailer.py, report.py, xlsx_export.py
│   ├── feedback.py         Talep formu
│   ├── i18n.py, i18n_en.py Türkçe → İngilizce çeviri
│   ├── schema.sql, init_db.py
│   ├── templates/, static/
│   └── manage.py           Komut satırı yönetim aracı (kullanıcı / parola)
├── hostagent/              Host üzerindeki ayar servisi (vmmon-hostagent)
├── guacamole/              Guacamole veritabanı ve ayar betiği (guac-init.sh)
├── appliance/              OVA hazırlama ve ilk açılış betikleri
├── docker-compose.yml, Dockerfile, requirements.txt
└── install.sh              Kurulum / güncelleme
```

---

## Yapılandırma

Kurulum, `/opt/vmmon` altında şu dosyaları üretir (depoya **eklenmez**):

| Dosya | İçerik |
|---|---|
| `.env` | `HTTPS_PORT`, MySQL parolaları, `COMPOSE_PROFILES=guac`, `GUAC_PORT`, `GUAC_DB_PASSWORD` |
| `app.env` | `DB_*`, `SECRET_KEY`, `RETENTION_RAW_DAYS`, `RETENTION_ROLLUP_DAYS`, `COLLECT_INTERVAL`, `DISPLAY_TZ` |
| `certs/` | Panel sertifikası (`vmmon.crt`, `vmmon.key`) |
| `secrets/vcenter.json` | İlk kurulumdaki vCenter bilgisi (sonrası panelden yönetilir) |
| `guacamole/guacadmin.txt` | Guacamole yönetici parolası |

Kayıtlı parolalar (vCenter, kimlik bilgileri, SMTP, Guacamole) veritabanında `SECRET_KEY`'den türetilen anahtarla şifreli saklanır. `SECRET_KEY` değişirse kayıtlı parolaların yeniden girilmesi gerekir.

Diğer ayarlar (vCenter'lar, SMTP, alarm kuralları, izleme aralığı, Guacamole, sistem dili, web portu, ağ) panelden **Ayarlar** sekmelerinde yapılır.

---

## Sık kullanılan komutlar

```
cd /opt/vmmon
sudo docker compose ps
sudo docker logs -f vmmon-app            # web paneli
sudo docker logs -f vmmon-collector      # vCenter toplayıcı ve alarmlar
sudo docker logs -f vmmon-monitor        # VM içi ve cihaz kontrolleri
sudo journalctl -u vmmon-hostagent -f    # hostname / IP / port değişiklikleri
sudo cat /opt/vmmon/guacamole/guacadmin.txt
sudo bash /opt/vmmon/guacamole/guac-init.sh   # Guacamole ayarlarını yeniden hazırla
```

Yönetici parolasını sıfırlama:

```
echo 'YeniParola123' | sudo docker exec -i vmmon-app python manage.py set-user admin admin
```

---

## Lisans

Volnetup ücretsiz olarak dağıtılır; VM, cihaz ya da kullanıcı sayısı sınırı yoktur.
© Volans Yazılım · <https://volansyazilim.com> · destek@volnetup.com

VMware, vSphere ve vCenter, Broadcom Inc.'in ticari markalarıdır.
