#!/usr/bin/env bash
set -euo pipefail
cd /opt/vmmon
docker compose exec -T app python - <<'PY'
from werkzeug.security import generate_password_hash
from db import wait_for_db
d = wait_for_db()
d.x("INSERT INTO users (username, password_hash, role, active) VALUES ('admin',%s,'admin',1) "
    "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), role='admin', active=1",
    (generate_password_hash("Volans"),))
d.set_setting("setup_required", "1")
print("[*] Varsayılan yönetici hazır: admin / Volans (ilk girişte kurulum sihirbazı açılır)")
PY
