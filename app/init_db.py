import os

import creds
import vc
from db import wait_for_db
from metrics import DEFAULT_RULES, NEW_RULES

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    db = wait_for_db()
    with open(os.path.join(HERE, "schema.sql"), encoding="utf-8") as f:
        sql = f.read()
    for stmt in [s.strip() for s in sql.split(";") if s.strip()]:
        db.x(stmt)
    for table, col, ddl in (
        ("alarm_rules", "scope", "ENUM('all','selected') NOT NULL DEFAULT 'all'"),
        ("users", "lang", "VARCHAR(5) NULL"),
        ("devices", "cred_id", "INT NULL"),
        ("devices", "snmp_cred_id", "INT NULL"),
        ("devices", "api_enabled", "TINYINT(1) NOT NULL DEFAULT 0"),
        ("devices", "api_cred_id", "INT NULL"),
        ("devices", "api_token_enc", "TEXT"),
        ("alarms", "threshold", "DOUBLE NULL"),
        ("alarms", "check_id", "INT NULL"),
        ("alarms", "rule_name", "VARCHAR(255) NULL"),
        ("alarms", "severity", "VARCHAR(16) NULL"),
        ("alarms", "detail", "VARCHAR(1000) NULL"),
        ("vms", "vcenter_id", "INT NOT NULL DEFAULT 1"),
        ("vms", "snap_count", "INT NOT NULL DEFAULT 0"),
        ("vms", "snap_oldest", "DATETIME NULL"),
        ("vms", "snap_size_gb", "DOUBLE NULL"),
        ("vms", "folder", "VARCHAR(512) NULL"),
        ("hosts", "vcenter_id", "INT NOT NULL DEFAULT 1"),
        ("datastores", "vcenter_id", "INT NOT NULL DEFAULT 1"),
    ):
        if not db.one("SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() "
                      "AND table_name=%s AND column_name=%s", (table, col)):
            db.x(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            print(f"[init] sütun eklendi: {table}.{col}", flush=True)
    kt = db.one("SELECT column_type t FROM information_schema.columns WHERE table_schema=DATABASE() "
                "AND table_name='credentials' AND column_name='kind'")
    if kt and "apitoken" not in (kt["t"] or ""):
        db.x("ALTER TABLE credentials MODIFY kind ENUM('windows','linux','device','snmp2','snmp3','apitoken') "
             "NOT NULL DEFAULT 'windows'")
        print("[init] kimlik bilgisi türleri genişletildi", flush=True)
    if not db.one("SELECT id FROM vcenters LIMIT 1"):
        legacy = vc.legacy_json()
        if legacy:
            host, user, pw, port = legacy
            db.x("INSERT INTO vcenters (id, name, host, port, username, password_enc, updated_at) "
                 "VALUES (1,%s,%s,%s,%s,%s,UTC_TIMESTAMP(6))", (host, host, port, user, creds.encrypt(pw)))
            print(f"[init] vCenter içe aktarıldı: {host}", flush=True)
    if not db.one("SELECT id FROM alarm_rules LIMIT 1") and db.get_setting("rules_seeded") != "1":
        db.many("INSERT INTO alarm_rules (name, entity_type, metric, op, threshold, duration_min, severity) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)", DEFAULT_RULES)
        db.set_setting("rules_seeded", "1")
    for key, rules in NEW_RULES.items():
        if db.get_setting(f"rules_seeded_{key}") != "1":
            db.many("INSERT INTO alarm_rules (name, entity_type, metric, op, threshold, duration_min, severity) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s)", rules)
            db.set_setting(f"rules_seeded_{key}", "1")
            print(f"[init] yeni alarm kuralları eklendi: {key}", flush=True)
    if db.get_setting("folders_seeded") != "1":
        db.set_setting("refresh_inventory", "1")
        db.set_setting("folders_seeded", "1")
    print("[init] veritabanı hazır", flush=True)


if __name__ == "__main__":
    main()
