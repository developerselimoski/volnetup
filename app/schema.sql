CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','operator','viewer') NOT NULL DEFAULT 'viewer',
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  last_login DATETIME NULL,
  lang VARCHAR(5) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS settings (
  k VARCHAR(64) PRIMARY KEY,
  v TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS hosts (
  moid VARCHAR(64) PRIMARY KEY,
  vcenter_id INT NOT NULL DEFAULT 1,
  name VARCHAR(255),
  cluster VARCHAR(255),
  connection_state VARCHAR(32),
  power_state VARCHAR(32),
  cpu_cores INT,
  cpu_mhz INT,
  mem_mb BIGINT,
  version VARCHAR(128),
  model VARCHAR(255),
  vm_count INT,
  present TINYINT(1) NOT NULL DEFAULT 1,
  updated_at DATETIME
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vms (
  moid VARCHAR(64) PRIMARY KEY,
  vcenter_id INT NOT NULL DEFAULT 1,
  name VARCHAR(255),
  power_state VARCHAR(32),
  host_moid VARCHAR(64),
  num_cpu INT,
  mem_mb INT,
  guest_os VARCHAR(255),
  ip VARCHAR(64),
  tools_status VARCHAR(64),
  committed_gb DOUBLE,
  uncommitted_gb DOUBLE,
  is_template TINYINT(1) NOT NULL DEFAULT 0,
  annotation TEXT,
  snap_count INT NOT NULL DEFAULT 0,
  snap_oldest DATETIME NULL,
  snap_size_gb DOUBLE NULL,
  folder VARCHAR(512) NULL,
  present TINYINT(1) NOT NULL DEFAULT 1,
  updated_at DATETIME,
  KEY idx_host (host_moid),
  KEY idx_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS datastores (
  moid VARCHAR(64) PRIMARY KEY,
  vcenter_id INT NOT NULL DEFAULT 1,
  name VARCHAR(255),
  type VARCHAR(32),
  capacity_gb DOUBLE,
  free_gb DOUBLE,
  uncommitted_gb DOUBLE,
  is_accessible TINYINT(1),
  present TINYINT(1) NOT NULL DEFAULT 1,
  updated_at DATETIME
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_metrics (
  ts DATETIME NOT NULL, moid VARCHAR(64) NOT NULL,
  cpu_pct FLOAT, cpu_mhz FLOAT, ready_pct FLOAT, costop_pct FLOAT,
  mem_pct FLOAT, mem_active_mb FLOAT, mem_consumed_mb FLOAT, balloon_mb FLOAT, swapped_mb FLOAT,
  disk_read_kbps FLOAT, disk_write_kbps FLOAT, disk_read_iops FLOAT, disk_write_iops FLOAT, disk_lat_ms FLOAT,
  net_rx_kbps FLOAT, net_tx_kbps FLOAT,
  PRIMARY KEY (moid, ts), KEY idx_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS vm_metrics_5m LIKE vm_metrics;

CREATE TABLE IF NOT EXISTS host_metrics (
  ts DATETIME NOT NULL, moid VARCHAR(64) NOT NULL,
  cpu_pct FLOAT, cpu_mhz FLOAT, mem_pct FLOAT, mem_consumed_mb FLOAT, mem_balloon_mb FLOAT,
  disk_read_kbps FLOAT, disk_write_kbps FLOAT, disk_lat_ms FLOAT,
  net_rx_kbps FLOAT, net_tx_kbps FLOAT,
  PRIMARY KEY (moid, ts), KEY idx_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS host_metrics_5m LIKE host_metrics;

CREATE TABLE IF NOT EXISTS ds_metrics (
  ts DATETIME NOT NULL, moid VARCHAR(64) NOT NULL,
  capacity_gb DOUBLE, free_gb DOUBLE, used_pct FLOAT,
  PRIMARY KEY (moid, ts), KEY idx_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alarm_rules (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  entity_type ENUM('vm','host','datastore') NOT NULL,
  metric VARCHAR(64) NOT NULL,
  op ENUM('>','<') NOT NULL DEFAULT '>',
  threshold DOUBLE NOT NULL,
  duration_min INT NOT NULL DEFAULT 5,
  severity ENUM('warning','critical') NOT NULL DEFAULT 'warning',
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  notify TINYINT(1) NOT NULL DEFAULT 1,
  scope ENUM('all','selected') NOT NULL DEFAULT 'all'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS alarms (
  id INT AUTO_INCREMENT PRIMARY KEY,
  rule_id INT NOT NULL,
  entity_type VARCHAR(16) NOT NULL,
  moid VARCHAR(64) NOT NULL,
  entity_name VARCHAR(255),
  value DOUBLE,
  cur_value DOUBLE,
  threshold DOUBLE NULL,
  check_id INT NULL,
  rule_name VARCHAR(255) NULL,
  severity VARCHAR(16) NULL,
  detail VARCHAR(1000) NULL,
  started_at DATETIME NOT NULL,
  resolved_at DATETIME NULL,
  KEY idx_open (resolved_at),
  KEY idx_rule_entity (rule_id, moid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_log (
  id INT AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  username VARCHAR(64),
  ip VARCHAR(64),
  action VARCHAR(64),
  target VARCHAR(255),
  detail TEXT,
  result VARCHAR(255),
  KEY idx_ts (ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS alarm_rule_targets (
  rule_id INT NOT NULL,
  moid VARCHAR(64) NOT NULL,
  PRIMARY KEY (rule_id, moid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS alarm_overrides (
  rule_id INT NOT NULL,
  moid VARCHAR(64) NOT NULL,
  threshold DOUBLE NULL,
  disabled TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (rule_id, moid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_alarm_settings (
  moid VARCHAR(64) PRIMARY KEY,
  muted TINYINT(1) NOT NULL DEFAULT 0,
  extra_emails TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS credentials (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  kind ENUM('windows','linux','device','snmp2','snmp3','apitoken') NOT NULL DEFAULT 'windows',
  username VARCHAR(255) NOT NULL,
  secret_enc TEXT,
  key_enc TEXT,
  notes VARCHAR(255),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_monitor (
  moid VARCHAR(64) PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  os_type ENUM('windows','linux') NOT NULL DEFAULT 'windows',
  method ENUM('none','winrm','vmtools','ssh') NOT NULL DEFAULT 'none',
  credential_id INT NULL,
  address VARCHAR(255) NULL,
  port INT NULL,
  use_https TINYINT(1) NOT NULL DEFAULT 0,
  run_now TINYINT(1) NOT NULL DEFAULT 0,
  last_run DATETIME NULL,
  last_error TEXT,
  last_info TEXT,
  updated_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_checks (
  id INT AUTO_INCREMENT PRIMARY KEY,
  moid VARCHAR(64) NOT NULL,
  type ENUM('ping','tcp','service','disk','cpu','mem') NOT NULL,
  target VARCHAR(255) NOT NULL DEFAULT '',
  label VARCHAR(255),
  warn DOUBLE NULL,
  crit DOUBLE NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  status ENUM('ok','warn','crit','unknown','pending') NOT NULL DEFAULT 'pending',
  value DOUBLE NULL,
  message VARCHAR(1000),
  last_run DATETIME NULL,
  last_change DATETIME NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_check (moid, type, target),
  KEY idx_moid (moid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_check_results (
  ts DATETIME NOT NULL,
  check_id INT NOT NULL,
  status VARCHAR(8),
  value DOUBLE NULL,
  PRIMARY KEY (check_id, ts),
  KEY idx_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS vcenters (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  host VARCHAR(255) NOT NULL,
  port INT NOT NULL DEFAULT 443,
  username VARCHAR(255) NOT NULL,
  password_enc TEXT,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  product VARCHAR(255),
  last_ok DATETIME NULL,
  last_error TEXT,
  counts VARCHAR(128),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME(6) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS devices (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  dtype VARCHAR(64) NOT NULL DEFAULT 'Diğer',
  address VARCHAR(255) NOT NULL,
  location VARCHAR(255),
  notes VARCHAR(1000),
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  ping_enabled TINYINT(1) NOT NULL DEFAULT 1,
  ssh_enabled TINYINT(1) NOT NULL DEFAULT 0,
  ssh_port INT NOT NULL DEFAULT 22,
  web_enabled TINYINT(1) NOT NULL DEFAULT 0,
  web_url VARCHAR(512),
  has_creds TINYINT(1) NOT NULL DEFAULT 0,
  cred_user VARCHAR(255),
  cred_secret_enc TEXT,
  snmp_version VARCHAR(4) NOT NULL DEFAULT 'none',
  snmp_port INT NOT NULL DEFAULT 161,
  snmp_community_enc TEXT,
  snmp_user VARCHAR(128),
  snmp_auth_proto VARCHAR(16),
  snmp_auth_enc TEXT,
  snmp_priv_proto VARCHAR(16),
  snmp_priv_enc TEXT,
  cred_id INT NULL,
  snmp_cred_id INT NULL,
  api_enabled TINYINT(1) NOT NULL DEFAULT 0,
  api_cred_id INT NULL,
  api_token_enc TEXT,
  run_now TINYINT(1) NOT NULL DEFAULT 1,
  last_run DATETIME NULL,
  last_error TEXT,
  last_info TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS device_checks (
  id INT AUTO_INCREMENT PRIMARY KEY,
  device_id INT NOT NULL,
  type VARCHAR(24) NOT NULL,
  target VARCHAR(255) NOT NULL DEFAULT '',
  label VARCHAR(255),
  warn DOUBLE NULL,
  crit DOUBLE NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  status ENUM('ok','warn','crit','unknown','pending') NOT NULL DEFAULT 'pending',
  value DOUBLE NULL,
  message VARCHAR(1000),
  last_run DATETIME NULL,
  last_change DATETIME NULL,
  UNIQUE KEY uq_dcheck (device_id, type, target),
  KEY idx_dev (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_favorites (
  user_id INT NOT NULL,
  moid VARCHAR(64) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, moid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS device_favorites (
  user_id INT NOT NULL,
  device_id INT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS feedback (
  id INT AUTO_INCREMENT PRIMARY KEY,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  user_id INT NULL,
  username VARCHAR(64),
  name VARCHAR(120), email VARCHAR(190), phone VARCHAR(25),
  category VARCHAR(16), priority VARCHAR(16), subject VARCHAR(200), message TEXT,
  page VARCHAR(500), server VARCHAR(255),
  image MEDIUMBLOB NULL, image_name VARCHAR(100) NULL,
  sent_at DATETIME NULL, tries INT NOT NULL DEFAULT 0, error VARCHAR(500) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vm_console (
  moid VARCHAR(64) PRIMARY KEY,
  conn_id VARCHAR(32) NOT NULL,
  updated_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS licenses (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  vendor VARCHAR(128) NULL,
  expires DATE NOT NULL,
  warn_days INT NULL DEFAULT 30,
  crit_days INT NULL DEFAULT 7,
  notes VARCHAR(1000) NULL,
  status VARCHAR(16) NULL,
  days_left INT NULL,
  message VARCHAR(500) NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
