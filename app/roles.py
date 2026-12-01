
ROLES = [
    {"key": "dc", "label": "Domain Controller (AD DS)", "os": "windows",
     "detect": ["NTDS"],
     "services": [("NTDS", "Active Directory Domain Services"), ("Netlogon", "Netlogon"),
                  ("kdc", "Kerberos Key Distribution Center"), ("DFSR", "DFS Replication (SYSVOL)"),
                  ("ADWS", "Active Directory Web Services"), ("W32Time", "Windows Time"),
                  ("IsmServ", "Intersite Messaging")],
     "ports": [(88, "Kerberos"), (389, "LDAP"), (445, "SMB"), (3268, "Global Catalog")],
     "checks": ["disk", "cpu", "mem"]},
    {"key": "dns", "label": "DNS Sunucusu", "os": "windows",
     "detect": ["DNS"],
     "services": [("DNS", "DNS Server")],
     "ports": [(53, "DNS")], "checks": []},
    {"key": "dhcp", "label": "DHCP Sunucusu", "os": "windows",
     "detect": ["DHCPServer"],
     "services": [("DHCPServer", "DHCP Server")],
     "ports": [], "checks": []},
    {"key": "sql", "label": "SQL Server", "os": "windows",
     "detect": ["MSSQLSERVER", "MSSQL$*"],
     "services": [("MSSQLSERVER", "SQL Server (varsayılan instance)"), ("SQLSERVERAGENT", "SQL Server Agent"),
                  ("SQLBrowser", "SQL Server Browser"), ("SQLWriter", "SQL Server VSS Writer"),
                  ("MSSQL$*", "SQL Server (adlandırılmış instance'lar)"), ("SQLAgent$*", "SQL Agent (adlandırılmış)")],
     "ports": [(1433, "SQL Server")], "checks": ["disk", "cpu", "mem"]},
    {"key": "file", "label": "Dosya Sunucusu", "os": "windows",
     "detect": ["LanmanServer"],
     "services": [("LanmanServer", "Server (SMB paylaşımları)"), ("DFSR", "DFS Replication"), ("Dfs", "DFS Namespace")],
     "ports": [(445, "SMB")], "checks": ["disk"]},
    {"key": "iis", "label": "IIS Web Sunucusu", "os": "windows",
     "detect": ["W3SVC"],
     "services": [("W3SVC", "World Wide Web Publishing"), ("WAS", "Windows Process Activation")],
     "ports": [(80, "HTTP"), (443, "HTTPS")], "checks": []},
    {"key": "rds", "label": "Terminal Sunucusu (RDS)", "os": "windows",
     "detect": ["TermService"],
     "services": [("TermService", "Remote Desktop Services"), ("SessionEnv", "RD Configuration"),
                  ("UmRdpService", "RD UserMode Port Redirector"), ("TermServLicensing", "RD Licensing")],
     "ports": [(3389, "RDP")], "checks": ["cpu", "mem"]},
    {"key": "print", "label": "Yazdırma Sunucusu", "os": "windows",
     "detect": ["Spooler"],
     "services": [("Spooler", "Print Spooler")], "ports": [], "checks": []},
    {"key": "veeam", "label": "Veeam Backup Sunucusu", "os": "windows",
     "detect": ["VeeamBackupSvc"],
     "services": [("VeeamBackupSvc", "Veeam Backup Service"), ("VeeamBrokerSvc", "Veeam Broker Service"),
                  ("VeeamCatalogSvc", "Veeam Guest Catalog"), ("VeeamDeploySvc", "Veeam Installer Service"),
                  ("VeeamTransportSvc", "Veeam Data Mover")],
     "ports": [(9392, "Veeam konsol")], "checks": ["disk"]},
    {"key": "win_base", "label": "Genel Windows Sunucu", "os": "windows",
     "detect": [],
     "services": [("EventLog", "Windows Event Log"), ("WinRM", "Windows Remote Management"),
                  ("LanmanWorkstation", "Workstation"), ("VMTools", "VMware Tools")],
     "ports": [(3389, "RDP")], "checks": ["ping", "disk", "cpu", "mem"]},
    {"key": "lx_base", "label": "Genel Linux Sunucu", "os": "linux",
     "detect": [],
     "services": [("ssh", "OpenSSH"), ("cron", "Cron"), ("systemd-timesyncd", "Saat senkronu"),
                  ("open-vm-tools", "VMware Tools")],
     "ports": [(22, "SSH")], "checks": ["ping", "disk", "cpu", "mem"]},
    {"key": "lx_web", "label": "Web Sunucusu (nginx/Apache/Caddy)", "os": "linux",
     "detect": ["nginx", "apache2", "httpd", "caddy"],
     "services": [("nginx", "nginx"), ("apache2", "Apache"), ("httpd", "Apache (RHEL)"), ("caddy", "Caddy")],
     "ports": [(80, "HTTP"), (443, "HTTPS")], "checks": []},
    {"key": "lx_docker", "label": "Docker Sunucusu", "os": "linux",
     "detect": ["docker"],
     "services": [("docker", "Docker"), ("containerd", "containerd")], "ports": [], "checks": ["disk"]},
    {"key": "lx_db", "label": "Veritabanı (MySQL/MariaDB/PostgreSQL)", "os": "linux",
     "detect": ["mysql", "mariadb", "postgresql"],
     "services": [("mysql", "MySQL"), ("mariadb", "MariaDB"), ("postgresql", "PostgreSQL")],
     "ports": [(3306, "MySQL"), (5432, "PostgreSQL")], "checks": ["disk", "mem"]},
    {"key": "lx_mail", "label": "Mail Sunucusu", "os": "linux",
     "detect": ["postfix", "dovecot"],
     "services": [("postfix", "Postfix"), ("dovecot", "Dovecot")],
     "ports": [(25, "SMTP"), (587, "Submission"), (993, "IMAPS")], "checks": ["disk"]},
]

DEFAULT_THRESHOLDS = {"disk": (85, 95), "cpu": (90, 98), "mem": (90, 97)}
CHECK_LABELS = {"ping": "Ping", "tcp": "TCP port", "service": "Servis", "disk": "Disk doluluk",
                "cpu": "CPU (OS içi)", "mem": "RAM (OS içi)"}


def _match(pattern, names):
    if pattern.endswith("*"):
        p = pattern[:-1].lower()
        return [n for n in names if n.lower().startswith(p)]
    return [n for n in names if n.lower() == pattern.lower()]


def suggestions(os_type, services=None):
    names = [s["name"] for s in services] if services else None
    out = []
    for r in ROLES:
        if r["os"] != os_type:
            continue
        detected = bool(names) and any(_match(d, names) for d in r["detect"])
        svc = []
        for pattern, label in r["services"]:
            if names is None:
                if not pattern.endswith("*"):
                    svc.append({"name": pattern, "label": label, "present": None})
            else:
                for n in _match(pattern, names):
                    svc.append({"name": n, "label": label, "present": True})
        out.append({"key": r["key"], "label": r["label"], "detected": detected, "services": svc,
                     "ports": [{"port": p, "label": l} for p, l in r["ports"]], "checks": r["checks"]})
    out.sort(key=lambda r: (not r["detected"], r["key"] not in ("win_base", "lx_base")))
    return out
