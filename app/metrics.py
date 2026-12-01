
VM_COUNTERS = {
    "cpu_pct": ("cpu.usage.average", "avg", 0.01),
    "cpu_mhz": ("cpu.usagemhz.average", "sum", 1),
    "ready_pct": ("cpu.ready.summation", "sum", None),
    "costop_pct": ("cpu.costop.summation", "sum", None),
    "mem_pct": ("mem.usage.average", "avg", 0.01),
    "mem_active_mb": ("mem.active.average", "sum", 1 / 1024),
    "mem_consumed_mb": ("mem.consumed.average", "sum", 1 / 1024),
    "balloon_mb": ("mem.vmmemctl.average", "sum", 1 / 1024),
    "swapped_mb": ("mem.swapped.average", "sum", 1 / 1024),
    "disk_read_kbps": ("disk.read.average", "sum", 1),
    "disk_write_kbps": ("disk.write.average", "sum", 1),
    "disk_read_iops": ("virtualDisk.numberReadAveraged.average", "sum", 1),
    "disk_write_iops": ("virtualDisk.numberWriteAveraged.average", "sum", 1),
    "disk_lat_ms": (("virtualDisk.totalReadLatency.average",
                     "virtualDisk.totalWriteLatency.average"), "max", 1),
    "net_rx_kbps": ("net.received.average", "sum", 1),
    "net_tx_kbps": ("net.transmitted.average", "sum", 1),
}

HOST_COUNTERS = {
    "cpu_pct": ("cpu.usage.average", "avg", 0.01),
    "cpu_mhz": ("cpu.usagemhz.average", "sum", 1),
    "mem_pct": ("mem.usage.average", "avg", 0.01),
    "mem_consumed_mb": ("mem.consumed.average", "sum", 1 / 1024),
    "mem_balloon_mb": ("mem.vmmemctl.average", "sum", 1 / 1024),
    "disk_read_kbps": ("disk.read.average", "sum", 1),
    "disk_write_kbps": ("disk.write.average", "sum", 1),
    "disk_lat_ms": ("disk.maxTotalLatency.latest", "max", 1),
    "net_rx_kbps": ("net.received.average", "sum", 1),
    "net_tx_kbps": ("net.transmitted.average", "sum", 1),
}

VM_COLS = list(VM_COUNTERS.keys())
HOST_COLS = list(HOST_COUNTERS.keys())

LABELS = {
    "vm": {
        "cpu_pct": "CPU kullanımı (%)",
        "cpu_mhz": "CPU (MHz)",
        "ready_pct": "CPU Ready (%)",
        "costop_pct": "CPU Co-Stop (%)",
        "mem_pct": "RAM kullanımı (%)",
        "mem_active_mb": "Aktif RAM (MB)",
        "mem_consumed_mb": "Tüketilen RAM (MB)",
        "balloon_mb": "Balloon (MB)",
        "swapped_mb": "Swap (MB)",
        "disk_read_kbps": "Disk okuma (KB/s)",
        "disk_write_kbps": "Disk yazma (KB/s)",
        "disk_read_iops": "Okuma IOPS",
        "disk_write_iops": "Yazma IOPS",
        "disk_lat_ms": "Disk gecikmesi (ms)",
        "net_rx_kbps": "Ağ alınan (KB/s)",
        "net_tx_kbps": "Ağ gönderilen (KB/s)",
        "snap_age_days": "En eski snapshot yaşı (gün)",
        "snap_size_gb": "Snapshot boyutu (GB)",
    },
    "host": {
        "cpu_pct": "CPU kullanımı (%)",
        "cpu_mhz": "CPU (MHz)",
        "mem_pct": "RAM kullanımı (%)",
        "mem_consumed_mb": "Tüketilen RAM (MB)",
        "mem_balloon_mb": "Balloon (MB)",
        "disk_read_kbps": "Disk okuma (KB/s)",
        "disk_write_kbps": "Disk yazma (KB/s)",
        "disk_lat_ms": "Disk gecikmesi (ms)",
        "net_rx_kbps": "Ağ alınan (KB/s)",
        "net_tx_kbps": "Ağ gönderilen (KB/s)",
    },
    "datastore": {
        "used_pct": "Doluluk (%)",
    },
}

ENTITY_LABELS = {"vm": "Sanal makine", "host": "Host", "datastore": "Datastore", "device": "Cihaz", "license": "Lisans"}
INVENTORY_METRICS = {"snap_age_days", "snap_size_gb"}

DEFAULT_RULES = [
    ("VM CPU Ready yüksek", "vm", "ready_pct", ">", 5, 5, "warning"),
    ("VM CPU Ready kritik", "vm", "ready_pct", ">", 10, 5, "critical"),
    ("VM CPU kullanımı yüksek", "vm", "cpu_pct", ">", 90, 15, "warning"),
    ("VM ballooning var", "vm", "balloon_mb", ">", 0, 10, "warning"),
    ("VM swap kullanıyor", "vm", "swapped_mb", ">", 0, 10, "critical"),
    ("VM disk gecikmesi yüksek", "vm", "disk_lat_ms", ">", 20, 5, "warning"),
    ("VM disk gecikmesi kritik", "vm", "disk_lat_ms", ">", 50, 5, "critical"),
    ("Host CPU yüksek", "host", "cpu_pct", ">", 90, 15, "warning"),
    ("Host RAM yüksek", "host", "mem_pct", ">", 95, 15, "critical"),
    ("Host disk gecikmesi yüksek", "host", "disk_lat_ms", ">", 30, 5, "warning"),
    ("Datastore doluluk yüksek", "datastore", "used_pct", ">", 85, 0, "warning"),
    ("Datastore doluluk kritik", "datastore", "used_pct", ">", 95, 0, "critical"),
]

NEW_RULES = {
    "snapshot": [
        ("Eski snapshot (3 gün)", "vm", "snap_age_days", ">", 3, 0, "warning"),
        ("Eski snapshot (7 gün)", "vm", "snap_age_days", ">", 7, 0, "critical"),
        ("Büyük snapshot (50 GB)", "vm", "snap_size_gb", ">", 50, 0, "warning"),
    ],
}
