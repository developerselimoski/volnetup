import json
import os
import threading
from datetime import timezone

from pyVim.connect import SmartConnect, Disconnect
from pyVmomi import vim, vmodl

SECRETS = os.environ.get("VC_SECRETS", "/run/secrets/vcenter.json")


def gid(vcid, moid):
    return moid if int(vcid) == 1 else f"{int(vcid)}:{moid}"


def split(g):
    g = str(g)
    head, sep, rest = g.partition(":")
    if sep and head.isdigit():
        return int(head), rest
    return 1, g


def load_creds(vcid=1):
    import creds
    from db import DB
    d = DB()
    try:
        r = d.one("SELECT * FROM vcenters WHERE id=%s", (int(vcid),))
    finally:
        d.close()
    if not r:
        raise RuntimeError(f"vCenter #{vcid} tanımlı değil")
    return r["host"], r["username"], creds.decrypt(r["password_enc"]), int(r["port"] or 443), r["updated_at"]


def legacy_json():
    try:
        with open(SECRETS, encoding="utf-8") as f:
            d = json.load(f)
        return d["host"], d["user"], d["password"], int(d.get("port", 443))
    except Exception:
        return None


def connect_raw(host, user, pw, port=443):
    return SmartConnect(host=host, user=user, pwd=pw, port=port,
                        disableSslCertValidation=True, connectionPoolTimeout=60)


class Conn:

    def __init__(self, vcid=1):
        self.vcid = int(vcid)
        self.si = None
        self.stamp = None
        self.lock = threading.RLock()

    def get(self, check=True):
        with self.lock:
            host, user, pw, port, stamp = load_creds(self.vcid)
            if self.si is not None and stamp != self.stamp:
                self.drop()
            if self.si is not None:
                if not check:
                    return self.si
                try:
                    if self.si.content.sessionManager.currentSession is not None:
                        return self.si
                except Exception:
                    pass
                self.drop()
            self.si = connect_raw(host, user, pw, port)
            self.stamp = stamp
            return self.si

    def drop(self):
        with self.lock:
            if self.si is not None:
                try:
                    Disconnect(self.si)
                except Exception:
                    pass
            self.si = None


_CONNS = {}
_REG = threading.Lock()


def conn(vcid):
    vcid = int(vcid)
    with _REG:
        if vcid not in _CONNS:
            _CONNS[vcid] = Conn(vcid)
        return _CONNS[vcid]


def conn_for(g):
    vcid, moid = split(g)
    return conn(vcid), moid


def collect(si, vimtype, props):
    content = si.content
    view = content.viewManager.CreateContainerView(content.rootFolder, [vimtype], True)
    try:
        PC = vmodl.query.PropertyCollector
        ts = PC.TraversalSpec(name="tv", path="view", skip=False, type=vim.view.ContainerView)
        ospec = PC.ObjectSpec(obj=view, skip=True, selectSet=[ts])
        pspec = PC.PropertySpec(type=vimtype, pathSet=props, all=False)
        fspec = PC.FilterSpec(objectSet=[ospec], propSet=[pspec])
        pc = content.propertyCollector
        res = pc.RetrievePropertiesEx([fspec], PC.RetrieveOptions(maxObjects=1000))
        out = []
        while res:
            for oc in res.objects:
                d = {"obj": oc.obj, "moid": oc.obj._moId}
                for p in oc.propSet or []:
                    d[p.name] = p.val
                out.append(d)
            if res.token:
                res = pc.ContinueRetrievePropertiesEx(res.token)
            else:
                break
        return out
    finally:
        try:
            view.Destroy()
        except Exception:
            pass


VM_PROPS = ["name", "runtime.powerState", "runtime.host", "config.hardware.numCPU",
            "config.hardware.memoryMB", "config.guestFullName", "guest.ipAddress",
            "guest.toolsRunningStatus", "summary.storage.committed",
            "summary.storage.uncommitted", "config.template", "config.annotation", "snapshot", "parent"]

HOST_PROPS = ["name", "parent", "runtime.connectionState", "runtime.powerState",
              "hardware.cpuInfo.numCpuCores", "hardware.cpuInfo.hz", "hardware.memorySize",
              "summary.config.product.fullName", "hardware.systemInfo.model", "vm"]

DS_PROPS = ["name", "summary.type", "summary.capacity", "summary.freeSpace",
            "summary.uncommitted", "summary.accessible"]

GB = 1024 ** 3


def snap_summary(snap, obj):
    out = {"snap_count": 0, "snap_oldest": None, "snap_size_gb": None}
    if not snap or not getattr(snap, "rootSnapshotList", None):
        return out
    times = []

    def walk(lst):
        for s in lst or []:
            out["snap_count"] += 1
            if s.createTime:
                times.append(s.createTime)
            walk(s.childSnapshotList)

    walk(snap.rootSnapshotList)
    if times:
        t = min(times)
        out["snap_oldest"] = t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t
    try:
        lx = obj.layoutEx
        files = {f.key: f for f in (lx.file or [])}
        keys = {f.key for f in files.values() if f.type in ("snapshotData", "snapshotMemory")}
        for d in lx.disk or []:
            for ch in (d.chain or [])[1:]:
                keys.update(ch.fileKey or [])
        out["snap_size_gb"] = round(sum((files[k].size or 0) for k in keys if k in files) / GB, 2)
    except Exception:
        pass
    return out


def inventory(si):
    clusters = {}
    for c in collect(si, vim.ComputeResource, ["name"]):
        if isinstance(c["obj"], vim.ClusterComputeResource):
            clusters[c["moid"]] = c.get("name")

    hosts = []
    for h in collect(si, vim.HostSystem, HOST_PROPS):
        parent = h.get("parent")
        hosts.append({
            "moid": h["moid"],
            "name": h.get("name"),
            "cluster": clusters.get(parent._moId) if parent is not None else None,
            "connection_state": str(h.get("runtime.connectionState") or ""),
            "power_state": str(h.get("runtime.powerState") or ""),
            "cpu_cores": h.get("hardware.cpuInfo.numCpuCores"),
            "cpu_mhz": int((h.get("hardware.cpuInfo.hz") or 0) / 1e6),
            "mem_mb": int((h.get("hardware.memorySize") or 0) / 1024 / 1024),
            "version": h.get("summary.config.product.fullName"),
            "model": h.get("hardware.systemInfo.model"),
            "vm_count": len(h.get("vm") or []),
            "obj": h["obj"],
        })

    folders = {f["moid"]: f for f in collect(si, vim.Folder, ["name", "parent"])}

    def folder_path(ref):
        parts, seen = [], set()
        while ref is not None and isinstance(ref, vim.Folder) and ref._moId in folders and ref._moId not in seen:
            seen.add(ref._moId)
            f = folders[ref._moId]
            parent = f.get("parent")
            if parent is None or isinstance(parent, vim.Datacenter):
                break
            parts.append(f.get("name") or "")
            ref = parent
        return " / ".join(reversed(parts))

    vms = []
    for v in collect(si, vim.VirtualMachine, VM_PROPS):
        host = v.get("runtime.host")
        vms.append({
            "moid": v["moid"],
            "name": v.get("name"),
            "power_state": str(v.get("runtime.powerState") or ""),
            "host_moid": host._moId if host is not None else None,
            "num_cpu": v.get("config.hardware.numCPU") or 1,
            "mem_mb": v.get("config.hardware.memoryMB"),
            "guest_os": v.get("config.guestFullName"),
            "ip": v.get("guest.ipAddress"),
            "tools_status": v.get("guest.toolsRunningStatus"),
            "committed_gb": round((v.get("summary.storage.committed") or 0) / GB, 2),
            "uncommitted_gb": round((v.get("summary.storage.uncommitted") or 0) / GB, 2),
            "is_template": 1 if v.get("config.template") else 0,
            "annotation": v.get("config.annotation"),
            "folder": folder_path(v.get("parent"))[:512],
            "obj": v["obj"],
            **snap_summary(v.get("snapshot"), v["obj"]),
        })

    dss = []
    for d in collect(si, vim.Datastore, DS_PROPS):
        cap = (d.get("summary.capacity") or 0) / GB
        free = (d.get("summary.freeSpace") or 0) / GB
        dss.append({
            "moid": d["moid"],
            "name": d.get("name"),
            "type": d.get("summary.type"),
            "capacity_gb": round(cap, 2),
            "free_gb": round(free, 2),
            "uncommitted_gb": round((d.get("summary.uncommitted") or 0) / GB, 2),
            "is_accessible": 1 if d.get("summary.accessible") else 0,
        })
    return hosts, vms, dss


class Perf:
    def __init__(self, si):
        self.pm = si.content.perfManager
        self.by_name = {}
        for c in self.pm.perfCounter:
            self.by_name[f"{c.groupInfo.key}.{c.nameInfo.key}.{c.rollupType}"] = c.key

    def query(self, entities, names, interval=20, chunk=50):
        idmap = {self.by_name[n]: n for n in names if n in self.by_name}
        if not idmap or not entities:
            return {}
        mids = [vim.PerformanceManager.MetricId(counterId=i, instance="*") for i in idmap]
        results = {}

        def run(batch):
            specs = [vim.PerformanceManager.QuerySpec(entity=e, metricId=mids,
                                                      intervalId=interval, maxSample=1)
                     for e in batch]
            return self.pm.QueryPerf(querySpec=specs) or []

        for i in range(0, len(entities), chunk):
            batch = entities[i:i + chunk]
            try:
                res = run(batch)
            except Exception:
                res = []
                for e in batch:
                    try:
                        res.extend(run([e]))
                    except Exception:
                        pass
            for em in res:
                if not getattr(em, "sampleInfo", None):
                    continue
                ts = em.sampleInfo[-1].timestamp
                vals = {}
                for s in em.value or []:
                    name = idmap.get(s.id.counterId)
                    if not name or not s.value:
                        continue
                    v = s.value[-1]
                    if v is None or v < 0:
                        continue
                    vals.setdefault(name, {})[s.id.instance] = v
                results[em.entity._moId] = (ts, vals)
        return results


def aggregate(vals, counter, how):
    d = vals.get(counter)
    if not d:
        return None
    if "" in d:
        return d[""]
    v = list(d.values())
    if how == "sum":
        return sum(v)
    if how == "max":
        return max(v)
    return sum(v) / len(v)


def vm_obj(si, moid):
    return vim.VirtualMachine(moid, si._stub)


def snapshots(si, moid):
    vm = vm_obj(si, moid)
    try:
        snap = vm.snapshot
    except AttributeError:
        snap = None
    current = snap.currentSnapshot._moId if snap and snap.currentSnapshot else None
    out = []

    def walk(lst, depth):
        for s in lst or []:
            out.append({
                "id": s.snapshot._moId,
                "name": s.name,
                "description": s.description,
                "created": s.createTime.isoformat() if s.createTime else None,
                "state": str(s.state),
                "quiesced": bool(s.quiesced),
                "depth": depth,
                "current": s.snapshot._moId == current,
            })
            walk(s.childSnapshotList, depth + 1)

    if snap:
        walk(snap.rootSnapshotList, 0)
    return out


def vm_action(si, moid, action, params=None):
    params = params or {}
    vm = vm_obj(si, moid)
    task = None
    if action == "power_on":
        task = vm.PowerOnVM_Task()
    elif action == "power_off":
        task = vm.PowerOffVM_Task()
    elif action == "reset":
        task = vm.ResetVM_Task()
    elif action == "suspend":
        task = vm.SuspendVM_Task()
    elif action == "shutdown_guest":
        vm.ShutdownGuest()
    elif action == "reboot_guest":
        vm.RebootGuest()
    elif action == "snapshot_create":
        task = vm.CreateSnapshot_Task(
            name=params["name"], description=params.get("description", ""),
            memory=bool(params.get("memory")), quiesce=bool(params.get("quiesce")))
    elif action in ("snapshot_revert", "snapshot_delete"):
        snap_id = params["snapshot_id"]
        valid = {s["id"] for s in snapshots(si, moid)}
        if snap_id not in valid:
            raise ValueError("Snapshot bu VM'e ait değil")
        snap = vim.vm.Snapshot(snap_id, si._stub)
        if action == "snapshot_revert":
            task = snap.RevertToSnapshot_Task()
        else:
            task = snap.RemoveSnapshot_Task(removeChildren=bool(params.get("remove_children")))
    else:
        raise ValueError("Bilinmeyen işlem")
    return task._moId if task is not None else None


def task_info(si, task_moid):
    t = vim.Task(task_moid, si._stub)
    info = t.info
    err = None
    if info.error is not None:
        err = getattr(info.error, "localizedMessage", None) or getattr(info.error, "msg", None) or str(info.error)
    return {"state": str(info.state), "progress": info.progress, "error": err,
            "description": info.descriptionId}


def fault_message(e):
    return getattr(e, "msg", None) or getattr(e, "localizedMessage", None) or str(e)
