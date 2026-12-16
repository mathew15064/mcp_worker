"""Small checks used by deploy.sh. No scheduler or deploy state machine."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import uuid
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("direct_build", HERE / "direct-build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
NODE = "node@sha256:2d178f2785b96dfbf62a416ca2e40f50e30150b4ff3320d706f0d96e90600eb3"
C = dict(root="/root/mcp-direct-deploy", container="mcp_worker-interdata",
         image="sha256:b1cc73e64d14d8ef890b767427fe0cc67eb4b78ee513cc7166e739f25e2de095",
         base="https://mcp.locallhost.shop", host_port=3333, data="/home/mcp_worker/data",
         turnstile=True, worker_id="f3c4c4ac-a65a-4216-b6b2-d6464564646c",
         maintenance="/root/mcp-gateway-413-staged-16dd556/maintenance",
         backup_verify="/root/mcp-v41-git-20261207/cutover/verify-backup.cjs",
         backup_key="/root/mcp-v41-git-20261207/cutover/key/key")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def need(condition, message):
    if not condition:
        raise RuntimeError(message)

def command(*args, capture=False, env=None, timeout=60):
    result = subprocess.run(args, check=True, env=env, timeout=timeout,
                            stdout=subprocess.PIPE if capture else None, text=capture)
    return result.stdout

def docker(*args, capture=False, env=None, timeout=60):
    return command("docker", *args, capture=capture, env=env, timeout=timeout)

def inspect(name):
    return json.loads(docker("inspect", name, capture=True))[0]

def sha(path):
    return build.sha(Path(path))

def trusted(path, directory=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "noncanonical trusted path")
    need(path.is_dir() if directory else path.is_file(), "missing trusted path: " + str(path))
    for parent in (path, *path.parents):
        info = parent.stat()
        # /tmp is permitted only as a sticky ancestor of a root-owned fixture.
        sticky_tmp = parent == Path("/tmp") and info.st_mode & 0o1000
        need(info.st_uid == 0 and (not info.st_mode & 0o022 or sticky_tmp),
             "untrusted owner/mode: " + str(parent))
    return path

def read_json(path):
    return json.loads(trusted(path).read_text())

def mount_map(container):
    need(all(m["Type"] == "bind" for m in container["Mounts"]), "unexpected mount type")
    return {m["Destination"]: (m["Source"], m["RW"]) for m in container["Mounts"]}

def profile(c, container):
    h, v = container["HostConfig"], container["Config"]
    need(container["Image"] == c["image"] and v["User"] == "1000:1000" and
         v["Entrypoint"] == ["/app/mcp-worker"] and v["Cmd"] == ["serve"] and
         h["NetworkMode"] == "bridge" and h["CapDrop"] == ["ALL"] and
         h["SecurityOpt"] == ["no-new-privileges"] and h["ReadonlyRootfs"] and h["Init"] and
         h["PortBindings"] == {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(c["host_port"])}]} and
         h["Tmpfs"] == {"/tmp": "rw,nosuid,nodev,noexec,mode=1777"},
         "runtime/security profile differs")
    need(not any(h.get(k) for k in ("CapAdd", "Dns", "DnsSearch", "ExtraHosts", "Privileged",
                                    "Memory", "MemorySwap", "NanoCpus", "Devices", "DeviceRequests")),
         "unsupported container settings")
    mounts = mount_map(container)
    expected = {"/app/mcp-worker", "/app/public/ui", "/app/worker-personal", "/app/data"}
    expected.add("/etc/ssl/certs/ca-certificates.crt")
    need(set(mounts) == expected and all(rw == (dst == "/app/data") for dst, (_, rw) in mounts.items())
         and mounts["/app/data"][0] == c["data"], "mount profile differs")
    return mounts

def dns(name):
    d = inspect(name)
    need(d["State"]["Running"] and d["HostConfig"]["ReadonlyRootfs"], "DNS runtime not running")
    need(not any(e.startswith("LOCALDOMAIN=") for e in d["Config"]["Env"]), "LOCALDOMAIN set")
    env = Path(f"/proc/{d['State']['Pid']}/environ").read_bytes().split(b"\0")
    need(not any(e.startswith(b"LOCALDOMAIN=") for e in env), "LOCALDOMAIN inherited")
    lines = docker("exec", name, "cat", "/etc/resolv.conf", capture=True).splitlines()
    domains = [x for line in lines for a in [line.split("#", 1)[0].split()]
               if a and a[0] in ("search", "domain") for x in a[1:]]
    need(all(len(x) <= 63 for x in domains), "DNS resolver guard failed")

def healthy(c, old):
    need(old["State"]["Health"]["Status"] == "healthy" and
         old["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped",
         "active Gateway not healthy or unexpected restart policy")
    profile(c, old)
    dns(old["Id"])
    top = docker("top", old["Id"], "-eo", "pid,comm", capture=True).splitlines()[1:]
    need(all(line.split()[-1] in ("docker-init", "mcp-worker") for line in top),
         "active Gateway workload")

def db_connect(c, immutable=False):
    p = Path(c["data"]) / "mcp_worker.sqlite"
    need(p.is_file() and p.resolve() == p and p.stat().st_uid == 1000, "invalid SQLite path")
    return sqlite3.connect(p.as_uri() + "?mode=ro" + ("&immutable=1" if immutable else ""),
                           uri=True, timeout=3)

def validate_workloads(p, state, enrolled, deployment_worker, now):
    need(p["commit"] == state["commit"] and p["manifest"] == state["manifest"] and
         0 <= now - p["checked_at"] <= 180, "stale or mismatched workload proof")
    maintenance = p.get("allow_worker_interruption", False)
    need(type(maintenance) is bool, "invalid maintenance approval")
    workers = p["workers"]
    need(len(workers) == len(enrolled) and {w["id"] for w in workers} == set(enrolled),
         "workload proof does not cover enabled fleet")
    for w in workers:
        need(w["status"] == enrolled[w["id"]] and w["status"] in ("online", "offline"),
             "changed fleet presence")
        idle = w["idle"]
        if w["status"] == "offline":
            need(idle is None, "offline workload must be unknown")
        else:
            # Owner-approved interruption is not evidence of idleness.
            # The deployment host itself must still be idle.
            need(idle is True or (maintenance and w["id"] != deployment_worker and
                                  (idle is False or idle is None)),
                 "active/unknown workload requires explicit maintenance approval")
    need(enrolled.get(deployment_worker) == "online", "deployment Worker offline")


def local_worker_idle():
    # Manual deploy is run from the independent host console, never as a
    # workload inside the Worker whose idleness we are observing.
    raw = command("systemctl", "show", "worker_mcp.service", "-p", "ActiveState",
                  "-p", "MainPID", "-p", "ControlGroup", capture=True)
    service = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    group = Path("/sys/fs/cgroup/system.slice/worker_mcp.service")
    need(service.get("ActiveState") == "active" and
         service.get("ControlGroup") == "/system.slice/worker_mcp.service" and
         (Path("/sys/fs/cgroup") / "cgroup.controllers").is_file(),
         "deployment Worker service/cgroup unavailable")
    pid = int(service["MainPID"])
    need(pid > 1 and group.is_dir() and group.resolve() == group and
         (group / "cgroup.procs").is_file(), "invalid deployment Worker cgroup")
    pids = {int(p) for f in group.rglob("cgroup.procs") for p in f.read_text().split()}
    need(os.getpid() not in pids,
         "cannot observe Worker idleness from inside its cgroup; use the independent host console")
    need(pids == {pid}, "deployment Worker is busy or observation is incomplete")


def record_maintenance(c, tx, commit, pin):
    # Approval permits remote interruption, not a claim that remotes are idle.
    local_worker_idle()
    with contextlib.closing(db_connect(c)) as db:
        enrolled = dict(db.execute("SELECT id,status FROM workers WHERE enabled=1"))
    proof = dict(commit=commit, manifest=pin, checked_at=time.time(),
                 allow_worker_interruption=True, local_observation="systemd-cgroup-v2",
                 workers=[dict(id=i, status=status,
                               idle=True if i == c["worker_id"] and status == "online" else None)
                          for i, status in sorted(enrolled.items())])
    validate_workloads(proof, dict(commit=commit, manifest=pin), enrolled, c["worker_id"], time.time())
    with (tx / "workloads.json").open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(proof, stream)


def workload(c, proof, state):
    path = trusted(proof)
    need(path.stat().st_mode & 0o777 == 0o600, "invalid workload proof mode")
    p = read_json(path)
    if p.get("local_observation") == "systemd-cgroup-v2":
        local_worker_idle()
    with contextlib.closing(db_connect(c)) as db:
        enrolled = dict(db.execute("SELECT id,status FROM workers WHERE enabled=1"))
    validate_workloads(p, state, enrolled, c["worker_id"], time.time())
    if p.get("allow_worker_interruption") is True:
        counts = {value: sum(w["status"] == "online" and w["idle"] is value
                             for w in p["workers"]) for value in (True, False, None)}
        print(f"Owner-approved maintenance: idle={counts[True]}, active={counts[False]}, unknown={counts[None]}", flush=True)

def resources(c):
    p = Path(c["data"]) / "mcp_worker.sqlite"
    wal = Path(str(p) + "-wal")
    need(not wal.is_symlink(), "unexpected SQLite WAL symlink")
    size = p.stat().st_size + (wal.stat().st_size if wal.exists() else 0)
    m = 1024**2
    mem = next(int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines()
               if line.startswith("MemAvailable:"))
    need(mem >= max(416*m, size+256*m) and shutil.disk_usage(p.parent).free >= 2*size+256*m
         and shutil.disk_usage(c["root"]).free >= 2*size+256*m, "RAM/disk guard failed")

def backup(c, tx):
    dest = tx / "backup"
    dest.mkdir(mode=0o700)
    export = dest / "export"
    export.mkdir(mode=0o700)
    os.chown(export, 1000, 1000)
    common = ["run", "--rm", "--pull=never", "--network", "none", "--read-only",
              "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
              "--memory", "192m", "--memory-swap", "192m", "--tmpfs",
              "/staging:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=1000,gid=1000",
              "--mount", f"type=bind,src={c['maintenance']},dst=/app,readonly",
              "--mount", f"type=bind,src={c['backup_key']},dst=/keys/key,readonly"]
    docker(*common, "--mount", f"type=bind,src={c['data']},dst=/data,readonly",
           "--mount", f"type=bind,src={export},dst=/export",
           "-e", "DATABASE_PATH=/data/mcp_worker.sqlite", "-e", "MCP_WORKER_DATA_DIR=/data",
           "-e", "BACKUP_EXPORT_DIR=/export", "-e", "BACKUP_ENCRYPTION_KEY_FILE=/keys/key",
           "-e", "BACKUP_STAGING_DIR=/staging", "-e", "NODE_ENV=production",
           "--entrypoint", "node", NODE, "/app/backup-db.js")
    docker(*common, "--mount", f"type=bind,src={export},dst=/export,readonly",
           "--mount", f"type=bind,src={c['backup_verify']},dst=/verify.cjs,readonly",
           "--entrypoint", "node", NODE, "/verify.cjs")
    build.manifest(dest, write=True)
    (tx / "backup-verified").write_text(json.dumps({"time": time.time(), "sha": sha(dest / "SHA256SUMS")}))

def backup_guard(tx):
    evidence = read_json(tx / "backup-verified")
    need(0 <= time.time() - evidence["time"] <= 600 and
         sha(tx / "backup/SHA256SUMS") == evidence["sha"], "backup freshness/integrity failure")
    build.manifest(tx / "backup")

def db_stats(c, before=False):
    p = Path(c["data"]) / "mcp_worker.sqlite"
    with contextlib.closing(db_connect(c, before)) as db:
        db.execute("BEGIN")
        need(db.execute("PRAGMA integrity_check").fetchone() == ("ok",) and
             not db.execute("PRAGMA foreign_key_check").fetchall(), "SQLite integrity failure")
        def rows(query):
            return [list(r) for r in db.execute(query)]
        return {"inode": p.stat().st_ino, "device": p.stat().st_dev,
                "schema": rows("SELECT type,name,sql FROM sqlite_master ORDER BY type,name"),
                "users": rows("SELECT id FROM users ORDER BY id"),
                "workers": rows("SELECT id FROM workers ORDER BY id"),
                "clients": rows("SELECT id FROM mcp_oauth_clients ORDER BY id"),
                "audit_ids": rows("SELECT id FROM terminal_connection_audit ORDER BY id"),
                "mcp_audit": db.execute("SELECT count(*) FROM mcp_request_audit").fetchone()[0]}

def same_db(before, after):
    need(all(before[k] == after[k] for k in ("inode", "device", "schema", "users", "workers", "clients"))
         and {tuple(x) for x in before["audit_ids"]} <= {tuple(x) for x in after["audit_ids"]}
         and after["mcp_audit"] >= before["mcp_audit"], "SQLite identity/schema/audit changed")

def request(c, path, status=200):
    req = urllib.request.Request(c["base"] + path, headers={"Cache-Control": "no-cache"})
    try:
        response = OPENER.open(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        need(response.code == status, "unexpected HTTP status: " + path)
        return response.read(), response.headers

def smoke(c, name, ui):
    docker("exec", name, "/app/mcp-worker", "readycheck", capture=True, timeout=10)
    request(c, "/readyz")
    for path in ("/worker/install", "/worker/dist/worker_mcp-linux-amd64"):
        request(c, path, 503)
    for f in sorted(ui.rglob("*")):
        if f.is_file():
            body, headers = request(c, "/assets/ui/" + f.relative_to(ui).as_posix())
            need(body == f.read_bytes() and headers.get("X-Content-Type-Options") == "nosniff",
                 "asset bytes/headers differ: " + f.name)
    body, headers = request(c, "/login")
    need(body == (ui / "index.html").read_bytes() and "no-store" in headers.get("Cache-Control", ""),
         "login document mismatch")
    state, _ = request(c, "/api/ui/state?view=%2Flogin")
    state = json.loads(state)
    need(state.get("role") is None and state["turnstile"]["enabled"] is c["turnstile"]
         and state.get("csrfToken"), "login security gate mismatch")
    print("PASS readiness, exact UI bytes, login/CSRF and signed distribution gates", flush=True)

def candidate(c, old, tx):
    mounts = profile(c, old)
    v = old["Config"]
    health = v["Healthcheck"]
    need(health["Test"] == ["CMD-SHELL", "/app/mcp-worker healthcheck"], "healthcheck differs")
    name = c["container"] + "-candidate-" + tx.name
    args = ["create", "--name", name, "--restart=no", "--pull=never", "--user", "1000:1000",
            "--workdir", v["WorkingDir"], "--entrypoint", "/app/mcp-worker", "--network", "bridge",
            "--publish", f"127.0.0.1:{c['host_port']}:80", "--read-only", "--init",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777",
            "--health-cmd", "/app/mcp-worker healthcheck",
            "--health-interval", str(health["Interval"])+"ns",
            "--health-timeout", str(health["Timeout"])+"ns",
            "--health-start-period", str(health["StartPeriod"])+"ns",
            "--health-retries", str(health["Retries"])]
    env = os.environ.copy()
    for item in v["Env"]:
        key, value = item.split("=", 1)
        env[key] = value
        args += ["--env", key]
    for dst, (src, rw) in mounts.items():
        if dst == "/app/mcp-worker":
            src = str(tx / "dist/mcp-worker")
        elif dst == "/app/public/ui":
            src = str(tx / "dist/ui")
        args += ["--mount", f"type=bind,src={src},dst={dst}" + ("" if rw else ",readonly")]
    return docker(*args, old["Image"], "serve", capture=True, env=env).strip()

def same_profile(c, old, new, tx):
    a, b = profile(c, old), profile(c, new)
    need(sorted(old["Config"]["Env"]) == sorted(new["Config"]["Env"]), "environment differs")
    for key in ("User", "Entrypoint", "Cmd", "WorkingDir", "Healthcheck", "ExposedPorts", "StopSignal", "Labels"):
        need(old["Config"].get(key) == new["Config"].get(key), "container config differs: " + key)
    for key in ("NetworkMode", "PortBindings", "CapDrop", "CapAdd", "SecurityOpt", "ReadonlyRootfs",
                "Init", "Tmpfs", "Memory", "MemorySwap", "NanoCpus", "PidsLimit", "Dns", "DnsSearch",
                "ExtraHosts", "LogConfig", "Privileged", "Devices", "DeviceRequests"):
        need(old["HostConfig"].get(key) == new["HostConfig"].get(key), "host config differs: " + key)
    for dst in a:
        expected = (str(tx / "dist/mcp-worker"), False) if dst == "/app/mcp-worker" else (
            (str(tx / "dist/ui"), False) if dst == "/app/public/ui" else a[dst])
        need(b[dst] == expected, "mount differs: " + dst)

def verify_rollback(old, state):
    mounts = mount_map(old)
    need(sha(mounts["/app/mcp-worker"][0]) == state["rollback_gateway_sha256"] and
         build.inventory(Path(mounts["/app/public/ui"][0])) == state["rollback_ui"],
         "retained rollback bytes changed")


def verify_dist(tx, pin):
    need(sha(tx / "dist/SHA256SUMS") == pin, "approved manifest mismatch")
    # The independently approved top-level pin binds worker/SHA256SUMS
    # and every bundle file; load() verifies both manifests and metadata.
    # Native binaries remain inert here: candidate() mounts only Gateway/UI
    # and retains the Personal mount. Per-host owner approval is still
    # required for any native activation, independently of this Git pin.
    records = build.load(tx / "dist")
    for component in ("gateway", "ui"):
        need(not records[component].get("dependency_review_required"), "dependency review required")
    need(os.access(tx / "dist/mcp-worker", os.X_OK), "nonexecutable Gateway")


def verify_transaction_names(c, tx, new=None):
    # Fail before backup/downtime on a collision; never remove old containers.
    name = c['container']
    candidate_name = f'{name}-candidate-{tx.name}'
    reserved = {f'{name}-previous-{tx.name}', f'mcp-direct-checkpoint-{tx.name}'}
    if new is None:
        reserved.add(candidate_name)
    else:
        need(new['Name'] == '/' + candidate_name, 'candidate name changed')
    names = set(docker('ps', '-a', '--format', '{{.Names}}', capture=True).splitlines())
    collisions = names & reserved
    need(not collisions, 'transaction name collision: ' + ', '.join(sorted(collisions)))


def prepare(tx, commit, pin, maintenance='false'):
    need(maintenance in ('true', 'false'), 'invalid maintenance mode')
    verify_dist(tx, pin)
    old = inspect(C["container"])
    healthy(C, old)
    mounts = mount_map(old)
    state = dict(commit=commit, manifest=pin, old=old["Id"],
                 fingerprint=(tx / "runtime-fingerprint").read_text().strip(),
                 rollback_gateway_sha256=sha(mounts["/app/mcp-worker"][0]),
                 rollback_ui=build.inventory(Path(mounts["/app/public/ui"][0])))
    if (state["rollback_gateway_sha256"] == sha(tx / "dist/mcp-worker") and
            state["rollback_ui"] == build.inventory(tx / "dist/ui")):
        (tx / "no-op").touch()
        print("NO CHANGE: no restart")
        return
    verify_transaction_names(C, tx)
    if maintenance == 'true':
        record_maintenance(C, tx, commit, pin)
    workload(C, tx / "workloads.json", state)
    resources(C)
    for name, digest in [(C["maintenance"] + "/backup-db.js", "227291aee07f2f1c8868e7514461d128354eddbaa5a6cc645edabfe84b70772d"),
                         (C["backup_verify"], "7a3e7c3013eb8f186d37ccde41973bdf47a63b1be8a98554eb92648a0d8bbd47")]:
        need(sha(trusted(name)) == digest, "maintenance helper mismatch")
    key = Path(C["backup_key"])
    need(key.is_file() and key.resolve() == key and key.stat().st_uid == 1000 and
         key.stat().st_mode & 0o777 == 0o600 and key.stat().st_size == 32, "backup key invalid")
    trusted(C["maintenance"], True)
    backup(C, tx)
    state["new"] = candidate(C, old, tx)
    same_profile(C, old, inspect(state["new"]), tx)
    (tx / "state.json").write_text(json.dumps(state))
    (tx / "old.id").write_text(state["old"] + "\n")
    (tx / "new.id").write_text(state["new"] + "\n")


def main():
    action, folder, *args = sys.argv[1:]
    tx = trusted(folder, True)
    if action == "verify":
        verify_dist(tx, args[0])
        return
    if action == "fingerprint":
        source = Path(args[0]) / "gateway"
        names = ["Cargo.toml", "Cargo.lock", "build.rs", "installers/rust-linux.sh", "tests/fixtures/baseline-contracts.json"]
        h = hashlib.sha256()
        # Match the committed source snapshot consumed by the Rust builder.
        tracked = subprocess.check_output(["git", "-C", str(source.parent), "ls-files", "-z",
                                           "--", "gateway/src"]).decode().split("\0")
        names += [name.removeprefix("gateway/") for name in tracked if name]
        for name in sorted(names):
            h.update(name.encode()+b"\0"+(source / name).read_bytes()+b"\0")
        print(h.hexdigest())
        return
    if action == "record-maintenance":
        record_maintenance(C, tx, *args)
        return
    if action == "prepare":
        prepare(tx, *args)
        return
    s = read_json(tx / "state.json")
    if action == "preflight":
        old, new = inspect(s["old"]), inspect(s["new"])
        need(inspect(C["container"])["Id"] == s["old"] and new["State"]["Status"] == "created",
             "container changed")
        verify_dist(tx, s["manifest"])
        healthy(C, old)
        verify_rollback(old, s)
        same_profile(C, old, new, tx)
        verify_transaction_names(C, tx, new)
        workload(C, tx / "workloads.json", s)
        resources(C)
        backup_guard(tx)
    elif action == "dns":
        dns(s["new"])
    elif action == "before":
        (tx / "db-before").write_text(json.dumps(db_stats(C, True)))
    elif action == "smoke":
        smoke(C, s["new"], tx / "dist/ui")
    elif action == "after":
        same_db(read_json(tx / "db-before"), db_stats(C))
    elif action == "ack-context":
        # Expected identity, not an observation or authentication proof.
        print(json.dumps(dict(transaction=tx.name, commit=s['commit'], manifest=s['manifest'],
                              worker_id=C['worker_id'], candidate_id=s['new'],
                              source_fingerprint=s['fingerprint'],
                              https_ready=int((tx / 'https-ready').read_text()))), flush=True)
    elif action == "ack":
        proof = read_json(args[0])
        now = time.time()
        need((tx / "armed").is_file() and (tx / "https-ready").is_file()
             and not any((tx / x).exists() for x in ("accepted", "rolled-back", "failed-before-arm"))
             and inspect(s["new"])["State"]["Running"], "not awaiting acknowledgement")
        need(proof["commit"] == s["commit"] and proof["manifest"] == s["manifest"]
             and proof["transaction"] == tx.name and proof["worker_id"] == C["worker_id"]
             and proof["candidate_id"] == s["new"] and proof["source_fingerprint"] == s["fingerprint"]
             and str(uuid.UUID(proof["runtime_id"])) == proof["runtime_id"]
             and proof["tool_count"] == 16 and proof["authenticated_mcp"] is True
             and int((tx / "https-ready").read_text()) <= proof["checked_at"] <= now
             and int((tx / "new-started").read_text()) <= proof["runtime_started_at"] <= proof["checked_at"]
             and 0 <= now - proof["checked_at"] <= 180, "invalid authenticated MCP proof")
        # Retain the actual independently obtained proof before publishing acceptance.
        # Copy only the verified fields; never store arbitrary client-supplied extras.
        import tempfile
        evidence = {key: proof[key] for key in (
            'transaction', 'commit', 'manifest', 'worker_id', 'candidate_id',
            'source_fingerprint', 'runtime_id', 'runtime_started_at', 'checked_at',
            'tool_count', 'authenticated_mcp')}
        for name, payload in [('mcp-proof.json', json.dumps(evidence, sort_keys=True) + '\n'),
                              ('mcp-confirmed', s['commit'] + '\n')]:
            target = tx / name
            if name == 'mcp-proof.json' and target.exists():
                need(read_json(target) == evidence, 'different acknowledgement already recorded')
                continue
            with tempfile.NamedTemporaryFile(mode='w', dir=tx, delete=False) as stream:
                pending = Path(stream.name)
                try:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.link(pending, target)
                finally:
                    pending.unlink()
    elif action == "rollback-check":
        verify_rollback(inspect(s["old"]), s)
    elif action == "rollback-smoke":
        smoke(C, s["old"], Path(mount_map(inspect(s["old"]))["/app/public/ui"][0]))
        if (tx / "db-before").exists():
            same_db(read_json(tx / "db-before"), db_stats(C))
    else:
        raise RuntimeError("unknown check")


if __name__ == "__main__":
    main()
