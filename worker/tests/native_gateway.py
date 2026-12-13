#!/usr/bin/env python3
"""Acceptance with the checksum-verified Gateway 4.1.2 executable, disposable state only."""
import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import pathlib
import re
import secrets
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

from native_wss import openssl, utc, write_private, await_path, set_memory

SCOPES = "mcp_worker.read mcp_worker.terminal offline_access"


class Client:
    def __init__(self, origin, ca):
        self.address = urllib.parse.urlsplit(origin)
        assert self.address.scheme == "https" and self.address.hostname == "127.0.0.1"
        self.origin = origin
        self.context = ssl.create_default_context(cafile=str(ca))

    def request(self, path, *, form=None, body=None, cookie=None, token=None, timeout=10):
        headers = {"accept": "application/json"}
        method = "GET"
        if cookie:
            headers["cookie"] = cookie
        if token:
            headers.update({"authorization": "Bearer " + token,
                            "accept": "application/json, text/event-stream",
                            "mcp-protocol-version": "2025-03-26"})
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["content-type"] = "application/x-www-form-urlencoded"
            method = "POST"
        elif body is not None:
            body = json.dumps(body).encode()
            headers["content-type"] = "application/json"
            method = "POST"
        conn = http.client.HTTPSConnection(self.address.hostname, self.address.port,
                                           context=self.context, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read(4 * 1024 * 1024)
        finally:
            conn.close()

    def json(self, path, expected=200, **kwargs):
        status, _, data = self.request(path, **kwargs)
        assert status == expected, f"{path}: HTTP {status} expected {expected}"
        return json.loads(data)

    def ui(self, view, cookie=None):
        return self.json("/api/ui/state?" + urllib.parse.urlencode({"view": view}), cookie=cookie)

    def login(self, username, password, view):
        status, headers, data = self.request("/api/ui/state?view=%2Flogin")
        assert status == 200
        anonymous = headers["set-cookie"].split(";")[0] if "set-cookie" in headers else headers["Set-Cookie"].split(";")[0]
        csrf = json.loads(data)["csrfToken"]
        status, headers, _ = self.request("/login", cookie=anonymous,
                                          form={"username": username, "password": password, "_csrf": csrf})
        assert status == 200, f"login HTTP {status}"
        session = next(value for key, value in headers.items() if key.lower() == "set-cookie").split(";")[0]
        return session, self.ui(view, session)["csrfToken"]

    def action(self, path, cookie, csrf, expected=303, **fields):
        status, headers, _ = self.request(path, cookie=cookie, form={"_csrf": csrf, **fields})
        location = next((value for key, value in headers.items() if key.lower() == "location"), "")
        assert not location.startswith("/login"), f"{path}: unexpected login redirect"
        if path.startswith("/account/workers/") and path.endswith(("/disable", "/enable")):
            assert status in (302, 303) and location.startswith("/account/workers"), f"worker action: HTTP {status}, location={location}"
        else:
            assert status == expected, f"{path}: HTTP {status} expected {expected}, location={location}"

    def access_token(self, cookie, csrf):
        redirect = self.origin + "/native-callback"
        resource = self.origin + "/mcp"
        self.action("/account/clients", cookie, csrf, expected=302,
                    display_name="Native DEV client", redirect_uris=redirect, scopes=SCOPES)
        secret = self.ui("/account/clients", cookie)["secret"]
        client_id = secret["clientId"]
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        fields = {"client_id": client_id, "redirect_uri": redirect, "resource": resource,
                  "response_type": "code", "scope": SCOPES, "state": "native-dev",
                  "code_challenge": challenge, "code_challenge_method": "S256"}
        consent = self.ui("/oauth/authorize?" + urllib.parse.urlencode(fields), cookie)["data"]["consent"]
        form = {name: consent[name] for name in ("client_id", "redirect_uri", "scope", "state",
                "code_challenge", "code_challenge_method", "resource")}
        status, headers, _ = self.request("/oauth/authorize", cookie=cookie,
                                         form={**form, "action": "allow", "_csrf": csrf})
        assert status == 302, f"consent HTTP {status}"
        location = next(value for key, value in headers.items() if key.lower() == "location")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["code"][0]
        return self.json("/oauth/token", form={"grant_type": "authorization_code", "client_id": client_id,
                         "client_secret": secret["clientSecret"], "code": code, "redirect_uri": redirect,
                         "resource": resource, "code_verifier": verifier})["access_token"]

    def workspace(self, token, worker_id, command, timeout_ms=5000):
        return self.tool(token, "workspace_exec", worker=worker_id, cwd=self.workspace_root,
                         command=command, timeout_ms=timeout_ms)

    def tool(self, token, name, **arguments):
        return self.rpc(token, "tools/call", {"name": name, "arguments": arguments})

    def rpc(self, token, method, params):
        status, _, data = self.request("/mcp", token=token, timeout=35,
            body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        assert status == 200, f"MCP HTTP {status}"
        for line in data.splitlines():
            if line.startswith(b"data:"):
                envelope = json.loads(line[5:])
                if envelope.get("id") == 1:
                    return envelope.get("result", envelope)
        return json.loads(data)["result"]


def wait_until(predicate, timeout, message):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, message
        time.sleep(0.05)


def terminate(child):
    if child.poll() is None:
        child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def qualify(client, token, worker_id, work, worker, label):
    """Exercise the actual MCP surface; never count catalog presence as parity."""
    import shutil
    passed = set()
    names = {"runtime_info", "terminal_list", "workspace_exec", "artifact_collect",
             "file_read", "file_write", "file_patch", "process_start", "process_status",
             "process_stop", "process_logs", "repo_snapshot", "git_diff", "code_search",
             "check_run", "code_mode"}
    listed = client.rpc(token, "tools/list", {})
    assert {entry["name"] for entry in listed["tools"]} == names
    print(f"{label}: exact 16-tool catalog", flush=True)

    def call(name, **kwargs):
        if name not in ("runtime_info", "terminal_list"):
            kwargs["worker"] = worker_id
        response = client.tool(token, name, **kwargs)
        assert not response.get("isError") and "structuredContent" in response, f"{name}: {response}"
        return response["structuredContent"]

    def accept(name, value):
        assert value, f"{name}: unexpected result"
        passed.add(name)
        print(f"{label}: {name} PASS", flush=True)

    accept("runtime_info", call("runtime_info"))
    terminals = call("terminal_list")
    accept("terminal_list", worker_id in json.dumps(terminals))
    accept("workspace_exec", call("workspace_exec", cwd=str(work), command="printf qualification")["stdout"] == "qualification")
    path = str(work / "qualification.txt")
    accept("file_write", call("file_write", path=path, content="alpha\nbeta\n")["success"])
    artifact = call("artifact_collect", path=path)
    accept("artifact_collect", artifact["text"] == "alpha\nbeta\n" and artifact["sha256"] ==
           hashlib.sha256(b"alpha\nbeta\n").hexdigest())
    accept("file_read", call("file_read", path=path, start_line=2, end_line=2)["text"] == "beta")
    accept("file_patch", call("file_patch", path=path, old_text="beta", new_text="gamma",
                             expected_sha256=artifact["sha256"])["success"] and
           pathlib.Path(path).read_text() == "alpha\ngamma\n")
    stale = client.tool(token, "file_patch", worker=worker_id, path=path, old_text="gamma",
                        new_text="bad", expected_sha256=artifact["sha256"])
    assert stale.get("isError") and "FILE_CHANGED" in json.dumps(stale)
    assert pathlib.Path(path).read_text() == "alpha\ngamma\n"
    escaped = work / "escape.txt"
    escaped.symlink_to(work.parent / "outside.txt")
    denied = client.tool(token, "file_write", worker=worker_id, path=str(escaped), content="denied")
    assert denied.get("isError") and not (work.parent / "outside.txt").exists()
    print(f"{label}: stale hash and symlink mutation rejected", flush=True)

    started = call("process_start", cwd=str(work), command="printf managed-parity; exec /bin/sleep 20")
    process_id = started["process_id"]
    accept("process_start", started["state"] == "RUNNING")
    accept("process_status", call("process_status", process_id=process_id)["state"] == "RUNNING")
    logs = call("process_logs", process_id=process_id, cursor=0)
    accept("process_logs", "managed-parity" in logs["text"])
    stopped = call("process_stop", process_id=process_id, grace_ms=500, force=True)
    accept("process_stop", stopped["state"] == "EXITED")

    repo = work / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    source = repo / "source.txt"
    source.write_text("alpha\n")
    subprocess.run(["git", "-C", str(repo), "add", "source.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=DEV", "-c", "user.email=dev@example.invalid",
                    "commit", "-qm", "disposable qualification"], check=True)
    source.write_text("gamma\n")
    accept("repo_snapshot", call("repo_snapshot", repo=str(repo))["dirty"])
    diff = call("git_diff", repo=str(repo))
    accept("git_diff", "+gamma" in json.dumps(diff))
    search = client.tool(token, "code_search", worker=worker_id, cwd=str(repo), query="gamma")
    if shutil.which("rg"):
        accept("code_search", not search.get("isError") and "gamma" in json.dumps(search))
    else:
        assert search.get("isError") and "RIPGREP_NOT_AVAILABLE" in json.dumps(search), search
        print(f"{label}: code_search BLOCKED — ripgrep unavailable", flush=True)
    accept("check_run", call("check_run", cwd=str(work), command="printf 'check-pass\\n'")["exit_code"] == 0)
    code = "const cwd=" + json.dumps(str(work)) + "; const r=tools.workspace_exec({cwd,command:'printf code-mode'}); return r.stdout;"
    accept("code_mode", call("code_mode", code=code)["value"] == "code-mode")
    blocked = client.tool(token, "code_mode", worker=worker_id,
                          code="return tools.workspace_exec({worker:'22222222-2222-4222-8222-222222222222',command:':'})")
    assert blocked.get("isError") and "CODE_MODE_TOOL_DENIED" in json.dumps(blocked)
    # The gateway serializes an omitted cwd as null on the worker wire.
    default_workspace = call("workspace_exec", command="pwd")
    assert default_workspace["exit_code"] == 0
    assert default_workspace["stdout"].strip() == client.workspace_root
    default_check = call("check_run", command="printf default-cwd")
    assert default_check["exit_code"] == 0 and "default-cwd" in default_check["stdout_tail"]
    default_code = call("code_mode", code="return tools.workspace_exec({command:'printf default-cwd'}).stdout;")
    assert default_code["value"] == "default-cwd"
    default_process = call("process_start", command="exec /bin/sleep 20")
    try:
        assert default_process["state"] == "RUNNING"
    finally:
        stopped = call("process_stop", process_id=default_process["process_id"], grace_ms=500, force=True)
        assert stopped["state"] == "EXITED"
    print(f"{label}: default CWD across four MCP tools PASS", flush=True)
    print(f"{label}: {len(passed)}/16 MCP tools passed; cross-worker override rejected", flush=True)
    return passed


def benchmark(client, token, worker_id, worker, label, idle_seconds=60, requests=120):
    """Bounded comparative endurance sample, not a long-duration soak."""
    import math
    import statistics

    def sample():
        proc = pathlib.Path(f"/proc/{worker.pid}")
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        rss = next(int(line.split()[1]) for line in (proc / "status").read_text().splitlines()
                   if line.startswith("VmRSS:"))
        return rss, int(fields[11]) + int(fields[12]), len(list((proc / "fd").iterdir()))

    for _ in range(3):
        assert client.workspace(token, worker_id, "printf benchmark")["structuredContent"]["stdout"] == "benchmark"
    def thread_sample():
        result = {}
        for path in pathlib.Path(f"/proc/{worker.pid}/task").iterdir():
            try:
                fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
                status = (path / "status").read_text().splitlines()
                switches = sum(int(line.split()[1]) for line in status
                               if line.startswith(("voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:")))
                result[path.name] = ((path / "comm").read_text().strip(), int(fields[11]) + int(fields[12]), switches)
            except FileNotFoundError:
                continue
        return result

    before = sample()
    threads_before = thread_sample()
    idle_start = time.monotonic()
    rss_samples = [before[0]]
    for _ in range(idle_seconds):
        time.sleep(1)
        rss_samples.append(sample()[0])
    after = sample()
    threads_after = thread_sample()
    print(f"{label} idle thread profile: " + json.dumps([{"name": after[0], "cpu_ticks": after[1] - threads_before[tid][1], "context_switches": after[2] - threads_before[tid][2]} for tid, after in threads_after.items() if tid in threads_before]), flush=True)
    idle_cpu = (after[1] - before[1]) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - idle_start) * 100
    latencies = []
    for _ in range(requests):
        started = time.monotonic()
        assert client.workspace(token, worker_id, "printf benchmark")["structuredContent"]["stdout"] == "benchmark"
        latencies.append((time.monotonic() - started) * 1000)
    time.sleep(1)
    end = sample()
    metrics = {"idle_rss_kib_median": statistics.median(rss_samples),
               "idle_cpu_percent": round(idle_cpu, 3), "idle_seconds": idle_seconds,
               "p50_ms": round(statistics.median(latencies), 2),
               "p95_ms": round(sorted(latencies)[math.ceil(len(latencies)*0.95)-1], 2),
               "requests": len(latencies), "fd_before": before[2], "fd_after": end[2],
               "rss_after_kib": end[0]}
    print(f"{label} benchmark: {json.dumps(metrics)}", flush=True)


def install_qualification(binary, go_binary, directory, home, env, client, token, worker_id, worker_output, updater=None, managed_trial=None, patches=None):
    """Disposable signed executable transaction; no canonical provenance claim."""
    import shutil

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    key, public, der = (directory / name for name in ("dev-signing.key", "dev-signing.pem", "dev-signing.der"))
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
    openssl("pkey", "-in", key, "-pubout", "-out", public)
    openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", der)
    key_pin = digest(der)
    go_commit = "3ee78b4c254a767911bd81e30a663146192a599e"
    dev_commit = "1" * 40  # Deliberately synthetic; not source provenance.
    names = ["worker_mcp-darwin-amd64", "worker_mcp-darwin-arm64", "worker_mcp-linux-386",
             "worker_mcp-linux-amd64", "worker_mcp-linux-arm64", "worker_mcp-linux-armv7",
             "worker_mcp-windows-amd64.exe", "worker_mcp-windows-arm64.exe", "WORKER_RELEASE"]

    def make_bundle(name, source, version, commit, signing_key=key, signing_public=public):
        bundle = directory / name
        bundle.mkdir(mode=0o700)
        shutil.copyfile(source, bundle / "binary")
        shutil.copyfile(signing_public, bundle / "public.pem")
        (bundle / "metadata").write_text(f"version={version}\ncommit={commit}\n")
        hashes = {entry: hashlib.sha256(("DEV placeholder " + entry).encode()).hexdigest() for entry in names}
        hashes["worker_mcp-linux-amd64"] = digest(bundle / "binary")
        hashes["WORKER_RELEASE"] = digest(bundle / "metadata")
        (bundle / "manifest").write_text("".join(f"{hashes[entry]}  {entry}\n" for entry in names))
        openssl("dgst", "-sha256", "-sign", signing_key, "-out", bundle / "signature", bundle / "manifest")
        for path in bundle.iterdir():
            path.chmod(0o400)
        return [str(bundle), version, commit, digest(bundle / "manifest"), hashes["worker_mcp-linux-amd64"]]

    try:
        old = make_bundle("signed-go", go_binary, "2.4.5", go_commit)
        candidate = make_bundle("signed-rust", binary, "3.0.0", dev_commit)
        patch_bundles = []
        if patches:
            for index, patch in enumerate(patches, 1):
                version = f"3.0.{index}"
                assert subprocess.check_output([patch, "dev-version"], text=True) == f"worker_mcp {version} DEV linux/amd64\n"
                patch_bundles.append(make_bundle(f"signed-patch-{index}", patch, version, dev_commit))
            wrong_patch = make_bundle("wrong-patch", binary, "3.0.1", dev_commit)
        other_key, other_public = directory / "foreign.key", directory / "foreign.pem"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", other_key)
        try:
            openssl("pkey", "-in", other_key, "-pubout", "-out", other_public)
            foreign = make_bundle("foreign-rust", binary, "3.0.0", dev_commit, other_key, other_public)
        finally:
            other_key.unlink()
    finally:
        key.unlink()
    assert old[-1] == "626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba"
    record = home / "dev-install.json"
    receipt = home / "connection-receipt.json"
    proof = home / "dev-trial-receipt.json"
    identity = [(home / name).read_bytes() for name in ("config.json", "state.json")]
    lock_inode = (home / ".worker-log-owner.lock").stat().st_ino

    prefix = [binary]
    if updater:
        prefix = [updater, "dev-owner", digest(pathlib.Path(updater).with_name("worker-maintenance"))]
        wrong_pin = subprocess.run([updater, "dev-owner", "0" * 64, "dev-selected", str(home)],
                                   env=env, capture_output=True, text=True, timeout=5)
        assert wrong_pin.returncode != 0 and "maintenance binding refused" in wrong_pin.stderr
        print("independent owner updater: wrong helper pin refused", flush=True)

    def maintenance(operation, *args, error=None):
        result = subprocess.run([*prefix, operation, str(home), *args], env=env, capture_output=True, text=True, timeout=16)
        if error:
            assert result.returncode != 0 and error in result.stderr, (operation, result.returncode, result.stderr)
            return
        assert result.returncode == 0, (operation, result.stderr)
        path = pathlib.Path(result.stdout.strip())
        assert path.parent == home and (path.name in ("dev-worker-go", "dev-worker-rust") or
                                        re.fullmatch(r"dev-worker-rust-3\.0\.[12]", path.name))
        assert path.stat().st_mode & 0o7777 == 0o500
        return path

    def run_selected(path, marker, busy_action=None):
        command = [str(path), "run"] if path.name.endswith("-go") else (
            [str(path), "run", str(home), json.loads((home / "config.json").read_text())["server_url"]]
            if updater else [str(path), "dev-daemon", str(home)])
        assert not receipt.exists()
        worker = subprocess.Popen(command, env=env, stdout=worker_output, stderr=worker_output)
        try:
            await_path(receipt, time.monotonic() + 10)
            data = json.loads(receipt.read_text())
            assert data["pid"] == worker.pid and data["worker_id"] == worker_id
            assert os.path.samestat(path.stat(), pathlib.Path(f"/proc/{worker.pid}/exe").stat())
            assert client.workspace(token, worker_id, f"printf {marker}")["structuredContent"]["stdout"] == marker
            if busy_action:
                busy_action()
            worker.send_signal(signal.SIGTERM)
            assert worker.wait(timeout=10) == 0 and not receipt.exists()
            return data
        finally:
            terminate(worker)

    maintenance("dev-install", *old, "0" * 64, error="WORKER_UPDATE_TRUST_INVALID")
    assert not record.exists() and not (home / "dev-worker-go").exists()
    # Reconstruct the durable post-stage/pre-record boundary. No power-loss claim.
    staged_go = home / "dev-worker-go"
    shutil.copyfile(go_binary, staged_go)
    staged_go.chmod(0o500)
    maintenance("dev-install", *old, key_pin, error="WORKER_DEV_INSTALL_EXISTING")
    previous = maintenance("dev-recover-install", *old, key_pin)
    assert previous == staged_go and digest(previous) == old[-1]
    print("interrupted first-install boundary: explicitly recovered verified staged Go slot", flush=True)
    trust_before = record.read_bytes()
    assert record.stat().st_mode & 0o7777 == 0o600
    maintenance("dev-install", *old, key_pin, error="WORKER_DEV_INSTALL_EXISTING")
    assert maintenance("dev-selected") == previous
    run_selected(previous, "installed-go", lambda: maintenance("dev-update", *candidate, error="WORKER_NATIVE_OWNER_BUSY"))
    assert record.read_bytes() == trust_before
    print("native DEV install: pinned executable, persisted trust, actual Go WSS/MCP; busy owner refused", flush=True)
    maintenance("dev-update", *foreign, error="WORKER_UPDATE_TRUST_INVALID")
    damaged = pathlib.Path(candidate[0]) / "binary"
    damaged.chmod(0o600)
    with damaged.open("r+b") as file:
        file.seek(0)
        file.write(b"X")
    maintenance("dev-update", *candidate, error="WORKER_DEV_BINARY_CHANGED")
    shutil.copyfile(binary, damaged)
    damaged.chmod(0o400)
    assert record.read_bytes() == trust_before and not (home / "dev-worker-rust").exists()

    # Reconstruct the post-stage/pre-trial-record boundary.
    staged_rust = home / "dev-worker-rust"
    shutil.copyfile(binary, staged_rust)
    staged_rust.chmod(0o500)
    maintenance("dev-selected", error="WORKER_DEV_TRUST_INVALID")
    maintenance("dev-recover-stage", *foreign, error="WORKER_UPDATE_TRUST_INVALID")
    assert maintenance("dev-recover-stage", *candidate) == previous
    assert json.loads(record.read_text())["selection"] == "Go"
    assert maintenance("dev-selected") == previous
    print("interrupted update staging boundary: verified orphan slot recovered without activating candidate", flush=True)
    selected = maintenance("dev-update", *candidate)
    trial = json.loads(record.read_text())["selection"]["Trial"]
    assert maintenance("dev-selected") == selected and digest(selected) == candidate[-1]
    assert digest(previous) == old[-1]
    early = subprocess.run([*prefix, "dev-accept", str(home)], env=env, capture_output=True, timeout=5)
    assert early.returncode != 0 and not proof.exists()
    # A different executable may not claim the selected installation.
    origin = json.loads((home / "config.json").read_text())["server_url"]
    wrong = subprocess.run([binary, "run", str(home), origin], env=env, capture_output=True, timeout=5)
    assert wrong.returncode != 0 and b"WORKER_DEV_BINARY_NOT_SELECTED" in wrong.stderr
    if managed_trial:
        ready, request = managed_trial
        journal = home / "dev-runtime-owner.json"
        assert json.loads(record.read_text())["trial_scope"] is None
        pid, scope = ready("start-trial", origin, selected)
        assert json.loads(record.read_text())["trial_scope"][0] == str(scope)
        maintenance("dev-recover-trial", error="WORKER_NATIVE_OWNER_BUSY")
        assert request("crash-trial") == "retired"
        assert not pathlib.Path(f"/proc/{pid}").exists() and not scope.exists()
        assert journal.exists() and receipt.exists() and not proof.exists()
        maintenance("dev-recover-trial", error="WORKER_DEV_RUNTIME_RECOVERY_REQUIRED")
        recovered = subprocess.run([*prefix, "dev-recover-runtime", str(home)], env=env,
                                   capture_output=True, text=True, timeout=16)
        assert recovered.returncode == 0, recovered.stderr
        assert maintenance("dev-recover-trial") == previous
        assert not receipt.exists() and not journal.exists()
        run_selected(previous, "cross-service-recovered-go")
        print("independent updater: crashed installed run, retired cgroup, durable runtime and trial recovery, Go MCP PASS", flush=True)
        assert maintenance("dev-update", *candidate) == selected
        new_trial = json.loads(record.read_text())["selection"]["Trial"]
        assert new_trial != trial
        maintenance("dev-accept", error="WORKER_DEV_RECEIPT_REQUIRED")
        second_pid, second_scope = ready("start-trial-accept", origin, selected)
        assert second_pid != pid
        assert request("stop-trial-accept") == "clean"
        assert not journal.exists() and not receipt.exists()
        assert not second_scope.exists()
        assert json.loads(proof.read_text())["trial"] == new_trial
        assert maintenance("dev-accept") == selected
        assert json.loads(record.read_text())["selection"] == "Rust"
        maintenance("dev-rollback", error="WORKER_DEV_ROLLBACK_FORBIDDEN")
        maintenance("dev-update", *candidate, error="WORKER_DEV_UPDATE_STATE")
        assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == identity
        assert (home / ".worker-log-owner.lock").stat().st_ino == lock_inode
        print("independent updater: separate-service authenticated MCP trial, clean stop, durable accepted trust PASS", flush=True)
        return
    # Actual abrupt process death after ACK, with no active workload.
    crashed = subprocess.Popen([str(selected), "dev-daemon", str(home)], env=env, stdout=worker_output, stderr=worker_output)
    try:
        await_path(receipt, time.monotonic() + 10)
        assert json.loads(receipt.read_text())["pid"] == crashed.pid
        maintenance("dev-recover-trial", error="WORKER_NATIVE_OWNER_BUSY")
        crashed.kill()
        assert crashed.wait(timeout=5) == -signal.SIGKILL
        assert receipt.exists() and not proof.exists()
        maintenance("dev-rollback", error="WORKER_DEV_OWNER_RUNNING")
        controller = pathlib.Path("/sys/fs/cgroup" + pathlib.Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1])
        unknown = controller.parent / ("recovery-negative-" + secrets.token_hex(8))
        unknown.mkdir()
        try:
            maintenance("dev-recover-trial", error="WORKER_SCOPE_AUTHORITY_UNAVAILABLE")
            assert receipt.exists()
        finally:
            unknown.rmdir()
        assert maintenance("dev-recover-trial") == previous
        assert not receipt.exists() and not proof.exists()
        run_selected(previous, "crash-recovered-go")
        print("SIGKILL after ACK: stale receipt, live owner and unresolved cgroup refused; explicit same-service recovery restored Go MCP", flush=True)
    finally:
        terminate(crashed)
    assert maintenance("dev-update", *candidate) == selected
    trial = json.loads(record.read_text())["selection"]["Trial"]
    candidate_receipt = run_selected(selected, "trial-rust",
        lambda: maintenance("dev-rollback", error="WORKER_NATIVE_OWNER_BUSY"))
    evidence = json.loads(proof.read_text())
    assert evidence["trial"] == trial and evidence["receipt"]["pid"] == candidate_receipt["pid"]
    assert evidence["receipt"]["worker_id"] == worker_id
    print("signed update trial: actual Rust executable, authenticated receipt, clean-stop proof; wrong executable/early acceptance refused", flush=True)

    assert maintenance("dev-rollback") == previous
    assert json.loads(record.read_text())["selection"] == "Go"
    run_selected(previous, "restored-go")
    assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == identity
    print("explicit trial rollback: previous executable and authenticated Go MCP restored, enrollment unchanged", flush=True)

    # A second explicitly authorized trial has a different nonce; old proof
    # cannot approve it. Accept only after fresh ACK and clean shutdown.
    assert maintenance("dev-update", *candidate) == selected
    new_trial = json.loads(record.read_text())["selection"]["Trial"]
    assert new_trial != trial
    maintenance("dev-accept", error="WORKER_DEV_RECEIPT_REQUIRED")
    run_selected(selected, "accepted-rust")
    assert json.loads(proof.read_text())["trial"] == new_trial
    assert maintenance("dev-accept") == selected
    assert json.loads(record.read_text())["selection"] == "Rust"
    accepted = record.read_bytes()
    maintenance("dev-rollback", error="WORKER_DEV_ROLLBACK_FORBIDDEN")
    maintenance("dev-update", *candidate, error="WORKER_DEV_UPDATE_STATE")
    assert maintenance("dev-selected") == selected
    run_selected(selected, "durable-rust")
    assert record.read_bytes() == accepted
    assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == identity
    assert (home / ".worker-log-owner.lock").stat().st_ino == lock_inode
    print("durable accepted trust: fresh trial proof, same key/enrollment/lock, subsequent startup PASS; downgrade and replay refused", flush=True)
    if not patches:
        return

    assert updater and len(patch_bundles) == 2
    first_patch, second_patch = patch_bundles
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.0"
    base_bytes = selected.read_bytes()
    base_inode = selected.stat().st_ino
    first = maintenance("dev-update", *first_patch)
    assert first.name == "dev-worker-rust-3.0.1" and digest(first) == first_patch[-1]
    assert selected.read_bytes() == base_bytes and selected.stat().st_ino == base_inode
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.0"
    maintenance("dev-accept", error="WORKER_DEV_RECEIPT_REQUIRED")
    run_selected(first, "patch-trial")
    assert maintenance("dev-rollback") == selected
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.0"
    run_selected(selected, "patch-rollback-rust")
    assert digest(previous) == old[-1]
    print("patch 3.0.1 trial rollback: actual Rust 3.0.0 MCP, original inode/hash/trust and Go slot preserved", flush=True)
    maintenance("dev-update", *wrong_patch, error="WORKER_DEV_CANDIDATE_CHANGED")
    assert maintenance("dev-update", *first_patch) == first
    run_selected(first, "patch-accepted")
    assert maintenance("dev-accept") == first
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.1"
    maintenance("dev-update", *candidate, error="WORKER_UPDATE_DOWNGRADE")
    maintenance("dev-update", *first_patch, error="WORKER_DEV_UPDATE_STATE")
    maintenance("dev-rollback", error="WORKER_DEV_ROLLBACK_FORBIDDEN")
    run_selected(first, "patch-1-restart")
    second = maintenance("dev-update", *second_patch)
    assert second.name == "dev-worker-rust-3.0.2" and digest(second) == second_patch[-1]
    assert first.exists() and digest(first) == first_patch[-1]
    assert not selected.exists()
    # Actual process death during a patch trial, same delegated service.
    # The legacy fixture entrypoint has no runtime-owner journal; cross-service
    # runtime recovery is qualified separately by release_freeze.
    crashed_patch = subprocess.Popen([str(second), "dev-daemon", str(home)], env=env,
                                     stdout=worker_output, stderr=worker_output)
    try:
        await_path(receipt, time.monotonic() + 10)
        assert json.loads(receipt.read_text())["pid"] == crashed_patch.pid
        assert client.workspace(token, worker_id, "printf patch-crash")["structuredContent"]["stdout"] == "patch-crash"
        crashed_patch.kill()
        assert crashed_patch.wait(timeout=5) == -signal.SIGKILL
        assert maintenance("dev-recover-trial") == first
    finally:
        terminate(crashed_patch)
    run_selected(first, "patch-2-recovered")
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.1"
    assert maintenance("dev-update", *second_patch) == second
    run_selected(second, "patch-2-accepted")
    assert maintenance("dev-accept") == second
    assert json.loads(record.read_text())["accepted"]["version"] == "3.0.2"
    run_selected(second, "patch-2-restart")
    maintenance("dev-update", *first_patch, error="WORKER_UPDATE_DOWNGRADE")
    maintenance("dev-update", *second_patch, error="WORKER_DEV_UPDATE_STATE")
    maintenance("dev-rollback", error="WORKER_DEV_ROLLBACK_FORBIDDEN")
    generated = subprocess.check_output([*prefix, "dev-unit", str(home)], env=env, text=True)
    assert f"ExecStart={second} run {home} " in generated
    assert digest(previous) == old[-1] and digest(first) == first_patch[-1]
    assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == identity
    assert (home / ".worker-log-owner.lock").stat().st_ino == lock_inode
    print("repeatable patch 3.0.0 -> 3.0.1 -> 3.0.2: signed actual binaries, rollback on crash, authenticated MCP, durable version floor, unit selection PASS", flush=True)
    result = subprocess.run([*prefix, "dev-uninstall", str(home)], env=env, capture_output=True, text=True, timeout=16)
    assert result.returncode == 0, result.stderr
    assert not any(home.glob("dev-worker-*"))
    assert (home / "dev-install.json").exists() and (home / "dev-uninstall.json").exists()
    print("verified tracked slots removed; durable trust retained PASS", flush=True)


def managed_qualification(binary, go_binary, directory, home, work, env, client, token, worker_id,
                          owner, owner_csrf, worker_output, managed):
    """System manager controls only the fixed disposable units; no sudo in the harness."""
    from types import SimpleNamespace
    import fcntl

    receipt = home / "connection-receipt.json"
    identity = [(home / name).read_bytes() for name in ("config.json", "state.json")]
    lock_inode = (home / ".worker-log-owner.lock").stat().st_ino

    def request(action):
        (managed / "requests" / action).touch(exist_ok=False)
        ack = managed / "acks" / action
        await_path(ack, time.monotonic() + 24)
        return ack.read_text().strip()

    def start(action, executable):
        pid = int(request(action))
        await_path(receipt, time.monotonic() + 10)
        data = json.loads(receipt.read_text())
        assert data["pid"] == pid and data["worker_id"] == worker_id
        assert os.path.samestat(pathlib.Path(executable).stat(), pathlib.Path(f"/proc/{pid}/exe").stat())
        membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
        controller = pathlib.Path("/sys/fs/cgroup" + membership)
        assert controller.name == "controller" and controller.parent.name.startswith("rust-worker-dev-managed-")
        assert client.workspace(token, worker_id, "printf managed-mainpid")["structuredContent"]["stdout"] == "managed-mainpid"
        return SimpleNamespace(pid=pid), controller.parent

    def stopped(action, worker, scope):
        assert request(action) == "clean"
        assert not receipt.exists() and not pathlib.Path(f"/proc/{worker.pid}").exists()
        assert not scope.exists() or "populated 0" in (scope / "cgroup.events").read_text()
        with (home / ".worker-log-owner.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    go, go_scope = start("start-go", go_binary)
    benchmark(client, token, worker_id, go, "Go managed", idle_seconds=90, requests=180)
    stopped("stop-go", go, go_scope)
    # Reuse the signed transaction; the accepted slot is what systemd starts.
    install_qualification(binary, go_binary, directory, home, env, client, token, worker_id, worker_output)
    selected = home / "dev-worker-rust"
    rust, rust_scope = start("start-rust", selected)
    benchmark(client, token, worker_id, rust, "Rust managed", idle_seconds=90, requests=180)

    marker = work / "managed-stop.pid"
    command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        running = executor.submit(client.workspace, token, worker_id, command, 30000)
        await_path(marker, time.monotonic() + 5)
        descendant = int(marker.read_text())
        membership = pathlib.Path(f"/proc/{descendant}/cgroup").read_text().strip().split("0::", 1)[1]
        workload_scope = pathlib.Path("/sys/fs/cgroup" + membership)
        assert workload_scope.parent == rust_scope and workload_scope.name.startswith("workload-")
        assert "populated 1" in (workload_scope / "cgroup.events").read_text()
        started = time.monotonic()
        stopped("stop-rust", rust, rust_scope)
        assert not workload_scope.exists()
        assert running.result(timeout=10).get("isError") is True
        print(f"managed systemctl stop: active descendant drained, receipt invalidated, owner released {(time.monotonic()-started)*1000:.0f}ms", flush=True)
    restarted, restarted_scope = start("restart-rust", selected)
    assert restarted.pid != rust.pid
    assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == identity
    assert (home / ".worker-log-owner.lock").stat().st_ino == lock_inode
    print("managed service restart: new MainPID, same signed slot, UUID/config/state/owner inode preserved", flush=True)

    # A safe unresolved-scope fault exercises fail-closed manager behavior.
    # Do not create uninterruptible kernel I/O or force real D-state.
    unknown = restarted_scope / ("managed-negative-" + secrets.token_hex(8))
    unknown.mkdir()
    try:
        assert "populated 0" in (unknown / "cgroup.events").read_text()
        client.action(f"/account/workers/{worker_id}/disable", owner, owner_csrf)
        wait_until(lambda: not receipt.exists(), 10, "quarantine receipt removal")
        client.action(f"/account/workers/{worker_id}/enable", owner, owner_csrf)
        time.sleep(1.6)
        assert pathlib.Path(f"/proc/{restarted.pid}").exists() and not receipt.exists()
        with (home / ".worker-log-owner.lock").open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("quarantine released lock")
        assert request("stop-quarantine") == "contained"
        assert not pathlib.Path(f"/proc/{restarted.pid}").exists() and not receipt.exists()
        assert not restarted_scope.exists() or "populated 0" in (restarted_scope / "cgroup.events").read_text()
        print("managed unresolved scope: quarantine held owner lock; no auto-restart; manager stopped isolated unit", flush=True)
    finally:
        if unknown.exists():
            unknown.rmdir()


def release_freeze(binary, go_binary, directory, home, work, env, client, token, worker_id,
                   worker_output, managed, updater=None):
    """Actual named HTTPS endpoint, cross-service recovery and uninstall."""
    receipt = home / "connection-receipt.json"
    journal = home / "dev-runtime-owner.json"
    original = [(home / name).read_bytes() for name in ("config.json", "state.json")]
    lock_inode = (home / ".worker-log-owner.lock").stat().st_ino

    def command(*args, error=None):
        result = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=16)
        if error:
            assert result.returncode != 0 and error in result.stderr, (args[0], result.returncode, result.stderr)
        else:
            assert result.returncode == 0, (args[0], result.stderr)
        return result.stdout

    def request(action, payload=""):
        pending = managed / "requests" / (action + ".pending")
        pending.write_text(payload)
        pending.rename(managed / "requests" / action)
        ack = managed / "acks" / action
        await_path(ack, time.monotonic() + 24)
        return ack.read_text().strip()

    def ready(action, origin, executable):
        pid = int(request(action, origin))
        await_path(receipt, time.monotonic() + 10)
        fields = json.loads(receipt.read_text())
        owner = json.loads(journal.read_text())
        assert fields["pid"] == pid and fields["worker_id"] == worker_id
        assert owner["pid"] == pid and owner["config_sha256"] == fields["config_sha256"]
        assert os.path.samestat(pathlib.Path(executable).stat(), pathlib.Path(f"/proc/{pid}/exe").stat())
        assert client.workspace(token, worker_id, "printf release-runtime")["structuredContent"]["stdout"] == "release-runtime"
        return pid, pathlib.Path(owner["scope"][0])

    # Gateway listens on IPv4 loopback; use a DNS SAN and real hostname TLS.
    # This does not claim external routing or production credential acceptance.
    remote_origin = f"https://localhost:{client.address.port}"
    for name in ("config.json", "state.json"):
        data = json.loads((home / name).read_text())
        data["server_url"] = remote_origin
        write_private(home / name, data)
    command("dev-release-run", str(home), "https://fixture.invalid", error="WORKER_DEV_ORIGIN_PIN_MISMATCH")
    assert not journal.exists()
    first, old_scope = ready("start-remote", remote_origin, binary)
    command("dev-recover-runtime", str(home), error="WORKER_NATIVE_OWNER_BUSY")
    assert request("crash-remote") == "retired"
    assert not pathlib.Path(f"/proc/{first}").exists() and journal.exists() and receipt.exists()
    assert not old_scope.exists() or "populated 0" in (old_scope / "cgroup.events").read_text()
    command("dev-release-run", str(home), remote_origin, error="WORKER_DEV_RUNTIME_RECOVERY_REQUIRED")
    command("dev-daemon", str(home), error="WORKER_DEV_RUNTIME_RECOVERY_REQUIRED")
    command("dev-recover-runtime", str(home))
    assert not journal.exists() and not receipt.exists()
    second, _ = ready("restart-remote", remote_origin, binary)
    assert second != first
    assert request("stop-remote") == "clean"
    assert not receipt.exists() and not journal.exists()
    print("named HTTPS/SNI + origin pin: actual Gateway MCP; SIGKILL, cross-service recovery, restart and clean stop PASS", flush=True)

    if updater:
        original = [(home / name).read_bytes() for name in ("config.json", "state.json")]
    else:
        # Restore the original numeric-loopback enrollment for the legacy test.
        for name, content in zip(("config.json", "state.json"), original):
            (home / name).write_bytes(content)
    install_qualification(binary, go_binary, directory, home, env, client, token, worker_id, worker_output,
                          updater, (ready, request) if updater else None)
    selected = home / "dev-worker-rust"
    unit = command("dev-unit", str(home))
    assert request("install-unit", unit) == "enabled"
    pid, _ = ready("start-installed", client.origin, selected)
    command("dev-uninstall", str(home), error="WORKER_NATIVE_OWNER_BUSY")
    assert request("stop-installed") == "clean"
    assert not receipt.exists() and not journal.exists()
    assert not pathlib.Path(f"/proc/{pid}").exists()
    assert request("remove-unit") == "disabled"
    trust = (home / "dev-install.json").read_bytes()
    command("dev-uninstall", str(home))
    assert (home / "dev-uninstall.json").exists()
    assert not selected.exists() and not (home / "dev-worker-go").exists()
    command("dev-uninstall", str(home))
    command("dev-selected", str(home), error="WORKER_DEV_UNINSTALLED")
    command("run", str(home), remote_origin if updater else client.origin, error="WORKER_DEV_UNINSTALLED")
    assert (home / "dev-install.json").read_bytes() == trust
    assert [(home / name).read_bytes() for name in ("config.json", "state.json")] == original
    assert (home / ".worker-log-owner.lock").stat().st_ino == lock_inode
    print("offline persistent unit enable/disable + actual installed MainPID; uninstall preserves trust, enrollment and lock; restart/reinstall refused", flush=True)


def endurance(client, token, worker_id, worker, home, work, duration, owner, owner_csrf):
    """Bounded loopback soak of the release runtime; no real account or external traffic."""
    import statistics
    proc = pathlib.Path(f"/proc/{worker.pid}")
    receipt = home / "connection-receipt.json"
    journal = home / "dev-runtime-owner.json"
    target = work / "endurance.txt"
    samples = []
    receipts = set()
    calls = 0
    reconnected = False

    def sample():
        status = (proc / "status").read_text().splitlines()
        rss = next(int(line.split()[1]) for line in status if line.startswith("VmRSS:"))
        threads = next(int(line.split()[1]) for line in status if line.startswith("Threads:"))
        return rss, len(list((proc / "fd").iterdir())), threads

    def invoke(name, **arguments):
        nonlocal calls
        result = client.tool(token, name, worker=worker_id, **arguments)
        assert not result.get("isError") and "structuredContent" in result, name
        calls += 1
        return result["structuredContent"]

    for _ in range(3):
        assert client.workspace(token, worker_id, "printf warmup")["structuredContent"]["stdout"] == "warmup"
    began = time.monotonic()
    print(f"endurance start: duration={duration}s pid={worker.pid}", flush=True)
    next_log = 0
    while time.monotonic() - began < duration:
        assert worker.poll() is None and journal.exists()
        fields = json.loads(receipt.read_text())
        assert fields["pid"] == worker.pid and fields["worker_id"] == worker_id
        receipts.add(fields["received_at"])
        assert client.workspace(token, worker_id, "printf endurance")["structuredContent"]["stdout"] == "endurance"
        calls += 1
        value = f"iteration-{len(samples)}\n"
        assert invoke("file_write", path=str(target), content=value)["success"]
        assert invoke("artifact_collect", path=str(target))["text"] == value
        if len(samples) % 6 == 0:
            process = invoke("process_start", cwd=str(work), command="exec /bin/sleep 15")
            assert invoke("process_status", process_id=process["process_id"])["state"] == "RUNNING"
            assert invoke("process_stop", process_id=process["process_id"], grace_ms=500, force=True)["state"] == "EXITED"
        if not reconnected and duration >= 120 and time.monotonic() - began >= duration / 2:
            client.action(f"/account/workers/{worker_id}/disable", owner, owner_csrf)
            wait_until(lambda: not receipt.exists(), 10, "endurance disable")
            assert worker.poll() is None and journal.exists()
            client.action(f"/account/workers/{worker_id}/enable", owner, owner_csrf)
            await_path(receipt, time.monotonic() + 10)
            assert json.loads(receipt.read_text())["pid"] == worker.pid
            reconnected = True
        samples.append(sample())
        elapsed = time.monotonic() - began
        if elapsed >= next_log:
            print(f"endurance progress: elapsed={elapsed:.1f}s calls={calls} rss_kib={samples[-1][0]} fd={samples[-1][1]} threads={samples[-1][2]}", flush=True)
            next_log += 60
        time.sleep(min(10, max(0, duration - elapsed)))
    elapsed = time.monotonic() - began
    assert worker.poll() is None
    assert len(receipts) >= max(1, duration // 25)
    assert duration < 120 or reconnected
    assert samples[-1][1:] == samples[0][1:]
    early = statistics.median(item[0] for item in samples[:max(1, len(samples)//4)])
    late = statistics.median(item[0] for item in samples[-max(1, len(samples)//4):])
    assert late <= early + 4096, (early, late)
    worker.send_signal(signal.SIGTERM)
    assert worker.wait(timeout=12) == 0 and not receipt.exists() and not journal.exists()
    print("endurance complete: " + json.dumps({"seconds": round(elapsed, 2), "mcp_calls": calls,
        "heartbeat_receipts": len(receipts), "samples": len(samples), "rss_early_kib": early,
        "rss_late_kib": late, "rss_peak_kib": max(item[0] for item in samples),
        "fd_first_last": [samples[0][1], samples[-1][1]], "threads_first_last": [samples[0][2], samples[-1][2]],
        "disable_reenable_same_pid": reconnected, "clean_stop": True}), flush=True)


def run(binary, gateway_binary, memory=None, qualification=False, go_binary=None, install=False, managed=None, freeze=False, endurance_seconds=0, updater=None, patches=None):
    set_memory(memory, 50000)
    assert os.geteuid() != 0
    os.umask(0o077)
    import contextlib
    context = tempfile.TemporaryDirectory(prefix="native-gateway-") if managed is None else contextlib.nullcontext(str(managed / "state"))
    with context as tmp:
        directory = pathlib.Path(tmp)
        gateway_dir, home, work = (directory / name for name in ("gateway", "worker", "work"))
        for path in (gateway_dir, home, work, home / "logs"):
            path.mkdir(mode=0o700)
        (gateway_dir / "mcp_worker.sqlite").touch(mode=0o600)
        admin_password, owner_password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        write_private(gateway_dir / "config.json",
                      {"port": 0, "admin_username": "fixture-admin", "admin_password": admin_password,
                       "session_secret": secrets.token_urlsafe(48),
                       "application_key": base64.b64encode(secrets.token_bytes(32)).decode()})
        ui = gateway_dir / "public/ui"
        ui.mkdir(parents=True)
        (ui / "index.html").write_text("<html>Disposable DEV</html>")
        ca, ca_key = directory / "ca.pem", directory / "ca.key"
        leaf, leaf_key = directory / "leaf.pem", directory / "leaf.key"
        csr, extensions = directory / "leaf.csr", directory / "extensions"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Disposable Gateway DEV CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", ca)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
                "-keyout", leaf_key, "-out", csr)
        extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
                "-days", "1", "-extfile", extensions, "-out", leaf)
        openssl("x509", "-in", leaf, "-outform", "DER", "-out", gateway_dir / "tls-cert.der")
        openssl("pkcs8", "-topk8", "-nocrypt", "-in", leaf_key, "-outform", "DER",
                "-out", gateway_dir / "tls-key.der")
        (gateway_dir / "tls-key.der").chmod(0o600)
        log = directory / "gateway.log"
        with log.open("wb") as output:
            gateway = subprocess.Popen([gateway_binary, "dev-serve", str(gateway_dir)],
                env={"PATH": "/usr/bin:/bin", "HOME": str(directory)}, stdout=output, stderr=output)
            try:
                def origin_ready():
                    assert gateway.poll() is None, "Gateway dev-serve exited"
                    return re.search(r"Development gateway listening on (https://127\.0\.0\.1:\d+);", log.read_text())
                wait_until(origin_ready, 12, "Gateway startup timeout")
                origin = origin_ready().group(1)
                client = Client(origin, ca)
                client.workspace_root = str(work)
                assert client.json("/healthz")["database"] == "dev-owned"
                admin, admin_csrf = client.login("fixture-admin", admin_password, "/admin/users")
                client.action("/admin/users", admin, admin_csrf,
                              username="native-owner", password=owner_password, display_name="Native Owner")
                owner_id = next(row["id"] for row in client.ui("/admin/users", admin)["data"]["users"]
                                if row["username"] == "native-owner")
                owner, owner_csrf = client.login("native-owner", owner_password, "/account")
                client.action("/admin/settings/mcp", admin, admin_csrf, expected=302, enabled="true",
                              public_base_url=origin, access_token_ttl_seconds="10800" if endurance_seconds else "300",
                              refresh_token_ttl_seconds="7200", auth_code_ttl_seconds="77",
                              rate_limit_per_minute="600")
                token = client.access_token(owner, owner_csrf)
                enrollment = client.json("/account/workers/enrollment", 201, cookie=owner,
                    form={"_csrf": owner_csrf, "ttl_seconds": "600"})
                private, public = directory / "worker.key", directory / "worker.pub"
                openssl("genpkey", "-algorithm", "Ed25519", "-out", private)
                openssl("pkey", "-in", private, "-pubout", "-out", public)
                enrolled = client.json("/worker/v1/enroll", 201, body={
                    "token": enrollment["enrollment"]["token"], "name": "Native DEV Worker",
                    "public_key": public.read_text(), "capabilities": ["workspace.exec", "file.write", "artifact.collect",
                    "process.start", "process.status", "process.logs", "process.stop", "shell.inspect", "shell.send",
                    "shell.read", "shell.interrupt", "shell.attach"], "create_profile": True,
                    "profile_name": "Native DEV Worker"})
                worker_id = enrolled["worker_id"]
                config = {"server_url": origin, "worker_name": enrolled["name"],
                    "profile_name": enrolled["profile"]["name"], "tmux_session": "",
                    "tmux_created_by_worker": False, "allowed_roots": [str(work)], "allow_shell": True,
                    "allow_insecure_http": False, "max_job_ms": 300000, "updated_at": utc()}
                write_private(home / "config.json", config)
                write_private(home / "state.json", {"private_key": private.read_text(), "public_key": public.read_text(),
                    "worker_id": worker_id, "name": enrolled["name"], "server_url": origin, "enrolled_at": utc()})
                receipt = home / "connection-receipt.json"
                env = dict(os.environ, SSL_CERT_FILE=str(ca), HOME=str(directory),
                           MCP_WORKER_WORKER_HOME=str(home))
                worker_log = directory / "worker.log"
                with worker_log.open("wb") as worker_output:
                    command = [binary, "dev-release-run", str(home), origin] if endurance_seconds else [binary, "dev-daemon", str(home)]
                    worker = subprocess.Popen(command, env=env, stdout=worker_output, stderr=worker_output)
                    try:
                        await_path(receipt, time.monotonic() + 8)
                        first = json.loads(receipt.read_text())
                        assert first["pid"] == worker.pid and first["worker_id"] == worker_id
                        print("Gateway 4.1.2: actual enrollment + signed WSS + receipt", flush=True)
                        result = client.workspace(token, worker_id, "printf native-gateway")
                        assert result.get("structuredContent", {}).get("stdout") == "native-gateway", f"MCP workspace result: {result}"
                        print("actual OAuth PKCE -> MCP -> Rust WSS result", flush=True)
                        if endurance_seconds:
                            endurance(client, token, worker_id, worker, home, work, endurance_seconds, owner, owner_csrf)
                            return
                        if managed is not None:
                            assert go_binary
                            worker.send_signal(signal.SIGTERM)
                            assert worker.wait(timeout=10) == 0 and not receipt.exists()
                            if freeze:
                                release_freeze(binary, go_binary, directory, home, work, env, client, token, worker_id, worker_output, managed, updater)
                            else:
                                managed_qualification(binary, go_binary, directory, home, work, env, client, token, worker_id,
                                                      owner, owner_csrf, worker_output, managed)
                            return
                        if install:
                            assert go_binary
                            worker.send_signal(signal.SIGTERM)
                            assert worker.wait(timeout=10) == 0 and not receipt.exists()
                            if updater:
                                refused = subprocess.run([binary, "run", str(home), origin], env=env,
                                                         capture_output=True, timeout=5)
                                assert refused.returncode != 0 and b"WORKER_DEV_INSTALL_REQUIRED" in refused.stderr
                            install_qualification(binary, go_binary, directory, home, env, client, token, worker_id, worker_output, updater, patches=patches)
                            if updater:
                                print("owner-managed update and rollback via independent executable PASS", flush=True)
                            return
                        if qualification:
                            if go_binary:
                                benchmark(client, token, worker_id, worker, "Rust")
                            rust_work = work / "rust-qualification"
                            rust_work.mkdir()
                            qualify(client, token, worker_id, rust_work, worker, "Rust")
                            worker.send_signal(signal.SIGTERM)
                            assert worker.wait(timeout=10) == 0 and not receipt.exists()
                            if go_binary:
                                # Same disposable identity, origin, account, TLS,
                                # allowed roots and service limits. Never run both
                                # owners simultaneously.
                                version = subprocess.check_output([go_binary, "version"], env=env, text=True)
                                assert "2.4.5" in version
                                print("Go baseline:", version.strip(), flush=True)
                                # Stage the disposable legacy layout before starting Go.
                                legacy = directory / ".worker_mcp"
                                home.rename(legacy)
                                home = legacy
                                env["MCP_WORKER_WORKER_HOME"] = str(home)
                                receipt = home / "connection-receipt.json"
                                worker = subprocess.Popen([go_binary, "run"], env=env,
                                                          stdout=worker_output, stderr=worker_output)
                                await_path(receipt, time.monotonic() + 10)
                                assert json.loads(receipt.read_text())["pid"] == worker.pid
                                benchmark(client, token, worker_id, worker, "Go")
                                go_work = work / "go-qualification"
                                go_work.mkdir()
                                qualify(client, token, worker_id, go_work, worker, "Go")
                                worker.send_signal(signal.SIGTERM)
                                assert worker.wait(timeout=10) == 0 and not receipt.exists()
                                # Migrate the actual Go-owned legacy state in place.
                                identity_before = [(home / name).read_bytes()
                                                   for name in ("config.json", "state.json")]
                                old_inode = home.stat().st_ino
                                old_lock = (home / ".worker-log-owner.lock").stat().st_ino
                                migration = [binary, "dev-migrate-state", str(directory), worker_id]
                                wrong = subprocess.run(migration + ["0" * 64], env=env, capture_output=True, timeout=5)
                                assert wrong.returncode != 0 and home.exists()
                                canonical = directory / ".mcp_worker"
                                canonical.symlink_to(directory / "missing")
                                collision = subprocess.run(migration + [first["config_sha256"]], env=env,
                                                           capture_output=True, timeout=5)
                                assert collision.returncode != 0 and home.exists() and canonical.is_symlink()
                                canonical.unlink()
                                result = subprocess.run(migration + [first["config_sha256"]], env=env,
                                                        capture_output=True, text=True, timeout=5)
                                assert result.returncode == 0, result.stderr
                                assert not home.exists() and canonical.stat().st_ino == old_inode
                                home = canonical
                                assert (home / ".worker-log-owner.lock").stat().st_ino == old_lock
                                receipt = home / "connection-receipt.json"
                                env["MCP_WORKER_WORKER_HOME"] = str(home)
                                worker = subprocess.Popen([binary, "dev-daemon", str(home)], env=env,
                                                          stdout=worker_output, stderr=worker_output)
                                await_path(receipt, time.monotonic() + 10)
                                current = json.loads(receipt.read_text())
                                assert current["pid"] == worker.pid and current["worker_id"] == worker_id
                                assert client.workspace(token, worker_id, "printf go-to-rust")["structuredContent"]["stdout"] == "go-to-rust"
                                worker.send_signal(signal.SIGTERM)
                                assert worker.wait(timeout=10) == 0 and not receipt.exists()
                                assert identity_before == [(home / name).read_bytes()
                                                           for name in ("config.json", "state.json")]
                                print("Go -> Rust native state-only migration: preserved directory/lock inode, enrollment and UUID; collision and wrong pin refused", flush=True)
                                worker = subprocess.Popen([go_binary, "run"], env=env, stdout=worker_output, stderr=worker_output)
                                await_path(receipt, time.monotonic() + 10)
                                assert json.loads(receipt.read_text())["worker_id"] == worker_id
                                assert client.workspace(token, worker_id, "printf rollback-go")["structuredContent"]["stdout"] == "rollback-go"
                                worker.send_signal(signal.SIGTERM)
                                assert worker.wait(timeout=10) == 0 and not receipt.exists()
                                assert identity_before == [(home / name).read_bytes()
                                                           for name in ("config.json", "state.json")]
                                print("Go rollback on canonical layout: authenticated MCP restored, enrollment unchanged", flush=True)
                            return
                        if memory:
                            # A deliberately invalid disposable token is rejected before
                            # any network request. A Gateway log proves the alert handler
                            # was invoked, not successful external delivery.
                            client.action("/admin/settings/telegram", admin, admin_csrf, expected=302,
                                          enabled="true", chat_id="123", bot_token="invalid synthetic token")
                            marker = work / "must-not-start"
                            set_memory(memory, 2000)
                            time.sleep(0.65)
                            denied = client.workspace(token, worker_id, f"touch {marker}")
                            # Gateway 4.1.2 intentionally maps failed Worker results
                            # to WORKER_EXECUTION_FAILED at the MCP boundary. The
                            # exact RAM code is asserted by native_wss.py.
                            assert denied.get("isError") is True and "WORKER_EXECUTION_FAILED" in json.dumps(denied), denied
                            assert not marker.exists() and receipt.exists()
                            wait_until(lambda: "[WORKER_ALERT] Telegram delivery failed" in log.read_text(),
                                       3, "Gateway did not process resource alert")
                            print("actual Gateway resource alert handler reached; invalid provider token safely rejected", flush=True)
                            set_memory(memory, 50000)
                            time.sleep(0.6)
                            marker = work / "memory.pid"
                            command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
                            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                                running = executor.submit(client.workspace, token, worker_id, command, 30000)
                                await_path(marker, time.monotonic() + 5)
                                pid = int(marker.read_text())
                                membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
                                scope = pathlib.Path("/sys/fs/cgroup" + membership)
                                assert scope.name.startswith("workload-")
                                started = time.monotonic()
                                set_memory(memory, 2000)
                                wait_until(lambda: not receipt.exists() and not scope.exists(), 10, "RAM cleanup")
                                assert running.result(timeout=10).get("isError") is True
                                print(f"Gateway active RAM cleanup: {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                            set_memory(memory, 50000)
                            await_path(receipt, time.monotonic() + 10)
                            assert json.loads(receipt.read_text())["pid"] == worker.pid
                            assert client.workspace(token, worker_id, "printf memory-recovered")["structuredContent"]["stdout"] == "memory-recovered"
                            assert log.read_text().count("[WORKER_ALERT] Telegram delivery failed") >= 2, "running resource alert handler not observed"
                            print("Gateway accepted both resource alerts; recovered MCP without daemon replacement", flush=True)
                        marker = work / "disable.pid"
                        command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
                        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                            running = executor.submit(client.workspace, token, worker_id, command, 30000)
                            await_path(marker, time.monotonic() + 5)
                            pid = int(marker.read_text())
                            assert os.getsid(pid) == pid
                            membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
                            scope = pathlib.Path("/sys/fs/cgroup" + membership)
                            assert scope.name.startswith("workload-")
                            started = time.monotonic()
                            client.action(f"/account/workers/{worker_id}/disable", owner, owner_csrf)
                            wait_until(lambda: not receipt.exists() and not scope.exists(), 10, "disable cleanup")
                            assert worker.poll() is None
                            print(f"4003 disable: receipt invalidated, descendant drained {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                            assert running.result(timeout=10).get("isError") is True
                        wait_until(lambda: "WORKER_WSS_HTTP_REJECTED status=403 cause=TemporarilyDisabled" in worker_log.read_text(), 6,
                                   "disabled HTTP reconnect was not observed")
                        assert "WORKER_WSS_CLOSED code=4003 cause=TemporarilyDisabled" in worker_log.read_text()
                        assert not receipt.exists() and worker.poll() is None
                        print("disabled HTTP reconnect backoff observed", flush=True)
                        client.action(f"/account/workers/{worker_id}/enable", owner, owner_csrf)
                        await_path(receipt, time.monotonic() + 10)
                        second = json.loads(receipt.read_text())
                        assert second["pid"] == first["pid"] and second["received_at"] > first["received_at"]
                        assert client.workspace(token, worker_id, "printf reenabled")["structuredContent"]["stdout"] == "reenabled"
                        print("re-enable: same PID and identity, fresh receipt, MCP restored", flush=True)
                        # Reuse the same disposable Gateway database and enrolled origin.
                        # A real server shutdown exercises transient reconnect, not a fake close.
                        gateway.send_signal(signal.SIGTERM)
                        assert gateway.wait(timeout=10) == 0, "Gateway graceful shutdown"
                        wait_until(lambda: not receipt.exists(), 10, "transient disconnect receipt")
                        assert worker.poll() is None
                        gateway_config = json.loads((gateway_dir / "config.json").read_text())
                        gateway_config["port"] = client.address.port
                        write_private(gateway_dir / "config.json", gateway_config)
                        output.seek(0)
                        output.truncate()
                        gateway = subprocess.Popen([gateway_binary, "dev-serve", str(gateway_dir)],
                            env={"PATH": "/usr/bin:/bin", "HOME": str(directory)}, stdout=output, stderr=output)
                        wait_until(origin_ready, 12, "Gateway restart timeout")
                        assert origin_ready().group(1) == origin
                        await_path(receipt, time.monotonic() + 12)
                        third = json.loads(receipt.read_text())
                        assert third["pid"] == worker.pid and third["received_at"] > second["received_at"]
                        assert client.workspace(token, worker_id, "printf transient-reconnect")["structuredContent"]["stdout"] == "transient-reconnect"
                        assert "cause=Transient" in worker_log.read_text()
                        print("actual Gateway restart: transient reconnect, unchanged PID, MCP restored", flush=True)
                        admin, admin_csrf = client.login("fixture-admin", admin_password, "/admin/users")
                        # Gateway verifies current owner authority on heartbeat; allow
                        # the actual 20-second cadence plus bounded cleanup margin.
                        started = time.monotonic()
                        client.action(f"/admin/users/{owner_id}/disable", admin, admin_csrf)
                        wait_until(lambda: worker.poll() is not None, 32, "owner revocation did not stop daemon")
                        assert not receipt.exists()
                        assert "WORKER_WSS_CLOSED code=4003 cause=Revoked" in worker_log.read_text()
                        print(f"owner authority revoked: terminal daemon exit={worker.returncode}, no receipt, {(time.monotonic()-started)*1000:.0f}ms", flush=True)

                        # A new, explicitly started DEV process after an owner action.
                        # An unrecognized empty sibling makes drain evidence incomplete.
                        # Prove that re-enable cannot escape sticky quarantine.
                        import fcntl
                        client.action(f"/admin/users/{owner_id}/enable", admin, admin_csrf)
                        owner, owner_csrf = client.login("native-owner", owner_password, "/account")
                        worker = subprocess.Popen([binary, "dev-daemon", str(home)], env=env,
                                                  stdout=worker_output, stderr=worker_output)
                        await_path(receipt, time.monotonic() + 8)
                        controller = pathlib.Path("/sys/fs/cgroup" +
                            pathlib.Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1])
                        assert controller.name == "controller"
                        assert controller.parent.name.startswith("rust-worker-dev-gateway-")
                        unknown_scope = controller.parent / ("gate-negative-" + secrets.token_hex(8))
                        unknown_scope.mkdir()
                        try:
                            assert "populated 0" in (unknown_scope / "cgroup.events").read_text()
                            client.action(f"/account/workers/{worker_id}/disable", owner, owner_csrf)
                            wait_until(lambda: "WORKER_CLEANUP_QUARANTINED" in worker_log.read_text(),
                                       10, "unconfirmed scope did not quarantine")
                            assert worker.poll() is None and not receipt.exists()
                            client.action(f"/account/workers/{worker_id}/enable", owner, owner_csrf)
                            time.sleep(1.6)
                            assert worker.poll() is None and not receipt.exists()
                            with (home / ".worker-log-owner.lock").open("rb") as lock:
                                try:
                                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                except BlockingIOError:
                                    pass
                                else:
                                    raise AssertionError("quarantined daemon released owner lock")
                            print("unconfirmed kernel scope: sticky quarantine; re-enable refused, owner lock retained", flush=True)
                        finally:
                            # Only the intentionally quarantined disposable test process.
                            if worker.poll() is None:
                                worker.kill()
                                worker.wait(timeout=5)
                            unknown_scope.rmdir()
                    finally:
                        terminate(worker)
                        for line in worker_log.read_text().splitlines():
                            if line.startswith("WORKER_"):
                                print(line, flush=True)
            finally:
                terminate(gateway)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[3] == "--endurance":
        duration = int(sys.argv[4])
        assert 25 <= duration <= 7200
        run(sys.argv[1], sys.argv[2], endurance_seconds=duration)
        sys.exit(0)
    if len(sys.argv) == 8 and sys.argv[3] == "--patch-qualification":
        run(sys.argv[1], sys.argv[2], go_binary=sys.argv[4], install=True, updater=sys.argv[5], patches=sys.argv[6:8])
        sys.exit(0)
    if len(sys.argv) == 6 and sys.argv[3] == "--owner-qualification":
        run(sys.argv[1], sys.argv[2], go_binary=sys.argv[4], install=True, updater=sys.argv[5])
        sys.exit(0)
    qualification = len(sys.argv) > 3 and sys.argv[3] == "--qualification"
    install = len(sys.argv) > 3 and sys.argv[3] == "--install-qualification"
    freeze = len(sys.argv) > 3 and sys.argv[3] == "--release-freeze"
    managed = len(sys.argv) > 3 and (sys.argv[3] == "--managed-qualification" or freeze)
    run(sys.argv[1], sys.argv[2], None if qualification or install or managed else sys.argv[3] if len(sys.argv) > 3 else None,
        qualification=qualification, go_binary=sys.argv[4] if (qualification or install or managed) and len(sys.argv) > 4 else None,
        install=install, managed=pathlib.Path(sys.argv[5]) if managed else None, freeze=freeze,
        updater=sys.argv[6] if freeze and len(sys.argv) == 7 else None)
