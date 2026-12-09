#!/usr/bin/env python3
"""Disposable loopback TLS/WSS acceptance, no live Gateway or enrollment."""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import uuid


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_private(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)


def read_frame(stream):
    first, second = stream.read(2)
    assert first & 0x80 and second & 0x80, "complete masked client frame"
    length = second & 127
    if length == 126:
        length = struct.unpack("!H", stream.read(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", stream.read(8))[0]
    assert length <= 4 * 1024 * 1024
    mask = stream.read(4)
    body = stream.read(length)
    assert len(body) == length
    assert first & 15 == 1, "expected text"
    return json.loads(bytes(byte ^ mask[index % 4] for index, byte in enumerate(body)))


def send_frame(sock, message):
    body = json.dumps(message, separators=(",", ":")).encode()
    header = bytes([0x81, len(body)]) if len(body) < 126 else bytes([0x81, 126]) + struct.pack("!H", len(body))
    sock.sendall(header + body)


def await_path(path, deadline):
    while not path.exists():
        assert time.monotonic() < deadline, f"missing {path.name}"
        time.sleep(0.01)


def handshake(sock, stream, worker_id, pubkey, directory):
    assert stream.readline().strip() == b"GET /worker/v1/connect HTTP/1.1"
    headers = {}
    while True:
        line = stream.readline()
        assert line, "incomplete HTTP headers"
        if line == b"\r\n":
            break
        key, value = line.decode().split(":", 1)
        headers[key.lower()] = value.strip()
    assert headers["x-br-worker-id"] == worker_id
    assert headers["x-br-worker-runtime"] == "rust"
    assert headers["x-br-worker-protocol"] == "1"
    assert headers["x-br-worker-platform"] == "linux/amd64"
    timestamp = headers["x-br-worker-timestamp"]
    assert abs(int(timestamp) - int(time.time() * 1000)) < 60000
    nonce = headers["x-br-worker-nonce"]
    assert len(base64.urlsafe_b64decode(nonce + "==")) == 24
    data = directory / "signed-message"
    signature = directory / "signature"
    data.write_bytes(f"{worker_id}\n{timestamp}\n{nonce}\n/worker/v1/connect".encode())
    signature.write_bytes(base64.b64decode(headers["x-br-worker-signature"], validate=True))
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", pubkey, "-rawin",
            "-in", data, "-sigfile", signature)
    accept = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] +
        "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    sock.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())


def set_memory(path, available):
    # The original fixture is writable only inside the disposable service.
    # /proc/meminfo is read-only and bind-mounted there, never on the host.
    if not path:
        return
    path = pathlib.Path(path)
    assert os.path.samestat(path.stat(), pathlib.Path("/proc/meminfo").stat())
    path.write_text(f"MemTotal: 100000 kB\nMemAvailable: {available} kB\n")
    assert pathlib.Path("/proc/meminfo").read_text() == path.read_text()


def check_alert(alert, phase, worker_id):
    assert alert["type"] == "resource_alert" and alert["phase"] == phase, alert
    assert alert["code"] == "WORKER_MEMORY_EMERGENCY" and alert["severity"] == "critical"
    assert alert["worker_id"] == worker_id and alert["worker_name"] == "native-fixture"
    assert alert["memory_used_percent"] == 98.0 and alert["threshold_percent"] == 98.0
    assert alert["memory_total_bytes"] == 100000 * 1024
    assert alert["memory_available_bytes"] == 2000 * 1024


def run(binary, memory=None):
    set_memory(memory, 50000)
    assert os.geteuid() != 0, "run in dedicated unprivileged DEV service"
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rust-wss-") as tmp:
        directory = pathlib.Path(tmp)
        home = directory / "state"
        work = directory / "work"
        home.mkdir(mode=0o700)
        (home / "logs").mkdir(mode=0o700)
        work.mkdir(mode=0o700)
        ca, ca_key = directory / "ca.pem", directory / "ca.key"
        leaf, leaf_key = directory / "leaf.pem", directory / "leaf.key"
        csr, extensions = directory / "leaf.csr", directory / "extensions"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Disposable DEV CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", ca_key, "-out", ca)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=127.0.0.1", "-keyout", leaf_key, "-out", csr)
        extensions.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                "-CAcreateserial", "-days", "1", "-extfile", extensions, "-out", leaf)
        key, pubkey = directory / "worker.key", directory / "worker.pub"
        openssl("genpkey", "-algorithm", "Ed25519", "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-out", pubkey)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(leaf, leaf_key)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(8)
            origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
            worker_id = str(uuid.uuid4())
            config = {"server_url": origin, "worker_name": "native-fixture", "profile_name": "native-fixture",
                      "tmux_session": "", "tmux_created_by_worker": False, "allowed_roots": [str(work)],
                      "allow_shell": True, "allow_insecure_http": False, "max_job_ms": 300000,
                      "updated_at": utc()}
            write_private(home / "config.json", config)
            write_private(home / "state.json", {"private_key": key.read_text(), "public_key": pubkey.read_text(),
                "worker_id": worker_id, "name": "native-fixture", "server_url": origin, "enrolled_at": utc()})
            receipt = home / "connection-receipt.json"
            # First prove the untrusted local CA is rejected without a receipt.
            env = dict(os.environ)
            env.pop("SSL_CERT_FILE", None)
            env.pop("SSL_CERT_DIR", None)
            with subprocess.Popen([binary, "dev-daemon", str(home)], env=env) as worker:
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(5)
                    try:
                        with tls.wrap_socket(raw, server_side=True):
                            raise AssertionError("untrusted TLS was accepted")
                    except ssl.SSLError:
                        pass
                assert worker.wait(timeout=5) != 0
                assert not receipt.exists()
            print("untrusted TLS rejected; no receipt", flush=True)

            env["SSL_CERT_FILE"] = str(ca)
            worker_log = directory / "worker.log"
            with worker_log.open("wb") as worker_output, subprocess.Popen(
                [binary, "dev-daemon", str(home)], env=env, stderr=worker_output
            ) as worker:
                try:
                    raw, _ = listener.accept()
                    raw.settimeout(8)
                    with tls.wrap_socket(raw, server_side=True) as sock, sock.makefile("rb") as stream:
                        handshake(sock, stream, worker_id, pubkey, directory)
                        print("TLS + signed Ed25519 upgrade verified", flush=True)
                        send_frame(sock, {"type": "connected", "worker_id": worker_id, "server_time": utc()})
                        heartbeat = read_frame(stream)
                        assert heartbeat["type"] == "heartbeat"
                        assert heartbeat["runtime"] == "rust"
                        assert "workspace.exec" in heartbeat["capabilities"]
                        assert not receipt.exists(), "receipt before ACK"
                        server_time = utc()
                        send_frame(sock, {"type": "heartbeat_ack", "server_time": server_time})
                        await_path(receipt, time.monotonic() + 3)
                        fields = json.loads(receipt.read_text())
                        assert fields["pid"] == worker.pid and fields["worker_id"] == worker_id
                        assert fields["server_time"] == server_time
                        assert fields["config_sha256"] == hashlib.sha256(
                            json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
                        assert receipt.stat().st_mode & 0o777 == 0o600
                        print("heartbeat ACK + Go-layout receipt verified", flush=True)
                        if memory:
                            set_memory(memory, 2000)
                            time.sleep(0.65)
                            assert receipt.exists() and worker.poll() is None, "idle high RAM killed daemon"
                            marker = work / "must-not-start"
                            send_frame(sock, {"type": "job", "job_id": "memory-start", "operation": "workspace.exec",
                                "payload": {"command": f"touch {marker}"}, "timeout_ms": 3000})
                            alert = read_frame(stream)
                            check_alert(alert, "task_start", worker_id)
                            assert alert["stopped"] == {"workspace_commands": 0, "managed_processes": 0, "shell_sessions": 0}
                            result = read_frame(stream)
                            assert result["job_id"] == "memory-start" and result["error"]["code"] == "WORKER_MEMORY_EMERGENCY"
                            assert not marker.exists() and receipt.exists()
                            print("idle high RAM retained; task_start alert + rejection on wire", flush=True)
                            set_memory(memory, 50000)
                            time.sleep(0.6)
                        send_frame(sock, {"type": "job", "job_id": "one", "operation": "workspace.exec",
                                          "payload": {"command": "printf native-wss"}, "timeout_ms": 3000})
                        result = read_frame(stream)
                        assert result["type"] == "result" and result["job_id"] == "one" and result["ok"], result
                        assert result["result"]["stdout"] == "native-wss"
                        print("actual workspace result over WSS verified", flush=True)
                        # Exercise the real 20-second cadence, not a shortened fixture timer.
                        sock.settimeout(25)
                        next_heartbeat = read_frame(stream)
                        assert next_heartbeat["type"] == "heartbeat"
                        assert next_heartbeat["uptime_seconds"] >= 19
                        next_server_time = utc()
                        send_frame(sock, {"type": "heartbeat_ack", "server_time": next_server_time})
                        deadline = time.monotonic() + 3
                        while json.loads(receipt.read_text())["server_time"] != next_server_time:
                            assert time.monotonic() < deadline, "receipt was not refreshed"
                            time.sleep(0.01)
                        assert json.loads(receipt.read_text())["received_at"] > fields["received_at"]
                        print("periodic heartbeat + receipt refresh verified", flush=True)
                        sock.settimeout(8)
                        marker = work / "descendant.pid"
                        command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
                        send_frame(sock, {"type": "job", "job_id": "shutdown", "operation": "workspace.exec",
                                          "payload": {"command": command}, "timeout_ms": 30000})
                        await_path(marker, time.monotonic() + 3)
                        pid = int(marker.read_text())
                        assert os.getsid(pid) == pid
                        membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
                        scope = pathlib.Path("/sys/fs/cgroup" + membership)
                        assert scope.name.startswith("workload-")
                        assert "populated 1" in (scope / "cgroup.events").read_text()
                        started = time.monotonic()
                        if memory:
                            set_memory(memory, 2000)
                            alert = read_frame(stream)
                            check_alert(alert, "task_running", worker_id)
                            assert alert["stopped"]["workspace_commands"] == 1
                            deadline = time.monotonic() + 10
                            while receipt.exists() or scope.exists():
                                assert time.monotonic() < deadline, "memory emergency cleanup timeout"
                                time.sleep(0.01)
                            assert worker.poll() is None
                            print(f"task_running alert + real descendant drain: {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                            set_memory(memory, 50000)
                        else:
                            worker.send_signal(signal.SIGTERM)
                            assert worker.wait(timeout=10) == 0
                            assert not receipt.exists()
                            assert not scope.exists()
                            print(f"SIGTERM + descendant scope drain + receipt invalidation: {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                    if memory:
                        # Reconnect after the old generation's scope and receipt are gone.
                        raw, _ = listener.accept()
                        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                        raw.settimeout(8)
                        with tls.wrap_socket(raw, server_side=True) as sock, sock.makefile("rb") as stream:
                            handshake(sock, stream, worker_id, pubkey, directory)
                            send_frame(sock, {"type": "connected", "worker_id": worker_id, "server_time": utc()})
                            assert read_frame(stream)["type"] == "heartbeat"
                            send_frame(sock, {"type": "heartbeat_ack", "server_time": utc()})
                            await_path(receipt, time.monotonic() + 3)
                            assert json.loads(receipt.read_text())["pid"] == worker.pid
                            send_frame(sock, {"type": "job", "job_id": "after-memory", "operation": "workspace.exec",
                                "payload": {"command": "printf recovered"}, "timeout_ms": 3000})
                            result = read_frame(stream)
                            assert result["ok"] and result["result"]["stdout"] == "recovered"
                            print("memory recovery: fresh generation, same PID, workload admitted", flush=True)
                            marker = work / "backpressure-descendant.pid"
                            command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
                            send_frame(sock, {"type": "job", "job_id": "backpressure-active", "operation": "process.start",
                                "payload": {"command": command, "timeout_ms": 30000}, "timeout_ms": 5000})
                            started_process = read_frame(stream)
                            assert started_process["job_id"] == "backpressure-active" and started_process["ok"], started_process
                            await_path(marker, time.monotonic() + 3)
                            pid = int(marker.read_text())
                            membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
                            scope = pathlib.Path("/sys/fs/cgroup" + membership)
                            assert scope.name.startswith("workload-")
                            # A bounded result with 640KiB of NUL data expands to
                            # about 3.75MiB of JSON. Stop reading this socket.
                            finished = work / "large-output-done"
                            command = f"/usr/bin/head -c 327680 /dev/zero; /usr/bin/head -c 327680 /dev/zero >&2; /usr/bin/touch {finished}"
                            send_frame(sock, {"type": "job", "job_id": "large-result", "operation": "workspace.exec",
                                "payload": {"command": command, "max_output_bytes": 327680}, "timeout_ms": 5000})
                            try:
                                await_path(finished, time.monotonic() + 6)
                            except AssertionError:
                                sock.settimeout(1)
                                failure = read_frame(stream)
                                assert False, f"large result was not executed: {failure.get('error', failure.get('type'))}"
                            started = time.monotonic()
                            deadline = started + 5
                            while "WORKER_WSS_WRITE_TIMEOUT" not in worker_log.read_text() or receipt.exists() or scope.exists():
                                assert time.monotonic() < deadline, "stalled write was not bounded"
                                time.sleep(0.01)
                            assert worker.poll() is None
                            print(f"stalled socket: write timeout, receipt invalidation, descendant drain {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                        raw, _ = listener.accept()
                        raw.settimeout(8)
                        with tls.wrap_socket(raw, server_side=True) as sock, sock.makefile("rb") as stream:
                            handshake(sock, stream, worker_id, pubkey, directory)
                            send_frame(sock, {"type": "connected", "worker_id": worker_id, "server_time": utc()})
                            assert read_frame(stream)["type"] == "heartbeat"
                            send_frame(sock, {"type": "heartbeat_ack", "server_time": utc()})
                            await_path(receipt, time.monotonic() + 3)
                            assert json.loads(receipt.read_text())["pid"] == worker.pid
                            send_frame(sock, {"type": "job", "job_id": "after-stall", "operation": "workspace.exec",
                                "payload": {"command": "printf after-stall"}, "timeout_ms": 3000})
                            result = read_frame(stream)
                            assert result["ok"] and result["result"]["stdout"] == "after-stall"
                            marker = work / "signal-descendant.pid"
                            command = f"/usr/bin/setsid /bin/sh -c 'echo $$ > {marker}; exec /bin/sleep 30' & wait"
                            send_frame(sock, {"type": "job", "job_id": "signal-active", "operation": "workspace.exec",
                                "payload": {"command": command}, "timeout_ms": 30000})
                            await_path(marker, time.monotonic() + 3)
                            pid = int(marker.read_text())
                            membership = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::", 1)[1]
                            scope = pathlib.Path("/sys/fs/cgroup" + membership)
                            started = time.monotonic()
                            worker.send_signal(signal.SIGTERM)
                            assert worker.wait(timeout=10) == 0
                            assert not receipt.exists() and not scope.exists()
                            print(f"after-stall recovery + SIGTERM descendant cleanup: {(time.monotonic()-started)*1000:.0f}ms", flush=True)
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait()
                    for line in worker_log.read_text().splitlines():
                        if line.startswith("WORKER_"):
                            print(line, flush=True)


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
