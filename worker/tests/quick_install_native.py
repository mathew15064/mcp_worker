#!/usr/bin/env python3
"""Q1 acceptance: real pinned package and systemd, disposable loopback only."""
import base64
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from native_gateway import Client, wait_until
from native_wss import openssl, write_private

MANIFEST = "64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad"
WORKER_SHA = "ca679dd75360c4b85d59569a73adcdae2804f297c8929380143cf60ae56572c8"
UPDATER_SHA = "1ac3c307b6dc03cd7001ba86c956dc91c761f33ec70b8aca461f4872e3f9741c"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(root, unit):
    assert os.geteuid() == 0
    assert root.parent == pathlib.Path("/var/lib") and root.name.startswith("rust-quick-install-q1.")
    assert re.fullmatch(r"rust-worker-dev-q1-[0-9a-f]{16}\.service", unit)
    controller = unit.removesuffix(".service") + "-controller.service"
    cgroup = pathlib.Path("/proc/self/cgroup").read_text().strip()
    assert cgroup.endswith("/rust-worker-dev.slice/" + controller)
    properties = subprocess.check_output(
        ["systemctl", "show", controller, "-p", "IPAddressDeny", "-p", "IPAddressAllow",
         "-p", "PrivateTmp", "-p", "NoNewPrivileges"], text=True)
    fields = dict(line.split("=", 1) for line in properties.splitlines())
    assert {"0.0.0.0/0", "::/0"} <= set(fields["IPAddressDeny"].split())
    assert {"127.0.0.0/8", "::1/128"} == set(fields["IPAddressAllow"].split())
    assert fields["PrivateTmp"] == "yes" and fields["NoNewPrivileges"] == "yes"
    existing = subprocess.run(["systemctl", "show", unit, "-p", "LoadState", "--value"],
                              text=True, capture_output=True, timeout=5)
    assert existing.stdout.strip() == "not-found"
    account = pwd.getpwnam("rust-worker-dev")
    as_dev = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    package = root / "package"
    worker = package / "owner-managed-3.0.5-worker_mcp-linux-amd64"
    updater = package / "owner-managed-0.1.3-mcp-worker-updater-linux-amd64"
    approval = root / "approval.json"
    lib = root / "installer-functions.sh"

    def invoke(*args, success=True, **kwargs):
        result = subprocess.run(list(map(str, args)), text=True, capture_output=True,
                                timeout=25, **kwargs)
        assert (result.returncode == 0) == success, (str(args[0]), result.returncode)
        return result.stdout

    def shell(command, *args, success=True):
        return invoke("/bin/sh", "-c", '. "$1"; shift; ' + command,
                      "fixture", lib, *args, success=success)

    shell('verify_bundle "$1" "$2"', package, MANIFEST)
    shell('verify_bundle "$1" "$2"', package, "0" * 64, success=False)
    bad = root / "bad-manifest"
    bad.mkdir(mode=0o700)
    (bad / "SHA256SUMS").write_text("tampered\n")
    shell('verify_bundle "$1" "$2"', bad, MANIFEST, success=False)
    assert sha(worker) == WORKER_SHA and sha(updater) == UPDATER_SHA
    print("PASS exact manifest, binary pins and wrong/tampered manifest refusal", flush=True)

    # dev-serve explicitly requires a disposable /tmp directory.
    gateway_dir = pathlib.Path(tempfile.mkdtemp(prefix="rust-quick-install-q1-gateway-", dir="/tmp"))
    os.chown(gateway_dir, account.pw_uid, account.pw_gid)
    home, work, invalid_home = [root / name for name in ("worker", "work", "invalid-enrollment")]
    for path in (home, work, invalid_home):
        path.mkdir(mode=0o700)
        os.chown(path, account.pw_uid, account.pw_gid)

    admin_password, owner_password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    write_private(gateway_dir / "config.json", {
        "port": 0, "admin_username": "fixture-admin", "admin_password": admin_password,
        "session_secret": secrets.token_urlsafe(48),
        "application_key": base64.b64encode(secrets.token_bytes(32)).decode(),
    })
    (gateway_dir / "mcp_worker.sqlite").touch(mode=0o600)
    ui = gateway_dir / "public/ui"
    ui.mkdir(parents=True)
    (ui / "index.html").write_text("<html>Disposable Q1 DEV</html>")
    ca, ca_key = root / "ca.pem", root / "ca.key"
    leaf, leaf_key, csr, extensions = [root / name for name in
                                       ("leaf.pem", "leaf.key", "leaf.csr", "extensions")]
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Q1 Disposable DEV CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", ca)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
            "-keyout", leaf_key, "-out", csr)
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                          "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                          "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-days", "1", "-extfile", extensions, "-out", leaf)
    openssl("x509", "-in", leaf, "-outform", "DER", "-out", gateway_dir / "tls-cert.der")
    openssl("pkcs8", "-topk8", "-nocrypt", "-in", leaf_key, "-outform", "DER",
            "-out", gateway_dir / "tls-key.der")
    ca.chmod(0o444)
    for path in gateway_dir.rglob("*"):
        os.chown(path, account.pw_uid, account.pw_gid)
    (gateway_dir / "tls-key.der").chmod(0o600)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "SSL_CERT_FILE": str(ca)}
    log = root / "gateway.log"
    with log.open("wb") as output:
        gateway = subprocess.Popen([root / "gateway-bin", "dev-serve", gateway_dir],
                                   env=env, stdout=output, stderr=output, **as_dev)
        try:
            def origin_ready():
                assert gateway.poll() is None, "Gateway exited: " + next((line for line in log.read_text().splitlines() if line.startswith("Development gateway: ")), "no diagnostic")
                return re.search(r"Development gateway listening on (https://127\.0\.0\.1:\d+);", log.read_text())

            wait_until(origin_ready, 12, "Gateway startup timeout")
            origin = origin_ready().group(1)
            client = Client(origin, ca)
            client.workspace_root = str(work)
            assert client.json("/healthz")["database"] == "dev-owned"
            admin, csrf = client.login("fixture-admin", admin_password, "/admin/users")
            client.action("/admin/users", admin, csrf, username="native-owner",
                          password=owner_password, display_name="Native Owner")
            owner, owner_csrf = client.login("native-owner", owner_password, "/account")
            client.action("/admin/settings/mcp", admin, csrf, expected=302, enabled="true",
                          public_base_url=origin, access_token_ttl_seconds="300",
                          refresh_token_ttl_seconds="7200", auth_code_ttl_seconds="77",
                          rate_limit_per_minute="600")
            token = client.access_token(owner, owner_csrf)
            grant = client.json("/account/workers/enrollment", 201, cookie=owner,
                                form={"_csrf": owner_csrf, "ttl_seconds": "600"})["enrollment"]["token"]
            invoke(updater, "dev-enroll", invalid_home, origin, "Invalid token", work,
                   input="bad\n", env=env, success=False, **as_dev)
            assert not list(invalid_home.iterdir())
            enrollment = invoke(updater, "dev-enroll", home, origin, "Q1 Native DEV", work,
                                input=grant + "\n", env=env, **as_dev)
            del grant
            binding = re.search(r"^DEV_ENROLLED worker_id=([0-9a-f-]{36}) config_sha256=([0-9a-f]{64}) public_key_sha256=([0-9a-f]{64})$",
                                enrollment, re.M)
            assert binding
            worker_id, config_sha, _ = binding.groups()
            original = {name: sha(home / name) for name in ("config.json", "state.json")}
            shell('write_approval "$1" "$2" "$3"', approval, enrollment, "wrong", success=False)
            assert not approval.exists()
            check_env = dict(env, MCP_WORKER_WORKER_HOME=str(home),
                             MCP_WORKER_OWNER_APPROVAL=str(approval),
                             MCP_WORKER_OWNER_APPROVAL_SHA256="0" * 64,
                             MCP_WORKER_RELEASE_DIR=str(package))
            invoke(worker, "compat-check", updater, env=check_env, success=False, **as_dev)
            # The owner-controlled harness has explicit approval for this disposable release and UUID.
            shell('write_approval "$1" "$2" "$3"', approval, enrollment, worker_id)
            assert approval.stat().st_uid == 0 and approval.stat().st_mode & 0o777 == 0o444
            check_env["MCP_WORKER_OWNER_APPROVAL_SHA256"] = sha(approval)
            assert "3.0.5" in invoke(worker, "compat-check", updater, env=check_env, **as_dev)
            shell('write_approval "$1" "$2" "$3"', approval, enrollment, worker_id, success=False)
            assert sha(approval) == check_env["MCP_WORKER_OWNER_APPROVAL_SHA256"]
            invoke(updater, "dev-enroll", home, origin, "No overwrite", work,
                   input="bad\n", env=env, success=False, **as_dev)
            assert original == {name: sha(home / name) for name in original}
            print("PASS real HTTPS enrollment, token rejection, owner approval and existing-state refusal", flush=True)

            # Verify and enable the exact rendered unit in an offline, disposable root.
            # The actual service below uses the same ExecStart, account, environment and lifecycle.
            rendered = shell('render_unit "$1" "$2" "$3" "$4" "$5"', home, package,
                             approval, sha(approval), account.pw_name)
            unit_file = root / unit
            unit_file.write_text(rendered)
            invoke("systemd-analyze", "verify", unit_file)
            offline = root / "offline"
            units = offline / "etc/systemd/system"
            units.mkdir(parents=True)
            (units / unit).write_text(rendered)
            invoke("systemctl", "--root=" + str(offline), "enable", unit)
            assert (units / "multi-user.target.wants" / unit).is_symlink()
            invoke("systemctl", "--root=" + str(offline), "disable", unit)
            assert not (units / "multi-user.target.wants" / unit).is_symlink()
            print("PASS rendered systemd unit and offline enable/disable", flush=True)

            # Transient DEV service, no persistent registration and no production service changes.
            command = ["systemd-run", "--unit=" + unit, "--slice=rust-worker-dev.slice",
                       "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost",
                       "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
                       "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
                       "--property=PrivateTmp=yes", "--property=ReadWritePaths=" + str(home) + " " + str(work),
                       "--property=MemoryMax=256M", "--property=MemorySwapMax=0",
                       "--property=TasksMax=64", "--property=RuntimeMaxSec=45",
                       "--setenv=SSL_CERT_FILE=" + str(ca)]
            for line in rendered.splitlines():
                if line.startswith("Environment="):
                    command.append("--setenv=" + line.split('"')[1])
                elif line.startswith(("Type=", "User=", "WorkingDirectory=", "Restart=",
                                      "RestartSec=", "KillMode=", "TimeoutStopSec=", "UMask=")):
                    command.append("--property=" + line)
            command.extend([str(worker), "run"])
            invoke(*command)

            def confirmed():
                shell('wait_ready "$1" "$2" "$3" "$4"', unit, home, worker_id, config_sha)
                pid = int(invoke("systemctl", "show", unit, "-p", "MainPID", "--value"))
                result = client.workspace(token, worker_id, "printf quick-install-q1")
                assert result["structuredContent"]["stdout"] == "quick-install-q1"
                assert original == {name: sha(home / name) for name in original}
                return pid

            first = confirmed()
            invoke("systemctl", "restart", unit)
            second = confirmed()
            assert first != second
            invoke("systemctl", "stop", unit)
            assert not (home / "worker.pid").exists()
            assert not (home / "connection-receipt.json").exists()
            assert original == {name: sha(home / name) for name in original}
            print("PASS actual native systemd start/restart, OAuth PKCE authenticated MCP, clean stop", flush=True)
        finally:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, timeout=25)
            gateway.terminate()
            gateway.wait(timeout=15)
            shutil.rmtree(gateway_dir)


if __name__ == "__main__":
    run(pathlib.Path(sys.argv[1]), sys.argv[2])
