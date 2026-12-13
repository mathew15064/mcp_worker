"""Disposable PTY harness: never print a grant or the child's raw output."""
import os
import pty
import select
import signal
import sys
import termios
import time

command_path = sys.argv[1]
grant = sys.stdin.buffer.readline(128).rstrip(b"\n")
with open(command_path, encoding="utf-8") as command_file:
    command = command_file.read()
pid, terminal = pty.fork()
if pid == 0:
    os.execv("/bin/sh", ["sh", "-c", command])

transcript = bytearray()
sent = False
status = None
deadline = time.monotonic() + 75
try:
    while time.monotonic() < deadline:
        if select.select([terminal], [], [], 0.05)[0]:
            try:
                data = os.read(terminal, 4096)
            except OSError:
                data = b""
            transcript.extend(data)
            if len(transcript) > 65536:
                break
        if not sent and b"One-time download grant (hidden):" in transcript:
            try:
                echo_disabled = not (termios.tcgetattr(terminal)[3] & termios.ECHO)
            except OSError:
                echo_disabled = False
            if echo_disabled:
                os.write(terminal, grant + b"\n")
                sent = True
        finished, child_status = os.waitpid(pid, os.WNOHANG)
        if finished:
            status = os.waitstatus_to_exitcode(child_status)
            break
finally:
    if status is None:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        status = 124
    os.close(terminal)

if grant and grant in transcript:
    print("FAIL: secret echoed by installer")
    sys.exit(90)
# Emit only known, nonsecret diagnostics.
if status == 0 and sent:
    print("PTY_UPDATE_OK")
elif b"Existing Worker detected." in transcript:
    print("PTY_EXISTING_REFUSED")
elif b"Systemd installation requires explicit root" in transcript:
    print("PTY_NONROOT_SYSTEMD_REFUSED")
elif b"Unsupported Linux CPU architecture." in transcript:
    print("PTY_UNSUPPORTED_CPU_REFUSED")
else:
    print("PTY_UPDATE_FAILED", status)
    for marker in [b"WORKER_PERSONAL_UPDATE_MANIFEST", b"WORKER_PERSONAL_UPDATE_SIGNED", b"WORKER_PERSONAL_UPDATE_PINS", b"WORKER_PERSONAL_UPDATE_DOWNLOAD", b"WORKER_PERSONAL_UPDATE_PID", b"WORKER_PERSONAL_UPDATE_STOP", b"WORKER_PERSONAL_UPDATE_INSTALL", b"WORKER_PERSONAL_UPDATE_START", b"WORKER_PERSONAL_UPDATE_ROLLED_BACK", b"Authenticated download failed.", b"SHA-256 mismatch.", b"Invalid enrollment grant.", b"WORKER_ENROLLMENT_INVALID", b"WORKER_CONNECT_TIMEOUT", b"WORKER_SERVICE_START_FAILED", b"certificate", b"not found", b"requires", b"failed"]:
        if marker in transcript:
            print("Diagnostic:", marker.decode("ascii"))
sys.exit(status if status >= 0 else 1)
