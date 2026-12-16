#!/usr/bin/env python3
"""Submit independently obtained MCP evidence to a prepared manual transaction."""

import datetime
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

ACK_WINDOW_SECONDS = 180
PROOF_FIELDS = (
    "commit", "manifest", "candidate_id", "worker_id", "authenticated_mcp",
    "app_version", "source_fingerprint", "tool_schema_hash", "tool_count",
    "runtime_id", "checked_at", "runtime_started_at",
)


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def timestamp(value):
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(parsed.tzinfo is not None, "timestamp must have a timezone")
    return parsed.timestamp()


def marker_time(cutover, name):
    return timestamp((cutover / name).read_text().strip())


def check_integrity(cutover):
    manual = cutover.parent
    need(__debug__, "Python assertions must be enabled")
    need(os.geteuid() == 0, "root evidence submission required")
    need(not os.path.lexists(manual / "DRAFT_BLOCKED"), "transaction is blocked")
    manifest = manual / "DRAFT_SHA256SUMS"
    # Both scripts must be part of the independently reviewed transaction.
    entries = {line[66:] for line in manifest.read_text().splitlines()}
    need({"cutover/submit-ack.py", "cutover/verify-proof.py"} <= entries,
         "ACK helper or verifier missing from draft manifest")
    subprocess.run(["sha256sum", "--strict", "-c", manifest.name],
                   cwd=manual, check=True, stdout=subprocess.DEVNULL)


def check_window(cutover, state):
    need(not os.path.lexists(cutover.parent / "DRAFT_BLOCKED"), "transaction is blocked")
    need(all((cutover / name).is_file()
             for name in ("armed", "new-started", "https-ready")),
         "cutover not HTTPS READY")
    need(not any(os.path.lexists(cutover / name)
                 for name in ("accepted", "rolled-back", "mcp-confirmed")),
         "transaction already resolved or acknowledged")
    started = marker_time(cutover, "new-started")
    need(0 <= time.time() - started < ACK_WINDOW_SECONDS, "acceptance window expired")
    for key, running in (("new", "true"), ("old", "false")):
        status = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.State.Running}}", state[key]],
            text=True, timeout=10).strip()
        need(status == running, "unexpected container state: " + key)
    # Inspection can consume the remaining acceptance window.
    need(0 <= time.time() - started < ACK_WINDOW_SECONDS, "acceptance window expired")


def validate_observation(cutover, state, proof):
    evidence = {key: proof[key] for key in PROOF_FIELDS}
    checked_at = evidence["checked_at"]
    need(type(checked_at) in (int, float) and
         marker_time(cutover, "https-ready") <= checked_at <= time.time(),
         "proof must be observed after HTTPS readiness")
    need(marker_time(cutover, "armed") <= timestamp(evidence["runtime_started_at"])
         <= checked_at, "runtime start is outside the transaction")
    need(evidence["authenticated_mcp"] is True and evidence["tool_count"] == 16 and
         str(uuid.UUID(evidence["runtime_id"])) == evidence["runtime_id"],
         "invalid authenticated MCP observation")
    need(evidence["commit"] == state["commit"] and
         evidence["manifest"] == state["manifest"] and
         evidence["candidate_id"] == state["new"], "candidate pins differ")
    return evidence


def submit(cutover, proof):
    state = json.loads((cutover.parent.parent / "candidate.json").read_text())
    with (cutover / "ack.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_window(cutover, state)
        evidence = validate_observation(cutover, state, proof)
        target = cutover / "mcp-proof.json"
        # Never overwrite evidence from another or an interrupted submission.
        out = target.open("x")
        try:
            with out:
                json.dump(evidence, out, separators=(",", ":"))
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            # The transaction verifier binds the independently approved
            # Worker UUID, version, fingerprint and production schema hash.
            subprocess.run(["python3", "-I", "-B", str(cutover / "verify-proof.py")],
                           check=True, timeout=10)
            check_window(cutover, state)
            with tempfile.NamedTemporaryFile(mode="w", dir=cutover,
                                             prefix=".ack-", delete=False) as stream:
                pending = Path(stream.name)
                try:
                    stream.write(state["commit"] + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.link(pending, cutover / "mcp-confirmed")
                finally:
                    pending.unlink()
        except BaseException:
            if not (cutover / "mcp-confirmed").exists():
                target.unlink()
            raise


def main():
    os.umask(0o077)
    cutover = Path(__file__).resolve().parent
    check_integrity(cutover)
    if sys.argv[1:] == ["--check"]:
        print("PASS ACK helper integrity; no proof submitted")
        return
    need(not sys.argv[1:], "read external authenticated proof JSON from stdin")
    submit(cutover, json.load(sys.stdin))
    print("MCP ACK PUBLISHED — wait for transaction acceptance")


if __name__ == "__main__":
    main()
