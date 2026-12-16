"""Focused synthetic tests of manual ACK publication and local idle diagnostic."""
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def iso(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat()


class AckTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manual = self.root / "manual"
        self.cutover = self.manual / "cutover"
        self.cutover.mkdir(parents=True)
        self.now = int(time.time())
        self.state = dict(commit="a" * 40, manifest="b" * 64, new="candidate", old="old")
        (self.root / "candidate.json").write_text(json.dumps(self.state))
        for name, offset in (("armed", -8), ("new-started", -5), ("https-ready", -2)):
            (self.cutover / name).write_text(iso(self.now + offset))
        self.proof = dict(commit=self.state["commit"], manifest=self.state["manifest"],
                          candidate_id="candidate", worker_id="synthetic-worker",
                          app_version="fixture", source_fingerprint="c" * 64,
                          tool_schema_hash="d" * 64, tool_count=16,
                          runtime_id="12345678-1234-4234-8234-123456789abc",
                          runtime_started_at=iso(self.now - 5), checked_at=self.now,
                          authenticated_mcp=True)
        # The real subprocess verifier runs, but all expected pins are synthetic.
        verifier = self.cutover / "verify-proof.py"
        verifier.write_text(
            "import json\nfrom pathlib import Path\n"
            "p = json.loads(Path(__file__).with_name('mcp-proof.json').read_text())\n"
            "assert p['worker_id'] == 'synthetic-worker'\n"
            "assert p['app_version'] == 'fixture'\n"
            "assert p['source_fingerprint'] == 'c' * 64\n"
            "assert p['tool_schema_hash'] == 'd' * 64\n")
        shutil.copyfile(HERE / "submit-ack.py", self.cutover / "submit-ack.py")
        self.manifest = self.manual / "DRAFT_SHA256SUMS"
        self.manifest.write_text("".join(
            hashlib.sha256(path.read_bytes()).hexdigest() + "  cutover/" + path.name + "\n"
            for path in (verifier, self.cutover / "submit-ack.py")))
        self.ack = runpy.run_path(str(HERE / "submit-ack.py"))
        docker = patch.object(subprocess, "check_output",
                             side_effect=lambda args, **kwargs:
                             "true" if args[-1] == "candidate" else "false")
        self.docker = docker.start()
        self.addCleanup(docker.stop)

    def submit(self):
        self.ack["submit"](self.cutover, self.proof)

    def assert_unpublished(self):
        self.assertFalse((self.cutover / "mcp-proof.json").exists())
        self.assertFalse((self.cutover / "mcp-confirmed").exists())

    def test_integrity_and_tamper(self):
        with patch.object(os, "geteuid", return_value=0):
            self.ack["check_integrity"](self.cutover)
            (self.cutover / "verify-proof.py").write_text("raise RuntimeError('tampered')")
            with self.assertRaises(subprocess.CalledProcessError):
                self.ack["check_integrity"](self.cutover)
        self.docker.assert_not_called()
        self.assert_unpublished()

    def test_missing_verifier_pin(self):
        self.manifest.write_text(self.manifest.read_text().splitlines()[1] + "\n")
        with patch.object(os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "missing from draft manifest"):
                self.ack["check_integrity"](self.cutover)
        self.assert_unpublished()

    def test_non_root(self):
        with patch.object(os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(RuntimeError, "root evidence"):
                self.ack["check_integrity"](self.cutover)
        self.assert_unpublished()

    def test_valid_and_duplicate(self):
        self.proof["extra"] = "not retained"
        self.submit()
        marker = self.cutover / "mcp-confirmed"
        evidence = self.cutover / "mcp-proof.json"
        self.assertEqual(marker.read_text(), self.state["commit"] + "\n")
        expected = {key: self.proof[key] for key in self.ack["PROOF_FIELDS"]}
        self.assertEqual(json.loads(evidence.read_text()), expected)
        with self.assertRaisesRegex(RuntimeError, "already resolved"):
            self.submit()
        self.assertEqual(json.loads(evidence.read_text()), expected)
        self.assertEqual(marker.read_text(), self.state["commit"] + "\n")

    def test_not_ready(self):
        (self.cutover / "https-ready").unlink()
        with self.assertRaisesRegex(RuntimeError, "not HTTPS READY"):
            self.submit()
        self.assert_unpublished()

    def test_blocked(self):
        (self.manual / "DRAFT_BLOCKED").touch()
        with self.assertRaisesRegex(RuntimeError, "blocked"):
            self.submit()
        self.assert_unpublished()

    def test_expired(self):
        (self.cutover / "new-started").write_text(iso(self.now - 181))
        with self.assertRaisesRegex(RuntimeError, "window expired"):
            self.submit()
        self.assert_unpublished()

    def test_wrong_container_state(self):
        self.docker.side_effect = None
        self.docker.return_value = "true"
        with self.assertRaisesRegex(RuntimeError, "container state: old"):
            self.submit()
        self.assert_unpublished()

    def test_window_expires_after_verification(self):
        # First check and observation succeed; the final inspection consumes
        # the remaining time, so proof must be removed and no marker published.
        with patch.object(time, "time", side_effect=[
            self.now, self.now, self.now, self.now, self.now + 180,
        ]):
            with self.assertRaisesRegex(RuntimeError, "window expired"):
                self.submit()
        self.assert_unpublished()

    def test_runtime_predates_transaction(self):
        self.proof["runtime_started_at"] = iso(self.now - 9)
        with self.assertRaisesRegex(RuntimeError, "runtime start"):
            self.submit()
        self.assert_unpublished()

    def test_stale_observation(self):
        self.proof["checked_at"] = self.now - 3
        with self.assertRaisesRegex(RuntimeError, "after HTTPS readiness"):
            self.submit()
        self.assert_unpublished()

    def test_unauthenticated(self):
        self.proof["authenticated_mcp"] = False
        with self.assertRaisesRegex(RuntimeError, "invalid authenticated"):
            self.submit()
        self.assert_unpublished()

    def test_wrong_commit(self):
        self.proof["commit"] = "e" * 40
        with self.assertRaisesRegex(RuntimeError, "candidate pins"):
            self.submit()
        self.assert_unpublished()

    def test_verifier_rejects_wrong_pins(self):
        for field in ("worker_id", "app_version", "source_fingerprint", "tool_schema_hash"):
            with self.subTest(field=field):
                original = self.proof[field]
                self.proof[field] = "wrong"
                with self.assertRaises(subprocess.CalledProcessError):
                    self.submit()
                self.assert_unpublished()
                self.proof[field] = original

    def test_resolved(self):
        (self.cutover / "rolled-back").touch()
        with self.assertRaisesRegex(RuntimeError, "already resolved"):
            self.submit()
        self.assert_unpublished()

    def test_existing_proof_preserved(self):
        proof = self.cutover / "mcp-proof.json"
        proof.write_text("existing evidence")
        with self.assertRaises(FileExistsError):
            self.submit()
        self.assertEqual(proof.read_text(), "existing evidence")
        self.assertFalse((self.cutover / "mcp-confirmed").exists())

    def test_concurrent_submission(self):
        with (self.cutover / "ack.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.submit()
        self.assert_unpublished()


class IdleTests(unittest.TestCase):
    def test_local_idle_diagnostic(self):
        checks = runpy.run_path(str(HERE / "deploy-checks.py"))
        idle = checks["local_worker_idle"]
        with tempfile.TemporaryDirectory() as directory:
            cgroup = Path(directory)
            group = cgroup / "system.slice/worker_mcp.service"
            group.mkdir(parents=True)
            (cgroup / "cgroup.controllers").touch()
            procs = group / "cgroup.procs"
            service = ("ActiveState=active\nMainPID=123\n"
                       "ControlGroup=/system.slice/worker_mcp.service\n")
            with patch.dict(idle.__globals__, {
                "command": lambda *args, **kwargs: service,
                "Path": lambda path: cgroup / path.removeprefix("/sys/fs/cgroup").lstrip("/"),
            }), patch.object(os, "getpid", return_value=456):
                for pids, error in (
                    ("123", None),
                    ("123 456", "inside its cgroup"),
                    ("123 789", "busy or observation"),
                    ("", "busy or observation"),
                    ("456", "inside its cgroup"),
                ):
                    with self.subTest(pids=pids):
                        procs.write_text(pids)
                        if error:
                            with self.assertRaisesRegex(RuntimeError, error):
                                idle()
                        else:
                            idle()


if __name__ == "__main__":
    unittest.main(verbosity=2)
