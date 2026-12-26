"""Exercise the lab logic without opening a network listener."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import paramiko

import honeypot


class LabTests(unittest.TestCase):
    def setUp(self):
        temporary_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_dir.cleanup)
        self.log_path = Path(temporary_dir.name) / "events.jsonl"
        self.enterContext(patch.object(honeypot, "LOG_FILE", self.log_path))
        self.enterContext(patch.object(honeypot, "failed_attempts", {}))

    def events(self):
        return [json.loads(line) for line in self.log_path.read_text().splitlines()]

    def test_failures_across_sessions(self):
        first = honeypot.HoneypotServer("192.0.2.1", "first")
        second = honeypot.HoneypotServer("192.0.2.1", "second")
        with patch("honeypot.time.monotonic", side_effect=[0, 1, 2, 45, 50, 51, 120]):
            for server in [first, first, first, second, second, second, second]:
                self.assertEqual(server.check_auth_password("admin", "wrong"), paramiko.AUTH_FAILED)
        alerts = [event for event in self.events() if event["event_type"] == "brute_force_alert"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["session_id"], "second")
        self.assertEqual(alerts[0]["details"]["failed_attempts"], 5)
        self.assertNotIn("wrong", self.log_path.read_text())
        self.assertEqual(honeypot.failed_attempts["192.0.2.1"], [120])

    def test_paths_stay_virtual(self):
        self.assertEqual(
            honeypot.resolve_path("/home/admin", "~/Documents/../README.txt"),
            "/home/admin/README.txt",
        )
        self.assertEqual(honeypot.resolve_path("/etc", "../../../../tmp/marker"), "/tmp/marker")
        self.assertNotIn("/tmp/marker", honeypot.virtual_files)
