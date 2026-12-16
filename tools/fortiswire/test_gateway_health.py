import contextlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock

from test_support.gateway_health import cycle


class GatewayHealthTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(directory))
        Path("accounts.json").write_text(json.dumps(dict(
            gateway="192.0.2.1", enrollmentHost="vpn.fortisnet.io",
            automaticSlots=[1, 2, 3, 3], slots={"1": "automatic", "2": "automatic",
                                             "3": "automatic", "4": "monitor"})))
        self.db = self.enterContext(contextlib.closing(sqlite3.connect("registry.sqlite3")))
        self.db.executescript("CREATE TABLE devices(slot INTEGER PRIMARY KEY, state TEXT);"
                              "INSERT INTO devices VALUES (1,'revoked'),(2,'pending'),(4,'active');")
        self.run_ssh = Mock(return_value=b"100 192.0.2.1\n")

    def check_cycle(self):
        cycle("192.0.2.1", "probe", "gateway", self.run_ssh, lambda: 110)

    def test_capacity_and_exhaustion(self):
        self.check_cycle()
        self.run_ssh.assert_called_with("receipt", "gateway", b"100 192.0.2.1 1\n")
        self.db.executescript("INSERT INTO devices VALUES (3,'grant');")
        self.check_cycle()
        self.run_ssh.assert_called_with("receipt", "gateway", b"100 192.0.2.1 0\n")

    def test_invalid_evidence(self):
        for result in (b"90 192.0.2.1", b"111 192.0.2.1", b"100 192.0.2.2", b"100 192.0.2.1 32"):
            self.run_ssh.reset_mock()
            self.run_ssh.return_value = result
            with self.assertRaises(ValueError):
                self.check_cycle()
            self.run_ssh.assert_called_once_with("canary", "probe", b"")

    def test_missing_registry_does_not_publish(self):
        self.db.executescript("DROP TABLE devices;")
        with self.assertRaises(sqlite3.Error):
            self.check_cycle()
        self.run_ssh.assert_called_once_with("canary", "probe", b"")
