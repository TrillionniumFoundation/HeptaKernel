#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bound only QMP startup and prove malformed replies still fail."""
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from disk_init_strict_qmp_transport import QMP

KEY = "HEPTA_QMP_STARTUP_SECONDS"
HELLO = {"QMP": {"version": {"qemu": {"major": 9, "minor": 0, "micro": 1},
                            "package": ""}, "capabilities": []}}


class TimedSocket:
    def __init__(self, stream):
        self.raw = stream
        self.calls = []

    def settimeout(self, value):
        self.calls.append(value)
        self.raw.settimeout(value)

    def __getattr__(self, field):
        return getattr(self.raw, field)


class Startup(unittest.TestCase):
    def exercise(self, seconds, reply):
        client, server = socket.socketpair()
        timed = TimedSocket(client)
        with client, server, TemporaryDirectory() as folder, patch.dict(os.environ):
            os.environ.pop(KEY, None)
            if seconds is not None:
                os.environ[KEY] = str(seconds)
            for frame in (HELLO, reply):
                server.sendall((json.dumps(frame) + "\n").encode())
            monitor = QMP(timed, Path(folder) / "session.jsonl")
            try:
                self.assertEqual(timed.calls, [seconds or 4, 4])
                self.assertEqual(client.gettimeout(), 4)
                self.assertEqual(json.loads(server.recv(2048)), {"execute":"qmp_capabilities", "id":1})
            finally:
                monitor.close()

    def test_restore(self):
        for seconds in (None, 4, 45, 60):
            with self.subTest(seconds=seconds):
                self.exercise(seconds, {"id": 1, "return": {}})

    def test_limits(self):
        for seconds in (0, -1, 3, 61, "abc", "4.5"):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                self.exercise(seconds, {"id": 1, "return": {}})

    def test_protocol(self):
        for reply in ({"id":2, "return":{}}, {"id":True, "return":{}}, {"id":1, "error":{}}):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                self.exercise(45, reply)


if __name__ == "__main__":
    unittest.main()
