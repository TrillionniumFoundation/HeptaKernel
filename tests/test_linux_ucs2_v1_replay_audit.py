#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise replay audit boundaries without loading or executing a subject.

The sole admitted subprocess is the original static decoder over two data
bytes. ctypes.call_function is tested as a synthetic audit event, never as a
call through a fabricated function pointer.
"""
import ctypes
import json
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import check_stack_unsigned_core_arithmetic as stack
import linux_ucs2_v1_replay_audit as audit

BASE = 4096
TEXT = b"\x90\xc3"


def static_fixture():
    """Minimal ELF section fixture; no program headers and never loadable here."""
    names = b"\0.shstrtab\0.text\0"
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9),
                         3, 62, 1, 0, 0, 128, 0, 64, 0, 0, 64, 3, 1)
    prefix = header + names
    prefix += bytes(96 - len(prefix)) + TEXT
    prefix += bytes(128 - len(prefix))
    section_names = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64, len(names), 0, 0, 1, 0)
    section_text = struct.pack("<IIQQQQIIQQ", 11, 1, 6, BASE, 96, len(TEXT), 0, 0, 16, 0)
    return prefix + bytes(64) + section_names + section_text


class SavedReplayAudit(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ucs2-replay-audit-tests-")
        self.directory = Path(self.temporary.name)
        self.library = self.directory / "static-data.elf"
        self.library.write_bytes(static_fixture())
        decoder = shutil.which("objdump")
        self.assertIsNotNone(decoder)
        self.decoder = audit._identity(decoder)
        self.original_spawn = subprocess._USE_POSIX_SPAWN

    def tearDown(self):
        self.assertIsNone(audit._ACTIVE)
        self.assertEqual(subprocess._USE_POSIX_SPAWN, self.original_spawn)
        self.temporary.cleanup()

    def guard(self):
        return audit.ReplayAudit({"static-fixture": self.library}, self.decoder, stack.decode,
                                 event_path=self.directory / "audit.jsonl")

    def test_exact_original_static_decoder_is_retained(self):
        function, code = stack.decode, stack.decode.__code__
        with self.guard() as guarded:
            decoded = stack.decode(TEXT, BASE, self.decoder["path"])
            self.assertEqual(decoded[BASE].raw, b"\x90")
            self.assertEqual(decoded[BASE + 1].raw, b"\xc3")
        receipt = guarded.receipt()
        self.assertTrue(receipt["scope_completed"])
        self.assertFalse(receipt["active"])
        self.assertEqual(receipt["static_decoder_subprocess_attempts"], 1)
        self.assertEqual(receipt["rejected_attempts"], 0)
        self.assertIs(stack.decode, function)
        self.assertIs(stack.decode.__code__, code)
        saved = [json.loads(line) for line in (self.directory / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(saved, receipt["static_decoder_events"])

    def test_other_subprocess_is_rejected_before_dispatch(self):
        with self.guard() as guarded:
            with self.assertRaises(audit.ReplayExecutionDenied):
                subprocess.run([sys.executable, "--version"], check=True)
        self.assertEqual(guarded.receipt()["static_decoder_subprocess_attempts"], 0)
        self.assertEqual(guarded.receipt()["rejected_attempts"], 1)

    def test_decoder_must_receive_the_complete_bound_text_and_base(self):
        with self.guard() as guarded:
            with self.assertRaises(audit.ReplayExecutionDenied):
                stack.decode(TEXT[1:], BASE, self.decoder["path"])
            with self.assertRaises(audit.ReplayExecutionDenied):
                stack.decode(TEXT, BASE + 1, self.decoder["path"])
        self.assertEqual(guarded.receipt()["static_decoder_subprocess_attempts"], 0)
        self.assertEqual(guarded.receipt()["rejected_attempts"], 2)

    def test_ctypes_loader_and_harness_entry_are_blocked(self):
        with self.guard() as guarded:
            with self.assertRaises(audit.ReplayExecutionDenied):
                ctypes.CDLL(None)
            with self.assertRaises(audit.ReplayExecutionDenied):
                audit.deny_subject_execution("native-entry")
            with self.assertRaises(audit.ReplayExecutionDenied):
                sys.audit("ctypes.call_function", 0, ())
        self.assertEqual(guarded.receipt()["rejected_attempts"], 3)

    def test_direct_system_and_mapping_paths_are_blocked(self):
        with self.guard() as guarded:
            with self.assertRaises(audit.ReplayExecutionDenied):
                os.system("true")
            with self.assertRaises(audit.ReplayExecutionDenied):
                mmap.mmap(-1, 4096)
        self.assertEqual(guarded.receipt()["rejected_attempts"], 2)

    def test_exception_restores_scope_without_claiming_completion(self):
        guarded = self.guard()
        with self.assertRaisesRegex(ValueError, "deliberate"):
            with guarded:
                raise ValueError("deliberate verifier failure")
        receipt = guarded.receipt()
        self.assertFalse(receipt["scope_completed"])
        self.assertEqual(receipt["static_decoder_subprocess_attempts"], 0)
        self.assertIsNone(audit.deny_subject_execution("outside-replay"))


if __name__ == "__main__":
    unittest.main()
