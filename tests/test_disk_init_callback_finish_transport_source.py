#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refuse a transport-version mix-up before compiling or running a HIA owner."""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback transport source checks require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import test_disk_init_callback_finish_transport as transport


class CallbackFinishTransportSourceTests(unittest.TestCase):
    def test_current_default_uses_the_separate_dispatch_owner(self):
        current = transport.runtime.BOOT.read_bytes()
        self.assertEqual(current.count(b'    call native_disk_init_callback_dispatch\n'), 1)
        self.assertNotIn(b'    call native_disk_init_callback_finish\n', current)
        self.assertNotEqual(transport.runtime.BOOT, transport.TRANSPORT_BOOT)

    def test_original_direct_call_and_saved_register_epilogue_are_preserved(self):
        original = transport.TRANSPORT_BOOT.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         transport.dispatch_derivation.ORIGINAL_SHA256)
        fixture = transport.fixture_source()
        prefix = original[original.index(b'syscall_callback:'):
                          original.index(b'callback_observe_arguments_site:')]
        suffix = original[original.index(b'bridge_call_return:'):
                          original.index(b'/* The sole process has terminated.')]
        self.assertIn(prefix, fixture)
        self.assertIn(suffix, fixture)
        self.assertEqual(fixture.count(b'    call native_disk_init_callback_finish\n'), 1)
        self.assertNotIn(b'native_disk_init_callback_dispatch', fixture)
        self.assertEqual(transport.TRANSPORT_SCOPE, 'preserved-runtime100-direct-finish')

    def test_direct_finish_fixture_is_independent_of_default_boot_selection(self):
        wanted = transport.fixture_source()
        with patch.object(transport.runtime, 'BOOT', ROOT / 'missing-default-boot.S'):
            self.assertEqual(transport.fixture_source(), wanted)

    def test_current_dispatch_template_cannot_impersonate_the_predecessor(self):
        with patch.object(transport, 'TRANSPORT_BOOT', transport.runtime.BOOT):
            with self.assertRaisesRegex(AssertionError, 'transport identity'):
                transport.fixture_source()

    def test_whole_predecessor_bytes_are_required_even_outside_the_copied_suffix(self):
        original = transport.TRANSPORT_BOOT.read_bytes()
        with tempfile.TemporaryDirectory(prefix='callback-finish-source-') as directory:
            candidate = Path(directory) / 'boot.S'
            for changed in (original + b'\n', original.replace(
                    b'    call native_disk_init_callback_finish\n',
                    b'    call native_disk_init_callback_dispatch\n', 1)):
                with self.subTest(changed_sha256=hashlib.sha256(changed).hexdigest()):
                    candidate.write_bytes(changed)
                    with patch.object(transport, 'TRANSPORT_BOOT', candidate):
                        with self.assertRaisesRegex(AssertionError, 'transport identity'):
                            transport.fixture_source()

    def test_fixture_assembles_with_only_the_original_hia_owner_unresolved(self):
        compiler, symbols = shutil.which('cc'), shutil.which('nm')
        self.assertIsNotNone(compiler, 'C toolchain is required to assemble the host transport')
        self.assertIsNotNone(symbols, 'binutils is required to inspect the host transport')
        with tempfile.TemporaryDirectory(prefix='callback-finish-assembly-') as directory:
            source = Path(directory) / 'transport.S'
            output = Path(directory) / 'transport.o'
            source.write_bytes(transport.fixture_source())
            process = subprocess.run([compiler, '-m64', '-c', '-fPIC', '-nostdlib',
                str(source), '-o', str(output)], capture_output=True, text=True, timeout=30)
            self.assertEqual(process.returncode, 0, process.stderr)
            process = subprocess.run([symbols, '--undefined-only', str(output)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(process.stdout.split(), ['U', 'native_disk_init_callback_finish'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
