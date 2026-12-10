#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise PATH selection through the real debug-recording launcher."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_native_vfs_return import resolve_qemu


class QemuReturnLauncherTests(unittest.TestCase):
    def test_path_command_reaches_capture_wrapper(self):
        with tempfile.TemporaryDirectory(prefix='heptakernel-qemu-launch-') as directory:
            root = Path(directory)
            binary_directory = root / 'bin'
            binary_directory.mkdir()
            executable = binary_directory / 'qemu-selected'
            observed = root / 'arguments.json'
            executable.write_text('#!' + sys.executable + '\n'
                'import json, os, sys\n'
                'with open(os.environ["OBSERVED_ARGUMENTS"], "w") as stream:\n'
                '    json.dump(sys.argv[1:], stream)\n')
            executable.chmod(0o755)
            image = root / 'guest.elf'
            image.write_bytes(b'launcher-only-fixture')
            records = root / 'records'
            records.mkdir()
            with patch.dict(os.environ, {'PATH': str(binary_directory)}):
                selected = resolve_qemu('qemu-selected')
            self.assertEqual(selected, str(executable.resolve()))
            command = [sys.executable, str(ROOT / 'tests/qemu_native_return_capture.py'),
                       '-machine', 'pc', '-kernel', str(image)]
            result = subprocess.run(command, cwd=root, capture_output=True,
                env=dict(os.environ, HEPTAKERNEL_RETURN_QEMU=selected,
                         HEPTAKERNEL_RETURN_RECORDS=str(records),
                         OBSERVED_ARGUMENTS=str(observed)), timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(json.loads(observed.read_text()),
                ['-machine', 'pc', '-kernel', str(image), '-debugcon',
                 'file:' + str(records / 'guest-pc.frames')])
            self.assertEqual(resolve_qemu(executable), selected)
            link = root / 'qemu-link'
            link.symlink_to(executable)
            self.assertEqual(resolve_qemu(link), selected)

    def test_unavailable_command_fails_before_guest_work(self):
        with tempfile.TemporaryDirectory(prefix='heptakernel-qemu-missing-') as directory:
            root = Path(directory)
            with patch.dict(os.environ, {'PATH': str(root)}):
                with self.assertRaises(FileNotFoundError):
                    resolve_qemu('qemu-not-installed')
            nonexecutable = root / 'nonexecutable'
            nonexecutable.write_text('not an executable')
            with self.assertRaises(FileNotFoundError):
                resolve_qemu(nonexecutable)
            with self.assertRaises(FileNotFoundError):
                resolve_qemu(root)


if __name__ == '__main__':
    unittest.main()
