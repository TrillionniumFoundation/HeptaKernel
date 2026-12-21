#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject saved-command substitution even when its output marker is correct."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
import default_task_workspace_activation_verify as replay


class SavedCommandBindingTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        report = json.loads((root / 'validation/default-task-workspace-activation-20261221/report.json').read_bytes())
        self.row = copy.deepcopy(next(row for row in report['cases'] if row['name'] == 'wrong-live-root'))
        self.image = self.row['binding']['image']['path']
        self.qemu = report['tools']['qemu-system-x86_64']['path']
        temporary = tempfile.TemporaryDirectory(prefix='hepta-activation-command-control-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def check(self):
        for row in self.row['machines']:
            machine = row['machine']
            (self.directory / f'{machine}.json').write_text(json.dumps(row))
            (self.directory / f'{machine}.stdout').write_bytes(row['stdout'].encode())
            (self.directory / f'{machine}.stderr').write_bytes(row['stderr'].encode())
        replay.check_machines(self.directory, self.row['machines'], b'WA:REFUSE\n',
                              self.image, self.qemu)

    def test_original_saved_commands_pass(self):
        self.check()

    def test_other_kernel_with_same_output_marker_is_rejected(self):
        arguments = self.row['machines'][0]['arguments']
        arguments[arguments.index('-kernel') + 1] = self.image.replace('wrong-live-root', 'unaligned-root')
        with self.assertRaises(AssertionError):
            self.check()

    def test_other_executable_with_same_output_marker_is_rejected(self):
        self.row['machines'][0]['arguments'][0] = '/unqualified/qemu-system-x86_64'
        with self.assertRaises(AssertionError):
            self.check()

    def test_duplicate_kernel_flag_is_rejected(self):
        self.row['machines'][0]['arguments'] += ['-kernel', self.image]
        with self.assertRaises(AssertionError):
            self.check()


if __name__ == '__main__':
    unittest.main()
