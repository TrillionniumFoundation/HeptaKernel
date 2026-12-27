#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check startup cohort preservation and complete replay artifact comparisons."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import disk_init_fault_controls_startup_binding_support as support


class StartupBindings(unittest.TestCase):
    def test_all_eight_whole_source_inverses(self):
        self.assertEqual(sum(x[1] for x in support.PINS.values()), 370)
        for kind in support.KINDS:
            with self.subTest(kind=kind):
                original = support.source_path(kind).read_bytes()
                generated, edits = support.derive(kind, original)
                restored = generated.decode()
                for edit in reversed(edits):
                    restored = restored.replace(edit['after'], edit['before'], 1)
                self.assertEqual(restored.encode(), original)
                for line in original.decode().splitlines():
                    if 'reject(' in line or 'refuses(' in line or 'assert len(' in line:
                        self.assertIn(line, generated.decode())
                self.assertNotIn('runtime.verify_runtime(built)', generated.decode())
                self.assertIn('adapter.observer_inputs(', generated.decode())

    def test_changed_original_or_unknown_kind_refuses(self):
        for kind in support.KINDS:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                support.derive(kind, support.source_path(kind).read_bytes()+b'\n')
        with self.assertRaises(ValueError):
            support.derive('unknown', b'')

    def test_replay_checks_all_mutant_bytes_and_report_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp)/'saved', Path(tmp)/'replay'
            a.mkdir(); b.mkdir()
            for root in (a, b):
                (root/'one.elf').write_bytes(bytes(range(256)))
                (root/'report.json').write_text(json.dumps(dict(output=str(root),
                    controls=[dict(name='one', status='REJECT')], count=1)))
            self.assertEqual(support.compare_replay(a,b)['compared_files'],2)
            (b/'one.elf').write_bytes(bytes(range(255))+b'\0')
            with self.assertRaisesRegex(ValueError,'complete mutation bytes'):
                support.compare_replay(a,b)
            (b/'one.elf').write_bytes(bytes(range(256)))
            (b/'report.json').write_text(json.dumps(dict(output=str(b),controls=[],count=1)))
            with self.assertRaisesRegex(ValueError,'complete observer result'):
                support.compare_replay(a,b)

    def test_replay_cannot_omit_or_add_an_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/'saved',Path(tmp)/'replay';a.mkdir();b.mkdir()
            (a/'report.json').write_text('{}');(b/'report.json').write_text('{}')
            (b/'extra.elf').write_bytes(b'\0')
            with self.assertRaisesRegex(ValueError,'inventory differs'):
                support.compare_replay(a,b)

    def test_path_normalization_preserves_nearby_and_nonpath_strings(self):
        raw=json.dumps(['/tmp/replay/a','/tmp/replay','/tmp/replay-other/a','x/tmp/replay/a']).encode()
        self.assertEqual(support.normalized_json(raw,'/tmp/replay','/tmp/saved'),
                         ['/tmp/saved/a','/tmp/saved','/tmp/replay-other/a','x/tmp/replay/a'])


if __name__=='__main__':
    unittest.main()
