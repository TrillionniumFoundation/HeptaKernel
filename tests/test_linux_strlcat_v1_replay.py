#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed complete observations without loading native code."""
import argparse
import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_strlcat_v1_native as subject


class StrlcatReplay(unittest.TestCase):
    report = None
    def setUp(self):
        for guard in (patch.object(subject.C, 'CDLL', side_effect=AssertionError('Replay loaded a library')),
                      patch.object(subject.native, 'build', side_effect=AssertionError('Replay compiled the subject'))):
            guard.start(); self.addCleanup(guard.stop)
    def reject(self, edit):
        report = copy.deepcopy(self.report); edit(report)
        with self.assertRaises((ValueError, KeyError, StopIteration)):
            subject.verify_report(report)
    def test_original(self):
        self.assertEqual(subject.verify_report(copy.deepcopy(self.report)), dict(status='PASS', saved_observations=4342,
            linux_oracle_observations=2440, protected_observations=146, compiled_incorrect_observations=4,
            new_subject_calls=0, new_subject_compiles=0, new_library_loads=0))
    def test_count(self): self.reject(lambda r: r.update(native_calls=r['native_calls'] + 1))
    def test_float_count(self): self.reject(lambda r: r.update(native_calls=float(r['native_calls'])))
    def test_oracle_count(self): self.reject(lambda r: r.update(linux_oracle_calls=r['linux_oracle_calls'] - 1))
    def test_protected_count(self): self.reject(lambda r: r.update(protected_calls=r['protected_calls'] - 1))
    def test_text_claim(self): self.reject(lambda r: r.update(loaded_text_unchanged=1))
    def test_guest_claim(self): self.reject(lambda r: r['scope'].update(guest_executions=1))
    def test_default_claim(self): self.reject(lambda r: r['scope'].update(default_runtime_integrated=True))
    def test_missing_control(self): self.reject(lambda r: r['controls'].pop())
    def test_control_type(self): self.reject(lambda r: r['controls'][0].update(native_calls=True))
    def test_control_return(self): self.reject(lambda r: r['controls'][0].update(result=123))
    def test_control_destination(self): self.reject(lambda r: r['controls'][0].update(destination_root_hex='00'))
    def altered_journal(self, role):
        with tempfile.TemporaryDirectory(prefix='strlcat-replay-') as out:
            path = Path(out) / 'changed.jsonl.gz'; changed = False
            with gzip.open(self.report['journal']['path'], 'rt') as reader, gzip.open(path, 'wt') as writer:
                for line in reader:
                    row = json.loads(line)
                    if not changed and row['oracle'] is not None:
                        if role == 'result_type': row['result'] = float(row['result'])
                        else:
                            target = row['oracle'] if role == 'oracle' else row
                            index = 0 if role == 'source' else 1
                            raw = bytearray.fromhex(target['complete_roots_hex'][index]); raw[0] ^= 1
                            target['complete_roots_hex'][index] = raw.hex()
                        changed = True
                    writer.write(json.dumps(row) + '\n')
            self.assertTrue(changed)
            self.reject(lambda r: r.update(journal=subject.native.identity(path)))
    def test_changed_source_guard_with_valid_identity(self): self.altered_journal('source')
    def test_changed_destination_guard_with_valid_identity(self): self.altered_journal('destination')
    def test_changed_oracle_guard_with_valid_identity(self): self.altered_journal('oracle')
    def test_changed_result_type_with_valid_identity(self): self.altered_journal('result_type')
    def test_changed_protected_return_with_valid_identity(self):
        with tempfile.TemporaryDirectory(prefix='strlcat-protected-replay-') as out:
            out = Path(out)
            receipt = json.loads(Path(self.report['protected_process']['path']).read_bytes())
            observation = json.loads(Path(receipt['stdout']['path']).read_bytes())
            observation['rows'][0]['result'] = 0
            stream = out / 'protected.stdout'; stream.write_text(json.dumps(observation))
            receipt['stdout'] = subject.native.identity(stream)
            record = out / 'protected-process.json'; record.write_text(json.dumps(receipt))
            self.reject(lambda r: r.update(protected_process=subject.native.identity(record)))


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--report', required=True, type=Path)
    StrlcatReplay.report = json.loads(parser.parse_args().report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(StrlcatReplay))
    raise SystemExit(not result.wasSuccessful())


if __name__ == '__main__': main()
