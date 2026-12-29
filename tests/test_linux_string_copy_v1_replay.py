#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-evidence corruptions with subject execution disabled."""
import argparse
import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_linux_string_copy_v1_native as subject

class SavedCopyControls(unittest.TestCase):
    report=None
    def setUp(self):
        for guard in (patch.object(subject.C,'CDLL',side_effect=AssertionError('Replay loaded a subject')),
                      patch.object(subject.native,'build',side_effect=AssertionError('Replay compiled a subject'))):
            guard.start();self.addCleanup(guard.stop)
    def reject(self,edit):
        report=copy.deepcopy(self.report);edit(report)
        with self.assertRaises((ValueError,KeyError,StopIteration)):subject.verify_report(report)
    def test_original(self):
        result=subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(result['status'],'PASS');self.assertEqual(result['saved_observations'],self.report['native_calls'])
        for key in ('new_subject_calls','new_subject_compiles','new_library_loads'):self.assertEqual(result[key],0)
    def test_wrong_native_count(self):self.reject(lambda r:r.update(native_calls=r['native_calls']+1))
    def test_wrong_oracle_count(self):self.reject(lambda r:r.update(linux_oracle_calls=r['linux_oracle_calls']-1))
    def test_wrong_function_count(self):self.reject(lambda r:r['native_calls_by_function'].update(stpcpy=1))
    def test_wrong_protected_count(self):self.reject(lambda r:r.update(protected_calls=r['protected_calls']-1))
    def test_changed_default_scope(self):self.reject(lambda r:r.update(default_runtime_integrated=True))
    def test_unperformed_guest(self):self.reject(lambda r:r.update(guest_executions=1))
    def test_missing_guard_observation(self):self.reject(lambda r:r.update(all_native_roots_and_guards_compared=False))
    def test_wrong_linux_definition(self):self.reject(lambda r:r['linux_reference']['definitions'].append('strncpy'))
    def test_wrong_upstream_identity(self):self.reject(lambda r:r['linux_reference'].update(upstream_commit='0'*40))
    def test_missing_control(self):self.reject(lambda r:r['controls'].pop())
    def test_control_marked_undetected(self):self.reject(lambda r:r['controls'][0].update(detected=False))
    def test_changed_control_input(self):self.reject(lambda r:r['controls'][0].update(source_hex='00'))
    def test_changed_control_count(self):self.reject(lambda r:r['controls'][-1].update(count=1))
    def test_changed_control_return(self):self.reject(lambda r:r['controls'][0].update(actual_result=73))
    def test_changed_control_destination(self):
        def edit(r):
            row=r['controls'][0];raw=bytearray.fromhex(row['actual_complete_destination_hex']);raw[33]^=1
            row['actual_complete_destination_hex']=raw.hex()
        self.reject(edit)
    def rewritten_journal(self,edit):
        with tempfile.TemporaryDirectory(prefix='hia-copy-journal-control-') as directory:
            path=Path(directory)/'observations.jsonl.gz'
            with gzip.open(self.report['journal']['path'],'rt') as stream:rows=[json.loads(line) for line in stream]
            edit(rows)
            with gzip.open(path,'xt') as stream:
                for row in rows:stream.write(json.dumps(row,separators=(',',':'))+'\n')
            self.reject(lambda r:r.update(journal=subject.native.identity(path)))
    def test_rehashed_wrong_return(self):self.rewritten_journal(lambda rows:rows[0].update(result=7))
    def test_rehashed_wrong_destination(self):self.rewritten_journal(lambda rows:rows[0]['complete_roots_hex'].__setitem__(1,'00'))
    def test_rehashed_oracle_mismatch(self):
        def edit(rows):
            row=next(row for row in rows if row['oracle'] is not None);row['oracle']['result']+=1
        self.rewritten_journal(edit)
    def test_rehashed_missing_observation(self):self.rewritten_journal(lambda rows:rows.pop())

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    SavedCopyControls.report=json.loads(parser.parse_args().report.read_bytes())
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SavedCopyControls))
    raise SystemExit(0 if result.wasSuccessful() else 1)
if __name__=='__main__':main()
