#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved-data replay and changed-evidence rejection for native word fills."""
import argparse,copy,gzip,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_linux_memset_words_v1_native as subject

class WordFillReplay(unittest.TestCase):
    report=None
    def setUp(self):
        for guard in (patch.object(subject.C,'CDLL',side_effect=AssertionError('Replay loaded subject')),
                      patch.object(subject.native,'build',side_effect=AssertionError('Replay compiled subject'))):
            guard.start();self.addCleanup(guard.stop)
    def reject(self,edit):
        report=copy.deepcopy(self.report);edit(report)
        with self.assertRaises((ValueError,KeyError,StopIteration)):subject.verify_report(report)
    def test_original(self):
        self.assertEqual(subject.verify_report(copy.deepcopy(self.report)),dict(status='PASS',saved_observations=6459,
            linux_oracle_observations=4369,protected_observations=503,compiled_incorrect_observations=4,
            new_subject_calls=0,new_subject_compiles=0,new_library_loads=0))
    def test_native_count(self):self.reject(lambda r:r.update(native_calls=r['native_calls']+1))
    def test_oracle_count(self):self.reject(lambda r:r.update(linux_oracle_calls=r['linux_oracle_calls']-1))
    def test_protected_count(self):self.reject(lambda r:r.update(protected_calls=r['protected_calls']-1))
    def test_guard_claim(self):self.reject(lambda r:r.update(all_roots_and_guards_compared=False))
    def test_guest_claim(self):self.reject(lambda r:r.update(guest_executions=1))
    def test_default_claim(self):self.reject(lambda r:r.update(default_runtime_integrated=True))
    def test_missing_control(self):self.reject(lambda r:r['controls'].pop())
    def test_control_count(self):self.reject(lambda r:r['controls'][0].update(native_calls=2))
    def test_control_return(self):self.reject(lambda r:r['controls'][0].update(actual_result=123))
    def test_control_payload(self):
        def edit(r):
            row=r['controls'][0];raw=bytearray.fromhex(row['actual_complete_root_hex']);raw[33]^=1
            row['actual_complete_root_hex']=raw.hex()
        self.reject(edit)
    def altered_journal(self,oracle):
        with tempfile.TemporaryDirectory(prefix='word-fill-replay-') as out:
            candidate=Path(out)/'changed.jsonl.gz'
            with gzip.open(self.report['journal']['path'],'rt') as source,gzip.open(candidate,'wt') as sink:
                row=json.loads(next(source));target=row['oracle'] if oracle else row
                raw=bytearray.fromhex(target['complete_root_hex']);raw[32]^=1;target['complete_root_hex']=raw.hex()
                sink.write(json.dumps(row)+'\n')
                for line in source:sink.write(line)
            self.reject(lambda r:r.update(journal=subject.native.identity(candidate)))
    def test_changed_observation_with_valid_identity(self):self.altered_journal(False)
    def test_changed_oracle_with_valid_identity(self):self.altered_journal(True)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',required=True,type=Path)
    WordFillReplay.report=json.loads(parser.parse_args().report.read_bytes())
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(WordFillReplay))
    raise SystemExit(not result.wasSuccessful())
if __name__=='__main__':main()
