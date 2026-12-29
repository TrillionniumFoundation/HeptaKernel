#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete graph observations and reject modified retained evidence."""
import argparse
import copy
from contextlib import contextmanager
import gzip
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_linux_bitmap_bulk_word_fill_v1_native as subject


class BitmapWordFillReplay(unittest.TestCase):
    report=None
    def setUp(self):
        for guard in (patch.object(subject.C,'CDLL',side_effect=AssertionError('Replay loaded code')),
                      patch.object(subject.graph,'build',side_effect=AssertionError('Replay compiled graph')),
                      patch.object(subject.native,'build',side_effect=AssertionError('Replay compiled owner'))):
            guard.start();self.addCleanup(guard.stop)
    def reject(self,change):
        value=copy.deepcopy(self.report);change(value)
        with self.assertRaises((ValueError,AssertionError,KeyError,StopIteration)):
            subject.verify_report(value)
    def test_original(self):
        self.assertEqual(subject.verify_report(copy.deepcopy(self.report)),dict(status='PASS',original_cases=3006,alignments=8,
            candidate_observations=24048,original_owner_observations=24048,linux_oracle_observations=9616,
            protected_candidate_observations=522,protected_original_owner_observations=522,compiled_incorrect_graphs=4,
            new_subject_calls=0,new_subject_compiles=0,new_library_loads=0))
    def test_candidate_count(self):self.reject(lambda r:r.update(candidate_calls=24047))
    def test_original_owner_count(self):self.reject(lambda r:r.update(original_owner_calls=24047))
    def test_linux_count(self):self.reject(lambda r:r.update(linux_oracle_calls=9615))
    def test_alignment_subset(self):self.reject(lambda r:r.update(alignments=[0]))
    def test_catalog_subset(self):self.reject(lambda r:r.update(original_cases=3005))
    def test_protected_count(self):self.reject(lambda r:r['protected'].update(candidate_calls=521))
    def test_guest_claim(self):self.reject(lambda r:r.update(guest_executions=1))
    def test_default_claim(self):self.reject(lambda r:r.update(default_runtime_integrated=True))
    def test_missing_input(self):self.reject(lambda r:r['inputs'].pop('src/linux_memset_words_v1.hepta'))
    def test_missing_control(self):self.reject(lambda r:r['controls'].pop())
    def test_control_count(self):self.reject(lambda r:r['controls'][0].update(native_calls=2))
    def test_control_return(self):self.reject(lambda r:r['controls'][0].update(actual_result=99))
    def test_control_bytes(self):
        def change(r):
            row=r['controls'][0];raw=bytearray.fromhex(row['actual_complete_roots_hex'][0]);raw[34]^=1
            row['actual_complete_roots_hex'][0]=raw.hex()
        self.reject(change)
    def altered_journal(self,change):
        with tempfile.TemporaryDirectory(prefix='bitmap-word-replay-') as directory:
            path=Path(directory)/'journal.jsonl.gz'
            with gzip.open(self.report['journal']['path'],'rt') as original,gzip.open(path,'wt') as candidate:
                row=json.loads(next(original));change(row);candidate.write(json.dumps(row)+'\n')
                for line in original:candidate.write(line)
            self.reject(lambda r:r.update(journal=subject.identity(path)))
    def changed_bytes(self,role):
        def change(row):
            raw=bytearray.fromhex(row[role]['complete_roots_hex'][-1]);raw[0]^=1
            row[role]['complete_roots_hex'][-1]=raw.hex()
        self.altered_journal(change)
    def test_rehashed_candidate_observation(self):self.changed_bytes('candidate')
    def test_rehashed_original_owner_observation(self):self.changed_bytes('original_owner')
    def test_rehashed_linux_observation(self):self.changed_bytes('linux')
    def test_rehashed_raw_nbits(self):self.altered_journal(lambda row:row['case'].update(raw_nbits=1<<32))
    def test_boolean_return(self):self.altered_journal(lambda row:row['candidate'].update(result=False))
    def test_truncated_journal(self):
        with tempfile.TemporaryDirectory(prefix='bitmap-word-replay-') as directory:
            path=Path(directory)/'journal.jsonl.gz'
            with gzip.open(self.report['journal']['path'],'rt') as original,gzip.open(path,'wt') as candidate:
                candidate.write(next(original))
            self.reject(lambda r:r.update(journal=subject.identity(path)))
    def test_trailing_journal(self):
        with tempfile.TemporaryDirectory(prefix='bitmap-word-replay-') as directory:
            path=Path(directory)/'journal.jsonl.gz'
            with gzip.open(self.report['journal']['path'],'rt') as original,gzip.open(path,'wt') as candidate:
                for line in original:candidate.write(line)
                candidate.write('{}\n')
            self.reject(lambda r:r.update(journal=subject.identity(path)))
    @contextmanager
    def cloned_build(self):
        original=json.loads(Path(self.report['graph_build']['path']).read_bytes());old=Path(original['output'])
        with tempfile.TemporaryDirectory(prefix='bitmap-word-build-replay-') as directory:
            target=Path(directory)/'graph';shutil.copytree(old,target)
            def relocate(value):
                if isinstance(value,str) and (value==str(old) or value.startswith(str(old)+'/')):
                    return str(target)+value[len(str(old)):]
                if isinstance(value,list):return [relocate(v) for v in value]
                if isinstance(value,dict):return {k:relocate(v) for k,v in value.items()}
                return value
            relocated=relocate(original)
            subject.graph.verify_build(relocated)
            yield relocated,target
    def test_reconstructed_graph_stack(self):
        built=json.loads(Path(self.report['graph_build']['path']).read_bytes())
        built['stack']['native_linux_bitmap_zero64_v1']['required_stack_bytes']=65535
        with self.assertRaisesRegex(ValueError,'Saved whole-call-graph stack differs'):subject.graph.verify_build(built)
    def test_provider_compile_receipt(self):
        built=json.loads(Path(self.report['graph_build']['path']).read_bytes())
        built['objects']['provider']['compile_receipt']['text_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Changed graph compiler receipt'):subject.graph.verify_build(built)
    def altered_library(self,relocation):
        with self.cloned_build() as (built,directory):
            path=directory/'subject.so';raw=bytearray(path.read_bytes());parsed=subject.graph.elf(raw)
            section=parsed['sections']['.text']
            at=section['offset']
            if relocation:
                first=built['binding']['objects'][0];edge=first['relocations'][0]
                at+=first['base']-section['address']+edge['offset']
            raw[at]^=1;path.write_bytes(raw)
            built['library']=subject.identity(path);built['artifacts']['subject.so']=subject.identity(path)
            with self.assertRaisesRegex(ValueError,'Complete linked object text differs'):subject.graph.verify_build(built)
    def test_rehashed_complete_text(self):self.altered_library(False)
    def test_rehashed_provider_call_target(self):self.altered_library(True)
    def test_rehashed_gate_order(self):
        with self.cloned_build() as (built,directory):
            path=directory/'admission/gate-output.bin';raw=bytearray(path.read_bytes())
            struct.pack_into('<2Q',raw,32,0,1);path.write_bytes(raw)
            built['artifacts']['admission/gate-output.bin']=subject.identity(path)
            with self.assertRaisesRegex(ValueError,'Provider must precede caller'):subject.graph.verify_build(built)
    def test_rehashed_protected_mapping(self):
        receipt=json.loads(Path(self.report['protected_process']['path']).read_bytes())
        with tempfile.TemporaryDirectory(prefix='bitmap-word-protected-replay-') as directory:
            directory=Path(directory)
            with gzip.open(receipt['stdout']['path'],'rt') as stream:result=json.load(stream)
            mapping=result['rows'][0]['candidate']['roots'][0]
            raw=bytearray.fromhex(mapping['observed_complete_mapping_hex']);raw[0]^=1
            mapping['observed_complete_mapping_hex']=raw.hex()
            changed=directory/'protected.json.gz';changed.write_bytes(gzip.compress(json.dumps(result).encode(),mtime=0))
            receipt['stdout']=subject.identity(changed);path=directory/'process.json';subject.save(path,receipt)
            self.reject(lambda r:r.update(protected_process=subject.identity(path)))


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',required=True,type=Path)
    BitmapWordFillReplay.report=json.loads(parser.parse_args().report.read_bytes())
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(BitmapWordFillReplay))
    raise SystemExit(not result.wasSuccessful())
if __name__=='__main__':main()
