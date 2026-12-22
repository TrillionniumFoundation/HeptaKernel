#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline verifier controls over synthetic frame traces; no native credit."""
from __future__ import annotations
from copy import deepcopy
import ctypes
import gzip
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_vfs_frame_path_stat_root as subject


class FrameReplayControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events=[]
        for case in itertools.islice(subject.fixtures(),2):
            wanted=subject.expected(*case['before'],case['lengths'])
            subject.check_known(case,wanted)
            cls.events.append((case,wanted))

    @staticmethod
    def guarded(raw,index):
        tag=31+59*index
        prefix=bytes((tag+7*position)%256 for position in range(64))
        suffix=bytes((tag+151+11*position)%256 for position in range(64))
        return (prefix+raw+suffix).hex()

    def rows(self):
        return [dict(label=case['label'],graph='candidate',lengths=list(case['lengths']),
            actual_status=wanted['status'],expected_status=wanted['status'],
            before=[raw.hex() for raw in case['before']],after=[raw.hex() for raw in wanted['after']],
            before_guarded=[self.guarded(raw,index) for index,raw in enumerate(case['before'])],
            after_guarded=[self.guarded(raw,index) for index,raw in enumerate(wanted['after'])],
            canaries_unchanged=True) for case,wanted in self.events]

    def replay(self,rows):
        def small_campaign(execute,summary):
            for case,wanted in self.events:
                actual=execute(case['label'],*case['before'],wanted['status'],wanted['after'],case['lengths'])
                self.assertEqual(actual,wanted['after'])
        with tempfile.TemporaryDirectory(prefix='heptakernel-frame-root-replay-') as temporary:
            path=Path(temporary)/'calls.jsonl.gz'
            with gzip.open(path,'wt',encoding='utf-8') as output:
                for row in rows:output.write(json.dumps(row,sort_keys=True)+'\n')
            with patch.object(subject,'campaign',side_effect=small_campaign), \
                 patch.object(ctypes,'CDLL',side_effect=AssertionError('Replay loaded native code')), \
                 patch.object(subprocess,'run',side_effect=AssertionError('Replay launched a process')):
                return subject.replay_trace(path)

    def test_source_manifest_covers_actual_transitive_author_reads(self):
        import vfs_frame_path_stat_root_build_support as build
        declared=set(build.source_paths());observed=set();original_open=Path.open
        def recording_open(path,*args,**kwargs):
            mode=args[0] if args else kwargs.get('mode','r')
            if 'r' in mode and path.resolve().is_relative_to(ROOT):
                observed.add(path.resolve())
            return original_open(path,*args,**kwargs)
        with patch.object(Path,'open',recording_open):
            subject.author.check()
        self.assertIn(ROOT/'tests/vfs_newfstatat_support.py',observed)
        self.assertTrue(observed<=declared,sorted(str(path.relative_to(ROOT)) for path in observed-declared))

    def test_complete_synthetic_records_replay_without_native_execution(self):
        result=self.replay(self.rows())
        self.assertEqual(result['candidate_native_calls'],2)
        self.assertEqual(result['legacy_control_native_calls'],0)
        self.assertEqual(result['complete_root_bytes_compared'],2*sum(subject.ROOT_BYTES))
        self.assertEqual(result['canary_bytes_compared'],768)

    def test_changed_status_inputs_outputs_guards_and_types_are_rejected(self):
        mutations=(
            ('actual-status',lambda row:row.update(actual_status=1)),
            ('expected-status',lambda row:row.update(expected_status=1)),
            ('boolean-status',lambda row:row.update(actual_status=False)),
            ('input-byte',lambda row:row['before'].__setitem__(0,'ff'+row['before'][0][2:])),
            ('output-byte',lambda row:row['after'].__setitem__(1,'ff'+row['after'][1][2:])),
            ('actual-canary',lambda row:row['after_guarded'].__setitem__(0,'00'+row['after_guarded'][0][2:])),
            ('initial-canary',lambda row:row['before_guarded'].__setitem__(2,row['before_guarded'][2][:-2])),
            ('logical-length',lambda row:row['lengths'].__setitem__(0,159)),
            ('graph',lambda row:row.update(graph='legacy_control')),
            ('missing-guard-evidence',lambda row:row.pop('after_guarded')),
            ('label',lambda row:row.update(label='unrecorded-call')),
        )
        for label,change in mutations:
            with self.subTest(control=label):
                rows=deepcopy(self.rows());change(rows[0])
                with self.assertRaises(ValueError):self.replay(rows)

    def test_truncated_extra_and_reordered_calls_are_rejected(self):
        rows=self.rows()
        for changed in ([],rows[:1],rows+[rows[-1]],list(reversed(rows))):
            with self.subTest(rows=len(changed)):
                with self.assertRaises(ValueError):self.replay(changed)


if __name__=='__main__':unittest.main()
