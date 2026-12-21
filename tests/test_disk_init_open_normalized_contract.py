#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject inconsistent normalized runtime selection and preserve historical scope."""
from __future__ import annotations
from pathlib import Path
import struct
import subprocess
import sys
import unittest
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized-open contract qualification requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_open_normalized_runtime_selection as selection
import disk_init_open_normalized_runtime_support as oracle
import disk_init_usercopy_frame_build_support as frame


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.before=selection.binding()
        self.assert_default()

    def assert_default(self):
        self.assertFalse(selection.ACTIVE)
        self.assertEqual(selection.ordinary.PROVIDERS['opening'],(selection.frozen,'vfs_open_syscalls'))
        self.assertIs(selection.owned.open_owner,selection.frozen)
        self.assertEqual(selection.owned.OPEN_SOURCES['openat'],selection.frozen.SOURCE)
        self.assertEqual(frame.ABI,selection.frame_candidate.ORIGINAL_ABI)
        self.assertEqual(frame.author.PROVIDERS['vfs_open_syscalls'],selection.frame_candidate.OLD_NAME)

    def tearDown(self):
        self.assert_default()
        self.assertEqual(selection.binding(),self.before)

    def test_both_complete_graphs_and_frame_select_same_source(self):
        with selection.selected() as bound:
            self.assertEqual(bound,self.before)
            self.assertTrue(selection.ACTIVE)
            selection.assert_selected()
            self.assertEqual(frame.ABI,selection.frame_candidate.ABI)
            self.assertEqual(frame.author.PROVIDERS['vfs_open_syscalls'],selection.frame_candidate.NEW_NAME)
            frame.source_binding()
            self.assertEqual(selection.normalized.SOURCE,selection.frame_candidate.SELECTED_PROVIDER)
            self.assertEqual(selection.owned._open_sources()[0]['openat'],
                selection.owned.compile_support.provider_source(
                    selection.normalized.SOURCE.read_bytes(),'vfs_open_syscalls'))

    def test_body_and_historical_provider_are_unchanged(self):
        bound=self.before['frame_provider_binding']
        self.assertTrue(bound['caller_source_bytes_unchanged'])
        self.assertTrue(bound['original_abi_file_unchanged'])
        self.assertEqual(bound['caller_source']['sha256'],
            'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e')
        self.assertEqual(bound['predecessor_provider']['sha256'],selection.author.PREDECESSOR_SHA256)
        self.assertEqual(bound['selected_provider']['sha256'],selection.author.check()['source_sha256'])

    def test_exception_restores_all_five_slots(self):
        with self.assertRaisesRegex(RuntimeError,'injected body failure'):
            with selection.selected():
                raise RuntimeError('injected body failure')

    def test_nested_runtime_selection_refuses_without_losing_outer_selection(self):
        with selection.selected():
            with self.assertRaises(AssertionError):
                with selection.selected():self.fail('nested selection admitted')
            selection.assert_selected()

    def test_owned_slot_tamper_is_rejected_and_restored(self):
        with self.assertRaises(AssertionError):
            with selection.selected():
                selection.owned.OPEN_SOURCES['openat']=selection.frozen.SOURCE

    def test_ordinary_slot_tamper_is_rejected_and_restored(self):
        with self.assertRaises(AssertionError):
            with selection.selected():
                selection.ordinary.PROVIDERS['opening']=(selection.frozen,'vfs_open_syscalls')

    def test_optimized_interpreters_fail_before_entry(self):
        names=('tests/vfs_open_normalized_provider_support.py',
            'tests/disk_init_open_normalized_runtime_selection.py',
            'tools/build_disk_init_open_normalized_runtime.py',
            'tests/disk_init_open_normalized_runtime_support.py',
            'tests/test_disk_init_open_normalized_runtime.py')
        for option in ('-O','-OO'):
            for name in names:
                with self.subTest(option=option,path=name):
                    result=subprocess.run([sys.executable,option,'-B',str(ROOT/name),'--help'],
                        capture_output=True,timeout=30)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(b'assertions',result.stderr)
                    self.assertNotIn(b'Traceback',result.stderr)


class SemanticsOracleTests(unittest.TestCase):
    def fixture(self,path,flags=2,pointer=None,state=None):
        q=bytearray(bytes(128)+oracle.support.host.namespace())
        struct.pack_into('<Q',q,0,257)
        struct.pack_into('<QQQ',q,24,(-100)&oracle.MASK,
            oracle.support.COPY if pointer is None else pointer,flags)
        user=bytearray(oracle.PAGE);user[:len(path)]=path
        if state is None:
            state=oracle.support.host.canonical(oracle.support.host.imported_model(b'abcdef',b'beta'))
        return bytes(q),bytes(user),state

    def test_predecessor_model_is_not_rebound(self):
        before=oracle.retained.expected_open
        q,u,s=self.fixture(b'////alpha\0')
        self.assertEqual(oracle.expected_open(q,u,s)['signed_status'],0)
        self.assertEqual(before(q,u,s)['signed_status'],-95)
        self.assertIs(oracle.retained.expected_open,before)
        self.assertTrue(oracle.memory_oracle_binding()['historical_module_globals_unchanged'])

    def test_directory_resolution_precedes_regular_file_refusal(self):
        for path,flags,wanted in ((b'alpha/\0',2,-20),(b'alpha//\0',2,-20),
            (b'alpha/child\0',2,-20),(b'missing/\0',2,-2),
            (b'alpha\0',65536,-20),(b'missing\0',65536,-2)):
            with self.subTest(path=path,flags=flags):
                q,u,s=self.fixture(path,flags)
                result=oracle.expected_open(q,u,s)
                self.assertEqual(result['signed_status'],wanted)
                self.assertEqual(result['after'],(q,u,s))

    def test_invalid_combination_precedes_path_graph_and_capacity(self):
        q,u,s=self.fixture(b'alpha\0')
        for fd in range(8):
            opened=oracle.expected_open(q,u,s)
            self.assertEqual(opened['signed_status'],fd);s=opened['after'][2]
        for state in (s,bytes(9024)):
            for path,pointer in ((b'\0',oracle.support.COPY),(b'x'*64,oracle.support.COPY),
                    (b'alpha\0',0),(b'alpha\0',1<<40)):
                with self.subTest(path=path,pointer=pointer,valid_state=state is s):
                    request,user,_=self.fixture(path,65600,pointer,state)
                    result=oracle.expected_open(request,user,state)
                    self.assertEqual(result['signed_status'],-22)
                    self.assertEqual(result['after'],(request,user,state))

    def test_full_width_owner_number_precedes_invalid_combination(self):
        q,u,s=self.fixture(b'alpha\0',65600)
        q=bytearray(q);struct.pack_into('<Q',q,0,(1<<32)|257);q=bytes(q)
        self.assertEqual(oracle.expected_open(q,u,s)['signed_status'],-38)


if __name__=='__main__':
    unittest.main()
