#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source and oracle controls; these tests grant no native or guest credit."""
from __future__ import annotations
import collections
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_disk_init_wait4_nochild_frame as author
import disk_init_wait4_nochild_oracle as oracle


class SourceAndOracleTests(unittest.TestCase):
    def test_complete_source_and_contract_derivation(self):
        contract = author.check()
        self.assertEqual(contract['root_bytes'], [160,4096,122880])
        self.assertEqual(len(contract['external_imports']), 19)
        self.assertEqual(sum(row['calls'] for row in contract['external_imports'].values()), 35)
        self.assertNotIn('native_disk_init_usercopy_frame', contract['external_imports'])

    def test_complete_real_predecessor_inverse(self):
        retained = author.retained_body()
        retained = retained.replace(('exports('+author.EXPORT+')\n').encode(),
                                    ('exports('+author.PREDECESSOR+')\n').encode(), 1)
        retained = retained.replace(('fn '+author.RETAINED+'(').encode(),
                                    ('fn '+author.PREDECESSOR+'(').encode(), 1)
        self.assertEqual(retained,(ROOT/'src/disk_init_usercopy_frame.hepta').read_bytes())

    def test_entire_original_adapter_inverse(self):
        body = author.adapter_body()
        for old, new in author.PRIVATE_NAMES.items():
            body = body.replace(('fn '+new+'(').encode(), ('fn '+old+'(').encode())
            body = body.replace(('"function":"'+new+'"').encode(), ('"function":"'+old+'"').encode())
        original = (ROOT / author.ADAPTER).read_bytes().split(b'\n',1)[1]
        self.assertEqual(body, original)

    def test_real_default_entry_differs_from_optional_owned_entry(self):
        default = (ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S').read_text()
        self.assertEqual(default.count('    call native_disk_init_usercopy_frame\n'), 1)
        self.assertNotIn('native_disk_init_getcwd_owned_frame', default)
        self.assertIn("import disk_init_callback_dispatch_runtime_build_support as native",
                      (ROOT/'tools/build_disk_init_runtime.py').read_text())

    def test_every_legal_option_combination(self):
        bits = [1,2,8,0x20000000,0x40000000,0x80000000]
        options = {sum(value for index,value in enumerate(bits) if mask >> index & 1)
                   for mask in range(64)}
        self.assertEqual(len(options),64)
        for option in options:
            for pid in [0,1,0x7fffffff,0x80000001,0xfffffffe,0xffffffff]:
                self.assertEqual(oracle.linux_result(pid,option),-10)
            self.assertEqual(oracle.linux_result(0x80000000,option),-3)

    def test_illegal_option_priority_over_int_min(self):
        for bit in set(range(32)) - {0,1,3,29,30,31}:
            self.assertEqual(oracle.linux_result(0x80000000,1<<bit),-22)
        self.assertEqual(oracle.linux_result(0x80000000,0xffffffff),-22)

    def test_pid_and_options_are_independently_truncated(self):
        for high_pid in [0,1<<32,1<<63,0xffffffff00000000]:
            for high_options in [0,1<<32,1<<63,0xffffffff00000000]:
                self.assertEqual(oracle.linux_result(high_pid|0xffffffff,high_options|1),-10)
                self.assertEqual(oracle.linux_result(high_pid|0x80000000,high_options),-3)
                self.assertEqual(oracle.linux_result(high_pid|0x80000000,high_options|4),-22)

    def test_all_user_pointer_values_are_opaque(self):
        for status in [0,1,0x600fff,0x800000000000,oracle.MASK64]:
            for rusage in [0,1,0x601000,0xffff800000000000,oracle.MASK64]:
                before = oracle.roots(status=status,rusage=rusage)
                code,after,info = oracle.prediction(before)
                self.assertEqual(code,0)
                self.assertEqual(after[1],before[1])
                self.assertFalse(info['status_written'] or info['rusage_written'])
                self.assertEqual(info['linux_result'],-10)

    def test_success_exact_mutable_regions_and_capture_order(self):
        before = tuple(value+b'tail-sentinel' for value in oracle.roots(pid=123,options=1))
        code,after,info = oracle.prediction(before)
        self.assertEqual(code,0)
        self.assertTrue(info['linux_return_present'])
        self.assertEqual(after[0],before[0][:112]+oracle.words(-10)+before[0][120:])
        expected_saved=b''.join(before[0][at:at+8] for at in
                               [112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144])
        self.assertEqual(after[2],before[2][:79136]+expected_saved+oracle.words(1,-10)+before[2][79280:])

    def test_nohang_without_children_is_echild_not_zero(self):
        for pid in [-1,0,17,-17]:
            self.assertEqual(oracle.prediction(oracle.roots(pid=pid,options=1))[2]['linux_result'],-10)

    def test_shape_and_process_refusals_preserve_all_bytes(self):
        before = oracle.roots(pid=0x80000000,options=4)
        for index in range(3):
            lengths=list(oracle.SIZES);lengths[index]+=1
            self.assertEqual(oracle.prediction(before,lengths)[:2],(1,before))
        for at in [79280,79288,79296,79304]:
            changed=(*before[:2],oracle.changed(before[2],at,1))
            self.assertEqual(oracle.prediction(changed)[:2],(17,changed))

    def test_frame_failures_clear_only_existing_adapter_request(self):
        initial=oracle.roots()
        for at,value,code in [(128,0,3),(120,0,4),(136,0,5),(96,0,6)]:
            before=(oracle.changed(initial[0],at,value),*initial[1:])
            observed,after,info=oracle.prediction(before)
            self.assertEqual(observed,code)
            self.assertFalse(info['linux_return_present'])
            self.assertEqual(after,(before[0],before[1],before[2][:79264]+bytes(16)+before[2][79280:]))

    def test_non_wait4_is_explicitly_delegated(self):
        for number in [0,1,9,39,56,57,58,60,62,79,186,231,435,0xffffffff]:
            before=oracle.roots(number=number)
            result,after,info=oracle.prediction(before)
            self.assertIsNone(result)
            self.assertTrue(info['delegated'])
            self.assertEqual(after,before)

    def test_campaign_complete_labels_and_outcome_kinds(self):
        cases=oracle.campaign()
        self.assertEqual(len(cases),len({case['label'] for case in cases}))
        prefixes=collections.Counter(case['label'].split('/')[0] for case in cases)
        self.assertEqual(prefixes['legal'],64*8*4)
        self.assertEqual(prefixes['illegal'],26*2*4)
        self.assertEqual(prefixes['shape'],18)
        results=collections.Counter()
        for case in cases:
            code,after,info=oracle.prediction(case['before'],case['lengths'])
            results[code]+=1
            self.assertEqual(after[1],case['before'][1])
            self.assertIsNotNone(code)
        self.assertEqual(set(results),{0,1,3,4,5,6,17})


if __name__ == '__main__':
    unittest.main(verbosity=2)
