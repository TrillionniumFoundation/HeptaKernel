#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble the exact successor transport for every retained original CPL3 case."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_dispatch_v1_cpl3_transport as transport
import ext2_dir_whole_call_cpl3_observer as original

class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases=original.cases()
        assert len(cls.cases)==10

    def assemble(self,p,case,source=None):
        p.mkdir(exist_ok=True)
        inputs=transport.write_case(p,case)
        if source is None:fixture=transport.author.OUTPUT
        else:
            fixture=p/'mutant.S'
            fixture.write_bytes(source)
        subprocess.run(['as','--64','-I',str(p),'-o',str(p/'observer.o'),str(fixture)],check=True,capture_output=True)
        return p/'observer.o',inputs

    def test_pinned_predecessor_and_generated_successor(self):
        a=transport.author
        generated=a.derive(a.BASE.read_bytes(),a.BASE_LINKER.read_bytes())
        self.assertEqual(generated,(a.OUTPUT.read_bytes(),a.LINKER.read_bytes()))
        for old in ((a.BASE.read_bytes()+b'\n',a.BASE_LINKER.read_bytes()),
                    (a.BASE.read_bytes(),a.BASE_LINKER.read_bytes()+b'\n')):
            with self.assertRaises(AssertionError):a.derive(*old)

    def test_real_objects_all_ten_original_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i,case in enumerate(self.cases):
                with self.subTest(case=case['name']):
                    obj,receipt=self.assemble(Path(tmp)/str(i),case)
                    binding=transport.inspect_relocatable(obj,case)
                    self.assertTrue(binding['one_direct_dispatch_site'])
                    self.assertTrue(binding['six_word_arguments_bound'])
                    self.assertEqual(receipt['roots'][0],
                        dict(name='context',address=transport.SYSTEM-transport.GUARD,bytes=123104))

    def test_guard_and_sibling_geometry(self):
        case=self.cases[0];raw=transport.context_bytes(case)
        self.assertEqual(transport.split_context(raw,case),dict(system=case['system'],raw=case['raw']))
        for pos in (0,32,32+122880,123103):
            bad=bytearray(raw);bad[pos]^=1
            with self.assertRaises(AssertionError):transport.split_context(bytes(bad),case)

    def test_reject_wrong_abi_or_extra_native_site(self):
        source=transport.author.OUTPUT.read_bytes()
        mutants=(source.replace(b'movl $CONTEXT_BYTES,%ecx',b'movl $SYSTEM_BYTES,%ecx'),
            source.replace(b'native_site dispatch,native_ext2_dir_whole_call_dispatch_v1',
                b'call native_ext2_dir_owned_probe\n    native_site dispatch,native_ext2_dir_whole_call_dispatch_v1'))
        with tempfile.TemporaryDirectory() as tmp:
            for i,mutant in enumerate(mutants):
                obj,_=self.assemble(Path(tmp)/str(i),self.cases[0],mutant)
                with self.assertRaises(AssertionError):transport.inspect_relocatable(obj,self.cases[0])

if __name__=='__main__':unittest.main()
