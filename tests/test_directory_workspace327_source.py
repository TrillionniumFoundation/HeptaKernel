#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small refusal checks for the new observer; zero HIA/native/guest execution."""
from __future__ import annotations
import copy,hashlib,json,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
if sys.flags.optimize or not __debug__:raise SystemExit("Source controls require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_runtime_support as subject

class SourceControls(unittest.TestCase):
    def test_complete_current_source_binding(self):
        binding=subject.source_binding()
        self.assertTrue(binding['hia_not_interpreted_for_expectations'])
        self.assertTrue(all(path.is_file() for path in subject.source_paths()))
        self.assertEqual(subject.native.composition(subject.native.LINK_ORDER)['objects'],7)

    def test_source_binding_survives_json_roundtrip(self):
        binding=subject.source_binding()
        self.assertEqual(binding,json.loads(json.dumps(binding,sort_keys=True)))

    def test_oracle_module_rebinding_refused(self):
        alternate=types.ModuleType('alternate_memory_model')
        alternate.__dict__.update(vars(subject.memory_model))
        alternate.predict=lambda *args,**kwargs:None
        with mock.patch.object(subject.cases,'ram',alternate):
            with self.assertRaises(AssertionError):subject.function_bindings()
        subject.function_bindings()

    def test_same_callable_changed_code_refused(self):
        fn=subject.cases.expected
        def alternate(case):return None
        original_code=fn.__code__
        try:
            fn.__code__=alternate.__code__
            with self.assertRaises(AssertionError):subject.function_bindings()
        finally:
            fn.__code__=original_code
        subject.function_bindings()

    def test_model_inverse_refuses_unlisted_geometry(self):
        item=subject.model_author.CONTRACT['memory']
        raw=(ROOT/item['destination']).read_bytes()
        changed=raw.replace(b'RESERVATION_PAGES = 329',b'RESERVATION_PAGES = 328')
        self.assertNotEqual(raw,changed)
        with self.assertRaises(AssertionError):subject.model_author.inverse('memory',changed)
        original=(ROOT/item['original_path']).read_bytes()
        with self.assertRaises(AssertionError):subject.model_author.derive('memory',original+b'\n')

    def test_cas_rejects_trailing_compressed_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=subject.CAS(Path(tmp),create=True);raw=bytes(range(256))*37
            row=store.put(raw);self.assertEqual(store.get(row),raw)
            path=Path(tmp)/row['path'];changed=path.read_bytes()+b'not-part-of-the-buffer'
            path.write_bytes(changed);forged=dict(row,compressed_bytes=len(changed),compressed_sha256=subject.sha(changed))
            with self.assertRaises(AssertionError):store.get(forged)

    def test_cas_rejects_oversized_declared_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=subject.CAS(Path(tmp),create=True);row=store.put(b'abc')
            with self.assertRaises(AssertionError):store.get(dict(row,bytes=subject.MAX_BUFFER+1))

    def test_disjoint_profile_misrouting_refused(self):
        self.assertEqual(subject.native.ROLE_COMPILERS['claim'],'disjoint')
        with mock.patch.dict(subject.native.ROLE_COMPILERS,claim='views'):
            with self.assertRaises(AssertionError):subject.native.source_binding()

    def test_saved_cli_rejects_compiler_arguments_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'must-not-exist'
            args=[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_directory_workspace327.py'),
                '--verify-only',str(Path(tmp)/'missing.json'),'--output',str(output),
                '--core-compiler',str(Path(tmp)/'missing-compiler')]
            result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            self.assertEqual(result.returncode,2)
            self.assertIn(b'--verify-only rejects compiler/build arguments',result.stderr)
            self.assertFalse(output.exists())
if __name__=='__main__':unittest.main()

