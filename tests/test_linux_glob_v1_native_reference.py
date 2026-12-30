#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Source/dependency provenance tests; no compiler, library or target is run."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_glob_v1_native_reference as reference


class GlobReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='glob-reference-provenance-')
        self.root=Path(self.temporary.name)
    def tearDown(self):self.temporary.cleanup()
    def staged(self):
        stage=self.root/'stage'
        return stage,reference.stage_reference(stage)
    def depfile(self,tokens):
        path=self.root/'reference.d'
        path.write_text('reference.so: '+' '.join(tokens)+'\n')
        return path

    def test_complete_original_and_wrapper_are_staged_unchanged(self):
        preflight=reference.checker.check()
        self.assertEqual(preflight['input_count'],53)
        self.assertEqual(preflight['C_compiler_calls'],0)
        stage,rows=self.staged()
        self.assertEqual(len(rows),29)
        _,lock=reference.checker.reference_files()
        for name,row in rows.items():
            source=reference.ROOT/lock['compile_input_layout'][name]
            self.assertEqual((stage/name).read_bytes(),source.read_bytes(),name)
            self.assertEqual(reference.mode(stage/name),reference.mode(source))
        original=reference.ROOT/'tests/linux_reference/glob_v1_locked/lib/glob.c'
        self.assertEqual((stage/'glob_v1_locked/lib/glob.c').read_bytes(),original.read_bytes())
        self.assertEqual((stage/'oracle.c').read_bytes(),(reference.ROOT/'tests/linux_reference/glob_v1.c').read_bytes())

    def test_make_escapes_do_not_hide_dependency_names(self):
        raw=b'reference.so: /tmp/a\\ b/file.h \\\n /tmp/x\\#y.h /tmp/dollar$$.h /tmp/back\\\\slash.h\n'
        self.assertEqual(reference.dependency_tokens(raw),
            ['/tmp/a b/file.h','/tmp/x#y.h','/tmp/dollar$.h','/tmp/back\\slash.h'])
        for bad in (b'other.so: x\n',b'reference.so: x\\',b'reference.so: $HOME/x\n',
                    b'reference.so: x # comment\n',b'reference.so: x\0\n'):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                reference.dependency_tokens(bad)

    def test_exact_actual_set_is_accepted_and_order_retained(self):
        stage,rows=self.staged();tokens=[str(stage/name) for name in reversed(sorted(rows))]
        result=reference.dependency_binding(self.depfile(tokens),stage,rows,self.root)
        self.assertEqual(result['count'],29)
        self.assertEqual(result['tokens'],tokens)
        self.assertEqual(set(result['inputs']),set(rows))
        self.assertTrue(result['exact_set'])

    def test_missing_duplicate_and_external_dependencies_are_rejected(self):
        stage,rows=self.staged();tokens=[str(stage/name) for name in sorted(rows)]
        outside=self.root/'outside.h';outside.write_bytes(b'not a staged dependency\n')
        examples=(tokens[:-1],tokens[:-1]+[tokens[0]],tokens[:-1]+[str(outside)])
        for bad in examples:
            with self.subTest(last=bad[-1]),self.assertRaises(ValueError):
                reference.dependency_binding(self.depfile(bad),stage,rows,self.root)

    def test_compiled_input_content_cannot_change_after_staging(self):
        stage,rows=self.staged();tokens=[str(stage/name) for name in sorted(rows)]
        source=stage/'oracle.c';source.write_bytes(source.read_bytes()+b'\n')
        with self.assertRaises(ValueError):
            reference.dependency_binding(self.depfile(tokens),stage,rows,self.root)

    def test_ambient_compiler_overrides_are_not_inherited(self):
        with patch.dict(os.environ,{'CPATH':'/unexpected','GCC_EXEC_PREFIX':'/unexpected',
                                    'LD_PRELOAD':'/unexpected.so','COMPILER_PATH':'/unexpected'}):
            actual=reference.environment(self.root)
        self.assertEqual(actual,{'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C',
                                 'TMPDIR':str(self.root/'temporary')})


if __name__=='__main__':unittest.main()
