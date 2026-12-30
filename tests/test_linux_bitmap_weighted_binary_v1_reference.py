#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original weighted bitmap/hweight provenance controls; no target execution."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_weighted_binary_v1_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='weighted-bitmap-provenance-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
               *[row['local_path'] for row in lock['files']]]
        for name in names:
            target=self.root/name;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(reference.ROOT/name,target)
        return self.root

    def test_nine_original_functions_and_every_macro_region_are_unchanged(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),21)
        self.assertEqual(sum(row['bytes'] for row in rows),4269)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),2626)
        self.assertEqual([row['name'] for row in functions],[
            '__sw_hweight32','__sw_hweight64','__arch_hweight32','__arch_hweight64','hweight_long',
            '__bitmap_weighted_or','__bitmap_weighted_xor','bitmap_weighted_or','bitmap_weighted_xor'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'({dst[idx] = bitmap1[idx] | bitmap2[idx]; dst[idx]; })',unit)
        self.assertIn(b'({dst[idx] = bitmap1[idx] ^ bitmap2[idx]; dst[idx]; })',unit)

    def test_unselected_complete_original_file_is_still_bound(self):
        root=self.original_copy()
        path=root/'tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/asm/bitops.h'
        path.write_bytes(path.read_bytes().replace(b'SPDX-License-Identifier',b'SPDX-License-IdentifieR',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_software_hweight_and_arch_wrapper_cannot_be_substituted(self):
        root=self.original_copy();path=root/reference.WEIGHT;raw=path.read_bytes()
        path.write_bytes(raw.replace(b'res + (res >> 32)',b'res + (res >> 31)',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/arch_hweight.h'
        path.write_bytes(path.read_bytes().replace(b'return __sw_hweight64(w);',b'return 0;',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_dedicated_ancestral_and_attribute_bindings_are_required(self):
        root=self.original_copy();lock=root/reference.LOCK;raw=lock.read_bytes()
        lock.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned bitmap weighted binary source lock changed'):
            reference.original_sources(root)
        lock.write_bytes(raw)
        ancestor=root/reference.checked_lock()['source_locks'][0]['path'];raw=ancestor.read_bytes()
        ancestor.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):
            reference.original_sources(root)
        ancestor.write_bytes(raw)
        attributes=root/reference.ATTRIBUTES;attributes.write_bytes(attributes.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_sources(root)

    def test_both_original_conditional_branches_and_explicit_profile_are_retained(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(unit.count(b'#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER'),2)
        self.assertIn(b'#if BITS_PER_LONG == 32',unit)
        self.assertIn(b'#elif BITS_PER_LONG == 64',unit)
        self.assertIn(b'__extension__ typedef unsigned long long __u64;',unit)
        self.assertIn(b'#define __always_inline',unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER',
                     '-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding',
                     '-fno-builtin','-fvisibility=hidden','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)
        self.assertEqual(reference.profile()['generic_arch_hweight'],True)

    def test_wrappers_only_forward_original_arguments_and_uint32_results(self):
        signatures=reference.c_signatures()
        self.assertEqual(set(signatures),{'oracle_bitmap_weighted_or','oracle_bitmap_weighted_xor'})
        for name,row in signatures.items():
            self.assertEqual(row,dict(result='unsigned-int32',parameters=[
                'ulong-pointer','const-ulong-pointer','const-ulong-pointer','unsigned-int32']))
        self.assertIn(b'return bitmap_weighted_or(dst, left, right, bits);',reference.WRAPPERS)
        self.assertIn(b'return bitmap_weighted_xor(dst, left, right, bits);',reference.WRAPPERS)
        self.assertNotIn(b'__builtin_popcount',reference.WRAPPERS)
        self.assertNotIn(b'for (',reference.WRAPPERS)

    def test_actual_dependency_gate_rejects_an_extra_replacement_header(self):
        source=self.root/'bitmap-weighted-binary-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        substitute=self.root/'weight-substitute.h';substitute.write_text('#define hweight_long(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(substitute)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_all_complete_originals_locks_and_verifiers_are_in_source_closure(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        self.assertEqual(len(lock['files']),37)
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
            *[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_weighted_binary_v1_reference.py','tests/test_linux_bitmap_weighted_binary_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
