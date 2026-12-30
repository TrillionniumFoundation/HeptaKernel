#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original interval-weight dependency provenance; no compilation or targets."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_weight_from_v1_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-weight-from-provenance-')
        self.addCleanup(self.temporary.cleanup);self.root=Path(self.temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
               *[row['local_path'] for row in lock['files']]]
        for name in names:
            target=self.root/name;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(reference.ROOT/name,target)
        return self.root

    def test_all_eight_functions_and_every_original_macro_region_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),34);self.assertEqual(sum(row['bytes'] for row in rows),8490)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),2385)
        self.assertEqual([row['name'] for row in functions],[
            '__sw_hweight32','__sw_hweight64','__arch_hweight32','__arch_hweight64',
            'hweight_long','__bitmap_weight','bitmap_weight','bitmap_weight_from'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'if (unlikely(start >= end))\n\t\treturn end;',unit)
        self.assertIn(b'w -= hweight_long(*bitmap & BITMAP_LAST_WORD_MASK(start));',unit)

    def test_unselected_complete_original_remains_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/asm/bitops.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_hweight_and_genmask_dependencies_cannot_be_replaced(self):
        root=self.original_copy();path=root/reference.WEIGHT;raw=path.read_bytes()
        path.write_bytes(raw.replace(b'res + (res >> 32)',b'res + (res >> 31)',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/bitmap_weight_and_locked/include/linux/bits.h'
        path.write_bytes(path.read_bytes().replace(b'GENMASK_TYPE(unsigned long, h, l)',b'0UL',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_ancestral_and_compiler_macro_locks_cannot_be_changed(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned bitmap weight from source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler.h'
        path.write_bytes(path.read_bytes().replace(b'__builtin_expect(!!(x), 0)',b'__builtin_expect(!!(x), 1)',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_exact_generic_nonfast_unprofiled_configuration_and_full_macro_chain(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'GENMASK','GENMASK_TYPE','GENMASK_INPUT_CHECK','original_type_limits',
            'BUILD_BUG_ON_ZERO','build_bug_zero_condition','compiler_sparse_annotations','branch_prediction',
            'const_true','__is_constexpr','is_signed_type','original_null_bool_constants'}<=names)
        self.assertEqual(unit.count(b'#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER'),2)
        self.assertIn(b'#if BITS_PER_LONG == 32',unit)
        self.assertIn(b'__extension__ typedef unsigned long long __u64;',unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER',
                     '-UCONFIG_TRACE_BRANCH_PROFILING','-UCONFIG_PROFILE_ALL_BRANCHES','-U__CHECKER__',
                     '-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding',
                     '-fno-builtin','-fvisibility=hidden','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)

    def test_single_forwarding_wrapper_keeps_unsigned_long_return_and_endpoint_prototypes(self):
        self.assertEqual(reference.c_signatures(),{'oracle_bitmap_weight_from':dict(
            result='unsigned-long64',parameters=['const-ulong-pointer','unsigned-int32','unsigned-int32'])})
        self.assertIn(b'return bitmap_weight_from(bitmap, start, end);',reference.WRAPPERS)
        self.assertNotIn(b'if (',reference.WRAPPERS);self.assertNotIn(b'for (',reference.WRAPPERS)
        self.assertNotIn(b'__builtin_popcount',reference.WRAPPERS)

    def test_actual_dependency_gate_rejects_substituted_branch_header(self):
        source=self.root/'bitmap-weight-from-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'branch-substitute.h';other.write_text('#define unlikely(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_verification_dependencies_are_all_snapshotted(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),41)
        paths=set(reference.source_paths())
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
            *[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_weight_from_v1_reference.py','tests/test_linux_bitmap_weight_from_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
