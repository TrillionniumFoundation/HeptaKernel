#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned dynamic bitmap relation provenance and true bool ABI; no target calls."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_relations_dynamic_v1_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='bitmap-relations-dynamic-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_nine_original_functions_eight_macros_and_two_types_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),19);self.assertEqual(sum(row['bytes'] for row in rows),4166)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),3346)
        self.assertEqual([row['name'] for row in functions],
            ['__bitmap_equal','__bitmap_intersects','__bitmap_subset','__bitmap_or_equal','memcmp',
             'bitmap_equal','bitmap_intersects','bitmap_subset','bitmap_or_equal'])
        self.assertEqual(sum(row['kind']=='macro' for row in rows),8)
        self.assertEqual([row['name'] for row in rows if row['kind']=='type'],['bool','false_true'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'if (__builtin_constant_p(nbits & BITMAP_MEM_MASK) &&',unit)
        self.assertIn(b'return !memcmp(src1, src2, nbits / 8);',unit)
        self.assertEqual(unit.count(b'if (small_const_nbits(nbits))'),3)
        self.assertEqual(unit.count(b'if (!small_const_nbits(nbits))'),1)

    def test_unselected_complete_original_remains_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_predicates_locked/include/linux/errno.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_bitmap_algorithm_cannot_be_replaced(self):
        root=self.original_copy();path=root/reference.LIBRARY;raw=path.read_bytes()
        changed=raw.replace(b'if (bitmap1[k] & ~bitmap2[k])',b'if (bitmap2[k] & ~bitmap1[k])',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_complete_original_memcmp_cannot_be_substituted(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_predicates_locked/lib/string.c';raw=path.read_bytes()
        changed=raw.replace(b'if ((res = *su1 - *su2) != 0)',b'if ((res = *su2 - *su1) != 0)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_bool_and_enum_cannot_be_substituted(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_predicates_locked/include/linux/types.h';raw=path.read_bytes()
        changed=raw.replace(b'typedef _Bool\t\t\tbool;',b'typedef unsigned int\t\tbool;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/stddef.h';raw=path.read_bytes()
        changed=raw.replace(b'false\t= 0,',b'false\t= 1,',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_ancestral_and_compiler_macro_locks_cannot_change(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned dynamic bitmap relations source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h';path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_exact_scalar_little_endian_macro_profile(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'BITS_PER_LONG_configuration','small_const_nbits','BITMAP_LAST_WORD_MASK',
            'BITMAP_MEM_ALIGNMENT_configuration','BITMAP_MEM_MASK','IS_ALIGNED','__always_inline',
            '__visible_configuration','bool','false_true'}<=names)
        for exact in (b'#define BITS_PER_LONG 64',b'#define BITMAP_MEM_ALIGNMENT 8',
                      b'(~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))',b'((typeof(x))(a) - 1)',
                      b'#if __has_attribute(__externally_visible__)',b'#ifdef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS'):
            self.assertIn(exact,unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
            '-UCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS','-U__HAVE_ARCH_MEMCMP',
            '-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)
        self.assertNotIn(b'typedef _Bool',reference.PREAMBLE)
        self.assertNotIn(b'#define __visible',reference.PREAMBLE)

    def test_four_forwarding_wrappers_preserve_true_bool_and_actual_arity(self):
        expected={name:dict(result='bool8',parameters=['const-ulong-pointer']*
            (3 if name=='oracle_bitmap_or_equal' else 2)+['unsigned-int32']) for name in reference.EXPORTS}
        self.assertEqual(reference.c_signatures(),expected)
        self.assertEqual(reference.EXPORTS,('oracle_bitmap_equal','oracle_bitmap_intersects','oracle_bitmap_subset','oracle_bitmap_or_equal'))
        for name in ('equal','intersects','subset'):
            self.assertIn(('bool oracle_bitmap_'+name+'(').encode(),reference.WRAPPERS)
            self.assertIn(('return bitmap_'+name+'(left, right, nbits);').encode(),reference.WRAPPERS)
        self.assertIn(b'return bitmap_or_equal(left, right, third, nbits);',reference.WRAPPERS)
        for forbidden in (b'if (',b'for (',b'while (',b'(int)bitmap_',b'(unsigned int)bitmap_'):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'return bitmap_'),4)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),4)
        self.assertEqual(reference.WRAPPERS.count(b'unsigned int nbits)'),4)
        self.assertNotIn(b'_Static_assert(!small_const_nbits(nbits)',reference.WRAPPERS)

    def test_full_u32_readonly_and_zero_bit_profile(self):
        profile=reference.profile()
        self.assertEqual(profile['normalized_nbits_domain'],[0,4294967295])
        self.assertEqual(profile['maximum_required_bytes'],536870912)
        self.assertIsNone(profile['captured_length_policy_cap']);self.assertIsNone(profile['normalized_count_policy_cap'])
        self.assertIs(profile['dynamic_small_const_nbits'],False)
        self.assertIs(profile['dynamic_bitmap_equal_constant_alignment_branch'],False)
        self.assertIs(profile['compile_time_constant_specialization_qualified'],False)
        self.assertIs(profile['generic_memcmp_efficient_unaligned_access'],False)
        self.assertIs(profile['generic_memcmp_definition_retained'],True)
        self.assertIs(profile['readonly_slices_may_overlap'],True)
        self.assertIs(profile['all_captured_bytes_unchanged'],True)
        self.assertEqual(profile['original_C_returns'],{op:'bool' for op in ('equal','intersects','subset','or_equal')})
        self.assertEqual(profile['zero_bit_returns'],dict(equal=True,intersects=False,subset=True,or_equal=True))

    def test_actual_dependency_gate_rejects_substituted_comparison_header(self):
        source=self.root/'bitmap-relations-dynamic-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'comparison-substitute.h';other.write_text('#define bitmap_equal(a,b,n) 1\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_static_verifier_dependencies_are_snapshotted(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),38)
        paths=set(reference.source_paths())
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_relations_dynamic_v1_reference.py','tests/test_linux_bitmap_relations_dynamic_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)
        for name in ('tests/linux_bitmap_relations_dynamic_v1_cases.py','tests/test_linux_bitmap_relations_dynamic_v1_native.py',
            'src/linux_bitmap_relations_dynamic_v1.hepta'):
            self.assertNotIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
