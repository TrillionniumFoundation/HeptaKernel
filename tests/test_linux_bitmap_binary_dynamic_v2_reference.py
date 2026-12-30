#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original dynamic bitmap binary provenance and mixed bool/void ABI; no targets."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_binary_dynamic_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-binary-dynamic-provenance-')
        self.addCleanup(self.temporary.cleanup);self.root=Path(self.temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_all_eight_functions_macros_and_bool_typedef_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),17);self.assertEqual(sum(row['bytes'] for row in rows),3006)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),2394)
        self.assertEqual([row['name'] for row in functions],
            ['__bitmap_and','__bitmap_or','__bitmap_xor','__bitmap_andnot',
             'bitmap_and','bitmap_or','bitmap_xor','bitmap_andnot'])
        self.assertEqual(sum(row['kind']=='macro' for row in rows),8)
        self.assertEqual([row['name'] for row in rows if row['kind']=='type'],['bool'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertEqual(unit.count(b'if (small_const_nbits(nbits))'),4)
        self.assertEqual(unit.count(b'unsigned int nr = BITS_TO_LONGS(bits);'),2)
        self.assertEqual(unit.count(b'return result != 0;'),2)

    def test_unselected_complete_original_remains_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_binary_locked/include/linux/errno.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_bitmap_algorithm_cannot_be_replaced(self):
        root=self.original_copy();path=root/reference.LIBRARY;raw=path.read_bytes()
        changed=raw.replace(b'result |= (dst[k] = bitmap1[k] & bitmap2[k]);',
                            b'result &= (dst[k] = bitmap1[k] & bitmap2[k]);',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_bool_and_sizeof_macro_cannot_be_substituted(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_binary_locked/include/linux/types.h';raw=path.read_bytes()
        changed=raw.replace(b'typedef _Bool\t\t\tbool;',b'typedef unsigned int\t\tbool;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/bitmap_binary_locked/include/linux/bits.h';raw=path.read_bytes()
        changed=raw.replace(b'(sizeof(type) * BITS_PER_BYTE)',b'((unsigned int)sizeof(type) * BITS_PER_BYTE)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_ancestral_and_compiler_macro_locks_cannot_change(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned dynamic bitmap binary source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h';path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_exact_profile_and_full_size_t_rounding_macro_chain(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'BITS_PER_LONG_configuration','small_const_nbits','BITS_PER_BYTE','BITS_PER_TYPE',
            'BITS_TO_LONGS','__KERNEL_DIV_ROUND_UP','BITMAP_LAST_WORD_MASK','__always_inline','bool'}<=names)
        self.assertIn(b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n',unit)
        for exact in (b'(sizeof(type) * BITS_PER_BYTE)',b'__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))',
                      b'(((n) + (d) - 1) / (d))',b'(~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))'):
            self.assertIn(exact,unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
            '-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)
        self.assertNotIn(b'typedef _Bool',reference.PREAMBLE)

    def test_four_forwarding_wrappers_preserve_true_bool_and_void(self):
        expected={name:dict(result='bool8' if name in ('oracle_bitmap_and','oracle_bitmap_andnot') else 'void',
            parameters=['ulong-pointer','const-ulong-pointer','const-ulong-pointer','unsigned-int32'])
            for name in ('oracle_bitmap_and','oracle_bitmap_or','oracle_bitmap_xor','oracle_bitmap_andnot')}
        self.assertEqual(reference.c_signatures(),expected)
        for name in ('and','andnot'):
            self.assertIn(('bool oracle_bitmap_'+name+'(').encode(),reference.WRAPPERS)
            self.assertIn(('return bitmap_'+name+'(dst, left, right, nbits);').encode(),reference.WRAPPERS)
        for name in ('or','xor'):
            self.assertIn(('void oracle_bitmap_'+name+'(').encode(),reference.WRAPPERS)
            self.assertIn(('    bitmap_'+name+'(dst, left, right, nbits);').encode(),reference.WRAPPERS)
        for forbidden in (b'if (',b'for (',b'while (',b'(int)bitmap_',b'(unsigned int)bitmap_'):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'return bitmap_'),2)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),4)
        self.assertEqual(reference.WRAPPERS.count(b'unsigned int nbits)'),4)
        self.assertNotIn(b'_Static_assert(!small_const_nbits(nbits)',reference.WRAPPERS)

    def test_original_size_t_width_and_nonwrapping_u32_boundary_are_bound(self):
        self.assertIn(b'sizeof(BITS_TO_LONGS((unsigned int)0)) == sizeof(size_t)',reference.WRAPPERS)
        for exact in (b'0xffffffc0U) == 67108863UL',b'0xffffffc1U) == 67108864UL',
                      b'0xffffffffU) * sizeof(unsigned long) == 536870912UL'):
            self.assertIn(exact,reference.WRAPPERS)
        profile=reference.profile()
        self.assertEqual(profile['normalized_nbits_domain'],[0,4294967295])
        self.assertEqual(profile['maximum_required_bytes'],536870912)
        self.assertEqual(profile['BITS_TO_LONGS_expression_bits'],64)
        self.assertIsNone(profile['captured_length_policy_cap']);self.assertIsNone(profile['normalized_count_policy_cap'])
        self.assertIs(profile['dynamic_small_const_nbits'],False)
        self.assertIs(profile['compile_time_constant_specialization_qualified'],False)
        self.assertEqual(profile['original_C_returns'],dict(andnot='bool',**{'and':'bool','or':'void','xor':'void'}))

    def test_actual_dependency_gate_rejects_substituted_rounding_header(self):
        source=self.root/'bitmap-binary-dynamic-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'rounding-substitute.h';other.write_text('#define BITS_TO_LONGS(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_static_verifier_dependencies_are_snapshotted(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),24)
        paths=set(reference.source_paths())
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_binary_dynamic_v2_reference.py','tests/test_linux_bitmap_binary_dynamic_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
