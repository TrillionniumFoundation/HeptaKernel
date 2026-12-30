#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact complement provenance, same-pointer inplace ABI and void; no targets."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_complement_dynamic_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='bitmap-complement-dynamic-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_two_functions_and_eight_macro_regions_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),10);self.assertEqual(sum(row['bytes'] for row in rows),986)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),396)
        self.assertEqual([row['name'] for row in functions],['__bitmap_complement','bitmap_complement'])
        self.assertEqual(sum(row['kind']=='macro' for row in rows),8)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'unsigned int k, lim = BITS_TO_LONGS(bits);',unit)
        self.assertIn(b'dst[k] = ~src[k];',unit)
        self.assertIn(b'if (small_const_nbits(nbits))\n\t\t*dst = ~(*src);',unit)
        for row in functions:self.assertNotIn('BITMAP_LAST_WORD_MASK',next(x['text'] for x in reference.checked_lock()['definitions'] if x['name']==row['name']))

    def test_unselected_complete_original_remains_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_complement_locked/include/linux/errno.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_complement_cannot_be_replaced_with_copy(self):
        root=self.original_copy();path=root/reference.LIBRARY;raw=path.read_bytes()
        changed=raw.replace(b'dst[k] = ~src[k];',b'dst[k] = src[k];',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_sizeof_macro_cannot_be_narrowed(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_complement_locked/include/linux/bits.h';raw=path.read_bytes()
        changed=raw.replace(b'(sizeof(type) * BITS_PER_BYTE)',b'((unsigned int)sizeof(type) * BITS_PER_BYTE)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_ancestral_and_compiler_macro_locks_cannot_change(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned dynamic bitmap complement source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h';path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_size_t_macro_chain_and_configuration(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'BITS_PER_LONG_configuration','small_const_nbits','BITS_PER_BYTE','BITS_PER_TYPE',
            'BITS_TO_LONGS','__KERNEL_DIV_ROUND_UP','BITMAP_LAST_WORD_MASK','__always_inline'}<=names)
        for exact in (b'(sizeof(type) * BITS_PER_BYTE)',b'__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))',
                      b'(((n) + (d) - 1) / (d))'):
            self.assertIn(exact,unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
            '-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)
        self.assertIn(b'sizeof(size_t) == 8',reference.PREAMBLE)

    def test_void_wrappers_preserve_distinct_and_same_pointer_arity(self):
        self.assertEqual(reference.EXPORTS,('oracle_bitmap_complement','oracle_bitmap_complement_inplace'))
        self.assertEqual(reference.c_signatures(),{
            'oracle_bitmap_complement':dict(result='void',parameters=['ulong-pointer','const-ulong-pointer','unsigned-int32']),
            'oracle_bitmap_complement_inplace':dict(result='void',parameters=['ulong-pointer','unsigned-int32'])})
        self.assertIn(b'void oracle_bitmap_complement(unsigned long *dst, const unsigned long *src, unsigned int nbits)',reference.WRAPPERS)
        self.assertIn(b'void oracle_bitmap_complement_inplace(unsigned long *dst, unsigned int nbits)',reference.WRAPPERS)
        self.assertIn(b'bitmap_complement(dst, src, nbits);',reference.WRAPPERS)
        self.assertIn(b'bitmap_complement(dst, dst, nbits);',reference.WRAPPERS)
        for forbidden in (b'if (',b'for (',b'while (',b'return ',b'~',b'memcpy(',b'BITMAP_LAST_WORD_MASK'):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),2)
        self.assertEqual(reference.WRAPPERS.count(b'unsigned int nbits)'),2)

    def test_full_u32_nonwrapping_extent_padding_and_owner_profile(self):
        self.assertIn(b'sizeof(BITS_TO_LONGS((unsigned int)0)) == sizeof(size_t)',reference.WRAPPERS)
        for exact in (b'0xffffffc0U) == 67108863UL',b'0xffffffc1U) == 67108864UL',
                      b'0xffffffffU) * sizeof(unsigned long) == 536870912UL'):
            self.assertIn(exact,reference.WRAPPERS)
        profile=reference.profile();self.assertEqual(profile['normalized_nbits_domain'],[0,4294967295])
        self.assertEqual(profile['maximum_required_bytes'],536870912);self.assertEqual(profile['BITS_TO_LONGS_expression_bits'],64)
        self.assertIsNone(profile['captured_length_policy_cap']);self.assertIsNone(profile['normalized_count_policy_cap'])
        self.assertIs(profile['dynamic_small_const_nbits'],False)
        self.assertIs(profile['compile_time_constant_specialization_qualified'],False)
        self.assertEqual(profile['original_C_returns'],{'complement':'void','inplace':'void'})
        self.assertIs(profile['inplace_same_pointer_source_and_destination'],True)
        self.assertIs(profile['inplace_spectator_fixture_is_argument'],False)
        self.assertIs(profile['captured_source_unchanged_for_distinct'],True)
        self.assertIs(profile['destination_bytes_after_required_extent_unchanged'],True)
        self.assertIn('do not mask',profile['complete_word_padding'])

    def test_actual_dependency_gate_rejects_substituted_rounding_header(self):
        source=self.root/'bitmap-complement-dynamic-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'rounding-substitute.h';other.write_text('#define BITS_TO_LONGS(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_file_only_verifier_closure(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),24)
        paths=set(reference.source_paths())
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_complement_dynamic_v2_reference.py','tests/test_linux_bitmap_complement_dynamic_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in names:self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_bitmap_complement_dynamic_v2.hepta','tests/linux_bitmap_complement_dynamic_v2_cases.py',
            'tests/test_linux_bitmap_complement_dynamic_v2_native.py'):
            self.assertNotIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
