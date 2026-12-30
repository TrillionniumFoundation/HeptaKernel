#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact dynamic bulk, original uint32 ALIGN and true void provenance; no target execution."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_bulk_dynamic_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-bulk-dynamic-provenance-')
        self.addCleanup(self.temporary.cleanup);self.root=Path(self.temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
               *[row['local_path'] for row in lock['files']]]
        for name in names:
            target=self.root/name;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(reference.ROOT/name,target)
        return self.root

    def test_all_five_functions_and_every_original_macro_region_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),13);self.assertEqual(sum(row['bytes'] for row in rows),1460)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),882)
        self.assertEqual([row['name'] for row in functions],
            ['memset','memcpy','bitmap_zero','bitmap_fill','bitmap_copy'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'memset(dst, 0xff, len);',unit)
        self.assertIn(b'unsigned int len = bitmap_size(nbits);',unit)
        self.assertEqual(unit.count(b'if (small_const_nbits(nbits))'),3)

    def test_unselected_complete_original_remains_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_memory_loops_and_rounding_macro_cannot_be_replaced(self):
        root=self.original_copy();path=root/reference.STRING;raw=path.read_bytes()
        changed=raw.replace(b'*tmp++ = *s++;',b'*tmp++ = 0;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h';raw=path.read_bytes()
        changed=raw.replace(b'(((x) + (mask)) & ~(mask))',b'(((x) + (mask)) & (mask))',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_ancestral_and_compiler_macro_locks_cannot_be_changed(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned dynamic bitmap bulk source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_exact_generic_configuration_and_full_rounding_macro_chain(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'BITS_PER_LONG_configuration','small_const_nbits','BITS_PER_BYTE',
            '__ALIGN_KERNEL','__ALIGN_KERNEL_MASK','ALIGN','bitmap_size','__always_inline'}<=names)
        self.assertIn(b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n',unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-U__HAVE_ARCH_MEMCPY','-U__HAVE_ARCH_MEMSET',
                     '-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding',
                     '-fno-builtin','-fvisibility=hidden','-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)

    def test_three_forwarding_wrappers_keep_true_void_and_dynamic_unsigned_count(self):
        self.assertEqual(reference.c_signatures(),{
            'oracle_bitmap_zero':dict(result='void',parameters=['ulong-pointer','unsigned-int32']),
            'oracle_bitmap_fill':dict(result='void',parameters=['ulong-pointer','unsigned-int32']),
            'oracle_bitmap_copy':dict(result='void',parameters=['ulong-pointer','const-ulong-pointer','unsigned-int32'])})
        for line in (b'bitmap_zero(dst, nbits);',b'bitmap_fill(dst, nbits);',b'bitmap_copy(dst, src, nbits);'):
            self.assertIn(line,reference.WRAPPERS)
        for forbidden in (b'return ',b'if (',b'for (',b'while (',b'memcpy(',b'memset('):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),3)
        self.assertNotIn(b'_Static_assert(!small_const_nbits(nbits)',reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'unsigned int nbits)'),3)

    def test_original_typeof_alignment_and_all_uint32_wrap_boundaries_are_bound(self):
        unit,rows=reference.original_definitions()
        alignment=next(row for row in reference.checked_lock()['definitions'] if row['name']=='__ALIGN_KERNEL')
        self.assertIn('(__typeof__(x))(a) - 1',alignment['text'])
        self.assertIn(b'sizeof(bitmap_size((unsigned int)0)) == 4',reference.WRAPPERS)
        for expression in (b'0xffffffc0U) == 536870904U',b'0xffffffc1U) == 0U',b'0xffffffffU) == 0U'):
            self.assertIn(expression,reference.WRAPPERS)
        profile=reference.profile()
        self.assertEqual(profile['normalized_nbits_domain'],[0,4294967295])
        self.assertEqual(profile['maximum_required_bytes'],536870904)
        self.assertEqual(profile['bitmap_size_expression_bits'],32)
        self.assertIsNone(profile['captured_length_policy_cap'])
        self.assertIs(profile['dynamic_small_const_nbits'],False)
        self.assertIs(profile['compile_time_constant_specialization_qualified'],False)

    def test_dependency_gate_rejects_substituted_rounding_header(self):
        source=self.root/'bitmap-bulk-dynamic-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'rounding-substitute.h';other.write_text('#define bitmap_size(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_verification_dependencies_are_all_snapshotted(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),23)
        paths=set(reference.source_paths())
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
            *[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_bulk_dynamic_v2_reference.py','tests/test_linux_bitmap_bulk_dynamic_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
