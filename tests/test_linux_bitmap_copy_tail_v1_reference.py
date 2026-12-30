#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original copy/tail/extend provenance; no compilation or native calls."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_copy_tail_v1_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-copy-tail-provenance-')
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
        self.assertEqual(len(rows),17);self.assertEqual(sum(row['bytes'] for row in rows),1943)
        functions=[row for row in rows if row['kind']=='definition']
        self.assertEqual(sum(row['bytes'] for row in functions),1093)
        self.assertEqual([row['name'] for row in functions],
            ['memset','memcpy','bitmap_copy','bitmap_copy_clear_tail','bitmap_copy_and_extend'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'memset(to + copy, 0, bitmap_size(size) - copy * sizeof(long));',unit)
        self.assertIn(b'to[copy - 1] &= BITMAP_LAST_WORD_MASK(count);',unit)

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
        with self.assertRaisesRegex(ValueError,'Pinned bitmap copy tail source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_exact_generic_configuration_and_full_rounding_macro_chain(self):
        unit,rows=reference.original_definitions();names={row['name'] for row in rows}
        self.assertTrue({'BITS_PER_LONG_configuration','small_const_nbits','BITS_PER_BYTE','BITS_PER_TYPE',
            '__ALIGN_KERNEL','__ALIGN_KERNEL_MASK','__KERNEL_DIV_ROUND_UP','ALIGN','BITS_TO_LONGS',
            'bitmap_size','BITMAP_LAST_WORD_MASK','__always_inline'}<=names)
        self.assertIn(b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n',unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-U__HAVE_ARCH_MEMCPY','-U__HAVE_ARCH_MEMSET',
                     '-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding',
                     '-fno-builtin','-fvisibility=hidden','-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)

    def test_two_forwarding_wrappers_keep_true_void_and_unsigned_count_prototypes(self):
        self.assertEqual(reference.c_signatures(),{
            'oracle_bitmap_copy_clear_tail':dict(result='void',parameters=['ulong-pointer','const-ulong-pointer','unsigned-int32']),
            'oracle_bitmap_copy_and_extend':dict(result='void',parameters=['ulong-pointer','const-ulong-pointer','unsigned-int32','unsigned-int32'])})
        self.assertIn(b'bitmap_copy_clear_tail(dst, src, count);',reference.WRAPPERS)
        self.assertIn(b'bitmap_copy_and_extend(dst, src, count, size);',reference.WRAPPERS)
        for forbidden in (b'return ',b'if (',b'for (',b'while (',b'memcpy(',b'memset('):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),2)

    def test_dependency_gate_rejects_substituted_rounding_header(self):
        source=self.root/'bitmap-copy-tail-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'rounding-substitute.h';other.write_text('#define BITS_TO_LONGS(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_sources_and_verification_dependencies_are_all_snapshotted(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),23)
        paths=set(reference.source_paths())
        expected=[reference.LOCK,*[row['path'] for row in lock['source_locks']],
            *[row['local_path'] for row in lock['files']],
            'tests/linux_bitmap_copy_tail_v1_reference.py','tests/test_linux_bitmap_copy_tail_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in expected:self.assertIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
