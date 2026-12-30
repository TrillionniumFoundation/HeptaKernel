#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original region/macro provenance controls; no compilation or target calls."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_region_v1_reference as reference

class BitmapRegionReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-region-reference-provenance-')
        self.root=Path(self.temporary.name)
    def tearDown(self):self.temporary.cleanup()
    def original_copy(self):
        result=self.root/'originals';lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=result/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return result

    def test_all_thirteen_functions_and_seventy_regions_are_exact_original_bytes(self):
        unit,regions=reference.original_definitions()
        self.assertEqual(len(regions),70);self.assertEqual(sum(r['bytes'] for r in regions),16078)
        self.assertEqual(sum(r['kind']=='definition' for r in regions),13)
        self.assertEqual(sum(r['bytes'] for r in regions if r['kind']=='definition'),4396)
        self.assertFalse(any(r['kind']=='data' for r in regions))
        for row in regions:
            raw=(reference.ROOT/row['parent_path']).read_bytes()[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(raw),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],raw)
        names={r['name'] for r in regions}
        self.assertTrue({'bitmap_find_free_region','bitmap_allocate_region','bitmap_release_region',
            'bitmap_set','bitmap_clear','__bitmap_set','__bitmap_clear','generic___set_bit','generic___clear_bit',
            'find_next_bit','_find_next_bit','FIND_NEXT_BIT','generic___ffs','__ffs','BIT','GENMASK','min_complete_macro_closure'}<=names)
        for raw in (b'for (pos = 0; (end = pos + BIT(order)) <= bits; pos = end)',
                    b'if (find_next_bit(bitmap, pos + len, pos) < pos + len)',
                    b'bitmap_set(bitmap, pos, len);',b'bitmap_clear(bitmap, pos, BIT(order));',
                    b'return -ENOMEM;',b'return -EBUSY;'):
            self.assertIn(raw,unit)

    def test_three_wrappers_preserve_dynamic_signed_order_and_original_return_types(self):
        self.assertEqual(reference.EXPORTS,('oracle_bitmap_find_free_region','oracle_bitmap_allocate_region','oracle_bitmap_release_region'))
        for text in (b'return bitmap_find_free_region(bitmap, bits, order);',
                     b'return bitmap_allocate_region(bitmap, pos, order);',b'bitmap_release_region(bitmap, pos, order);'):
            self.assertEqual(reference.WRAPPERS.count(text),1)
        for forbidden in (b'bitmap[',b'while (',b'for (',b'bitmap_set(',b'bitmap_clear(',b'find_next_bit('):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.c_signatures(),{name:dict(result='void' if 'release' in name else 'signed-int32',
            parameters=['ulong-pointer','unsigned-int32','signed-int32']) for name in reference.EXPORTS})

    def test_complete_bitmap_header_is_bound_outside_selected_regions(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h'
        path.write_bytes(path.read_bytes().replace(b'SPDX-License-Identifier',b'SPDX-License-IdentifieR',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_complete_minmax_dependency_and_ancestral_lock_are_binding(self):
        root=self.original_copy();path=root/'tests/linux_reference/find_bit_locked/include/linux/minmax.h'
        raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
        path.write_bytes(raw);parent=root/reference.checked_lock()['source_locks'][0]['path']
        parent.write_bytes(parent.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_dedicated_lock_cannot_be_substituted(self):
        root=self.original_copy();path=root/reference.LOCK;path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned bitmap region source lock changed'):reference.original_definitions(root)

    def test_original_gnu_configuration_and_complete_makefile_are_bound(self):
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-DCONFIG_64BIT=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-U__CHECKER__',
            '-U__HAVE_ARCH___FFS','-U__HAVE_ARCH_MEMSET','-fno-strict-aliasing','-fno-strict-overflow',
            '-fvisibility=hidden','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertIn(b'sizeof(unsigned int) == 4 && sizeof(int) == 4',reference.PREAMBLE)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',reference.PREAMBLE)
        rows=reference.checked_lock()['configuration_regions']
        self.assertEqual([r['parent_path'] for r in rows],[reference.MAKEFILE]*2)
        self.assertEqual(rows[0]['text'].strip(),'KBUILD_CFLAGS += -fno-strict-aliasing')
        self.assertEqual(rows[1]['text'].split(),['KBUILD_CFLAGS','+=','-fno-strict-overflow'])
        self.assertEqual(reference.original_sources()['file_count'],26)

    def test_actual_dependency_must_be_exact_generated_translation_unit(self):
        source=self.root/'bitmap-region-reference.c';source.write_bytes(reference.original_definitions()[0])
        dep=self.root/'reference.d';dep.write_text('reference.so: '+str(source)+'\n')
        result=reference.common.dependency_binding(dep,source,self.root)
        self.assertEqual(result['inputs'],{source.name:reference.identity(source)})
        fake=self.root/'replacement.h';fake.write_text('#define BIT(x) 1\n')
        dep.write_text('reference.so: '+str(source)+' '+str(fake)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(dep,source,self.root)

    def test_self_contained_reference_closure_excludes_unfrozen_hia_and_model(self):
        paths=set(reference.source_paths());lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_bitmap_region_v1_reference.py','tests/test_linux_bitmap_region_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in names:self.assertIn(reference.ROOT/name,paths)
        for name in ('tests/linux_bitmap_region_v1_cases.py','tests/test_linux_bitmap_region_v1_cases.py',
            'tools/author_linux_bitmap_region_v1.py','src/linux_bitmap_region_v1.hepta','tests/test_linux_bitmap_region_v1_native.py'):
            self.assertNotIn(reference.ROOT/name,paths)

    def test_selected_unsigned_length_domain_includes_empty_order31_but_excludes_order32(self):
        profile=reference.profile()
        self.assertEqual(profile['admitted_signed_order'],[0,31]);self.assertEqual(profile['admitted_argument'],[0,32768])
        self.assertEqual(profile['nonempty_range_end_limit'],32768)
        self.assertEqual(profile['caller_word_alignment'],8);self.assertEqual(profile['source_destination_owners'],1)
        self.assertEqual(profile['find_empty_result'],-12);self.assertEqual(profile['allocate_busy_result'],-16)
        self.assertIn('zero',profile['order_32_excluded'])
        regions={r['name']:r for r in reference.checked_lock()['definitions']}
        self.assertEqual(regions['BIT']['text'].strip(),'#define BIT(nr)\t\t\t(UL(1) << (nr))')
        self.assertIn('unsigned int len = BIT(order);',regions['bitmap_allocate_region']['text'])
        self.assertIn('unsigned int pos, end;',regions['bitmap_find_free_region']['text'])

if __name__=='__main__':unittest.main()
