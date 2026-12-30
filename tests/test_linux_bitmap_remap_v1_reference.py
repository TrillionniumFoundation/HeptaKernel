#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent source/ABI provenance controls; no C compilation or target calls."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_bitmap_remap_v1_reference as reference

class BitmapRemapReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='bitmap-remap-reference-provenance-')
        self.root=Path(self.temporary.name)
    def tearDown(self):self.temporary.cleanup()
    def original_copy(self,label='originals'):
        result=self.root/label;lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=result/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return result

    def test_thirty_functions_and_110_regions_retain_exact_original_bytes(self):
        unit,regions=reference.original_definitions()
        self.assertEqual(len(regions),110);self.assertEqual(sum(r['bytes'] for r in regions),22798)
        self.assertEqual(sum(r['kind']=='definition' for r in regions),30)
        self.assertEqual(sum(r['bytes'] for r in regions if r['kind']=='definition'),7124)
        self.assertFalse(any(r['kind']=='data' for r in regions))
        for row in regions:
            raw=(reference.ROOT/row['parent_path']).read_bytes()[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(raw),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],raw)
        names={r['name'] for r in regions}
        self.assertTrue({'bitmap_remap','bitmap_pos_to_ord','bitmap_weight','__bitmap_weight','BITMAP_WEIGHT',
            '__sw_hweight32','__sw_hweight64','__arch_hweight32','__arch_hweight64','hweight_long',
            'find_next_bit','_find_next_bit','FIND_NEXT_BIT','find_nth_bit','__find_nth_bit','FIND_NTH_BIT','fns',
            'for_each_set_bit','bitmap_zero','bitmap_size','memset','set_bit','arch_set_bit','_test_bit','arch_test_bit',
            'instrument_atomic_read','instrument_atomic_write','instrument_atomic_check_alignment',
            'kasan_check_read','kasan_check_write','kcsan_check_access'}<=names)
        for raw in (b'if (dst == src)',b'bitmap_zero(dst, nbits);',b'w = bitmap_weight(new, nbits);',
            b'for_each_set_bit(oldbit, src, nbits)',b'bitmap_pos_to_ord(old, oldbit, nbits)',
            b'set_bit(oldbit, dst);',b'set_bit(find_nth_bit(new, nbits, n % w), dst);'):
            self.assertIn(raw,unit)

    def test_abi_only_void_wrapper_preserves_original_unsigned_prototype(self):
        self.assertEqual(reference.EXPORTS,('oracle_bitmap_remap',))
        self.assertEqual(reference.WRAPPERS.count(b'bitmap_remap(dst, src, old, new, nbits);'),1)
        self.assertIn(b'void oracle_bitmap_remap(',reference.WRAPPERS)
        self.assertIn(b'unsigned int nbits)',reference.WRAPPERS)
        for forbidden in (b'for (',b'while (',b'dst[',b'src[',b'set_bit(',b'bitmap_weight(',b'bitmap_zero(',b'return '):
            self.assertNotIn(forbidden,reference.WRAPPERS)
        self.assertEqual(reference.c_signatures(),{'oracle_bitmap_remap':dict(result='void',parameters=[
            'ulong-pointer','const-ulong-pointer','const-ulong-pointer','const-ulong-pointer','unsigned-int32'])})

    def test_complete_original_bitmap_file_binds_unselected_bytes(self):
        root=self.original_copy();path=root/'tests/linux_reference/bitmap_range_locked/lib/bitmap.c'
        path.write_bytes(path.read_bytes().replace(b'SPDX-License-Identifier',b'SPDX-License-IdentifieR',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_five_complete_new_upstream_headers_and_modes_are_bound(self):
        self.assertEqual(len(reference.NEW_ORIGINALS),5)
        for index,name in enumerate(reference.NEW_ORIGINALS):
            with self.subTest(name=name):
                root=self.original_copy('new-'+str(index));path=root/name;raw=path.read_bytes()
                path.write_bytes(raw+b'\n')
                with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
                path.write_bytes(raw);path.chmod((path.stat().st_mode&0o777)^0o100)
                with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)

    def test_original_atomic_operation_and_sanitizer_stubs_are_unmodified(self):
        definitions={r['name']:r['text'] for r in reference.checked_lock()['definitions']}
        self.assertIn('arch_set_bit(nr, addr);',definitions['set_bit'])
        self.assertIn('instrument_atomic_write(addr + BIT_WORD(nr), sizeof(long));',definitions['set_bit'])
        self.assertIn('asm_inline volatile(LOCK_PREFIX __ASM_SIZE(bts)',definitions['arch_set_bit'])
        self.assertIn('#define LOCK_PREFIX "lock "',definitions['LOCK_PREFIX_configuration'])
        self.assertIn('kasan_check_write(v, size);',definitions['instrument_atomic_write'])
        self.assertIn('kcsan_check_atomic_write(v, size);',definitions['instrument_atomic_write'])
        self.assertIn('#ifndef __DISABLE_EXPORTS',definitions['instrument_atomic_check_alignment'])
        self.assertIn('WARN_ON_ONCE',definitions['instrument_atomic_check_alignment'])
        for name in ('kasan_check_read','kasan_check_write'):self.assertIn('return true;',definitions[name])
        self.assertNotIn('return',definitions['kcsan_check_access'])
        self.assertIn('kcsan_check_access',definitions['kcsan_atomic_access_configuration'])

    def test_ancestral_and_dedicated_locks_cannot_be_substituted(self):
        root=self.original_copy();parent=root/reference.checked_lock()['source_locks'][0]['path']
        original=parent.read_bytes();parent.write_bytes(original+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
        parent.write_bytes(original);path=root/reference.LOCK;path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned bitmap remap source lock changed'):reference.original_definitions(root)

    def test_explicit_gnu_x86_profile_and_original_makefile_flags(self):
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-DCONFIG_64BIT=1','-DCONFIG_SMP=1','-D__DISABLE_EXPORTS=1','-D__LITTLE_ENDIAN=1',
            '-U__BIG_ENDIAN','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER','-UCONFIG_KASAN','-UCONFIG_KCSAN',
            '-UCONFIG_KCSAN_IGNORE_ATOMICS','-UCONFIG_CC_HAS_ASM_INLINE','-U__SANITIZE_ADDRESS__','-U__SANITIZE_THREAD__',
            '-U__HAVE_ARCH___FFS','-U__HAVE_ARCH_MEMSET','-fno-strict-aliasing','-fno-strict-overflow',
            '-fvisibility=hidden','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        for raw in (b'!defined(__x86_64__)',b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__',b'sizeof(unsigned int) == 4'):
            self.assertIn(raw,reference.PREAMBLE)
        rows=reference.checked_lock()['configuration_regions']
        self.assertEqual([r['parent_path'] for r in rows],[reference.MAKEFILE]*2)
        self.assertEqual(rows[0]['text'].strip(),'KBUILD_CFLAGS += -fno-strict-aliasing')
        self.assertEqual(rows[1]['text'].split(),['KBUILD_CFLAGS','+=','-fno-strict-overflow'])
        profile=reference.profile()
        self.assertEqual(reference.original_sources()['file_count'],41)
        self.assertEqual(profile['admitted_nbits'],[0,32768]);self.assertEqual(profile['capture_limit_each'],4096)
        self.assertEqual(profile['caller_word_alignment'],8);self.assertEqual(profile['original_C_returns'],'void')
        self.assertTrue(profile['readonly_aliases_permitted']);self.assertTrue(profile['destination_source_alias_excluded'])
        self.assertFalse(profile['atomic_or_concurrent_HIA_equivalence_claimed'])

    def test_actual_dependency_set_rejects_an_injected_header(self):
        source=self.root/'bitmap-remap-reference.c';source.write_bytes(reference.original_definitions()[0])
        dep=self.root/'reference.d';dep.write_text('reference.so: '+str(source)+'\n')
        result=reference.common.dependency_binding(dep,source,self.root)
        self.assertEqual(result['inputs'],{source.name:reference.identity(source)})
        fake=self.root/'replacement.h';fake.write_text('#define set_bit(x,y) 0\n')
        dep.write_text('reference.so: '+str(source)+' '+str(fake)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(dep,source,self.root)

    def test_reference_closure_does_not_bind_unfrozen_hia_or_catalog(self):
        paths=set(reference.source_paths());lock=reference.checked_lock()
        for name in [reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_bitmap_remap_v1_reference.py','tests/test_linux_bitmap_remap_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']:
            self.assertIn(reference.ROOT/name,paths)
        for name in ('tests/linux_bitmap_remap_v1_cases.py','tests/test_linux_bitmap_remap_v1_cases.py',
            'tools/author_linux_bitmap_remap_v1.py','src/linux_bitmap_remap_v1.hepta','tests/test_linux_bitmap_remap_v1_native.py'):
            self.assertNotIn(reference.ROOT/name,paths)

if __name__=='__main__':unittest.main()
