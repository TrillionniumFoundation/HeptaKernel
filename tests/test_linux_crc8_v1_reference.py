#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original CRC8/type provenance and genuine byte/void ABI; no target entry."""
from pathlib import Path
import json,shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_crc8_v1_reference as reference

PREFIX='tests/linux_reference/hex_locked/'


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='crc8-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_initial_published_lock_is_retained_byte_for_byte(self):
        lock=reference.checked_lock();retained=lock['initial_source_lock'];raw=retained['utf8'].encode()
        self.assertEqual(len(raw),3903)
        self.assertEqual(reference.sha(raw),'b08d0cab905b7de71fd7f69196f22a2a247d8b36d6f3ec12b7e8ca88b0a8a01c')
        self.assertEqual(retained['published_commit'],'35cbb5091dd54c066fb5ee5e95f9ee23f6dde94c')
        original=json.loads(raw)
        self.assertFalse(original['complete_original_C_build_dependency_closure'])
        self.assertTrue(lock['complete_original_C_build_dependency_closure'])
        self.assertFalse(lock['full_original_kernel_translation_unit_compiled'])
        self.assertEqual(lock['files'][:2],original['files'])
        self.assertEqual(lock['definitions'][-4:],original['definitions'])
        self.assertEqual(original['exact_region_bytes'],784)
        for stage in (lock,original):
            self.assertTrue(stage['source_only']);self.assertFalse(stage['original_source_modifications'])
            self.assertEqual([stage[k] for k in ('compiler_calls','original_C_calls','HIA_calls')],[0,0,0])

    def test_all_twelve_regions_preserve_original_bytes_positions_and_order(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),12);self.assertEqual(sum(r['bytes'] for r in rows),3309)
        self.assertEqual([r['name'] for r in rows],['original_crc8_copyright_permission','x86_LP64_BITS_PER_LONG',
            'generic_BITS_PER_LONG_header','kernel_long_types','kernel_size_types','size_t','__u8','u8',
            'CRC8_TABLE_SIZE','crc8_populate_msb','crc8_populate_lsb','crc8'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertEqual([r['bytes'] for r in rows[-4:]],[30,285,276,193])
        self.assertEqual(sum(r['bytes'] for r in rows if r['kind']=='definition'),754)

    def test_all_fourteen_complete_originals_keep_their_actual_provenance(self):
        lock=reference.checked_lock();observed=reference.original_sources()
        self.assertEqual(len(lock['files']),14);self.assertEqual(observed['file_count'],14)
        ancestor=json.loads((reference.ROOT/lock['source_locks'][0]['path']).read_bytes())
        self.assertEqual(ancestor['repository'],'gregkh/linux')
        source_rows={r['path']:r for r in ancestor['source_files']}
        for index,row in enumerate(lock['files']):
            self.assertEqual(row['commit'],reference.COMMIT)
            self.assertEqual(row['repository'],'torvalds/linux' if index<2 else 'gregkh/linux')
            if index>=2:
                inherited=source_rows[row['local_path']]
                self.assertEqual({k:row[k] for k in ('bytes','sha256','git_blob','mode','upstream_path')},
                                 {k:inherited[k] for k in ('bytes','sha256','git_blob','mode','upstream_path')})
        root=self.original_copy();path=root/PREFIX/'include/uapi/linux/posix_types.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)

    def test_original_broadcom_notice_remains_in_the_compiled_unit(self):
        unit,rows=reference.original_definitions();original=(reference.ROOT/reference.SOURCE).read_bytes()
        notice=original[:original.index(b' */')+len(b' */\n')]
        self.assertEqual(rows[0]['kind'],'copyright');self.assertIn(notice,unit)
        self.assertIn(b'Copyright (c) 2011 Broadcom Corporation',notice)
        self.assertIn(b'provided that the above\n * copyright notice and this permission notice appear in all copies.',notice)
        self.assertIn(b'THE SOFTWARE IS PROVIDED "AS IS"',notice)
        root=self.original_copy();path=root/reference.SOURCE
        path.write_bytes(original.replace(b'2011 Broadcom',b'2012 Broadcom',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_population_and_checksum_algorithms_cannot_be_substituted(self):
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        mutations=[(b'table[0] = 0;',b'table[0] = 1;'),
            (b't = (t << 1) ^ (t & msbit ? polynomial : 0);',b't = (t >> 1) ^ (t & msbit ? polynomial : 0);'),
            (b't = (t >> 1) ^ (t & 1 ? polynomial : 0);',b't = (t << 1) ^ (t & 1 ? polynomial : 0);'),
            (b'while (nbytes-- > 0)',b'while (nbytes-- > 1)'),
            (b'crc = table[(crc ^ *pdata++) & 0xff];',b'crc = table[(crc | *pdata++) & 0xff];')]
        for before,after in mutations:
            self.assertIn(before,raw);path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw);self.assertEqual(reference.original_sources(root)['file_count'],14)

    def test_unsigned_u8_aliases_are_original_not_a_private_reimplementation(self):
        unit,_=reference.original_definitions()
        self.assertIn(b'typedef unsigned char __u8;\n',unit)
        self.assertIn(b'typedef __u8  u8;\n',unit)
        self.assertNotIn(b'typedef',reference.PREAMBLE);self.assertNotIn(b'typedef',reference.WRAPPERS)
        root=self.original_copy();path=root/PREFIX/'include/uapi/asm-generic/int-ll64.h';raw=path.read_bytes()
        path.write_bytes(raw.replace(b'typedef unsigned char __u8;',b'typedef signed char __u8;',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw);path=root/PREFIX/'include/asm-generic/int-ll64.h';raw=path.read_bytes()
        path.write_bytes(raw.replace(b'typedef __u8  u8;',b'typedef __s8  u8;',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_complete_original_size_t_configuration_chain_is_retained(self):
        unit,_=reference.original_definitions()
        for exact in (b'typedef unsigned long\t__kernel_ulong_t;',
            b'#if __BITS_PER_LONG != 64\ntypedef unsigned int\t__kernel_size_t;',
            b'typedef __kernel_ulong_t __kernel_size_t;',b'typedef __kernel_size_t\t\tsize_t;',
            b'#if defined(__x86_64__) && !defined(__ILP32__)\n# define __BITS_PER_LONG 64',
            b'#define __BITS_PER_LONG (__CHAR_BIT__ * __SIZEOF_LONG__)'):
            self.assertIn(exact,unit)
        root=self.original_copy();path=root/PREFIX/'include/uapi/asm-generic/posix_types.h';raw=path.read_bytes()
        path.write_bytes(raw.replace(b'typedef __kernel_ulong_t __kernel_size_t;',b'typedef unsigned int __kernel_size_t;',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_table_size_and_uncompiled_header_context_remain_bound(self):
        root=self.original_copy();path=root/reference.HEADER;raw=path.read_bytes()
        for before,after in [(b'#define CRC8_TABLE_SIZE\t\t\t256',b'#define CRC8_TABLE_SIZE\t\t\t255'),
                             (b'#define CRC8_INIT_VALUE\t\t0xFF',b'#define CRC8_INIT_VALUE\t\t0xFE')]:
            self.assertIn(before,raw);path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        unit,_=reference.original_definitions(root)
        self.assertIn(b'#define CRC8_TABLE_SIZE\t\t\t256\n',unit)
        self.assertNotIn(b'#define CRC8_INIT_VALUE',unit)

    def test_wrappers_preserve_real_void_byte_and_size_t_types(self):
        expected={}
        for direction in ('msb','lsb'):
            name='oracle_crc8_populate_'+direction
            self.assertIn(('void '+name+'(u8 *table, u8 polynomial)\n{\n    crc8_populate_'+direction+'(table, polynomial);\n}\n').encode(),reference.WRAPPERS)
            expected[name]=dict(parameters=['void-pointer','unsigned-char8'],result='void')
        self.assertIn(b'u8 oracle_crc8(const u8 *table, const u8 *data, size_t nbytes, u8 crc)\n{\n    return crc8(table, data, nbytes, crc);\n}\n',reference.WRAPPERS)
        expected['oracle_crc8']=dict(parameters=['const-void-pointer','const-void-pointer','unsigned-size_t64','unsigned-char8'],result='unsigned-char8')
        self.assertEqual(reference.c_signatures(),expected);self.assertEqual(reference.EXPORTS,tuple(expected))
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),3)
        for token in (b'while (',b'for (',b'if (',b'memcpy',b'table[',b'data[',b'nbytes &',b'return 0;',b'crc &'):
            self.assertNotIn(token,reference.WRAPPERS)

    def test_host_profile_has_explicit_real_types_and_no_endian_algorithm_assumption(self):
        profile=reference.profile()
        self.assertEqual(profile['byte_alignment'],1);self.assertTrue(profile['table_and_data_may_alias'])
        self.assertFalse(profile['byte_order_affects_algorithm']);self.assertFalse(profile['algorithm_substitution'])
        self.assertFalse(profile['full_original_kernel_translation_unit_compiled'])
        self.assertTrue(profile['no_target_entry_in_reference_build'])
        self.assertEqual([profile[k] for k in ('unsigned_char_bits','size_t_bits','pointer_bits','table_bytes')],[8,64,64,256])
        self.assertEqual((profile['original_definitions'],profile['unchanged_regions'],profile['original_selected_bytes'],profile['original_definition_bytes']),(3,12,3309,754))
        for exact in (b'__builtin_types_compatible_p(u8, unsigned char)',b'__builtin_types_compatible_p(size_t, unsigned long)',
                      b'__builtin_types_compatible_p(size_t, __SIZE_TYPE__)',b'void (*)(u8 *, u8)',
                      b'u8 (*)(const u8 *, const u8 *, size_t, u8)'):
            self.assertIn(exact,reference.WRAPPERS)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
                     '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-U_SIZE_T','-MD'):
            self.assertIn(flag,flags)
        self.assertFalse(any(x.startswith('-m32') for x in flags))

    def test_lock_and_ancestor_tampering_are_refused_before_extraction(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned crc8 source lock changed'):reference.original_definitions(root)
        path.write_bytes(raw);path=root/reference.checked_lock()['source_locks'][0]['path']
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_actual_dependency_gate_rejects_substitute_headers(self):
        source=self.root/'crc8-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'substitute-crc8.h';other.write_text('#define crc8(a,b,c,d) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_original_modes_and_direct_paths_are_required(self):
        root=self.original_copy();path=root/reference.SOURCE;path.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
        path.chmod(0o644);raw=path.read_bytes();replacement=self.root/'relocated-crc8.c';replacement.write_bytes(raw)
        path.unlink();path.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError,'Indirect or duplicate original path'):reference.original_sources(root)

    def test_reference_closure_is_independent_of_unfrozen_native_and_models(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        for name in [reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_crc8_v1_reference.py','tests/test_linux_crc8_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']:
            self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_crc8_v1.hepta','tests/linux_crc8_v1_text.py','tests/test_linux_crc8_v1_source.py',
                     'tests/test_linux_crc8_v1_native.py','tests/linux_crc8_v1_cases.py','tests/test_linux_crc8_v1_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        self.assertTrue(all(p.is_file() and p.resolve()==p for p in paths))


if __name__=='__main__':unittest.main()
