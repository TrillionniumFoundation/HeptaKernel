#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original CRC16 table, function, types and ABI provenance; no target entry."""
from pathlib import Path
import copy,json,shutil,struct,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_crc16_v1_reference as reference

PREFIX='tests/linux_reference/hex_locked/'


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='crc16-provenance-')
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
        self.assertEqual(len(raw),4575)
        self.assertEqual(reference.sha(raw),'9f14c70f199b99fc7c8681270c428e1b103dc9dc26811ac6c7894e9d86c49497')
        self.assertRegex(retained['published_commit'],r'^[0-9a-f]{40}$')
        self.assertEqual(retained['published_commit'],reference.INITIAL_PUBLISHED_COMMIT)
        initial=json.loads(raw)
        self.assertFalse(initial['complete_original_C_build_dependency_closure'])
        self.assertTrue(lock['complete_original_C_build_dependency_closure'])
        self.assertFalse(lock['full_original_kernel_translation_unit_compiled'])
        self.assertEqual(lock['files'][:2],initial['files'])
        self.assertEqual(lock['definitions'][-3:],initial['definitions'])
        self.assertEqual(initial['exact_region_bytes'],2296)
        for stage in (lock,initial):
            self.assertTrue(stage['source_only']);self.assertFalse(stage['original_source_modifications'])
            self.assertEqual([stage[k] for k in ('compiler_calls','original_C_calls','HIA_calls')],[0,0,0])

    def test_all_thirteen_regions_preserve_original_bytes_positions_and_order(self):
        unit,rows=reference.original_definitions()
        self.assertEqual(len(rows),13);self.assertEqual(sum(r['bytes'] for r in rows),4334)
        self.assertEqual([r['name'] for r in rows],['original_crc16_copyright','x86_LP64_BITS_PER_LONG',
            'generic_BITS_PER_LONG_header','kernel_long_types','kernel_size_types','size_t','__u8','u8',
            '__u16','u16','crc16_table','crc16','crc16_prototype'])
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertEqual([r['bytes'] for r in rows[-3:]],[2120,131,45])
        self.assertEqual(sum(r['bytes'] for r in rows if r['kind']=='definition'),131)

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

    def test_original_spdx_and_ben_gardner_notice_remain_in_the_unit(self):
        unit,rows=reference.original_definitions();original=(reference.ROOT/reference.HEADER).read_bytes()
        notice=original[:original.index(b'#ifndef')]
        self.assertEqual(rows[0]['kind'],'copyright');self.assertIn(notice,unit)
        self.assertIn(b'SPDX-License-Identifier: GPL-2.0-only',notice)
        self.assertIn(b'Copyright (c) 2005 Ben Gardner <bgardner@wabtec.com>',notice)
        self.assertIn(b'Poly  0x8005 (x^16 + x^15 + x^2 + 1)',notice)
        root=self.original_copy();path=root/reference.HEADER
        path.write_bytes(original.replace(b'2005 Ben Gardner',b'2006 Ben Gardner',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_table_and_checksum_algorithm_cannot_be_substituted(self):
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        mutations=[(b'0x0000, 0xC0C1',b'0x0001, 0xC0C1'),
            (b'static const u16 crc16_table[256]',b'static const u16 crc16_table[255]'),
            (b'while (len--)',b'while (--len)'),
            (b'(crc >> 8) ^ crc16_table',b'(crc >> 7) ^ crc16_table'),
            (b'(crc & 0xff) ^ *p++',b'(crc & 0xff) | *p++')]
        for before,after in mutations:
            self.assertEqual(raw.count(before),1);path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw);self.assertEqual(reference.original_sources(root)['file_count'],14)

    def test_unsigned_byte_and_short_aliases_are_exact_originals(self):
        unit,_=reference.original_definitions()
        for exact in (b'typedef unsigned char __u8;\n',b'typedef __u8  u8;\n',
                      b'typedef unsigned short __u16;\n',b'typedef __u16 u16;\n'):
            self.assertIn(exact,unit)
        self.assertNotIn(b'typedef',reference.PREAMBLE);self.assertNotIn(b'typedef',reference.WRAPPERS)
        root=self.original_copy()
        for name,before,after in [
            ('include/uapi/asm-generic/int-ll64.h',b'typedef unsigned char __u8;',b'typedef signed char __u8;'),
            ('include/uapi/asm-generic/int-ll64.h',b'typedef unsigned short __u16;',b'typedef unsigned int __u16;'),
            ('include/asm-generic/int-ll64.h',b'typedef __u16 u16;',b'typedef __s16 u16;')]:
            path=root/PREFIX/name;raw=path.read_bytes();self.assertEqual(raw.count(before),1)
            path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
            path.write_bytes(raw)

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

    def test_original_prototype_and_uncompiled_header_context_remain_bound(self):
        root=self.original_copy();path=root/reference.HEADER;raw=path.read_bytes()
        unit,_=reference.original_definitions(root)
        self.assertIn(b'u16 crc16(u16 crc, const u8 *p, size_t len);\n',unit)
        self.assertNotIn(b'#include <linux/types.h>',unit)
        for before,after in [(b'u16 crc16(u16 crc',b'u32 crc16(u16 crc'),
                             (b'#define __CRC16_H',b'#define __CRC16_PRIVATE_H')]:
            self.assertIn(before,raw);path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)

    def test_wrapper_preserves_real_short_pointer_and_size_t_types_in_original_order(self):
        expected={'oracle_crc16':dict(parameters=['unsigned-short16','const-void-pointer','unsigned-size_t64'],
                                     result='unsigned-short16')}
        self.assertEqual(reference.c_signatures(),expected);self.assertEqual(reference.EXPORTS,('oracle_crc16',))
        self.assertIn(b'u16 oracle_crc16(u16 crc, const u8 *data, size_t nbytes)\n{\n    return crc16(crc, data, nbytes);\n}\n',reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),1)
        for token in (b'while (',b'for (',b'if (',b'memcpy',b'crc16_table[',b'data[',b'nbytes &',b'return 0;',b'crc &'):
            self.assertNotIn(token,reference.WRAPPERS)

    def test_host_profile_has_explicit_real_types_and_no_algorithm_substitution(self):
        profile=reference.profile()
        self.assertEqual(profile['byte_alignment'],1)
        self.assertFalse(profile['byte_order_affects_algorithm']);self.assertFalse(profile['algorithm_substitution'])
        self.assertFalse(profile['full_original_kernel_translation_unit_compiled'])
        self.assertTrue(profile['no_target_entry_in_reference_build'])
        self.assertTrue(profile['readonly_table_ELF_gate_required'])
        self.assertEqual([profile[k] for k in ('unsigned_char_bits','unsigned_short_bits','size_t_bits','pointer_bits',
            'static_table_entries','static_table_bytes','static_table_source_bytes')],[8,16,64,64,256,512,2120])
        self.assertEqual((profile['original_definitions'],profile['unchanged_regions'],profile['original_selected_bytes'],
                          profile['original_definition_bytes']),(1,13,4334,131))
        for exact in (b'__builtin_types_compatible_p(u8, unsigned char)',b'__builtin_types_compatible_p(u16, unsigned short)',
                      b'__builtin_types_compatible_p(size_t, unsigned long)',b'__builtin_types_compatible_p(size_t, __SIZE_TYPE__)',
                      b'u16 (*)(u16, const u8 *, size_t)'):
            self.assertIn(exact,reference.WRAPPERS)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
                     '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-U_SIZE_T','-MD'):
            self.assertIn(flag,flags)
        self.assertFalse(any(x.startswith('-m32') for x in flags))

    def test_static_table_literals_keep_all_entries_and_16bit_storage(self):
        lock=reference.checked_lock();original=next(r['text'] for r in lock['definitions'] if r['name']=='crc16_table')
        body=original.split('{',1)[1].split('}',1)[0]
        values=[int(token.strip(),16) for token in body.split(',')]
        self.assertEqual(len(values),256)
        raw=reference.original_table_bytes()
        self.assertEqual(len(raw),512)
        self.assertEqual([int.from_bytes(raw[i:i+2],'little') for i in range(0,512,2)],values)
        self.assertEqual(values[:4],[0,0xC0C1,0xC181,0x0140])
        self.assertEqual(values[-4:],[0x4100,0x81C1,0x8081,0x4040])

    def test_synthetic_elf_table_gate_rejects_byte_mode_type_and_geometry_changes(self):
        raw=reference.original_table_bytes()
        parsed=dict(records=[dict(name='crc16_table',info=1,section=4,value=0x2010,size=512)],
            sections={'.rodata':dict(name='.rodata',index=4,type=1,flags=2,address=0x2000,data=b'P'*16+raw+b'S'*16)})
        good=reference.table_binding(parsed)
        self.assertEqual(good['bytes'],512);self.assertEqual(good['sha256'],reference.sha(raw))
        self.assertTrue(good['local']);self.assertFalse(good['writable']);self.assertFalse(good['executable'])
        mutations=[]
        bad=copy.deepcopy(parsed);bad['records']*=2;mutations.append(bad)
        for key,value in [('info',17),('section',9),('size',510),('value',0x1FFF),('value',0x2021)]:
            bad=copy.deepcopy(parsed);bad['records'][0][key]=value;mutations.append(bad)
        for key,value in [('flags',3),('flags',6),('flags',0),('type',8)]:
            bad=copy.deepcopy(parsed);bad['sections']['.rodata'][key]=value;mutations.append(bad)
        bad=copy.deepcopy(parsed);changed=bytearray(bad['sections']['.rodata']['data']);changed[123]^=1
        bad['sections']['.rodata']['data']=bytes(changed);mutations.append(bad)
        for bad in mutations:
            with self.assertRaises(ValueError):reference.table_binding(bad)

    def test_synthetic_table_load_mapping_requires_exact_readonly_file_bytes(self):
        original=reference.original_table_bytes()
        raw=bytearray(4096+544);raw[:7]=b'\x7fELF\x02\x01\x01'
        struct.pack_into('<Q',raw,32,64);struct.pack_into('<HH',raw,54,56,1)
        struct.pack_into('<II6Q',raw,64,1,4,4096,0x2000,0x2000,544,544,4096)
        raw[4112:4624]=original
        table=dict(address=0x2010,bytes=512,sha256=reference.sha(original))
        observed=reference.table_load_binding(bytes(raw),table)
        self.assertEqual(observed['flags'],4);self.assertEqual(observed['file_offset'],4112)
        for offset,fmt,value in [(68,'<I',6),(68,'<I',5),(72,'<Q',4097),(80,'<Q',0x2020),
                                  (96,'<Q',511),(104,'<Q',512),(54,'<H',55)]:
            changed=bytearray(raw);struct.pack_into(fmt,changed,offset,value)
            with self.assertRaises(ValueError):reference.table_load_binding(bytes(changed),table)
        changed=bytearray(raw);changed[4200]^=1
        with self.assertRaisesRegex(ValueError,'file/VA mapping differs'):
            reference.table_load_binding(bytes(changed),table)

    def test_lock_and_ancestor_tampering_are_refused_before_extraction(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned crc16 source lock changed'):reference.original_definitions(root)
        path.write_bytes(raw);path=root/reference.checked_lock()['source_locks'][0]['path']
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_actual_dependency_gate_rejects_substitute_headers(self):
        source=self.root/'crc16-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'substitute-crc16.h';other.write_text('#define crc16(a,b,c) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_original_modes_and_direct_paths_are_required(self):
        root=self.original_copy();path=root/reference.SOURCE;path.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
        path.chmod(0o644);raw=path.read_bytes();replacement=self.root/'relocated-crc16.c';replacement.write_bytes(raw)
        path.unlink();path.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError,'Indirect or duplicate original path'):reference.original_sources(root)

    def test_reference_closure_is_independent_of_unfrozen_native_and_models(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        for name in [reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_crc16_v1_reference.py','tests/test_linux_crc16_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']:
            self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_crc16_v1.hepta','tests/linux_crc16_v1_text.py','tests/test_linux_crc16_v1_source.py',
                     'tests/test_linux_crc16_v1_native.py','tests/linux_crc16_v1_cases.py','tests/test_linux_crc16_v1_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        self.assertTrue(all(p.is_file() and p.resolve()==p for p in paths))


if __name__=='__main__':unittest.main()
