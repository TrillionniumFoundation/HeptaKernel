#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unexecuted provenance tests for exact original CCITT/ITU-T C and types.

These tests prepare temporary source copies and synthetic ELF records only.
They do not compile, load a library, invoke a source VM or enter target code.
"""
from pathlib import Path
import copy,json,shutil,struct,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_crc_ccitt_itu_v1_reference as reference

PREFIX='tests/linux_reference/hex_locked/'
TYPE_NAMES=['x86_LP64_BITS_PER_LONG','generic_BITS_PER_LONG_header','kernel_long_types',
            'kernel_size_types','size_t','__u8','u8','__u16','u16']
CRC_NAMES=['crc_ccitt_table','crc_ccitt_table_declaration','crc_ccitt_prototype','crc_ccitt_byte','crc_ccitt',
           'crc_itu_t_table','crc_itu_t_table_declaration','crc_itu_t_prototype','crc_itu_t_byte','crc_itu_t',
           'crc-ccitt.h_notice','crc-itu-t.h_notice','crc-ccitt.c_notice','crc-itu-t.c_notice']


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='crc-ccitt-itu-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_published_recovery_candidate_does_not_claim_the_missing_initial_lock(self):
        lock=reference.checked_lock();retained=lock['initial_source_lock'];raw=retained['utf8'].encode()
        self.assertEqual(len(raw),14530)
        self.assertEqual(reference.sha(raw),'c2b1bfa072a196fc33656edd4c3319a32a5956d9d963a93f56a49a8428631313')
        self.assertEqual(reference.common.git_blob(raw),'e016e4b240b5f62417d0ca9b1dbde6517d77881d')
        self.assertEqual(retained['published_commit'],'52cff6c3cc2d6df9901c4c788975e4ee0095e1fd')
        self.assertEqual(retained['published_path'],reference.INITIAL_PUBLISHED_PATH)
        self.assertNotEqual(retained['published_path'],retained['original_path'])
        self.assertFalse(retained['canonical_path_was_published'])
        self.assertFalse(retained['previous_exact_lock_recovered'])
        initial=json.loads(raw);history=initial['recovery']
        self.assertEqual(history['previous_known_lock'],dict(bytes=12296,
            sha256='473e608a9687b1ee0aa0ca5adcbc0f0014f9855a765ef497dd4ad1d3887240a7'))
        self.assertFalse(history['previous_exact_lock_bytes_available_in_current_cache'])
        self.assertFalse(initial['complete_original_C_build_dependency_closure'])
        self.assertTrue(lock['complete_original_C_build_dependency_closure'])
        self.assertEqual(lock['files'][:4],initial['files'])
        self.assertEqual(lock['definitions'][9:],initial['definitions'])
        for stage in (lock,initial):
            self.assertTrue(stage['source_only']);self.assertFalse(stage['original_source_modifications'])
            self.assertEqual([stage[key] for key in ('compiler_calls','original_C_calls','HIA_calls','source_VM_calls')],[0]*4)

    def test_sixteen_complete_original_files_keep_their_actual_repository_and_commit(self):
        lock=reference.checked_lock();observed=reference.original_sources()
        self.assertEqual(len(lock['files']),16);self.assertEqual(observed['file_count'],16)
        ancestor=json.loads((reference.ROOT/lock['source_locks'][0]['path']).read_bytes())
        self.assertEqual(ancestor['repository'],'gregkh/linux')
        source_rows={row['path']:row for row in ancestor['source_files']}
        for index,row in enumerate(lock['files']):
            self.assertEqual(row['commit'],reference.COMMIT)
            self.assertEqual(row['repository'],'torvalds/linux' if index<4 else 'gregkh/linux')
            raw=(reference.ROOT/row['local_path']).read_bytes()
            self.assertEqual(reference.common.git_blob(raw),row['git_blob'])
            if index>=4:
                inherited=source_rows[row['local_path']]
                for key in ('bytes','sha256','git_blob','mode','upstream_path'):
                    self.assertEqual(row[key],inherited[key])
        root=self.original_copy();path=root/PREFIX/'include/uapi/linux/posix_types.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_sources(root)

    def test_twenty_three_regions_keep_every_byte_original_location_and_order(self):
        unit,rows=reference.original_definitions()
        self.assertEqual([r['name'] for r in rows],TYPE_NAMES+CRC_NAMES)
        self.assertEqual(len(rows),23);self.assertEqual(sum(r['bytes'] for r in rows),6882)
        self.assertEqual(sum(r['bytes'] for r in rows[:9]),1792)
        self.assertEqual(sum(r['bytes'] for r in rows[9:]),5090)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertEqual(sum(r['bytes'] for r in rows if r['kind']=='definition'),4725)
        self.assertEqual(sum(r['bytes'] for r in rows if r['name'] in
            ('crc_ccitt','crc_ccitt_byte','crc_itu_t','crc_itu_t_byte')),491)

    def test_distinct_original_notices_and_complete_header_context_are_preserved(self):
        unit,rows=reference.original_definitions();lock=reference.checked_lock()
        notices={row['name']:row['text'].encode() for row in lock['definitions'] if row['kind']=='license'}
        self.assertEqual(notices['crc-ccitt.h_notice'],b'/* SPDX-License-Identifier: GPL-2.0 */\n')
        self.assertEqual(notices['crc-itu-t.h_notice'],b'/* SPDX-License-Identifier: GPL-2.0-only */\n')
        self.assertEqual(notices['crc-ccitt.c_notice'],b'// SPDX-License-Identifier: GPL-2.0-only\n')
        self.assertEqual(notices['crc-itu-t.c_notice'],b'// SPDX-License-Identifier: GPL-2.0-only\n')
        for name,notice in notices.items():
            self.assertIn(notice,unit)
        root=self.original_copy();path=root/reference.HEADERS[1];raw=path.read_bytes()
        self.assertIn(b'Implements the standard CRC ITU-T V.41:',raw)
        path.write_bytes(raw.replace(b'CRC ITU-T V.41:',b'CRC ITU-T V.42:',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_both_external_const_tables_keep_all_256_literal_entries(self):
        lock=reference.checked_lock();tables=reference.original_table_bytes()
        self.assertEqual(set(tables),set(reference.TABLES))
        declarations={'crc_ccitt_table':'u16 const crc_ccitt_table[256]',
                      'crc_itu_t_table':'const u16 crc_itu_t_table[256]'}
        first_values={'crc_ccitt_table':[0,0x1189,0x2312,0x329B],
                      'crc_itu_t_table':[0,0x1021,0x2042,0x3063]}
        for name,expected_sha in zip(reference.TABLES,reference.TABLE_SHA256,strict=True):
            original=next(row['text'] for row in lock['definitions'] if row['name']==name)
            self.assertTrue(original.startswith(declarations[name]+' = {'))
            self.assertNotIn('static',original)
            body=original.split('{',1)[1].split('}',1)[0]
            values=[int(token.strip(),16) for token in body.split(',') if token.strip()]
            raw=tables[name]
            self.assertEqual(len(values),256);self.assertEqual(len(raw),512)
            self.assertEqual(reference.sha(raw),expected_sha)
            self.assertEqual([int.from_bytes(raw[i:i+2],'little') for i in range(0,512,2)],values)
            self.assertEqual(values[:4],first_values[name])
        self.assertNotEqual(tables[reference.TABLES[0]],tables[reference.TABLES[1]])

    def test_table_and_bulk_or_inline_algorithm_edits_cannot_pass_source_binding(self):
        root=self.original_copy()
        changes=[
            (reference.SOURCES[0],b'u16 const crc_ccitt_table[256]',b'static u16 const crc_ccitt_table[256]'),
            (reference.SOURCES[1],b'const u16 crc_itu_t_table[256]',b'u16 crc_itu_t_table[256]'),
            (reference.SOURCES[0],b'0x0000, 0x1189',b'0x0001, 0x1189'),
            (reference.SOURCES[1],b'while (len--)',b'while (--len)'),
            (reference.HEADERS[0],b'(crc >> 8)',b'(crc >> 7)'),
            (reference.HEADERS[1],b'(crc << 8)',b'(crc << 7)'),
            (reference.HEADERS[1],b'static inline u16 crc_itu_t_byte',b'static inline unsigned int crc_itu_t_byte'),
        ]
        for name,before,after in changes:
            path=root/name;raw=path.read_bytes()
            self.assertEqual(raw.count(before),1);path.write_bytes(raw.replace(before,after,1))
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
                reference.original_definitions(root)
            path.write_bytes(raw)

    def test_actual_u8_u16_aliases_are_original_and_no_shim_typedef_substitutes_them(self):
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
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
                reference.original_definitions(root)
            path.write_bytes(raw)

    def test_size_t_and_configuration_chain_retains_both_original_conditional_branches(self):
        unit,_=reference.original_definitions()
        for exact in (b'typedef unsigned long\t__kernel_ulong_t;',
            b'#if __BITS_PER_LONG != 64\ntypedef unsigned int\t__kernel_size_t;',
            b'typedef __kernel_ulong_t __kernel_size_t;',b'typedef __kernel_size_t\t\tsize_t;',
            b'#if defined(__x86_64__) && !defined(__ILP32__)\n# define __BITS_PER_LONG 64',
            b'#define __BITS_PER_LONG (__CHAR_BIT__ * __SIZEOF_LONG__)'):
            self.assertIn(exact,unit)
        root=self.original_copy();path=root/PREFIX/'include/uapi/asm-generic/posix_types.h';raw=path.read_bytes()
        path.write_bytes(raw.replace(b'typedef __kernel_ulong_t __kernel_size_t;',
                                    b'typedef unsigned int __kernel_size_t;',1))
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_all_four_wrappers_preserve_true_unsigned_16bit_return_and_argument_order(self):
        bulk=['unsigned-short16','const-void-pointer','unsigned-size_t64']
        byte=['unsigned-short16','unsigned-char8']
        expected={name:dict(parameters=byte if name.endswith('_byte') else bulk,result='unsigned-short16')
                  for name in reference.EXPORTS}
        self.assertEqual(reference.c_signatures(),expected)
        self.assertEqual(reference.EXPORTS,('oracle_crc_ccitt','oracle_crc_ccitt_byte',
                                           'oracle_crc_itu_t','oracle_crc_itu_t_byte'))
        for name in ('crc_ccitt','crc_itu_t'):
            self.assertIn(('u16 oracle_'+name+'(u16 crc, const u8 *data, size_t nbytes)\n{\n'
                           '    return '+name+'(crc, data, nbytes);\n}\n').encode(),reference.WRAPPERS)
            self.assertIn(('u16 oracle_'+name+'_byte(u16 crc, u8 data)\n{\n'
                           '    return '+name+'_byte(crc, data);\n}\n').encode(),reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),4)
        for token in (b'while (',b'for (',b'if (',b'memcpy',b'_table[',b'data[',b'nbytes &',b'return 0;',b'crc &'):
            self.assertNotIn(token,reference.WRAPPERS)

    def test_profile_flags_are_lp64_isolation_and_not_original_static_linkage(self):
        profile=reference.profile()
        self.assertEqual(profile['original_table_linkage'],'external')
        self.assertTrue(profile['actual_ELF_symbol_binding_recorded_not_assumed_local'])
        self.assertFalse(profile['algorithm_substitution']);self.assertFalse(profile['byte_order_affects_algorithm'])
        self.assertFalse(profile['full_original_kernel_translation_unit_compiled'])
        self.assertTrue(profile['no_target_entry_in_reference_build'])
        self.assertEqual([profile[key] for key in ('unsigned_char_bits','unsigned_short_bits','size_t_bits',
            'pointer_bits','table_count','original_table_entries_each','original_table_bytes_each')],[8,16,64,64,2,256,512])
        self.assertEqual((profile['original_function_definitions'],profile['original_table_definitions'],
            profile['unchanged_regions'],profile['original_selected_bytes'],profile['original_function_bytes']),
            (4,2,23,6882,491))
        argv=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
                     '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-U_SIZE_T','-MD'):
            self.assertIn(flag,argv)
        self.assertFalse(any(item.startswith('-m32') for item in argv))
        self.assertEqual(argv[-1],str(self.root/'crc-ccitt-itu-reference.c'))

    def test_synthetic_table_gate_records_actual_local_or_global_hidden_elf_binding(self):
        for name,raw in reference.original_table_bytes().items():
            for info,other in ((1,0),(17,2)):
                parsed=dict(records=[dict(name=name,info=info,other=other,section=4,value=0x2010,size=512)],
                    sections={'.rodata':dict(name='.rodata',index=4,type=1,flags=2,address=0x2000,
                                            data=b'P'*16+raw+b'S'*16)})
                good=reference.table_binding(parsed,name,raw)
                self.assertEqual(good['elf_symbol_binding'],info>>4)
                self.assertEqual(good['elf_symbol_visibility'],other)
                self.assertEqual(good['source_linkage'],'external')
                self.assertFalse(good['source_static_storage_qualifier'])
                self.assertEqual(good['sha256'],reference.sha(raw))
                mutations=[]
                bad=copy.deepcopy(parsed);bad['records']*=2;mutations.append(bad)
                for key,value in [('info',2),('info',33),('section',9),('size',510),
                                  ('value',0x1FFF),('value',0x2021)]:
                    bad=copy.deepcopy(parsed);bad['records'][0][key]=value;mutations.append(bad)
                for key,value in [('flags',3),('flags',6),('flags',0),('type',8)]:
                    bad=copy.deepcopy(parsed);bad['sections']['.rodata'][key]=value;mutations.append(bad)
                bad=copy.deepcopy(parsed);changed=bytearray(bad['sections']['.rodata']['data']);changed[123]^=1
                bad['sections']['.rodata']['data']=bytes(changed);mutations.append(bad)
                for bad in mutations:
                    with self.assertRaises(ValueError):reference.table_binding(bad,name,raw)

    def test_each_synthetic_table_load_requires_exact_readonly_file_and_virtual_bytes(self):
        for original in reference.original_table_bytes().values():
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

    def synthetic_dynamic(self,names=None,extra=None,needed=False):
        names=reference.EXPORTS if names is None else tuple(names)
        strings=bytearray(b'\0');records=[bytes(24)]
        for index,name in enumerate(names):
            at=len(strings);strings.extend(name.encode()+b'\0')
            records.append(struct.pack('<IBBHQQ',at,18,0,1,0x1000+16*index,16))
        if extra is not None:
            name,info,other,section=extra;at=len(strings);strings.extend(name.encode()+b'\0')
            records.append(struct.pack('<IBBHQQ',at,info,other,section,0x3000,16))
        tags=(struct.pack('<qQ',1,1) if needed else b'')+struct.pack('<qQ',0,0)
        return dict(records=[],sections={'.dynsym':dict(stride=24,data=b''.join(records)),
            '.dynstr':dict(data=bytes(strings)),'.dynamic':dict(data=tags)})

    def test_synthetic_dynamic_gate_rejects_imports_needed_extra_or_missing_exports(self):
        good=self.synthetic_dynamic()
        self.assertEqual(set(reference.dynamic_boundary(good)['exports']),set(reference.EXPORTS))
        mutations=[
            self.synthetic_dynamic(reference.EXPORTS[:-1]),
            self.synthetic_dynamic((*reference.EXPORTS,reference.EXPORTS[0])),
            self.synthetic_dynamic(extra=('extra_function',18,0,1)),
            self.synthetic_dynamic(extra=('exported_table',17,0,4)),
            self.synthetic_dynamic(extra=('unresolved_symbol',18,0,0)),
            self.synthetic_dynamic(needed=True),
        ]
        bad=copy.deepcopy(good);bad['records']=[dict(name='hidden_undefined',section=0)];mutations.append(bad)
        bad=copy.deepcopy(good);changed=bytearray(bad['sections']['.dynsym']['data'])
        struct.pack_into('<B',changed,24+4,34);bad['sections']['.dynsym']['data']=bytes(changed);mutations.append(bad)
        for bad in mutations:
            with self.assertRaises(ValueError):reference.dynamic_boundary(bad)

    def test_lock_and_ancestor_tampering_are_refused_before_extraction(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned CRC-CCITT/ITU-T source lock changed'):
            reference.original_definitions(root)
        path.write_bytes(raw);path=root/reference.checked_lock()['source_locks'][0]['path']
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_actual_dependency_gate_rejects_substitute_headers(self):
        source=self.root/'crc-ccitt-itu-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        self.assertEqual(reference.common.dependency_binding(depfile,source,self.root)['inputs'],
                         {source.name:reference.identity(source)})
        other=self.root/'substitute-checksum.h';other.write_text('#define crc_ccitt(a,b,c) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_original_modes_and_direct_paths_are_required(self):
        root=self.original_copy();path=root/reference.SOURCES[0];path.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
        path.chmod(0o644);raw=path.read_bytes();replacement=self.root/'relocated-checksum.c';replacement.write_bytes(raw)
        path.unlink();path.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError,'Indirect or duplicate original path'):reference.original_sources(root)

    def test_reference_closure_does_not_depend_on_unfrozen_native_driver_or_models(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_crc_ccitt_itu_v1_reference.py','tests/test_linux_crc_ccitt_itu_v1_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in names:self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_crc_ccitt_itu_v1.hepta','tests/linux_crc_ccitt_itu_v1_text.py',
            'tests/test_linux_crc_ccitt_itu_v1_source.py','tests/test_linux_crc_ccitt_itu_v1_native.py',
            'tests/linux_crc_ccitt_itu_v1_cases.py','tests/test_linux_crc_ccitt_itu_v1_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        self.assertTrue(all(path.is_file() and path.resolve()==path for path in paths))


if __name__=='__main__':unittest.main()
