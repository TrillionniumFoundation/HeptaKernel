#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original hweight definitions and real scalar C ABI; no target entry."""
from pathlib import Path
import json,shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_hweight_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='hweight-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_exact_four_complete_definitions_type_and_configuration(self):
        unit,rows=reference.original_definitions()
        self.assertEqual([r['name'] for r in rows],['__u64_gnu','BITS_PER_LONG_configuration',
            '__sw_hweight32','__sw_hweight16','__sw_hweight8','__sw_hweight64'])
        self.assertEqual([r['bytes'] for r in rows],[48,102,456,212,167,717])
        self.assertEqual(sum(r['bytes'] for r in rows),1702)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        inherited=json.loads((reference.ROOT/'compatibility/native-linux-hweight-v1-linux-source-lock.json').read_bytes())
        for row in inherited['definitions'].values():
            self.assertIn(row['text'].encode(),unit)
        self.assertEqual(sum(r['bytes'] for r in rows if r['kind']=='definition'),1552)

    def test_all_fourteen_complete_inherited_originals_are_retained(self):
        lock=reference.checked_lock();observed=reference.original_sources()
        inherited=json.loads((reference.ROOT/'compatibility/native-linux-hweight-v1-linux-source-lock.json').read_bytes())
        self.assertEqual({r['local_path'] for r in lock['files']},{r['local_path'] for r in inherited['files']})
        self.assertEqual(len(lock['files']),14);self.assertEqual(observed['file_count'],14)
        self.assertEqual(len(lock['source_locks']),1)
        for row in lock['files']:
            self.assertEqual(row['commit'],reference.COMMIT);self.assertEqual(row['repository'],'gregkh/linux')
        root=self.original_copy();name='tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h'
        path=root/name;path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)

    def test_each_selected_function_algorithm_is_bound_before_extraction(self):
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        lock=reference.checked_lock()
        for name in ('__sw_hweight8','__sw_hweight16','__sw_hweight32','__sw_hweight64'):
            region=next(r for r in lock['definitions'] if r['name']==name)
            at=region['byte_offset']+region['text'].index('return')
            changed=raw[:at]+b'return '+raw[at+len('return'):]
            self.assertNotEqual(changed,raw);path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        self.assertEqual(reference.original_sources(root)['file_count'],14)

    def test_unselected_multiplier_and_ilp32_branches_are_still_exact(self):
        unit,_=reference.original_definitions()
        self.assertIn(b'return (w * 0x01010101) >> 24;',unit)
        self.assertIn(b'return (w * 0x0101010101010101ul) >> 56;',unit)
        self.assertIn(b'#if BITS_PER_LONG == 32\n\treturn __sw_hweight32((unsigned int)(w >> 32)) +',unit)
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        for before,after in ((b'0x01010101)',b'0x01010102)'),(b'0x0101010101010101ul)',b'0x0101010101010102ul)'),
                            (b'__sw_hweight32((unsigned int)(w >> 32))',b'__sw_hweight32((unsigned int)(w >> 31))')):
            changed=raw.replace(before,after,1);self.assertNotEqual(changed,raw);path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_uint64_typedef_and_configuration_cannot_be_substituted(self):
        root=self.original_copy();path=root/reference.TYPES;raw=path.read_bytes()
        changed=raw.replace(b'__extension__ typedef unsigned long long __u64;',b'typedef unsigned long __u64;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw)
        path=root/'tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h';raw=path.read_bytes()
        changed=raw.replace(b'#define BITS_PER_LONG 64',b'#define BITS_PER_LONG 32',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_lock_and_ancestral_lock_tampering_are_refused_before_copy(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes()
        path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned hweight source lock changed'):reference.original_definitions(root)
        path.write_bytes(raw)
        parent=reference.checked_lock()['source_locks'][0]['path'];path=root/parent;path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_wrappers_preserve_unsigned_int_and_unsigned_long_actual_abi(self):
        expected={}
        for width in (8,16,32,64):
            param=b'__u64' if width==64 else b'unsigned int';result=b'unsigned long' if width==64 else b'unsigned int'
            name=str(width).encode()
            self.assertIn(result+b' oracle_hweight'+name+b'('+param+b' value)\n{\n    return __sw_hweight'+name+b'(value);\n}\n',reference.WRAPPERS)
            self.assertIn(b'__typeof__(&__sw_hweight'+name+b'), '+result+b' (*)('+param+b')',reference.WRAPPERS)
            expected['oracle_hweight'+str(width)]=dict(parameters=['unsigned-long-long64' if width==64 else 'unsigned-int32'],
                result='unsigned-long64' if width==64 else 'unsigned-int32')
        self.assertEqual(reference.c_signatures(),expected)
        self.assertEqual(reference.EXPORTS,tuple(expected))
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),4)
        self.assertNotIn(b'popcount',reference.WRAPPERS);self.assertNotIn(b'& 0xff',reference.WRAPPERS.lower())
        self.assertNotIn(b'unsigned char value',reference.WRAPPERS);self.assertNotIn(b'unsigned short value',reference.WRAPPERS)

    def test_original_types_flags_and_non_multiplier_lp64_selection(self):
        unit,_=reference.original_definitions()
        self.assertIn(b'__extension__ typedef unsigned long long __u64;\n',unit)
        self.assertNotIn(b'typedef',reference.PREAMBLE)
        self.assertIn(b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n#endif',unit)
        self.assertIn(b'__CHAR_BIT__ == 8',reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned long) == 8',reference.PREAMBLE)
        self.assertIn(b'__builtin_types_compatible_p(__u64, unsigned long long)',reference.WRAPPERS)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER','-D__LITTLE_ENDIAN=1',
            '-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertFalse(any(x.startswith('-D') and 'FAST_MULTIPLIER' in x for x in flags))

    def test_c_argument_domains_are_not_the_selected_count_domains(self):
        profile=reference.profile()
        for width in (8,16,32,64):
            row=profile['c_profiles']['oracle_hweight'+str(width)]
            self.assertEqual(row['counted_input_bits'],width)
            self.assertEqual(row['argument_domain'],[0,2**(64 if width==64 else 32)-1])
            self.assertEqual(row['result_domain'],[0,width])
            self.assertEqual(row['return_type'],'unsigned long' if width==64 else 'unsigned int')
        self.assertIs(profile['first_three_C_arguments_retain_all_low32_bits'],True)
        self.assertIs(profile['primitive_argument_domain_exhaustively_tested'],False)

    def test_configuration_does_not_claim_other_abi_or_constant_branch(self):
        profile=reference.profile()
        self.assertEqual(profile['BITS_PER_LONG'],64);self.assertIs(profile['CONFIG_64BIT'],True)
        for key in ('CONFIG_ARCH_HAS_FAST_MULTIPLIER','fast_multiplier_branch_executed','native_ilp32_abi_executed',
            'algorithm_substitution','compile_time_constant_specialization_qualified'):
            self.assertIs(profile[key],False)
        for key in ('scalar_only','source_and_historical_HIA_unchanged','existing_python_oracle_unchanged','zero_admitted'):
            self.assertIs(profile[key],True)
        self.assertEqual(profile['buffer_arguments'],0)
        self.assertEqual((profile['original_definitions'],profile['unchanged_regions'],profile['original_selected_bytes'],
            profile['original_definition_bytes']),(4,6,1702,1552))

    def test_actual_dependency_gate_rejects_a_substitute_header(self):
        source=self.root/'hweight-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'substitute-hweight.h';other.write_text('#define __sw_hweight64(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_reference_closure_is_independent_of_future_native_campaign(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        for name in [reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_hweight_v2_reference.py','tests/test_linux_hweight_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']:
            self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_hweight_v1.hepta','tests/linux_hweight_v1_reference.py',
            'tests/linux_hweight_native_cases.py','tests/test_linux_hweight_v2_native.py',
            'tests/linux_hweight_v2_cases.py','tests/test_linux_hweight_v2_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        self.assertTrue(all(p.is_file() and p.resolve()==p for p in paths))


if __name__=='__main__':unittest.main()
