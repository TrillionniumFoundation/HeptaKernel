#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original int_sqrt function/type/configuration provenance; no target entry."""
from pathlib import Path
import json,shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_int_sqrt_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='int-sqrt-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_exact_functions_types_macros_and_branch_context(self):
        unit,rows=reference.original_definitions()
        self.assertEqual([r['name'] for r in rows],['__u32','__u64_gnu','u32','u64','BITS_PER_LONG_configuration',
            '__always_inline','__attribute_const__','generic___fls','__fls_generic_route','int_sqrt',
            'int_sqrt64_lp64_declaration_context'])
        self.assertEqual([r['bytes'] for r in rows],[28,48,19,19,102,82,67,598,73,240,165])
        self.assertEqual(sum(r['bytes'] for r in rows),1441)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        old=json.loads((reference.ROOT/'compatibility/native-linux-int-sqrt-v1-linux-source-lock.json').read_bytes())
        for name in ('int_sqrt','int_sqrt64_lp64_inline'):
            self.assertIn(old['definitions'][name]['text'].encode(),unit)
        self.assertNotIn(old['definitions']['int_sqrt64_ilp32']['text'].encode(),unit)
        self.assertIn(old['declaration_context']['text'].encode(),unit)

    def test_all_seventeen_inherited_files_plus_original_annotations(self):
        lock=reference.checked_lock();observed=reference.original_sources()
        inherited=json.loads((reference.ROOT/'compatibility/native-linux-int-sqrt-v1-linux-source-lock.json').read_bytes())
        names={r['local_path'] for r in lock['files']}
        self.assertEqual(names,{r['local_path'] for r in inherited['files']}|{reference.ATTR})
        self.assertEqual(len(names),18);self.assertEqual(observed['file_count'],18)
        attr=next(r for r in lock['files'] if r['local_path']==reference.ATTR)
        self.assertEqual(attr['repository'],'gregkh/linux')
        self.assertEqual(attr['git_blob'],'476c4c560d1743724638ac328bf6d3b3a08b23cf')
        for row in lock['files']:
            self.assertEqual(row['commit'],reference.COMMIT)
            self.assertEqual(row['repository'],'gregkh/linux' if row['local_path']==reference.ATTR else 'torvalds/linux')
        root=self.original_copy();path=root/'tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)

    def test_original_sqrt_loop_and_unselected_ilp32_are_both_immutable(self):
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        changed=raw.replace(b'if (x >= b)',b'if (x > b)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        changed=raw.replace(b'if (x <= ULONG_MAX)',b'if (x < ULONG_MAX)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_generic_bit_scan_and_macro_route_are_immutable(self):
        root=self.original_copy();path=root/reference.FLS;raw=path.read_bytes()
        changed=raw.replace(b'num -= 32;',b'num -= 31;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        changed=raw.replace(b'#define __fls(word) generic___fls(word)',b'#define __fls(word) __builtin_clzl(word)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_typedef_and_annotation_headers_are_immutable(self):
        root=self.original_copy();path=root/'tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h';raw=path.read_bytes()
        changed=raw.replace(b'__extension__ typedef unsigned long long __u64;',b'__extension__ typedef unsigned int __u64;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw);path=root/reference.ATTR;raw=path.read_bytes()
        changed=raw.replace(b'inline __attribute__((__always_inline__))',b'inline',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_and_both_ancestral_locks_cannot_change(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned int_sqrt source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        for row in reference.checked_lock()['source_locks']:
            path=root/row['path'];raw=path.read_bytes();path.write_bytes(raw+b'\n')
            with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)
            path.write_bytes(raw)

    def test_true_mixed_result_abis_and_arithmetic_free_bridges(self):
        self.assertEqual(reference.EXPORTS,('oracle_int_sqrt32','oracle_int_sqrt64'))
        self.assertEqual(reference.c_signatures(),{
            'oracle_int_sqrt32':dict(result='unsigned-long64',parameters=['unsigned-int32']),
            'oracle_int_sqrt64':dict(result='unsigned-int32',parameters=['unsigned-long-long64'])})
        bodies=[(b'unsigned long oracle_int_sqrt32(unsigned int value)',b'    return int_sqrt(value);'),
                (b'u32 oracle_int_sqrt64(u64 value)',b'    return int_sqrt64(value);')]
        for signature,statement in bodies:
            expected=signature+b'\n{\n'+statement+b'\n}\n'
            self.assertIn(expected,reference.WRAPPERS)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),2)
        self.assertIn(b'__typeof__(&int_sqrt), unsigned long (*)(unsigned long)',reference.WRAPPERS)
        self.assertIn(b'__typeof__(&int_sqrt64), u32 (*)(u64)',reference.WRAPPERS)
        self.assertIn(b'__typeof__(generic___fls(1UL)), unsigned int',reference.WRAPPERS)

    def test_original_types_configuration_and_isolated_flags(self):
        unit,_=reference.original_definitions()
        for exact in (b'typedef unsigned int __u32;\n',b'__extension__ typedef unsigned long long __u64;\n',
                      b'typedef __u32 u32;\n',b'typedef __u64 u64;\n'):
            self.assertIn(exact,unit)
        self.assertNotIn(b'typedef',reference.PREAMBLE)
        self.assertIn(b'__CHAR_BIT__ == 8',reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned long) == 8',reference.PREAMBLE)
        self.assertIn(b'__builtin_types_compatible_p(u64, unsigned long long)',reference.WRAPPERS)
        self.assertIn(b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n#endif',unit)
        self.assertIn(b'#ifndef __HAVE_ARCH___FLS\n#define __fls(word) generic___fls(word)\n#endif',unit)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_64BIT=1','-U__HAVE_ARCH___FLS','-D__LITTLE_ENDIAN=1',
            '-U__BIG_ENDIAN','-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)

    def test_lp64_value_profiles_do_not_claim_ilp32_execution(self):
        profile=reference.profile();self.assertEqual(profile['BITS_PER_LONG'],64)
        self.assertIs(profile['CONFIG_64BIT'],True);self.assertIs(profile['__HAVE_ARCH___FLS'],False)
        self.assertIs(profile['native_ilp32_abi_executed'],False)
        self.assertIs(profile['ilp32_out_of_line_definition_selected'],False)
        self.assertIs(profile['scalar_only'],True);self.assertEqual(profile['buffer_arguments'],0)
        self.assertIs(profile['source_and_historical_HIA_unchanged'],True)
        self.assertIs(profile['existing_python_oracle_unchanged'],True)
        self.assertIs(profile['algorithm_substitution'],False)
        self.assertIs(profile['primitive_argument_domain_exhaustively_tested'],False)
        self.assertEqual(profile['original_definitions'],3)
        self.assertEqual(profile['unchanged_regions'],11)
        self.assertEqual(profile['original_selected_bytes'],1441)
        self.assertEqual(profile['original_definition_bytes'],903)
        a=profile['c_profiles']['oracle_int_sqrt32'];b=profile['c_profiles']['oracle_int_sqrt64']
        self.assertEqual((a['argument_domain'],a['result_domain']),([0,2**32-1],[0,65535]))
        self.assertEqual((b['argument_domain'],b['result_domain']),([0,2**64-1],[0,2**32-1]))

    def test_zero_one_return_before_undefined_zero_bit_scan(self):
        lock=reference.checked_lock();body=next(r['text'] for r in lock['definitions'] if r['name']=='int_sqrt')
        self.assertLess(body.index('if (x <= 1)'),body.index('__fls(x)'))
        self.assertEqual(body[body.index('if (x <= 1)'):body.index('m = 1UL')],'if (x <= 1)\n\t\treturn x;\n\n\t')
        self.assertIs(reference.profile()['zero_and_one_return_before_bit_scan'],True)

    def test_actual_dependency_gate_rejects_substitute_bit_scan_header(self):
        source=self.root/'int-sqrt-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'replacement-fls.h';other.write_text('#define __fls(x) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_reference_closure_is_independent_of_future_native_campaign(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),18);self.assertEqual(len(lock['source_locks']),2)
        paths=set(reference.source_paths())
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_int_sqrt_v2_reference.py','tests/test_linux_int_sqrt_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in names:self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_int_sqrt_v1.hepta','tests/linux_int_sqrt_v1_reference.py',
            'tests/linux_int_sqrt_native_cases.py','tests/test_linux_int_sqrt_v2_native.py',
            'tests/linux_int_sqrt_v2_cases.py','tests/test_linux_int_sqrt_v2_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
