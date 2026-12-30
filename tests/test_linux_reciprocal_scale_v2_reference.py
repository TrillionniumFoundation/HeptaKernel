#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact reciprocal_scale type/function provenance and real uint32 ABI; no targets."""
from pathlib import Path
import shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_reciprocal_scale_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='reciprocal-scale-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_original_function_and_four_typedefs_are_exact(self):
        unit,rows=reference.original_definitions()
        self.assertEqual([row['name'] for row in rows],['__u32','__u64_gnu','u32','u64','reciprocal_scale'])
        self.assertEqual([row['kind'] for row in rows],['type','type','type','type','definition'])
        self.assertEqual(sum(row['bytes'] for row in rows),214)
        self.assertEqual(rows[-1]['bytes'],100)
        self.assertEqual(rows[-1]['sha256'],'740622a99d0b9c4337eaf078248f7458f15242a515e5f1abf2cdbbb5c55f9369')
        self.assertEqual(rows[-1]['first_line'],194)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        self.assertIn(b'return (u32)(((u64) val * ep_ro) >> 32);',unit)
        self.assertEqual(unit.count(b'static inline u32 reciprocal_scale('),1)

    def test_complete_unselected_source_remains_bound(self):
        root=self.original_copy();path=root/'tests/linux_reference/hweight_locked/include/uapi/linux/types.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_widening_cast_cannot_be_removed(self):
        root=self.original_copy();path=root/reference.MATH;raw=path.read_bytes()
        changed=raw.replace(b'((u64) val * ep_ro)',b'(val * ep_ro)',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_original_typedef_cannot_be_narrowed(self):
        root=self.original_copy();path=root/'tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h';raw=path.read_bytes()
        changed=raw.replace(b'__extension__ typedef unsigned long long __u64;',b'__extension__ typedef unsigned int __u64;',1)
        self.assertNotEqual(changed,raw);path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_dedicated_and_ancestral_locks_cannot_change(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned reciprocal_scale source lock changed'):reference.original_sources(root)
        path.write_bytes(raw)
        path=root/reference.checked_lock()['source_locks'][0]['path'];path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_true_unsigned32_bridge_has_no_substitute_arithmetic(self):
        self.assertEqual(reference.EXPORTS,('oracle_reciprocal_scale',))
        self.assertEqual(reference.c_signatures(),{
            'oracle_reciprocal_scale':dict(result='unsigned-int32',parameters=['unsigned-int32','unsigned-int32'])})
        self.assertIn(b'u32 oracle_reciprocal_scale(u32 val, u32 ep_ro)',reference.WRAPPERS)
        self.assertIn(b'return reciprocal_scale(val, ep_ro);',reference.WRAPPERS)
        self.assertIn(b'__typeof__(&reciprocal_scale), u32 (*)(u32, u32)',reference.WRAPPERS)
        body=reference.WRAPPERS.split(b'\n{',1)[1]
        self.assertEqual(body,b'\n    return reciprocal_scale(val, ep_ro);\n}\n')
        for forbidden in (b'if (',b'for (',b'while (',b'>>',b'<<',b' & ',b' * '):self.assertNotIn(forbidden,body)
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),1)

    def test_gnu_original_types_and_isolated_compiler_flags(self):
        unit,_=reference.original_definitions()
        for exact in (b'typedef unsigned int __u32;\n',b'__extension__ typedef unsigned long long __u64;\n',
                      b'typedef __u32 u32;\n',b'typedef __u64 u64;\n'):
            self.assertIn(exact,unit)
        self.assertNotIn(b'typedef',reference.PREAMBLE)
        self.assertIn(b'__CHAR_BIT__ == 8',reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned long long) == 8',reference.PREAMBLE)
        self.assertIn(b'(u64)-1 == 18446744073709551615ULL',reference.WRAPPERS)
        self.assertIn(b'__builtin_types_compatible_p(u32, unsigned int)',reference.WRAPPERS)
        flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-nostdinc','-nostdlib',
            '-ffreestanding','-fno-builtin','-fvisibility=hidden','-fno-strict-aliasing','-fno-strict-overflow',
            '-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)

    def test_scalar_value_profile_and_zero_endpoint_are_explicit(self):
        profile=reference.profile()
        self.assertEqual(profile['original_parameter_types'],['u32','u32'])
        self.assertEqual(profile['original_return_type'],'u32')
        self.assertEqual(profile['c_argument_domain'],[0,4294967295])
        self.assertEqual(profile['c_result_domain'],[0,4294967294])
        self.assertEqual(profile['C_abi_result'],'unsigned-int32')
        self.assertEqual(profile['zero_endpoint_result'],0)
        self.assertIs(profile['zero_endpoint_admitted'],True)
        self.assertIs(profile['scalar_only'],True);self.assertEqual(profile['buffer_arguments'],0)
        self.assertIs(profile['source_and_historical_HIA_unchanged'],True)
        self.assertIs(profile['existing_python_oracle_unchanged'],True)
        self.assertIs(profile['algorithm_substitution'],False)
        self.assertIs(profile['primitive_argument_pairs_exhaustively_tested'],False)
        self.assertEqual(profile['original_definitions'],1)
        self.assertEqual(profile['unchanged_regions'],5)
        self.assertEqual(profile['original_selected_bytes'],214)
        self.assertEqual(profile['original_definition_bytes'],100)

    def test_actual_dependency_gate_rejects_substituted_type_header(self):
        source=self.root/'reciprocal-scale-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'replacement-types.h';other.write_text('typedef unsigned int u64;\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_complete_closure_excludes_historical_and_future_qualification(self):
        lock=reference.checked_lock();self.assertEqual(len(lock['files']),9);self.assertEqual(len(lock['source_locks']),1)
        self.assertEqual(lock['repository'],'torvalds/linux')
        paths=set(reference.source_paths())
        names=[reference.LOCK,*[row['path'] for row in lock['source_locks']],*[row['local_path'] for row in lock['files']],
            'tests/linux_reciprocal_scale_v2_reference.py','tests/test_linux_reciprocal_scale_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']
        for name in names:self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_reciprocal_scale_v1.hepta','tests/linux_reciprocal_scale_v1_reference.py',
            'tests/linux_reciprocal_scale_native_cases.py','tests/test_linux_reciprocal_scale_v2_native.py'):
            self.assertNotIn(reference.ROOT/name,paths)


if __name__=='__main__':unittest.main()
