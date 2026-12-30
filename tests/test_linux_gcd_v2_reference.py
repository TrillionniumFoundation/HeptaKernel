#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original GCD fallback provenance and actual unsigned-long ABI; no target entry."""
from pathlib import Path
import json,shutil,sys,tempfile,unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_gcd_v2_reference as reference


class ReferenceProvenance(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='gcd-provenance-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def original_copy(self):
        lock=reference.checked_lock()
        names=[reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']]]
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(reference.ROOT/name,path)
        return self.root

    def test_exact_complete_function_and_original_swap_regions(self):
        unit,rows=reference.original_definitions()
        self.assertEqual([r['name'] for r in rows],['swap','gcd'])
        self.assertEqual([r['bytes'] for r in rows],[86,511]);self.assertEqual(sum(r['bytes'] for r in rows),597)
        for row in rows:
            original=(reference.ROOT/row['parent_path']).read_bytes()
            exact=original[row['original_offset']:row['original_offset']+row['bytes']]
            self.assertEqual(reference.sha(exact),row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']],exact)
            self.assertEqual(original[:row['original_offset']].count(b'\n')+1,row['first_line'])
        parent=json.loads((reference.ROOT/'compatibility/native-linux-gcd-v1-linux-source-lock.json').read_bytes())
        self.assertIn(parent['definitions']['gcd']['text'].encode(),unit)
        self.assertEqual(sum(r['bytes'] for r in rows if r['kind']=='definition'),511)

    def test_all_eighteen_complete_inherited_originals_remain_bound(self):
        lock=reference.checked_lock();observed=reference.original_sources()
        parent=json.loads((reference.ROOT/'compatibility/native-linux-gcd-v1-linux-source-lock.json').read_bytes())
        self.assertEqual({r['local_path'] for r in lock['files']},{r['local_path'] for r in parent['files']})
        self.assertEqual(len(lock['files']),18);self.assertEqual(observed['file_count'],18)
        self.assertEqual(len(lock['source_locks']),1)
        for row in lock['files']:
            self.assertEqual(row['commit'],reference.COMMIT);self.assertEqual(row['repository'],'torvalds/linux')
        root=self.original_copy();path=root/'tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h'
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)

    def test_fallback_algorithm_cannot_be_changed_before_extraction(self):
        root=self.original_copy();path=root/reference.SOURCE;raw=path.read_bytes()
        definition=reference.checked_lock()['definitions'][1];offset=definition['byte_offset']
        for before,after in [(b'r &= -r;',b'r |= -r;'),(b'a -= b;',b'a += b;'),(b'if (a & r)',b'if (a | r)')]:
            tail=raw[offset:];self.assertIn(before,tail);changed=raw[:offset]+tail.replace(before,after,1)
            path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)
        path.write_bytes(raw);self.assertEqual(reference.original_sources(root)['file_count'],18)

    def test_original_swap_macro_is_not_a_rewritten_dependency(self):
        root=self.original_copy();path=root/reference.SWAP;raw=path.read_bytes()
        exact=reference.checked_lock()['definitions'][0]['text'].encode()
        self.assertIn(b'do { typeof(a) __tmp = (a); (a) = (b); (b) = __tmp; } while (0)',exact)
        self.assertIn(exact,reference.original_definitions()[0])
        changed=raw.replace(exact,exact.replace(b'(b) = __tmp',b'(b) = 0'),1);self.assertNotEqual(raw,changed)
        path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_unselected_efficient_branch_and_static_key_context_remain_exact(self):
        unit,_=reference.original_definitions();full=(reference.ROOT/reference.SOURCE).read_bytes()
        self.assertIn(b'#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)\n\tif (static_branch_likely(&efficient_ffs_key))\n\t\treturn binary_gcd(a, b);\n#endif',unit)
        self.assertIn(b'DEFINE_STATIC_KEY_TRUE(efficient_ffs_key);',full)
        self.assertNotIn(b'static unsigned long binary_gcd(',unit)
        root=self.original_copy();path=root/reference.SOURCE
        for before,after in [(b'b >>= __ffs(b);',b'b >>= 1;'),(b'DEFINE_STATIC_KEY_TRUE',b'DEFINE_STATIC_KEY_FALSE')]:
            changed=full.replace(before,after,1);self.assertNotEqual(full,changed);path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_definitions(root)

    def test_lock_and_ancestor_tampering_are_refused_before_copy(self):
        root=self.original_copy();path=root/reference.LOCK;raw=path.read_bytes();path.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'Pinned gcd source lock changed'):reference.original_definitions(root)
        path.write_bytes(raw);name=reference.checked_lock()['source_locks'][0]['path'];path=root/name
        path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'Ancestral source lock differs'):reference.original_sources(root)

    def test_actual_wrappers_both_have_two_unsigned_long64_arguments_and_result(self):
        expected={}
        for width in (32,64):
            declaration=b'unsigned long oracle_gcd'+str(width).encode()+b'(unsigned long left, unsigned long right)\n{\n    return gcd(left, right);\n}\n'
            self.assertIn(declaration,reference.WRAPPERS)
            expected['oracle_gcd'+str(width)]=dict(parameters=['unsigned-long64','unsigned-long64'],result='unsigned-long64')
        self.assertIn(b'__typeof__(&gcd), unsigned long (*)(unsigned long, unsigned long)',reference.WRAPPERS)
        self.assertEqual(reference.c_signatures(),expected);self.assertEqual(reference.EXPORTS,tuple(expected))
        self.assertEqual(reference.WRAPPERS.count(b'__attribute__((visibility("default")))'),2)
        self.assertEqual(reference.WRAPPERS.count(b'return gcd(left, right);'),2)
        for token in (b'left &',b'right &',b'unsigned int left',b'unsigned int right',b'%',b'while ('):
            self.assertNotIn(token,reference.WRAPPERS)

    def test_flags_select_only_original_fallback_lp64_and_real_types(self):
        unit,_=reference.original_definitions();flags=reference.compile_argv('/usr/bin/gcc',self.root,1)
        for flag in ('-std=gnu11','-DCONFIG_CPU_NO_EFFICIENT_FFS=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
            '-nostdinc','-nostdlib','-ffreestanding','-fno-builtin','-fvisibility=hidden',
            '-fno-strict-aliasing','-fno-strict-overflow','-Wl,--no-undefined','-MD'):
            self.assertIn(flag,flags)
        self.assertNotIn('-UCONFIG_CPU_NO_EFFICIENT_FFS',flags)
        self.assertFalse(any(x.startswith('-m32') for x in flags))
        self.assertIn(b'CONFIG_CPU_NO_EFFICIENT_FFS != 1',reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned long) == 8',reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned int) == 4',reference.PREAMBLE)
        self.assertIn(b'__CHAR_BIT__ == 8',reference.PREAMBLE)
        self.assertNotIn(b'typedef',reference.PREAMBLE)
        self.assertIn(b'(unsigned long)-1 == 18446744073709551615UL',unit)

    def test_value_profiles_do_not_claim_an_ilp32_machine_abi(self):
        profile=reference.profile()
        self.assertEqual(profile['CONFIG_CPU_NO_EFFICIENT_FFS'],1)
        self.assertEqual(profile['unsigned_long_bits'],64);self.assertEqual(profile['unsigned_int_bits'],32)
        for width in (32,64):
            row=profile['c_profiles']['oracle_gcd'+str(width)]
            self.assertEqual(row['C_abi_parameters'],['unsigned-long64','unsigned-long64'])
            self.assertEqual(row['C_abi_result'],'unsigned-long64')
            self.assertEqual(row['actual_argument_domain'],[0,2**64-1])
            self.assertEqual(row['selected_argument_domain'],[0,2**width-1])
            self.assertEqual(row['result_domain'],[0,2**width-1]);self.assertEqual(row['selected_value_bits'],width)
        for key in ('native_ilp32_abi_executed','efficient_ffs_branch_executed','static_key_state_executed',
                    'algorithm_substitution','compile_time_constant_specialization_qualified','primitive_argument_domain_exhaustively_tested'):
            self.assertIs(profile[key],False)
        for key in ('scalar_only','zero_admitted','low32_selection_at_call_boundary','source_and_historical_HIA_unchanged','existing_python_oracle_unchanged'):
            self.assertIs(profile[key],True)
        self.assertEqual((profile['original_definitions'],profile['unchanged_regions'],profile['original_selected_bytes'],profile['original_definition_bytes']),(1,2,597,511))

    def test_actual_dependency_gate_rejects_a_substitute_header(self):
        source=self.root/'gcd-reference.c';source.write_bytes(reference.original_definitions()[0])
        depfile=self.root/'reference.d';depfile.write_text('reference.so: '+str(source)+'\n')
        observed=reference.common.dependency_binding(depfile,source,self.root)
        self.assertEqual(observed['inputs'],{source.name:reference.identity(source)})
        other=self.root/'substitute-gcd.h';other.write_text('#define gcd(a,b) 0\n')
        depfile.write_text('reference.so: '+str(source)+' '+str(other)+'\n')
        with self.assertRaises(ValueError):reference.common.dependency_binding(depfile,source,self.root)

    def test_original_modes_and_direct_paths_are_required(self):
        root=self.original_copy();path=root/reference.SOURCE;path.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'Complete pinned original differs'):reference.original_sources(root)
        path.chmod(0o644);data=path.read_bytes();replacement=self.root/'relocated-gcd.c';replacement.write_bytes(data)
        path.unlink();path.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError,'Indirect or duplicate original path'):reference.original_sources(root)

    def test_reference_closure_is_independent_of_future_native_campaign(self):
        lock=reference.checked_lock();paths=set(reference.source_paths())
        for name in [reference.LOCK,*[r['path'] for r in lock['source_locks']],*[r['local_path'] for r in lock['files']],
            'tests/linux_gcd_v2_reference.py','tests/test_linux_gcd_v2_reference.py',
            'tests/linux_bcmp_v1_reference.py','tests/hia_primitives_native.py','tools/runtime_build_processes.py']:
            self.assertIn(reference.ROOT/name,paths)
        for name in ('src/linux_gcd_v1.hepta','tests/linux_gcd_v1_reference.py','tests/linux_gcd_native_cases.py',
                     'tests/test_linux_gcd_v2_native.py','tests/linux_gcd_v2_cases.py','tests/test_linux_gcd_v2_cases.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        self.assertTrue(all(p.is_file() and p.resolve()==p for p in paths))


if __name__=='__main__':unittest.main()
