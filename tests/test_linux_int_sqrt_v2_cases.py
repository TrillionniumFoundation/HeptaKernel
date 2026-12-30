#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer-square expectations and unchanged corpus/ABI checks."""
from pathlib import Path
from collections import Counter
import hashlib,json,math,os,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_int_sqrt_v2_cases as catalog
import linux_int_sqrt_native_cases as original
import author_linux_int_sqrt_v2 as author

ROOT=Path(__file__).resolve().parents[1]
U32=4294967295
MASK=18446744073709551615
S32='native_linux_int_sqrt32_v1'
S64='native_linux_int_sqrt64_v1'


def independent_value(entry,value):
    assert type(value) is int and 0<=value<=MASK and entry in (S32,S64)
    normalized=value%4294967296 if entry==S32 else value
    result=math.isqrt(normalized)
    assert result*result<=normalized<(result+1)*(result+1)
    return result


class ScalarCases(unittest.TestCase):
    def test_all_original_labels_raw_values_order_and_repetitions_remain(self):
        previous=original.selected_cases();current=list(catalog.cases())
        self.assertEqual(len(previous),15362);self.assertEqual(len(current),15362)
        self.assertEqual(len({r['id'] for r in current}),15362)
        self.assertEqual(current,[dict(id=r['id'],entry=r['entry'],value=r['args'][0]) for r in previous])
        before=Counter((r['entry'],r['args']) for r in previous)
        after=Counter((r['entry'],(r['value'],)) for r in current)
        self.assertEqual(before,after);self.assertEqual(len(after),14542)
        self.assertEqual(sum(after.values())-len(after),820)
        self.assertEqual(Counter(r['entry'] for r in current),{S32:7681,S64:7681})
        self.assertTrue(all(set(r)=={'id','entry','value'} for r in current))

    def test_entire_catalog_matches_independent_integer_square_brackets(self):
        for row in catalog.cases():
            value,entry=row['value'],row['entry'];expected=independent_value(entry,value)
            observed=catalog.model(row)
            self.assertEqual(observed,dict(return_u64=expected,
                original_c_args=[value%4294967296 if entry==S32 else value],
                original_c_return=expected,original_c_return_type='unsigned long' if entry==S32 else 'u32'))
            self.assertIs(type(observed['return_u64']),int)
            self.assertIs(type(observed['original_c_return']),int)
            self.assertLessEqual(0,expected);self.assertLessEqual(expected,65535 if entry==S32 else U32)

    def test_literal_zero_one_perfect_square_and_full_width_boundaries(self):
        literals=[(0,0,0),(1,1,1),(2,1,1),(3,1,1),(4,2,2),(8,2,2),(9,3,3),
            (65535,255,255),(65536,256,256),(U32,65535,65535),(1<<32,0,65536),
            ((1<<32)+4,2,65536),(1<<63,0,3037000499),(MASK,65535,U32),
            (18446744065119617025,1,U32)]
        for value,small,large in literals:
            for entry,result in ((S32,small),(S64,large)):
                self.assertEqual(catalog.model(catalog.case('literal',entry,value))['return_u64'],result)
                self.assertEqual(independent_value(entry,value),result)

    def test_all_65536_small_arguments_in_both_model_profiles(self):
        root=0
        for value in range(65536):
            if (root+1)*(root+1)<=value:root+=1
            for entry in (S32,S64):
                result=catalog.model(catalog.case('small-model-only',entry,value))
                self.assertEqual(result['return_u64'],root)
        self.assertEqual(root,255)

    def test_square_predecessors_and_successors_across_both_domains(self):
        for entry,limit in ((S32,65535),(S64,U32)):
            roots=sorted({0,1,2,3,255,256,257,limit-1,limit}|{(1<<k)+d for k in range(1,33) for d in (-1,0,1) if 0<=(1<<k)+d<=limit})
            for root in roots:
                for delta in (-1,0,1):
                    value=root*root+delta
                    if not 0<=value<=(U32 if entry==S32 else MASK):continue
                    result=catalog.model(catalog.case('square-edge',entry,value))['return_u64']
                    self.assertEqual(result,math.isqrt(value))
                    self.assertLessEqual(result*result,value)
                    self.assertLess(value,(result+1)*(result+1))

    def test_only_sqrt32_converts_the_high_raw_carrier(self):
        lows=(0,1,2,4,65535,65536,2147483648,U32)
        highs=(0,1<<32,1<<63,U32<<32)
        for low in lows:
            for high in highs:
                value=high|low
                a=catalog.model(catalog.case('carrier32',S32,value))
                b=catalog.model(catalog.case('carrier64',S64,value))
                self.assertEqual(a['original_c_args'],[low]);self.assertEqual(b['original_c_args'],[value])
                self.assertEqual(a['return_u64'],math.isqrt(low));self.assertEqual(b['return_u64'],math.isqrt(value))
                self.assertEqual((a['original_c_return_type'],b['original_c_return_type']),('unsigned long','u32'))

    def test_noncanonical_input_or_schema_is_refused(self):
        for entry in (S32,S64):
            for bad in (-1,1<<64,True,False,1.0,'1',None):
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',entry,bad)
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.model(dict(id='bad',entry=entry,value=bad))
        for bad in ('',None,True,S32+'x'):
            with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',bad,0)
        with self.assertRaises(AssertionError):catalog.model(dict(id='bad',entry=S32,value=0,extra=0))

    def test_eight_actual_wrong_sources_have_independent_literal_witnesses(self):
        expected={'sqrt32-not-normalized':65535,'sqrt64-truncated':0,
            'sqrt32-initial-power-too-small':32767,'sqrt64-initial-power-too-small':2147483647,
            'sqrt32-strict-comparison':1,'sqrt64-strict-comparison':65535,
            'sqrt32-return-plus-one':1,'sqrt64-return-plus-one':4294967296}
        source=(ROOT/'src/linux_int_sqrt_v1.hepta').read_text();rows=list(catalog.variants(source))
        self.assertEqual(len(rows),8);self.assertEqual({n for n,_,_ in rows},set(expected))
        self.assertEqual(len({changed for _,changed,_ in rows}),8)
        def function(text,entry):
            start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n')
            return text[start:end]
        for name,changed,witness in rows:
            entry=witness['entry'];other=S64 if entry==S32 else S32
            self.assertNotEqual(source,changed)
            self.assertEqual(function(source,other),function(changed,other))
            self.assertEqual(changed.count('\nfn '),2)
            self.assertEqual(changed.count('\nblock '),source.count('\nblock '))
            self.assertEqual(changed.count('\nend\n'),2)
            observed=catalog.incorrect_outcome(name,witness);correct=catalog.model(witness)
            self.assertEqual(observed['return_u64'],expected[name])
            self.assertNotEqual(observed['return_u64'],correct['return_u64'])
            for field in ('original_c_args','original_c_return','original_c_return_type'):
                self.assertEqual(observed[field],correct[field])
            self.assertEqual(correct['return_u64'],independent_value(entry,witness['value']))
        self.assertGreater(expected['sqrt64-return-plus-one'],U32)

    def test_all_original_source_author_oracle_and_corpus_bytes_are_pinned(self):
        for name,expected in author.PINS.items():
            raw=(ROOT/name).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)
        source=(ROOT/'src/linux_int_sqrt_v1.hepta').read_bytes()
        self.assertEqual(len(source),2668)
        self.assertEqual(hashlib.sha256(source).hexdigest(),'1dbe4c548de3912efe000a15180dc6544de6aac41891359d63d4250764ef2549')
        self.assertEqual(author.render().encode(),source)
        report=author.check();self.assertEqual(report['status'],'SOURCE_PASS')
        self.assertTrue(report['preserved_legacy_hia_source']);self.assertFalse(report['native_ilp32_abi_executed'])
        self.assertEqual(report['native_calls'],0);self.assertEqual(report['compiler_calls'],0)

    def test_legacy_tampering_is_rejected_before_author_execution(self):
        with tempfile.TemporaryDirectory(prefix='int-sqrt-legacy-binding-') as directory:
            root=Path(directory)
            for name in author.PINS:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((ROOT/name).read_bytes())
            path=root/'src/linux_int_sqrt_v1.hepta';raw=path.read_bytes()
            changed=raw.replace(b'compare.ge(step_x,trial)',b'compare.gt(step_x,trial)',1)
            self.assertNotEqual(changed,raw);path.write_bytes(changed)
            with patch.object(author,'ROOT',root):
                with self.assertRaises(AssertionError):author.legacy()

    def test_new_abi_separates_two_real_c_return_types_from_hia_u64(self):
        abi=json.loads((ROOT/'compatibility/native-linux-int-sqrt-v2-abi.json').read_bytes())
        self.assertEqual(abi,author.ABI)
        self.assertEqual(abi['exports'],{S32:dict(parameters=[1],effects=8),S64:dict(parameters=[1],effects=8)})
        self.assertEqual(abi['public_physical_words'],{S32:1,S64:1})
        self.assertEqual(abi['hia_return_type'],'u64')
        a,b=abi['c_profiles'][S32],abi['c_profiles'][S64]
        self.assertEqual((a['parameter_type'],a['result_type']),('unsigned int','unsigned long'))
        self.assertEqual((b['parameter_type'],b['result_type']),('u64','u32'))
        self.assertEqual((a['actual_unsigned_long_bits'],b['actual_unsigned_long_bits']),(64,64))
        self.assertEqual((a['result_range'],b['result_range']),([0,65535],[0,U32]))
        self.assertIs(abi['native_ilp32_abi_executed'],False)
        self.assertIs(abi['result_is_errno'],False);self.assertIs(abi['result_is_bool'],False)
        self.assertEqual((abi['memory_inputs'],abi['memory_outputs'],abi['retained_mutable_state']),(0,0,0))
        profile=json.loads((ROOT/abi['linux_source_lock']).read_bytes())['profile']
        self.assertIs(profile['native_ilp32_abi_executed'],False)
        self.assertEqual(profile['unsigned_long_bits'],64)
        self.assertIs(abi['existing_hia_source_modified'],False)
        self.assertIs(abi['existing_author_and_oracle_modified'],False)
        self.assertIs(abi['default_runtime_integrated'],False);self.assertEqual(abi['full_linux_acceptance'],'HOLD')

    def test_original_scalar_adapter_keeps_complete_memory_free_plan(self):
        summary=original.corpus_summary()
        self.assertEqual(summary['vectors'],15362);self.assertEqual(summary['unique_case_ids'],15362)
        self.assertEqual(summary['exports'],{S32:7681,S64:7681})
        self.assertEqual(summary['scalar_argument_words'],1);self.assertEqual(summary['output_buffers'],0)
        self.assertEqual(summary['planned_root_span_bytes'],0)
        self.assertEqual(summary['repeated_vector_rows_retained'],820)
        self.assertEqual(summary['unique_entry_argument_vectors'],14542)

    def test_two_actual_hash_seed_processes_preserve_full_plan_and_wrong_values(self):
        script="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import linux_int_sqrt_v2_cases as c
source=Path(sys.argv[2]).read_text()
rows=dict(correct=list(c.cases()),wrong=[dict(name=n,source=t,witness=w,result=c.incorrect_outcome(n,w)) for n,t,w in c.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
        results=[]
        for seed in ('1','987654'):
            result=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT/'tests'),str(ROOT/'src/linux_int_sqrt_v1.hepta')],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,PYTHONHASHSEED=seed),check=True)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$')
            results.append(result.stdout)
        self.assertEqual(*results)


if __name__=='__main__':unittest.main()
