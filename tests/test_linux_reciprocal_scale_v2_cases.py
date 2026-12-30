#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent scalar expectations and preservation checks; no target execution."""
from pathlib import Path
from collections import Counter
from itertools import product
import hashlib,json,os,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_reciprocal_scale_v2_cases as catalog
import linux_reciprocal_scale_native_cases as original
import author_linux_reciprocal_scale_v2 as author

ROOT=Path(__file__).resolve().parents[1]
U32=4294967295
MASK=18446744073709551615


def independent_value(left,right):
    assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
    a=divmod(left,4294967296)[1];b=divmod(right,4294967296)[1]
    return (a*b)//4294967296


class ScalarCases(unittest.TestCase):
    def test_all_original_labels_raw_pairs_order_and_duplicate_stimuli_remain(self):
        previous=original.selected_cases();current=list(catalog.cases())
        self.assertEqual(len(previous),8097);self.assertEqual(len(current),8097)
        self.assertEqual(len({row['id'] for row in current}),8097)
        self.assertEqual(current,[dict(id=row['id'],entry=row['entry'],left=row['args'][0],right=row['args'][1]) for row in previous])
        before=Counter(row['args'] for row in previous)
        after=Counter((row['left'],row['right']) for row in current)
        self.assertEqual(before,after);self.assertGreater(sum(after.values()),len(after))
        for row in current:
            self.assertEqual(set(row),{'id','entry','left','right'})
            self.assertEqual(row['entry'],'native_linux_reciprocal_scale_v1')

    def test_complete_catalog_matches_independent_whole_product(self):
        high_words=0
        for row in catalog.cases():
            left,right=row['left'],row['right'];expected=independent_value(left,right)
            observed=catalog.model(row)
            self.assertEqual(observed,dict(return_u64=expected,original_c_args=[left%4294967296,right%4294967296],original_c_return_u32=expected))
            self.assertIs(type(observed['return_u64']),int);self.assertIs(type(observed['original_c_return_u32']),int)
            self.assertLessEqual(0,expected);self.assertLessEqual(expected,4294967294)
            high_words+=int(left>U32)+int(right>U32)
        self.assertEqual(high_words,5632)

    def test_independent_literal_zero_endpoint_carries_and_maximum(self):
        literals=[(0,0,0),(0,U32,0),(U32,0,0),(1,U32,0),(2,U32,1),(U32,U32,4294967294),
            (2147483648,2,1),(2147483648,2147483648,1073741824),(MASK,MASK,4294967294),(1<<32,MASK,0),
            (MASK,1<<32,0),((1<<63)|U32,(1<<32)|(U32-1),4294967293)]
        for index,(left,right,value) in enumerate(literals):
            row=catalog.case('literal/'+str(index),left,right)
            self.assertEqual(catalog.model(row)['return_u64'],value)
            self.assertEqual(independent_value(left,right),value)

    def test_all_65536_upper_byte_pairs_use_nontrivial_data_results(self):
        for left,right in product(range(256),repeat=2):
            row=catalog.case('byte-pair',(0xA5A5A5A5<<32)|(left<<24),(0x5A5A5A5A<<32)|(right<<24))
            self.assertEqual(catalog.model(row)['return_u64'],left*right*65536)

    def test_high_words_are_independently_ignored_at_the_c_boundary(self):
        lows=(0,1,2,65535,65536,2147483648,4294967294,4294967295)
        highs=(0,1<<32,1<<63,U32<<32)
        for left,right,a,b in product(lows,lows,highs,highs):
            row=catalog.case('carrier',a|left,b|right);result=catalog.model(row)
            self.assertEqual(result['original_c_args'],[left,right])
            self.assertEqual(result['return_u64'],(left*right)//4294967296)
            self.assertEqual((row['left'],row['right']),(a|left,b|right))

    def test_noncanonical_unsigned64_arguments_are_refused(self):
        for bad in (-1,1<<64,True,False,1.0,'1',None):
            for index in (0,1):
                pair=[1,1];pair[index]=bad
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',*pair)
                row=dict(id='bad',entry=catalog.EXPORT,left=pair[0],right=pair[1])
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.model(row)

    def test_all_eight_wrong_subjects_have_literal_u64_witnesses(self):
        expected={'left-not-normalized':4294967295,'right-not-normalized':4294967295,'shift31':8589934588,
            'shift33':2147483647,'return-low32':1,'add-instead-of-multiply':1,'product-wrap32':0,'result-high-bit-dropped':2147483646}
        source=(ROOT/'src/linux_reciprocal_scale_v1.hepta').read_text();rows=list(catalog.variants(source))
        self.assertEqual(len(rows),8);self.assertEqual({name for name,_,_ in rows},set(expected))
        self.assertEqual(len({changed for _,changed,_ in rows}),8)
        for name,changed,witness in rows:
            self.assertNotEqual(source,changed)
            self.assertEqual(changed.count('\nfn '),1);self.assertEqual(changed.count('\nblock '),1)
            self.assertEqual(changed.count('  ret(result)\n'),1)
            observed=catalog.incorrect_outcome(name,witness);correct=catalog.model(witness)
            self.assertEqual(observed['return_u64'],expected[name])
            self.assertNotEqual(observed['return_u64'],correct['return_u64'])
            self.assertEqual(observed['original_c_args'],correct['original_c_args'])
            self.assertEqual(observed['original_c_return_u32'],correct['original_c_return_u32'])
            self.assertEqual(correct['return_u64'],independent_value(witness['left'],witness['right']))
        self.assertGreater(expected['shift31'],U32)
        self.assertEqual(expected['left-not-normalized'],U32)
        self.assertEqual(expected['right-not-normalized'],U32)

    def test_unchanged_existing_hia_and_python_oracle_are_pinned(self):
        for name,expected in author.PINS.items():
            raw=(ROOT/name).read_bytes()
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)
        source=(ROOT/'src/linux_reciprocal_scale_v1.hepta').read_bytes()
        self.assertEqual(len(source),527)
        self.assertEqual(hashlib.sha256(source).hexdigest(),'05e254a49637f1eb7ac9e7182d61966a12040f3743bb66014935face63c9c14c')
        self.assertEqual(author.render().encode(),source)
        self.assertIn(b'normalized_left:u64 = bit.and(left,word_mask)',source)
        self.assertIn(b'normalized_right:u64 = bit.and(right,word_mask)',source)
        self.assertIn(b'product:u64 = int.mul.wrap(normalized_left,normalized_right)',source)
        self.assertIn(b'shift:u64 = const() {"value":32}',source)
        report=author.check();self.assertEqual(report['status'],'SOURCE_PASS')
        self.assertTrue(report['preserved_legacy_hia_source'])
        self.assertEqual(report['native_calls'],0);self.assertEqual(report['compiler_calls'],0)

    def test_changed_legacy_source_is_rejected_before_author_execution(self):
        with tempfile.TemporaryDirectory(prefix='reciprocal-legacy-binding-') as directory:
            root=Path(directory)
            for name in author.PINS:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((ROOT/name).read_bytes())
            source=root/'src/linux_reciprocal_scale_v1.hepta'
            source.write_bytes(source.read_bytes().replace(b'4294967295',b'2147483647'))
            with patch.object(author,'ROOT',root):
                with self.assertRaises(AssertionError):author.legacy()

    def test_new_abi_separates_hia_u64_data_from_true_c_u32(self):
        abi=json.loads((ROOT/'compatibility/native-linux-reciprocal-scale-v2-abi.json').read_text())
        self.assertEqual(abi,author.ABI)
        self.assertEqual(abi['exports'],{'native_linux_reciprocal_scale_v1':dict(parameters=[1,1],effects=8)})
        self.assertEqual(abi['public_physical_words'],2)
        self.assertEqual(abi['hia_return_type'],'u64');self.assertEqual(abi['original_c_return_type'],'u32')
        self.assertEqual(abi['maximum_exact_product'],18446744065119617025)
        self.assertEqual(abi['result_range'],[0,4294967294]);self.assertEqual(abi['zero_endpoint_returns'],0)
        self.assertIs(abi['result_is_errno'],False);self.assertIs(abi['result_is_bool'],False)
        self.assertEqual(abi['memory_inputs'],0);self.assertEqual(abi['memory_outputs'],0)
        self.assertEqual(abi['retained_mutable_state'],0)
        profile=json.loads((ROOT/abi['linux_source_lock']).read_text())['profile']
        self.assertEqual(profile['original_parameter_types'],['u32','u32'])
        self.assertEqual(profile['original_return_type'],'u32')
        self.assertIs(profile['algorithm_substitution'],False)
        self.assertIs(abi['existing_hia_source_modified'],False)
        self.assertIs(abi['existing_author_and_oracle_modified'],False)
        self.assertIs(abi['default_runtime_integrated'],False);self.assertEqual(abi['full_linux_acceptance'],'HOLD')

    def test_existing_scalar_adapter_is_still_the_same_complete_case_source(self):
        summary=original.corpus_summary()
        self.assertEqual(summary['vectors'],8097)
        self.assertEqual(summary['unique_case_ids'],8097)
        self.assertEqual(summary['exports'],{'native_linux_reciprocal_scale_v1':8097})
        self.assertEqual(summary['scalar_argument_words'],2);self.assertEqual(summary['output_buffers'],0)
        self.assertEqual(summary['planned_root_span_bytes'],0)
        self.assertEqual(summary['result_range'],[0,4294967294])
        self.assertGreater(summary['repeated_vector_rows_retained'],0)

    def test_two_actual_python_hash_seeds_preserve_the_whole_plan(self):
        script="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import linux_reciprocal_scale_v2_cases as c
source=Path(sys.argv[2]).read_text()
rows=dict(correct=list(c.cases()),wrong=[dict(name=n,source=t,witness=w,result=c.incorrect_outcome(n,w)) for n,t,w in c.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
        results=[]
        for seed in ('1','987654'):
            environment=dict(os.environ,PYTHONHASHSEED=seed)
            result=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT/'tests'),str(ROOT/'src/linux_reciprocal_scale_v1.hepta')],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=environment,check=True)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$')
            results.append(result.stdout)
        self.assertEqual(*results)


if __name__=='__main__':unittest.main()
