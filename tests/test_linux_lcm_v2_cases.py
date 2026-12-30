#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent LCM functional values, full LP64 C results and preserved source witnesses."""
from pathlib import Path
from collections import Counter
import ast,hashlib,json,math,os,re,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_lcm_v2_cases as catalog
import linux_lcm_native_cases as original
import author_linux_lcm_v2 as author
ROOT=Path(__file__).resolve().parents[1]
U32=(1<<32)-1
MASK=(1<<64)-1
WIDTHS={('native_linux_'+name+str(width)+'_v1'):width for name in ('lcm','lcm_not_zero') for width in (32,64)}
COUNTS=dict(zip(WIDTHS,(7216,7664,7216,7664)))
FUNCTIONS=tuple(WIDTHS)+('lcm_gcd32_v1','lcm_gcd64_v1','lcm_div_u64_v1')

def independent_values(entry,left,right):
    assert entry in WIDTHS and all(type(v) is int and 0<=v<=MASK for v in (left,right))
    modulus=1<<WIDTHS[entry];a,b=left%modulus,right%modulus
    unbounded=math.lcm(a,b);selected=unbounded%modulus;full=unbounded%(1<<64)
    if '_not_zero' in entry:
        if not selected:selected=b if b else a
        if not full:full=b if b else a
    return dict(return_u64=selected,original_c_args=[a,b],original_c_return=full,original_c_return_type='unsigned long')

def function(text,entry):
    start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n')
    return text[start:end]

def source_cfg(text,entry):
    """Read exact block slices and explicit edges, without executing any subject."""
    body=function(text,entry);starts=list(re.finditer(r'(?m)^block ([A-Za-z_]\w*)\(',body))
    assert starts and len({row[1] for row in starts})==len(starts)
    header=body[:starts[0].start()]
    first=re.search(r' entry\(([A-Za-z_]\w*)\)\n$',header);assert first
    blocks={};edges={}
    for index,row in enumerate(starts):
        label=row[1];chunk=body[row.start():starts[index+1].start() if index+1<len(starts) else len(body)]
        blocks[label]=chunk;branches=[]
        for line in chunk.splitlines()[1:]:
            branch=re.fullmatch(r'  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)',line)
            jump=re.fullmatch(r'  jump (\w+)\([^)]*\)',line)
            returned=re.fullmatch(r'  ret\([^)]*\)',line)
            if branch:branches.append(set(branch.groups()))
            elif jump:branches.append({jump[1]})
            elif returned:branches.append(set())
        assert len(branches)==1,(entry,label)
        edges[label]=branches[0]
    assert all(target in blocks for targets in edges.values() for target in targets)
    seen=set();pending=[first[1]]
    while pending:
        label=pending.pop()
        if label in seen:continue
        seen.add(label);pending.extend(edges[label]-seen)
    return header,blocks,edges,seen

def source_word_model(text,entry,left,right,_depth=0):
    """Small independent interpreter for fixed scalar witnesses, not machine execution."""
    assert _depth<8
    body=function(text,entry).splitlines();blocks={};current=None
    for line in body[1:-1]:
        match=re.fullmatch(r'block (\w+)\(([^)]*)\)',line)
        if match:
            name,args=match.groups();assert name not in blocks
            parameters=[part.split(':')[0] for part in args.split(',')] if args else []
            blocks[name]=(parameters,[]);current=name
        else:
            assert current is not None;blocks[current][1].append(line)
    label='start';actual=[left,right]
    for fuel in range(30000):
        parameters,code=blocks[label];assert len(parameters)==len(actual)
        values=dict(zip(parameters,actual,strict=True));edge=None
        for line in code:
            returned=re.fullmatch(r'  ret\((\w+)\)',line)
            if returned:
                answer=values[returned[1]];assert type(answer) is int and 0<=answer<=MASK;return answer
            branch=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)',line)
            jump=re.fullmatch(r'  jump (\w+)\(([^)]*)\)',line)
            if branch:
                condition,yes,yesargs,no,noargs=branch.groups();assert type(values[condition]) is bool
                edge=(yes,yesargs) if values[condition] else (no,noargs);break
            if jump:edge=jump.groups();break
            match=re.fullmatch(r'  (\w+):(u64|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?',line)
            assert match is not None,line
            name,kind,op,args,attrs=match.groups();assert name not in values
            argv=[] if not args else [values[word] for word in args.split(',')]
            if op=='const':
                attributes=json.loads(attrs);assert not argv and set(attributes)=={'value'};value=attributes['value']
            elif op=='call':
                attributes=json.loads(attrs);assert set(attributes)=={'function'} and len(argv)==2
                value=source_word_model(text,attributes['function'],*argv,_depth=_depth+1)
            else:
                assert attrs is None and len(argv)==2;a,b=argv
                if op=='bit.and':value=a&b
                elif op=='bit.or':value=a|b
                elif op=='int.add.wrap':value=(a+b)%(1<<64)
                elif op=='int.sub.wrap':value=(a-b)%(1<<64)
                elif op=='int.mul.wrap':value=(a*b)%(1<<64)
                elif op=='int.shr.checked':assert 0<=b<64;value=a>>b
                elif op=='compare.eq':value=a==b
                elif op=='compare.gt':value=a>b
                elif op=='compare.ge':value=a>=b
                else:raise AssertionError(op)
            assert type(value) is (bool if kind=='bool' else int)
            if kind=='u64':assert 0<=value<=MASK
            values[name]=value
        assert edge is not None
        label,args=edge;actual=[] if not args else [values[word] for word in args.split(',')]
    raise AssertionError('Fixed source witness exceeded finite interpreter budget')


class ScalarCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous=original.selected_cases();cls.current=list(catalog.cases())

    def test_original_labels_complete_pairs_order_and_repetitions_remain(self):
        self.assertEqual(len(self.previous),29760);self.assertEqual(len(self.current),29760)
        self.assertEqual(len({r['id'] for r in self.current}),29760)
        self.assertEqual(self.current,[dict(id=r['id'],entry=r['entry'],left=r['args'][0],right=r['args'][1]) for r in self.previous])
        before=Counter((r['entry'],r['args']) for r in self.previous)
        after=Counter((r['entry'],(r['left'],r['right'])) for r in self.current)
        self.assertEqual(before,after);self.assertEqual(len(after),29428);self.assertEqual(sum(after.values())-len(after),332)
        selected=Counter((r['entry'],r['left']%(1<<WIDTHS[r['entry']]),r['right']%(1<<WIDTHS[r['entry']])) for r in self.current)
        self.assertEqual(len(selected),29428);self.assertEqual(sum(selected.values())-len(selected),332)
        self.assertEqual(Counter(r['entry'] for r in self.current),COUNTS)
        self.assertTrue(all(set(r)=={'id','entry','left','right'} for r in self.current))

    def test_all_rows_match_independent_lcm_and_full_C_results(self):
        projected=wide=0
        for row in self.current:
            expected=independent_values(row['entry'],row['left'],row['right']);result=catalog.model(row)
            self.assertEqual(result,expected)
            self.assertIs(type(result['return_u64']),int);self.assertIs(type(result['original_c_return']),int)
            self.assertLess(result['return_u64'],1<<WIDTHS[row['entry']]);self.assertLessEqual(result['original_c_return'],MASK)
            if WIDTHS[row['entry']]==32:
                projected+=result['return_u64']!=result['original_c_return']
                self.assertEqual(result['return_u64'],result['original_c_return']%(1<<32))
            wide+=result['original_c_return']>U32
        self.assertEqual(projected,5554);self.assertEqual(wide,12030)

    def test_known_unsigned_boundaries_zero_and_wide_products(self):
        literals=[
            (0,0,0,0,0,0),(0,7,0,0,0,0),(7,0,0,0,0,0),(6,9,18,18,18,18),
            (U32,U32,U32,U32,U32,U32),
            (U32,U32-1,2,18446744060824649730,18446744060824649730,18446744060824649730),
            (1<<31,3,1<<31,6442450944,6442450944,6442450944),
            (1<<32,3,0,0,12884901888,12884901888),
            (1<<63,3,0,0,1<<63,1<<63),
            (MASK,2,U32-1,8589934590,MASK-1,MASK-1),
            (MASK,MASK,U32,U32,MASK,MASK)]
        for left,right,hia32,c32,hia64,c64 in literals:
            for entry,width in WIDTHS.items():
                selected=hia32 if width==32 else hia64;full=c32 if width==32 else c64
                a,b=left%(1<<width),right%(1<<width)
                if '_not_zero' in entry:
                    if not selected:selected=b if b else a
                    if not full:full=b if b else a
                result=catalog.model(catalog.case('literal',entry,left,right))
                self.assertEqual((result['return_u64'],result['original_c_return']),(selected,full))
                self.assertEqual(result,independent_values(entry,left,right))

    def test_numeric32_positive_results_never_trigger_the_zero_fallback(self):
        for row in self.current:
            if WIDTHS[row['entry']]!=32:continue
            a,b=row['left']%(1<<32),row['right']%(1<<32)
            if not (a and b):continue
            full=math.lcm(a,b)
            self.assertGreater(full,0);self.assertLess(full,1<<64);self.assertNotEqual(full%(1<<32),0)
            for name in ('native_linux_lcm32_v1','native_linux_lcm_not_zero32_v1'):
                result=catalog.model(catalog.case('positive-selected-pair',name,row['left'],row['right']))
                self.assertEqual(result['return_u64'],full%(1<<32));self.assertEqual(result['original_c_return'],full)

    def test_two_input_words_are_selected_independently_only_at_C_boundary(self):
        values=[0,1,U32,1<<32,(1<<32)+7,1<<63,MASK]
        for entry,width in WIDTHS.items():
            for left in values:
                for right in values:
                    row=catalog.case('two-real-C-words',entry,left,right);before=dict(row);result=catalog.model(row)
                    self.assertEqual(row,before);self.assertEqual(result['original_c_args'],[left%(1<<width),right%(1<<width)])
                    self.assertEqual(result['original_c_return_type'],'unsigned long')
                    self.assertEqual(result,independent_values(entry,left,right))
            self.assertTrue(any(r['entry']==entry and r['left']>U32 for r in self.current))
            self.assertTrue(any(r['entry']==entry and r['right']>U32 for r in self.current))

    def test_every_pair_of_power_positions_has_a_known_output(self):
        for entry,width in WIDTHS.items():
            for a in range(64):
                for b in range(64):
                    left=(1<<a) if a<width else 0;right=(1<<b) if b<width else 0
                    answer=(1<<max(a,b)) if left and right else 0
                    if '_not_zero' in entry and not answer:answer=right if right else left
                    result=catalog.model(catalog.case('powers',entry,1<<a,1<<b))
                    self.assertEqual((result['return_u64'],result['original_c_return']),(answer,answer))

    def test_symmetry_and_full_product_projection_use_the_original_arguments(self):
        for row in self.current[::13]:
            entry,left,right=row['entry'],row['left'],row['right']
            direct=catalog.model(row);reverse=catalog.model(catalog.case('reversed',entry,right,left))
            self.assertEqual(direct['return_u64'],reverse['return_u64'])
            self.assertEqual(direct['original_c_return'],reverse['original_c_return'])
            self.assertEqual(direct['original_c_args'],list(reversed(reverse['original_c_args'])))

    def test_noncanonical_words_and_schema_are_refused(self):
        for entry in WIDTHS:
            for bad in (-1,1<<64,True,False,1.0,'1',None):
                for field in ('left','right'):
                    row=dict(id='bad',entry=entry,left=0,right=0);row[field]=bad
                    with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.model(row)
                    with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case(row['id'],entry,row['left'],row['right'])
        for entry in ('',None,True,'native_linux_lcm8_v1'):
            with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',entry,0,0)
        with self.assertRaises(AssertionError):catalog.model(dict(id='bad',entry=next(iter(WIDTHS)),left=0,right=0,extra=0))

    def test_original_mutation_data_function_is_AST_exact_without_old_test_import(self):
        raw=(ROOT/'tests/test_linux_lcm_v1.py').read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(54705,'6d70ce73160562fb6513578f5d05ecc8000f68c8c6867b0f3058b77da8633d2f'))
        self.assertNotIn('test_linux_lcm_v1',sys.modules)
        old=ast.parse(raw);new=ast.parse((ROOT/'tests/linux_lcm_v2_cases.py').read_bytes())
        old_fn=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name=='semantic_mutations')
        new_fn=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=='semantic_mutations')
        self.assertEqual(ast.dump(old_fn,include_attributes=False),ast.dump(new_fn,include_attributes=False))
        self.assertIs(catalog.verify_original_mutation_data(),True);self.assertEqual(len(catalog.semantic_mutations()),42)
        self.assertNotIn('test_linux_lcm_v1',sys.modules)

    def test_forty_three_wrong_sources_match_independent_text_and_literal_values(self):
        regular=['left-add','right-add','zero-input-mask','wrong-left-zero','wrong-right-zero','divide-right','gcd-left-left',
                 'add-instead-of-product','zero-output-mask','multiply-before-divide','divide-by-right-not-gcd','wrong-input-width']
        nz=['wrong-right-fallback','lost-left-fallback','reverse-result-test','return-left-not-lcm','left-add','zero-input-mask']
        expected={}
        for width in (32,64):
            cap=(1<<width)-1;values=[cap,cap,0,7,7,27,9,11,0,0,0,15 if width==32 else 18]
            expected.update(('lcm-'+str(width)+'-'+name,value) for name,value in zip(regular,values,strict=True))
        for width in (32,64):
            expected.update(('lcm-not-zero'+str(width)+'-'+name,value) for name,value in zip(nz,[0,0,9,6,(1<<width)-1,0],strict=True))
        expected.update({'lcm-gcd-correction-or32':315,'lcm-gcd-correction-or64':315,'lcm-divider-missing-top-bit':0,
            'lcm-divider-strict-remainder-comparison':9,'lcm-divider-negative-quotient-digit':18446744073709551598,
            'lcm-divider-add-remainder':27,'lcm64-return-plus-u32-limit':4294967296})
        source=(ROOT/'src/linux_lcm_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual([name for name,_,_ in variants],list(expected));self.assertEqual(len(variants),43)
        self.assertEqual(len({text for _,text,_ in variants}),43)
        for name,changed,witness in variants:
            target,entry,left,right,needle,replacement,wrong_literal=catalog.changes()[name]
            body=function(source,target);self.assertEqual(body.count(needle),1)
            self.assertEqual(changed,source.replace(body,body.replace(needle,replacement,1),1))
            for other in FUNCTIONS:
                if other!=target:self.assertEqual(function(source,other),function(changed,other))
            self.assertEqual(changed.count('\nfn '),7);self.assertEqual(changed.count('\nblock '),50)
            wrong=catalog.incorrect_outcome(name,witness);correct=independent_values(entry,left,right)
            self.assertEqual((wrong['return_u64'],wrong_literal),(expected[name],expected[name]))
            self.assertNotEqual(wrong['return_u64'],correct['return_u64'])
            self.assertEqual(source_word_model(changed,entry,left,right),expected[name])
            self.assertEqual(source_word_model(source,entry,left,right),correct['return_u64'])
            for key in ('original_c_args','original_c_return','original_c_return_type'):self.assertEqual(wrong[key],correct[key])
        self.assertEqual(expected['lcm64-return-plus-u32-limit'],1<<32)
        self.assertEqual(expected['lcm-divider-negative-quotient-digit'],(1<<64)-18)

    def test_every_variant_keeps_all_seven_functions_and_blocks_reachable(self):
        source=(ROOT/'src/linux_lcm_v1.hepta').read_text()
        expected={entry:len(source_cfg(source,entry)[1]) for entry in FUNCTIONS}
        self.assertEqual(sum(expected.values()),50)
        for name,changed,_ in [('correct',source,None),*catalog.variants(source)]:
            self.assertEqual(set(re.findall(r'(?m)^fn (\w+)\(',changed)),set(FUNCTIONS))
            for entry in FUNCTIONS:
                header,blocks,edges,seen=source_cfg(changed,entry)
                self.assertEqual(seen,set(blocks),(name,entry));self.assertEqual(len(blocks),expected[entry])
                self.assertIn('entry(start)',header)

    def test_original_hia_author_oracle_corpus_and_text_pins_are_unchanged(self):
        self.assertEqual(len(author.PINS),7)
        for name,expected in author.PINS.items():
            raw=(ROOT/name).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)
        source=(ROOT/'src/linux_lcm_v1.hepta').read_bytes()
        self.assertEqual((len(source),hashlib.sha256(source).hexdigest()),(12355,'46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995'))
        self.assertEqual(author.render().encode(),source);report=author.check()
        self.assertEqual(report['status'],'SOURCE_PASS');self.assertIs(report['preserved_legacy_hia_source'],True)
        self.assertIs(report['native_ilp32_abi_executed'],False);self.assertIs(report['efficient_ffs_branch_executed'],False)
        self.assertEqual(report['native_calls'],0);self.assertEqual(report['compiler_calls'],0)

    def test_original_pin_tampering_is_refused_before_author_execution(self):
        with tempfile.TemporaryDirectory(prefix='lcm-legacy-binding-') as directory:
            root=Path(directory)
            for name in author.PINS:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
            p=root/'src/linux_lcm_v1.hepta';raw=p.read_bytes();changed=raw.replace(b'normalized_left:u64 = bit.and(left,word_mask)',b'normalized_left:u64 = bit.or(left,word_mask)',1)
            self.assertNotEqual(changed,raw);p.write_bytes(changed)
            with patch.object(author,'ROOT',root):
                with self.assertRaises(AssertionError):author.legacy()

    def test_new_ABI_retains_full_C_results_and_projects_only_C_comparisons(self):
        abi=json.loads((ROOT/'compatibility/native-linux-lcm-v2-abi.json').read_bytes());self.assertEqual(abi,author.ABI)
        self.assertEqual(abi['exports'],{entry:dict(parameters=[1,1],effects=8) for entry in WIDTHS})
        self.assertEqual(abi['public_physical_words'],{entry:2 for entry in WIDTHS});self.assertEqual(abi['hia_parameter_types'],['u64','u64'])
        self.assertEqual(abi['hia_return_type'],'u64')
        for entry,width in WIDTHS.items():
            row=abi['c_profiles'][entry]
            self.assertEqual(row['parameter_types'],['unsigned long','unsigned long']);self.assertEqual(row['result_type'],'unsigned long')
            self.assertEqual(row['actual_parameter_bits'],[64,64]);self.assertEqual(row['actual_result_bits'],64)
            self.assertEqual(row['actual_result_range'],[0,MASK]);self.assertEqual(row['hia_result_range'],[0,(1<<width)-1])
            self.assertEqual(row['selected_value_bits'],width)
            self.assertEqual(row['comparison_projection'],'identity' if width==64 else 'low32 of separately retained full C return')
        self.assertIs(abi['actual_C_return_is_never_narrowed'],True)
        for key in ('native_ilp32_abi_executed','numeric32_return_projection_is_machine_abi','efficient_ffs_branch_executed','static_key_state_executed',
            'result_is_errno','result_is_bool','existing_hia_source_modified','existing_author_and_oracle_modified','default_runtime_integrated'):
            self.assertIs(abi[key],False)
        self.assertEqual((abi['memory_inputs'],abi['memory_outputs'],abi['retained_mutable_state']),(0,0,0))
        self.assertEqual(abi['full_linux_acceptance'],'HOLD')
        profile=json.loads((ROOT/abi['linux_source_lock']).read_bytes())['profile']
        self.assertEqual(profile['unsigned_long_bits'],64);self.assertEqual(profile['CONFIG_CPU_NO_EFFICIENT_FFS'],1)
        self.assertIs(profile['low32_selection_at_call_boundary'],True);self.assertIs(profile['actual_C_return_is_never_narrowed'],True)

    def test_original_scalar_adapter_remains_memory_free(self):
        summary=original.corpus_summary()
        self.assertEqual((summary['vectors'],summary['unique_case_ids']),(29760,29760))
        self.assertEqual(summary['exports'],COUNTS);self.assertEqual(summary['scalar_argument_words'],2)
        self.assertEqual(summary['output_buffers'],0);self.assertEqual(summary['planned_root_span_bytes'],0)
        self.assertEqual((summary['repeated_vector_rows_retained'],summary['unique_entry_argument_vectors']),(332,29428))

    def test_two_real_hash_seed_children_preserve_all_rows_and_mutants(self):
        script="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import linux_lcm_v2_cases as c
source=Path(sys.argv[2]).read_text()
rows=dict(correct=list(c.cases()),wrong=[dict(name=n,source=t,witness=w,result=c.incorrect_outcome(n,w)) for n,t,w in c.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
        outputs=[]
        for seed in ('1','987654'):
            result=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT/'tests'),str(ROOT/'src/linux_lcm_v1.hepta')],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,PYTHONHASHSEED=seed),check=True)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$');outputs.append(result.stdout)
        self.assertEqual(*outputs)


if __name__=='__main__':unittest.main()

