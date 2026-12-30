#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent GCD values, preserved paired corpus and real LP64 ABI; no native entry."""
from pathlib import Path
from collections import Counter
import ast,hashlib,json,math,os,re,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_gcd_v2_cases as catalog
import linux_gcd_native_cases as original
import author_linux_gcd_v2 as author
ROOT=Path(__file__).resolve().parents[1]
U32=(1<<32)-1
MASK=(1<<64)-1
WIDTHS={f'native_linux_gcd{w}_v1':w for w in (32,64)}
COUNTS=dict(zip(WIDTHS,(7216,7664)))

def independent_value(entry,left,right):
    assert entry in WIDTHS and all(type(v) is int and 0<=v<=MASK for v in (left,right))
    modulus=1<<WIDTHS[entry]
    return math.gcd(left%modulus,right%modulus)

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


def source_word_model(text,entry,left,right):
    """Small independent interpreter for fixed scalar witnesses, not machine execution."""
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
            else:
                assert attrs is None and len(argv)==2;a,b=argv
                if op=='bit.and':value=a&b
                elif op=='bit.or':value=a|b
                elif op=='int.add.wrap':value=(a+b)%(1<<64)
                elif op=='int.sub.wrap':value=(a-b)%(1<<64)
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

    def test_original_labels_full_raw_pairs_order_and_repetitions_remain(self):
        self.assertEqual(len(self.previous),14880);self.assertEqual(len(self.current),14880)
        self.assertEqual(len({r['id'] for r in self.current}),14880)
        self.assertEqual(self.current,[dict(id=r['id'],entry=r['entry'],left=r['args'][0],right=r['args'][1]) for r in self.previous])
        before=Counter((r['entry'],r['args']) for r in self.previous)
        after=Counter((r['entry'],(r['left'],r['right'])) for r in self.current)
        self.assertEqual(before,after);self.assertEqual(len(after),14714);self.assertEqual(sum(after.values())-len(after),166)
        selected=Counter((r['entry'],r['left']%(1<<WIDTHS[r['entry']]),r['right']%(1<<WIDTHS[r['entry']])) for r in self.current)
        self.assertEqual(len(selected),14714);self.assertEqual(sum(selected.values())-len(selected),166)
        self.assertEqual(Counter(r['entry'] for r in self.current),COUNTS)
        self.assertTrue(all(set(r)=={'id','entry','left','right'} for r in self.current))

    def test_entire_catalog_matches_independent_integer_gcd(self):
        for row in self.current:
            entry,left,right=row['entry'],row['left'],row['right'];modulus=1<<WIDTHS[entry]
            answer=independent_value(entry,left,right);result=catalog.model(row)
            self.assertEqual(result,dict(return_u64=answer,original_c_args=[left%modulus,right%modulus],original_c_return=answer,original_c_return_type='unsigned long'))
            self.assertIs(type(result['return_u64']),int);self.assertIs(type(result['original_c_return']),int)
            self.assertLessEqual(0,answer);self.assertLess(answer,modulus)

    def test_explicit_zero_pair_and_unsigned_boundaries(self):
        literals=[(0,0,(0,0)),(0,1,(1,1)),(1,0,(1,1)),(0,MASK,(U32,MASK)),
            (MASK,0,(U32,MASK)),(6,9,(3,3)),(21,15,(3,3)),(3,9,(3,3)),(9,3,(3,3)),
            (1<<63,1<<62,(0,1<<62)),(MASK,MASK,(U32,MASK)),(1<<32,0,(0,1<<32)),(MASK,U32,(U32,U32))]
        for left,right,answers in literals:
            for entry,answer in zip(WIDTHS,answers,strict=True):
                self.assertEqual(catalog.model(catalog.case('literal',entry,left,right))['return_u64'],answer)
                self.assertEqual(independent_value(entry,left,right),answer)

    def test_two_c_arguments_are_normalized_independently_at_call_boundary(self):
        for entry,width in WIDTHS.items():
            values=[0,1,U32,1<<32,(1<<32)+7,1<<63,MASK]
            for left in values:
                for right in values:
                    row=catalog.case('two-real-c-words',entry,left,right);before=dict(row);result=catalog.model(row)
                    self.assertEqual(row,before)
                    self.assertEqual(result['original_c_args'],[left%(1<<width),right%(1<<width)])
                    self.assertEqual(result['original_c_return_type'],'unsigned long')
            self.assertTrue(any(r['entry']==entry and r['left']>U32 for r in self.current))
            self.assertTrue(any(r['entry']==entry and r['right']>U32 for r in self.current))

    def test_each_pair_of_power_of_two_positions_has_known_answer(self):
        for entry,width in WIDTHS.items():
            for a in range(64):
                for b in range(64):
                    answer=(1<<min(a,b)) if a<width and b<width else (1<<a if a<width else (1<<b if b<width else 0))
                    result=catalog.model(catalog.case('powers',entry,1<<a,1<<b))
                    self.assertEqual(result['return_u64'],answer)

    def test_symmetry_and_divisibility_preserve_complete_raw_carriers(self):
        for row in self.current[::13]:
            entry,left,right=row['entry'],row['left'],row['right'];width=WIDTHS[entry]
            result=catalog.model(row)['return_u64'];reversed_row=catalog.case('reversed',entry,right,left)
            self.assertEqual(result,catalog.model(reversed_row)['return_u64'])
            if result:
                self.assertEqual((left%(1<<width))%result,0);self.assertEqual((right%(1<<width))%result,0)
            else:self.assertEqual((left%(1<<width),right%(1<<width)),(0,0))

    def test_noncanonical_words_and_schema_are_refused(self):
        for entry in WIDTHS:
            for bad in (-1,1<<64,True,False,1.0,'1',None):
                for field in ('left','right'):
                    row=dict(id='bad',entry=entry,left=0,right=0);row[field]=bad
                    with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.model(row)
                    with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case(row['id'],entry,row['left'],row['right'])
        for entry in ('',None,True,'native_linux_gcd8_v1'):
            with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',entry,0,0)
        with self.assertRaises(AssertionError):catalog.model(dict(id='bad',entry=next(iter(WIDTHS)),left=0,right=0,extra=0))

    def test_original_mutation_function_and_expected_data_are_ast_bound(self):
        raw=(ROOT/'tests/test_linux_gcd_v1.py').read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(52143,'acb8f9b3dfd4de53b36684ffc30f48733d972e7f60627cc026dd728d85454dea'))
        self.assertNotIn('test_linux_gcd_v1',sys.modules)
        old=ast.parse(raw);new=ast.parse((ROOT/'tests/linux_gcd_v2_cases.py').read_bytes())
        old_fn=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name=='semantic_mutations')
        new_fn=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=='semantic_mutations')
        self.assertEqual(ast.dump(old_fn,include_attributes=False),ast.dump(new_fn,include_attributes=False))
        old_test=next(n for n in ast.walk(old) if isinstance(n,ast.FunctionDef) and n.name=='test_11_thirty_two_scoped_numeric_hia_mutants')
        assignment=next(n for n in ast.walk(old_test) if isinstance(n,ast.Assign) and any(isinstance(q,ast.Name) and q.id=='wrong_results' for q in n.targets))
        new_wrong=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=='original_wrong_results')
        returned=next(n for n in new_wrong.body if isinstance(n,ast.Return))
        self.assertEqual(ast.dump(assignment.value,include_attributes=False),ast.dump(returned.value,include_attributes=False))
        self.assertIs(catalog.verify_original_mutation_data(),True)
        self.assertNotIn('test_linux_gcd_v1',sys.modules)

    def test_thirty_three_wrong_sources_match_independent_text_and_literal_values(self):
        labels=['normalize-left-add','normalize-right-add','zero-word-mask','union-and','lost-left-zero-return',
            'lost-right-zero-return','lost-common-power','wrong-right-early-comparison','wrong-left-early-comparison',
            'premature-equal-return','bypassed-ordered-descent','correction-or','right-shift-two','final-shift-two',
            'other-word-width','reversed-correction-test']
        expected={}
        for width in (32,64):
            cap=(1<<width)-1
            values=[cap,cap,0,0,0,0,1,1,1,9,9,1,1,1,1<<32 if width==32 else 0,1]
            expected.update(('gcd'+str(width)+'-'+name,value) for name,value in zip(labels,values,strict=True))
        expected['gcd64-return-plus-u32-limit']=4294967296
        source=(ROOT/'src/linux_gcd_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual([name for name,_,_ in variants],list(expected));self.assertEqual(len(variants),33)
        self.assertEqual(len({text for _,text,_ in variants}),33)
        for name,changed,witness in variants:
            entry=witness['entry'];self.assertNotEqual(source,changed)
            for other in WIDTHS:
                if other!=entry:self.assertEqual(function(source,other),function(changed,other))
            self.assertEqual(changed.count('\nfn '),2)
            self.assertEqual(changed.count('\nblock '),27 if name in {'gcd32-bypassed-ordered-descent','gcd64-bypassed-ordered-descent'} else 30)
            self.assertEqual(changed.count('\nend\n'),2)
            wrong=catalog.incorrect_outcome(name,witness);correct=catalog.model(witness)
            self.assertEqual(wrong['return_u64'],expected[name]);self.assertNotEqual(wrong['return_u64'],correct['return_u64'])
            self.assertEqual(source_word_model(changed,entry,witness['left'],witness['right']),expected[name])
            self.assertEqual(source_word_model(source,entry,witness['left'],witness['right']),independent_value(entry,witness['left'],witness['right']))
            for key in ('original_c_args','original_c_return','original_c_return_type'):
                self.assertEqual(wrong[key],correct[key])
        self.assertGreater(expected['gcd64-return-plus-u32-limit'],U32)
        self.assertEqual(expected['gcd64-normalize-left-add'],MASK)

    def test_every_native_variant_has_complete_reachable_cfg(self):
        source=(ROOT/'src/linux_gcd_v1.hepta').read_text()
        for name,changed,_ in [('correct',source,None),*catalog.variants(source)]:
            for entry in WIDTHS:
                header,blocks,edges,seen=source_cfg(changed,entry)
                self.assertEqual(seen,set(blocks),(name,entry))
                self.assertIn('entry(start)',header)
                expected=12 if name=='gcd'+str(WIDTHS[entry])+'-bypassed-ordered-descent' else 15
                self.assertEqual(len(blocks),expected)

    def test_only_two_historical_variants_prune_exact_unreachable_blocks(self):
        source=(ROOT/'src/linux_gcd_v1.hepta').read_text()
        old=list(catalog.historical_variants(source));new=list(catalog.variants(source))
        expected_names={'gcd32-bypassed-ordered-descent','gcd64-bypassed-ordered-descent'}
        self.assertEqual(set(catalog.NATIVE_PRUNED_VARIANTS),expected_names)
        self.assertEqual(len(old),33);self.assertEqual(len(new),33)
        receipts=catalog.native_mutation_adaptations(source);self.assertEqual(set(receipts),expected_names)
        for (name,before,witness),(after_name,after,after_witness) in zip(old,new,strict=True):
            self.assertEqual((name,witness),(after_name,after_witness))
            width,left,right,needle,replacement,wrong=catalog.changes()[name]
            entry=witness['entry'];body=function(source,entry)
            self.assertEqual(body.count(needle),1)
            independently_changed=body.replace(needle,replacement,1)
            self.assertEqual(before,source.replace(body,independently_changed,1))
            if name not in expected_names:
                self.assertEqual(after,before);continue
            header,blocks,edges,seen=source_cfg(before,entry)
            native_header,native_blocks,native_edges,native_seen=source_cfg(after,entry)
            removed={'subtract','correct','finish'}
            self.assertEqual(set(blocks)-seen,removed);self.assertEqual(edges['order'],{'done'})
            self.assertEqual(header,native_header);self.assertEqual(native_seen,set(native_blocks))
            self.assertEqual(set(native_blocks),seen)
            self.assertEqual(native_edges,{label:edges[label] for label in blocks if label in seen})
            for label in native_blocks:self.assertEqual(native_blocks[label],blocks[label])
            self.assertEqual(function(after,entry),header+''.join(chunk for label,chunk in blocks.items() if label in seen))
            self.assertIn('  branch right_is_larger done(or_b) done(or_a)\n',native_blocks['order'])
            for other in WIDTHS:
                if other!=entry:self.assertEqual(function(source,other),function(before,other));self.assertEqual(function(before,other),function(after,other))
            self.assertEqual((left,right,wrong),(3,9,9))
            self.assertEqual(source_word_model(before,entry,left,right),9)
            self.assertEqual(source_word_model(after,entry,left,right),9)
            self.assertEqual(independent_value(entry,left,right),3)
            identify=lambda raw:dict(bytes=len(raw.encode()),sha256=hashlib.sha256(raw.encode()).hexdigest())
            self.assertEqual(receipts[name],dict(entry=entry,adaptation='delete-only-unreachable-blocks',
                removed_blocks=['subtract','correct','finish'],original_subject=identify(before),native_subject=identify(after),
                original_function_blocks=15,native_function_blocks=12,reachable_instructions_unchanged=True,
                other_export_unchanged=True,witness=witness,wrong_return_u64=9))
            self.assertEqual((len(before.encode()),len(after.encode())),(6459,5691))

    def test_original_hia_author_oracle_corpus_and_text_interpreter_pins(self):
        self.assertEqual(len(author.PINS),7)
        for name,expected in author.PINS.items():
            raw=(ROOT/name).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)
        source=(ROOT/'src/linux_gcd_v1.hepta').read_bytes()
        self.assertEqual((len(source),hashlib.sha256(source).hexdigest()),(6487,'0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442'))
        self.assertEqual(author.render().encode(),source);report=author.check()
        self.assertEqual(report['status'],'SOURCE_PASS');self.assertIs(report['preserved_legacy_hia_source'],True)
        self.assertIs(report['native_ilp32_abi_executed'],False);self.assertIs(report['efficient_ffs_branch_executed'],False)
        self.assertEqual(report['native_calls'],0);self.assertEqual(report['compiler_calls'],0)

    def test_original_pin_tampering_is_refused_before_author_execution(self):
        with tempfile.TemporaryDirectory(prefix='gcd-legacy-binding-') as directory:
            root=Path(directory)
            for name in author.PINS:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
            p=root/'src/linux_gcd_v1.hepta';raw=p.read_bytes();changed=raw.replace(b'normalized_left:u64 = bit.and(left,word_mask)',b'normalized_left:u64 = bit.or(left,word_mask)',1)
            self.assertNotEqual(changed,raw);p.write_bytes(changed)
            with patch.object(author,'ROOT',root):
                with self.assertRaises(AssertionError):author.legacy()

    def test_new_abi_distinguishes_numeric32_profile_from_real_lp64_calls(self):
        abi=json.loads((ROOT/'compatibility/native-linux-gcd-v2-abi.json').read_bytes());self.assertEqual(abi,author.ABI)
        self.assertEqual(abi['exports'],{entry:dict(parameters=[1,1],effects=8) for entry in WIDTHS})
        self.assertEqual(abi['public_physical_words'],{entry:2 for entry in WIDTHS});self.assertEqual(abi['hia_parameter_types'],['u64','u64'])
        self.assertEqual(abi['hia_return_type'],'u64')
        for entry,width in WIDTHS.items():
            row=abi['c_profiles'][entry]
            self.assertEqual(row['parameter_types'],['unsigned long','unsigned long']);self.assertEqual(row['result_type'],'unsigned long')
            self.assertEqual(row['actual_parameter_bits'],[64,64]);self.assertEqual(row['actual_result_bits'],64)
            self.assertEqual((row['selected_value_bits'],row['result_range']),(width,[0,(1<<width)-1]))
        for key in ('native_ilp32_abi_executed','efficient_ffs_branch_executed','static_key_state_executed','result_is_errno','result_is_bool',
            'existing_hia_source_modified','existing_author_and_oracle_modified','default_runtime_integrated'):
            self.assertIs(abi[key],False)
        self.assertEqual((abi['memory_inputs'],abi['memory_outputs'],abi['retained_mutable_state']),(0,0,0))
        self.assertEqual(abi['full_linux_acceptance'],'HOLD')
        profile=json.loads((ROOT/abi['linux_source_lock']).read_bytes())['profile']
        self.assertEqual(profile['unsigned_long_bits'],64);self.assertEqual(profile['CONFIG_CPU_NO_EFFICIENT_FFS'],1)
        self.assertIs(profile['low32_selection_at_call_boundary'],True)

    def test_original_scalar_adapter_keeps_memory_free_pair_plan(self):
        summary=original.corpus_summary()
        self.assertEqual((summary['vectors'],summary['unique_case_ids']),(14880,14880))
        self.assertEqual(summary['exports'],COUNTS);self.assertEqual(summary['scalar_argument_words'],2)
        self.assertEqual(summary['output_buffers'],0);self.assertEqual(summary['planned_root_span_bytes'],0)
        self.assertEqual((summary['repeated_vector_rows_retained'],summary['unique_entry_argument_vectors']),(166,14714))

    def test_two_real_hash_seed_children_preserve_all_rows_and_wrong_sources(self):
        script="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import linux_gcd_v2_cases as c
source=Path(sys.argv[2]).read_text()
rows=dict(correct=list(c.cases()),wrong=[dict(name=n,source=t,witness=w,result=c.incorrect_outcome(n,w)) for n,t,w in c.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
        outputs=[]
        for seed in ('1','987654'):
            result=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT/'tests'),str(ROOT/'src/linux_gcd_v1.hepta')],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,PYTHONHASHSEED=seed),check=True)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$');outputs.append(result.stdout)
        self.assertEqual(*outputs)


if __name__=='__main__':unittest.main()
