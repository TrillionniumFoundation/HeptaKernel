#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bit counts, preserved corpus and scalar ABI; no native entry."""
from pathlib import Path
from collections import Counter
import ast,hashlib,json,math,os,re,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import linux_hweight_v2_cases as catalog
import linux_hweight_native_cases as original
import author_linux_hweight_v2 as author
ROOT=Path(__file__).resolve().parents[1]
U32=4294967295
MASK=18446744073709551615
WIDTHS={f'native_linux_hweight{w}_v1':w for w in (8,16,32,64)}
COUNTS=dict(zip(WIDTHS,(3733,69013,3477,3477)))

def independent_value(entry,value):
    assert type(value) is int and 0<=value<=MASK and entry in WIDTHS
    return (value%(1<<WIDTHS[entry])).bit_count()

def function(text,entry):
    start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n')
    return text[start:end]

def source_word_model(text,entry,value):
    """Text semantics for 25 straight-line witnesses, never native execution."""
    values={'value':value};body=function(text,entry).splitlines()
    assert body[1]=='block start(value:u64)' and body[-1]=='end'
    for line in body[2:-1]:
        result=re.fullmatch(r'  ret\((\w+)\)',line)
        if result:return values[result[1]]
        match=re.fullmatch(r'  (\w+):u64 = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?',line)
        assert match is not None,line
        name,operation,arguments,attributes=match.groups();assert name not in values
        args=[] if not arguments else [values[a] for a in arguments.split(',')]
        if operation=='const':
            attrs=json.loads(attributes);assert not args and set(attrs)=={'value'}
            number=attrs['value'];assert type(number) is int and 0<=number<=MASK
        else:
            assert attributes is None and len(args)==2
            a,b=args
            if operation=='bit.and':number=a&b
            elif operation=='int.add.wrap':number=(a+b)%(1<<64)
            elif operation=='int.sub.wrap':number=(a-b)%(1<<64)
            elif operation=='int.shr.checked':
                assert 0<=b<64;number=a>>b
            else:raise AssertionError(operation)
        values[name]=number
    raise AssertionError('No source-text return')

class ScalarCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous=original.selected_cases();cls.current=list(catalog.cases())

    def test_all_original_labels_raw_values_order_and_repetitions_remain(self):
        previous,current=self.previous,self.current
        self.assertEqual(len(previous),79700);self.assertEqual(len(current),79700)
        self.assertEqual(len({r['id'] for r in current}),79700)
        self.assertEqual(current,[dict(id=r['id'],entry=r['entry'],value=r['args'][0]) for r in previous])
        before=Counter((r['entry'],r['args']) for r in previous)
        after=Counter((r['entry'],(r['value'],)) for r in current)
        self.assertEqual(before,after);self.assertEqual(len(after),78032)
        self.assertEqual(sum(after.values())-len(after),1668)
        self.assertEqual(Counter(r['entry'] for r in current),COUNTS)
        c_rows=Counter((r['entry'],r['value'] if WIDTHS[r['entry']]==64 else r['value']%4294967296) for r in current)
        self.assertEqual(len(c_rows),74669);self.assertEqual(sum(c_rows.values())-len(c_rows),5031)
        self.assertTrue(all(set(r)=={'id','entry','value'} for r in current))

    def test_entire_catalog_matches_independent_integer_bit_count(self):
        for row in self.current:
            value,entry=row['value'],row['entry'];expected=independent_value(entry,value)
            result=catalog.model(row)
            self.assertEqual(result,dict(return_u64=expected,
                original_c_args=[value if WIDTHS[entry]==64 else value%4294967296],original_c_return=expected,
                original_c_return_type='unsigned long' if WIDTHS[entry]==64 else 'unsigned int'))
            self.assertIs(type(result['return_u64']),int);self.assertIs(type(result['original_c_return']),int)
            self.assertLessEqual(0,expected);self.assertLessEqual(expected,WIDTHS[entry])

    def test_existing_selected_eight_and_sixteen_bit_domains_are_complete(self):
        for width in (8,16):
            entry=f'native_linux_hweight{width}_v1'
            selected={r['value']%(1<<width) for r in self.current if r['entry']==entry}
            self.assertEqual(selected,set(range(1<<width)))
            self.assertEqual(Counter(v.bit_count() for v in selected),{n:math.comb(width,n) for n in range(width+1)})
        for width in (32,64):
            self.assertLess(len({r['value'] for r in self.current if WIDTHS[r['entry']]==width}),1<<width)

    def test_literal_full_width_boundaries_and_numerical_returns(self):
        literals=[(0,(0,0,0,0)),(1,(1,1,1,1)),(3,(2,2,2,2)),(255,(8,8,8,8)),
            (256,(0,1,1,1)),(65535,(8,16,16,16)),(65536,(0,0,1,1)),
            (U32,(8,16,32,32)),(1<<32,(0,0,0,1)),(1<<63,(0,0,0,1)),
            (MASK,(8,16,32,64)),(0xaaaaaaaaaaaaaaaa,(4,8,16,32)),(0x5555555555555555,(4,8,16,32))]
        for value,answers in literals:
            for entry,expected in zip(WIDTHS,answers,strict=True):
                self.assertEqual(catalog.model(catalog.case('literal',entry,value))['return_u64'],expected)
                self.assertEqual(independent_value(entry,value),expected)

    def test_first_three_c_arguments_retain_unused_bits_within_uint32(self):
        for entry,width in WIDTHS.items():
            for value in (0,255,256,65535,65536,U32,1<<32,(1<<32)+256,1<<63,MASK):
                result=catalog.model(catalog.case('actual-c-word',entry,value))
                self.assertEqual(result['original_c_args'],[value if width==64 else value%4294967296])
                self.assertEqual(result['return_u64'],independent_value(entry,value))
            if width in (8,16):
                high=1<<width;result=catalog.model(catalog.case('unused-c-bits',entry,high))
                self.assertEqual(result['original_c_args'],[high]);self.assertEqual(result['return_u64'],0)
                self.assertTrue(any(r['entry']==entry and r['value']%4294967296>=(1<<width) for r in self.current))

    def test_every_single_bit_and_two_bit_position_is_independently_counted(self):
        for entry,width in WIDTHS.items():
            for left in range(64):
                self.assertEqual(catalog.model(catalog.case('one-position',entry,1<<left))['return_u64'],int(left<width))
                for right in (0,7,8,15,16,31,32,63):
                    value=(1<<left)|(1<<right);expected=len({p for p in (left,right) if p<width})
                    self.assertEqual(catalog.model(catalog.case('two-positions',entry,value))['return_u64'],expected)

    def test_noncanonical_input_and_schema_are_refused(self):
        for entry in WIDTHS:
            for bad in (-1,1<<64,True,False,1.0,'1',None):
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',entry,bad)
                with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.model(dict(id='bad',entry=entry,value=bad))
        for bad in ('',None,True,'native_linux_hweight7_v1'):
            with self.assertRaises((AssertionError,ValueError,TypeError)):catalog.case('bad',bad,0)
        with self.assertRaises(AssertionError):catalog.model(dict(id='bad',entry=next(iter(WIDTHS)),value=0,extra=0))

    def test_original_twenty_four_mutations_are_data_without_importing_old_suite(self):
        raw=(ROOT/'tests/test_linux_hweight_v1.py').read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(35253,'97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16'))
        self.assertNotIn('test_linux_hweight_v1',sys.modules)
        tree=ast.parse(raw)
        data=next(ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign)
                  and any(isinstance(target,ast.Name) and target.id=='MUTATIONS' for target in node.targets))
        self.assertEqual(catalog.original_mutations(),data);self.assertEqual(len(data),24)
        self.assertEqual(Counter(row[0] for row in data),{8:6,16:6,32:6,64:6})
        self.assertNotIn('test_linux_hweight_v1',sys.modules)

    def test_twenty_five_wrong_sources_match_literal_and_source_text_models(self):
        expected={
            'hweight8-pairs-mask':12,'hweight8-subtract-to-add':1,'hweight8-quads-shift':2,
            'hweight8-byte-shift':2,'hweight8-result-cap':0,'hweight8-wrong-return':3,
            'hweight16-upper-pairs-mask':3,'hweight16-upper-quads-mask':0,'hweight16-upper-byte-mask':0,
            'hweight16-halfword-shift':2,'hweight16-missing-halfword-fold':0,'hweight16-result-cap':0,
            'hweight32-input-truncation':0,'hweight32-subtract-to-add':1,'hweight32-upper-quads-mask':0,
            'hweight32-upper-byte-mask':0,'hweight32-word-shift':0,'hweight32-result-cap':0,
            'hweight64-input-truncation':0,'hweight64-upper-quads-mask':0,'hweight64-upper-byte-mask':0,
            'hweight64-whole-shift':0,'hweight64-missing-word-fold':0,'hweight64-result-cap':0,
            'hweight64-return-plus-u32-limit':4294967296}
        source=(ROOT/'src/linux_hweight_v1.hepta').read_text();rows=list(catalog.variants(source))
        self.assertEqual([n for n,_,_ in rows],list(expected));self.assertEqual(len(rows),25)
        self.assertEqual(len({changed for _,changed,_ in rows}),25)
        for name,changed,witness in rows:
            entry=witness['entry'];self.assertNotEqual(source,changed)
            for other in WIDTHS:
                if other!=entry:self.assertEqual(function(source,other),function(changed,other))
            self.assertEqual(changed.count('\nfn '),4);self.assertEqual(changed.count('\nblock '),4)
            self.assertEqual(changed.count('\nend\n'),4)
            observed=catalog.incorrect_outcome(name,witness);correct=catalog.model(witness)
            self.assertEqual(observed['return_u64'],expected[name]);self.assertNotEqual(observed['return_u64'],correct['return_u64'])
            self.assertEqual(source_word_model(changed,entry,witness['value']),expected[name])
            self.assertEqual(source_word_model(source,entry,witness['value']),independent_value(entry,witness['value']))
            for field in ('original_c_args','original_c_return','original_c_return_type'):
                self.assertEqual(observed[field],correct[field])
        self.assertGreater(expected['hweight64-return-plus-u32-limit'],U32)

    def test_all_original_source_author_oracle_corpus_and_mutation_bytes_are_pinned(self):
        self.assertEqual(len(author.PINS),6)
        for name,expected in author.PINS.items():
            raw=(ROOT/name).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)
        source=(ROOT/'src/linux_hweight_v1.hepta').read_bytes()
        self.assertEqual(len(source),5304)
        self.assertEqual(hashlib.sha256(source).hexdigest(),'4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14')
        self.assertEqual(author.render().encode(),source)
        report=author.check();self.assertEqual(report['status'],'SOURCE_PASS')
        self.assertIs(report['preserved_legacy_hia_source'],True)
        self.assertIs(report['native_ilp32_abi_executed'],False);self.assertIs(report['fast_multiplier_branch_executed'],False)
        self.assertEqual(report['native_calls'],0);self.assertEqual(report['compiler_calls'],0)

    def test_legacy_tampering_is_rejected_before_author_execution(self):
        with tempfile.TemporaryDirectory(prefix='hweight-legacy-binding-') as directory:
            root=Path(directory)
            for name in author.PINS:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((ROOT/name).read_bytes())
            path=root/'src/linux_hweight_v1.hepta';raw=path.read_bytes()
            changed=raw.replace(b'pairs_mask:u64 = const() {"value":85}',b'pairs_mask:u64 = const() {"value":84}',1)
            self.assertNotEqual(changed,raw);path.write_bytes(changed)
            with patch.object(author,'ROOT',root):
                with self.assertRaises(AssertionError):author.legacy()

    def test_new_abi_preserves_mixed_c_types_and_one_full_hia_word(self):
        abi=json.loads((ROOT/'compatibility/native-linux-hweight-v2-abi.json').read_bytes())
        self.assertEqual(abi,author.ABI)
        self.assertEqual(abi['exports'],{entry:dict(parameters=[1],effects=8) for entry in WIDTHS})
        self.assertEqual(abi['public_physical_words'],{entry:1 for entry in WIDTHS});self.assertEqual(abi['hia_return_type'],'u64')
        for entry,width in WIDTHS.items():
            row=abi['c_profiles'][entry]
            self.assertEqual(row['parameter_type'],'__u64' if width==64 else 'unsigned int')
            self.assertEqual(row['result_type'],'unsigned long' if width==64 else 'unsigned int')
            self.assertEqual((row['actual_parameter_bits'],row['actual_result_bits']),(64,64) if width==64 else (32,32))
            self.assertEqual((row['counted_input_bits'],row['result_range']),(width,[0,width]))
        self.assertEqual(abi['exhaustive_selected_domains'],[8,16])
        for key in ('native_ilp32_abi_executed','fast_multiplier_branch_executed','result_is_errno','result_is_bool',
            'existing_hia_source_modified','existing_author_and_oracle_modified','default_runtime_integrated'):
            self.assertIs(abi[key],False)
        self.assertEqual((abi['memory_inputs'],abi['memory_outputs'],abi['retained_mutable_state']),(0,0,0))
        self.assertEqual(abi['full_linux_acceptance'],'HOLD')
        profile=json.loads((ROOT/abi['linux_source_lock']).read_bytes())['profile']
        self.assertEqual(profile['unsigned_long_bits'],64);self.assertIs(profile['first_three_C_arguments_retain_all_low32_bits'],True)

    def test_original_scalar_adapter_keeps_complete_memory_free_plan(self):
        summary=original.corpus_summary()
        self.assertEqual((summary['vectors'],summary['unique_case_ids']),(79700,79700))
        self.assertEqual(summary['exports'],COUNTS);self.assertEqual(summary['scalar_argument_words'],1)
        self.assertEqual(summary['output_buffers'],0);self.assertEqual(summary['planned_root_span_bytes'],0)
        self.assertEqual((summary['repeated_vector_rows_retained'],summary['unique_entry_argument_vectors']),(1668,78032))

    def test_two_actual_hash_seed_processes_preserve_every_row_and_mutation(self):
        script="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import linux_hweight_v2_cases as c
source=Path(sys.argv[2]).read_text()
rows=dict(correct=list(c.cases()),wrong=[dict(name=n,source=t,witness=w,result=c.incorrect_outcome(n,w)) for n,t,w in c.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
"""
        outputs=[]
        for seed in ('1','987654'):
            result=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT/'tests'),str(ROOT/'src/linux_hweight_v1.hepta')],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,PYTHONHASHSEED=seed),check=True)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$');outputs.append(result.stdout)
        self.assertEqual(*outputs)


if __name__=='__main__':unittest.main()
