#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent integer/state and source-shape tests, not HIA execution."""
import copy
import json
from pathlib import Path
import re
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_timecounter_v1_cases as catalog

MOD=1<<64
MASK=MOD-1

def words(raw):
    return [sum(raw[i+j]<<(j*8) for j in range(8)) for i in range(0,len(raw),8)]

def product64(value,mult):
    low=(value&0xFFFFFFFF)*mult
    high=(value>>32)*mult
    return (low+(high<<32))%MOD

def independent_timestamp(state,operation,cycle):
    version,mask,mult,shift,last,nsec,fmask,frac=words(state)
    if version!=1 or mult>0xFFFFFFFF or shift>=64 or fmask!=2**shift-1 or frac>fmask:
        return None
    delta=((cycle+MOD-last)%MOD)&mask
    backward=operation=='cyc2time' and 2*delta>mask
    if backward:
        back=((last+MOD-cycle)%MOD)&mask
        numerator=(product64(back,mult)+MOD-frac)%MOD
        return ((nsec+MOD-numerator//(2**shift))%MOD,frac,last)
    numerator=(product64(delta,mult)+frac)%MOD
    whole,remainder=divmod(numerator,2**shift)
    return ((nsec+whole)%MOD,remainder,cycle)

def source_shapes(text):
    functions={}; current=None; block=None
    for line in text.splitlines():
        if line.startswith('fn '):
            name=re.match(r'fn (\w+)\(',line)[1]
            if name in functions: raise ValueError('duplicate function')
            current={'blocks':{},'calls':set(),'entry':re.search(r'entry\((\w+)\)',line)[1]}
            functions[name]=current
        elif line.startswith('block '):
            name,args=re.match(r'block (\w+)\((.*)\)',line).groups()
            if name in current['blocks']: raise ValueError('duplicate block')
            pairs=[] if not args else [x.split(':') for x in args.split(',')]
            block={'names':{x[0] for x in pairs},'arity':len(pairs),'edges':[]}
            if len(block['names'])!=len(pairs): raise ValueError('duplicate block argument')
            current['blocks'][name]=block
        elif line=='end': current=None; block=None
        elif current and line.startswith('  '):
            match=re.match(r'  (\w+):\w+ = ',line)
            if match:
                if match[1] in block['names']: raise ValueError('duplicate SSA name')
                block['names'].add(match[1])
            if '"function":' in line:
                current['calls'].add(re.search(r'"function":"(\w+)"',line)[1])
            if line.strip().startswith(('branch ','jump ')):
                block['edges'] += [(name,0 if not args else len(args.split(',')))
                                    for name,args in re.findall(r'(\w+)\(([^)]*)\)',line)]
    for function in functions.values():
        seen=set(); todo=[function['entry']]
        while todo:
            name=todo.pop()
            if name in seen: continue
            seen.add(name)
            for destination,arity in function['blocks'][name]['edges']:
                if destination not in function['blocks'] or function['blocks'][destination]['arity']!=arity:
                    raise ValueError('CFG/arity')
                todo.append(destination)
        if seen!=set(function['blocks']): raise ValueError('unreachable block')
        if not function['calls']<=functions.keys(): raise ValueError('unknown callee')
    reachable=set(); todo=list(catalog.EXPORTS.values())
    while todo:
        name=todo.pop()
        if name not in reachable:
            reachable.add(name); todo.extend(functions[name]['calls'])
    if reachable!=set(functions): raise ValueError('unreachable helper')
    return functions

class TimecounterModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source=(ROOT/'src/linux_timecounter_v1.hepta').read_text()
        cls.ordinary=catalog.cases()

    def test_all_planned_rows_against_separate_limb_arithmetic(self):
        for row in self.ordinary+catalog.protected_cases():
            outcome=catalog.model(row)
            if row['operation']=='init' or not outcome['admitted']: continue
            first,second=row['views']; owner=bytes.fromhex(row['roots_hex'][first['root']])
            raw=owner[first['offset']:first['offset']+64]
            expected=independent_timestamp(raw,row['operation'],row['cycle'])
            self.assertIsNotNone(expected,row['id'])
            self.assertEqual(outcome['timestamp_u64'],expected[0],row['id'])
            after=bytes.fromhex(outcome['roots_after_hex'][second['root']])
            self.assertEqual(words(after[second['offset']:second['offset']+8])[0],expected[0],row['id'])
            state_after=bytes.fromhex(outcome['roots_after_hex'][first['root']])
            if row['operation']=='read':
                actual=words(state_after[first['offset']:first['offset']+64])
                self.assertEqual((actual[5],actual[7],actual[4]),expected,row['id'])
            else: self.assertEqual(state_after,owner,row['id'])

    def test_independent_known_backward_and_half_cycle_outputs(self):
        found={row['id']:row for row in self.ordinary if 'independent_known_timestamp' in row}
        self.assertEqual(len(found),3)
        expected={'unsigned-backwards-underflow':13835058055282163813,
                  'exact-half-threshold-127':132,'exact-half-threshold-128':69}
        for label,value in expected.items():
            self.assertEqual(catalog.model(found[label])['timestamp_u64'],value)

    def test_init_normalizes_only_two_u32_fields(self):
        row=catalog.case('normalization','init',catalog.request(MASK,(1<<63)+3,(1<<32)+63,MASK,MASK),b'\xA5'*64)
        result=catalog.model(row)
        self.assertEqual(result['return_u64'],0)
        owner=bytes.fromhex(result['roots_after_hex'][1])
        self.assertEqual(words(owner[:64]),[1,MASK,3,63,MASK,MASK,(1<<63)-1,0])
        self.assertEqual(result['original_c_trace_words'],[1,MASK])
        self.assertIsNone(result['original_c_return'])

    def test_all_timestamp_bits_are_separate_from_status(self):
        for operation in ('read','cyc2time'):
            for value in (0,catalog.BAD,MASK,1<<63):
                row=catalog.case('full-result',operation,catalog.state(MASK,1,0,7,value),b'\xA5'*8,cycle=7)
                result=catalog.model(row)
                self.assertEqual(result['return_u64'],0)
                self.assertEqual(result['timestamp_u64'],value)
                self.assertEqual(result['original_c_return'],value)

    def test_atomic_refusal_preserves_every_root_byte(self):
        refused=0
        for row in self.ordinary+catalog.protected_cases():
            result=catalog.model(row)
            if result['admitted']: continue
            refused+=1
            self.assertEqual(result['return_u64'],catalog.BAD,row['id'])
            self.assertEqual(result['roots_after_hex'],row['roots_hex'],row['id'])
            self.assertEqual(result['original_c_roots_after_hex'],row['roots_hex'],row['id'])
            self.assertIsNone(result['original_c_trace_words'])
        self.assertGreater(refused,300)

    def test_only_designated_owner_ranges_change(self):
        for row in self.ordinary:
            result=catalog.model(row)
            if not result['admitted']: continue
            first,second=row['views']; allowed={}
            if row['operation']=='init':
                allowed[second['root']]=set(range(second['offset'],second['offset']+64))
            else:
                allowed[second['root']]=set(range(second['offset'],second['offset']+8))
                if row['operation']=='read':
                    allowed[first['root']]=set(range(first['offset']+32,first['offset']+48))|set(range(first['offset']+56,first['offset']+64))
            for index,(before,after) in enumerate(zip(row['roots_hex'],result['roots_after_hex'],strict=True)):
                before=bytes.fromhex(before); after=bytes.fromhex(after)
                self.assertEqual(len(before),len(after))
                self.assertTrue(all(a==b or offset in allowed.get(index,set()) for offset,(a,b) in enumerate(zip(before,after,strict=True))),row['id'])

    def test_original_c_output_owner_and_callback_are_distinct(self):
        for operation in catalog.EXPORTS:
            row=(catalog.case('c-init','init',catalog.request(),b'\xA5'*64) if operation=='init' else
                 catalog.case('c-scalar',operation,catalog.state(),b'\xA5'*8,cycle=4))
            result=catalog.model(row)
            self.assertEqual(result['original_c_trace_words'],[0,0] if operation=='cyc2time' else [1,0 if operation=='init' else 4])
            if operation!='init':
                self.assertEqual(result['original_c_roots_after_hex'][1],row['roots_hex'][1])
                self.assertNotEqual(result['roots_after_hex'][1],row['roots_hex'][1])

    def test_retained_two_sides_keep_independent_actual_owner_slots(self):
        sessions=catalog.persistent_sessions(); self.assertEqual(len(sessions),1)
        rows=sessions[0]['steps']; self.assertEqual(len(rows),20)
        c_roots=copy.deepcopy(sessions[0]['initial_roots_hex']); h_roots=copy.deepcopy(c_roots)
        differences=0; callbacks=0
        for index,row in enumerate(rows):
            for side in (c_roots,h_roots):
                for update in row['caller_updates']:
                    target=bytearray.fromhex(side[update['root']]); raw=bytes.fromhex(update['bytes_hex']); offset=update['offset']
                    target[offset:offset+len(raw)]=raw; side[update['root']]=bytes(target).hex()
            self.assertEqual(row['roots_hex'],h_roots)
            h=catalog.model(row,roots_hex=h_roots); c=catalog.model(row,roots_hex=c_roots)
            h_roots=h['roots_after_hex']; c_roots=c['original_c_roots_after_hex']
            self.assertEqual(h_roots[1],c_roots[1])
            self.assertEqual(h['timestamp_u64'],c['original_c_return'])
            differences+=h_roots[2]!=c_roots[2]
            callbacks+=0 if c['original_c_trace_words'] is None else c['original_c_trace_words'][0]
        self.assertGreater(differences,10)
        self.assertGreater(callbacks,5)

    def test_null_pointer_rows_all_refuse_before_owner_access(self):
        rows=catalog.raw_pointer_cases(); self.assertGreater(len(rows),200)
        for row in rows:
            result=catalog.raw_result(row)
            self.assertEqual(result['return_u64'],catalog.BAD)
            self.assertFalse(result['original_c_admitted'])
        row={'operation':'read','lengths':[64,8],'null_pointer':True,'no_access':True}
        with self.assertRaises(ValueError): catalog.raw_result(row)

    def test_source_cfg_and_ssa_all_variants(self):
        functions=source_shapes(self.source)
        self.assertEqual(len(functions),8)
        self.assertEqual(sum(len(x['blocks']) for x in functions.values()),22)
        with self.assertRaisesRegex(ValueError,'duplicate SSA'):
            source_shapes(self.source.replace('result_to_new_nsec','to_new_nsec'))
        variants=list(catalog.variants(self.source)); self.assertEqual(len(variants),14)
        self.assertEqual(len({v[1] for v in variants}),14)
        for name,text,witness in variants:
            source_shapes(text)
            correct=catalog.model(witness); wrong=catalog.incorrect_outcome(name,witness)
            self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(wrong['return_u64'],wrong['roots_after_hex']),name)
            for key in ('original_c_admitted','original_c_return','original_c_roots_after_hex','original_c_trace_words'):
                self.assertEqual(correct[key],wrong[key],(name,key))

    def test_public_abi_and_owner_contract(self):
        abi=json.loads((ROOT/'compatibility/native-linux-timecounter-v1-abi.json').read_text())
        self.assertEqual([x['scalar_register_words'] for x in abi['exports']],[4,5,5])
        self.assertEqual([x['parameter_codes'] for x in abi['exports']],[[6,7],[7,7,1],[6,7,1]])
        self.assertEqual(abi['disjoint_owner_pairs'],{'init':['request','state'],'read':['state','result'],'cyc2time':['state','result']})
        self.assertEqual(abi['linux_reference']['repository'],'gregkh/linux')

    def test_deterministic_unique_catalog_and_real_full_width_fields(self):
        self.assertEqual(self.ordinary,catalog.cases())
        all_rows=self.ordinary+catalog.protected_cases()+catalog.persistent_cases()+catalog.raw_pointer_cases()
        self.assertEqual(len(all_rows),len({x['id'] for x in all_rows}))
        self.assertTrue(any(x.get('cycle',0)>0xFFFFFFFF for x in all_rows))
        with self.assertRaises(ValueError): catalog.u64(True)

if __name__=='__main__':
    unittest.main(verbosity=2)
