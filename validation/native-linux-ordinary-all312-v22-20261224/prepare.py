#!/usr/bin/env python3
"""Reconstruct the original scalar corpus consumer and add exact ordinary numeric buffer cases."""
import hashlib,json,pathlib,sys,subprocess
P=pathlib.Path
ROOT=P(sys.argv[1]).resolve();OLD=P(sys.argv[2]).resolve();SMOKE=P(sys.argv[3]).resolve();ADMITTED=P(sys.argv[4]).resolve();OUT=P(sys.argv[5]).resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def check(p,s):
 b=p.read_bytes();assert sha(b)==s,p.name;return b
orig=json.loads(check(OLD,"5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"))['exports']
smoke=json.loads(check(SMOKE,"f19395dd23e18582b6ca5438f49cdc66d783b0dca8f37eb380c3e517930d84d9"))
assert blob(SMOKE.read_bytes())=="785fbad27dbff2df2263e60c8fc8a70bac32d759"
source=check(ROOT/'tests/linux_ordinary_admitted_scalar_c_abi_v14.c',"859dbcbc5db9339386a9102545f12bf868db1338310e8f8312c04fd3f1748940").decode()
header=check(ROOT/'compatibility/ordinary_admitted_scalar_v14.h',"f90fbc86eae22eab277585c32d21301cc790c4973e726ffc646cbc9a74413512")
corpus=check(ADMITTED/'admitted-corpus.bin',"b659c60c766ccc4dda77edf97916c4b8c399588b211743cdda6668be33e531fd")
assert len(corpus)==5238*72
check(ROOT/'tools/generate_ordinary_admitted_scalar_c_abi_v14.py',"af2b45e0b60ceb75189e5e8f1293eac7a9b566726e21f341c2a32634239869ee")
sys.path.insert(0,str(ROOT/'tools'))
import generate_ordinary_admitted_scalar_c_abi_v14 as gen
assert header==gen.header()
arity=gen.arity();dispatch=gen.dispatch()
assert arity==(ADMITTED/'admitted_arity.inc').read_bytes() and dispatch==(ADMITTED/'admitted_invoke.inc').read_bytes()
scalar={n for n,d in gen.rows()}
buffers={n for n,x in orig.items() if x['hia_arguments']==['readbuf','mutbuf'] and x['hia_result']=='u64'}
assert len(scalar)==290 and len(buffers)==22 and not scalar&buffers
assert buffers==set(json.loads((ROOT/'compatibility/native-linux-ordinary-combined-scalar-c-abi-v1-lock.json').read_bytes())['excluded_buffer_exports'])
assert all(orig[n]['effects']==['read','write','trap'] for n in buffers)
records=[r for r in smoke['records'] if r['symbol'] in buffers]
assert len(records)==44
valid={r['symbol']:r for r in records if r['case']!='short_output_refusal'}
short={r['symbol']:r for r in records if r['case']=='short_output_refusal'}
assert set(valid)==set(short)==buffers
def byteslit(b):return '{'+','.join(str(x) for x in b)+'}'
declarations=['#pragma once','#include <stddef.h>','#include <stdint.h>','#ifdef __cplusplus','extern "C" {','#endif']+[orig[n]['c_declaration'] for n in sorted(buffers)]+['#ifdef __cplusplus','}','#endif']
lines=['__attribute__((noinline)) static void ordinary_buffer_cases(void){']
for n in sorted(buffers):
 r=valid[n];q=short[n]
 assert r['input_unchanged'] and r['output_canaries_unchanged'] and r['actual_status']==0 and q['output_unchanged'] and q['actual_status']==2**64-22
 p=bytes.fromhex(r['input_hex']);e=bytes.fromhex(r['expected_output_hex'])
 assert 0<len(p)<=4096 and 0<len(e)<=4096
 ib=byteslit(b'x'*8+p+b'x'*8);ob=byteslit(b'x'*(len(e)+16));eb=byteslit(b'x'*8+e+b'x'*8)
 lines += [f'{{uint8_t in[]={ib},out[]={ob};const uint8_t ei[]={ib},eo[]={eb};',
           f'uint64_t status={n}(in+8,{len(p)},out+8,{len(e)});',
           'mismatches+=(status!=0||memcmp(in,ei,sizeof(in))||memcmp(out,eo,sizeof(out)));calls++;distinct++;',
           f'status={n}(in+8,{len(p)},out+8,{len(e)-1});',
           'mismatches+=(status!=UINT64_C(18446744073709551594)||memcmp(in,ei,sizeof(in))||memcmp(out,eo,sizeof(out)));calls++;}']
lines.append('}')
def patch(a,b):
 global source
 assert source.count(a)==1,a
 source=source.replace(a,b)
patch('#include "ordinary_admitted_scalar_v14.h"','#include "ordinary_admitted_scalar_v14.h"\n#include "ordinary_buffer_declarations.h"')
patch('static void *worker(void *unused){','#include "ordinary_buffer_cases.inc"\nstatic void *worker(void *unused){')
patch('    assert(pos==bytes);','    assert(pos==bytes);\n    ordinary_buffer_cases();')
OUT.mkdir(exist_ok=False)
for n,b in [('ordinary_admitted_scalar_v14.h',header),('admitted_arity.inc',arity),('admitted_invoke.inc',dispatch),('ordinary_buffer_declarations.h',('\n'.join(declarations)+'\n').encode()),('ordinary_buffer_cases.inc',('\n'.join(lines)+'\n').encode()),('consumer.c',source.encode()),('admitted-corpus.bin',corpus)]:
 (OUT/n).write_bytes(b)
summary={'scope':'only ordinary numerical external C ABI, 290 scalar+22 separate bounded caller buffers','scalar_symbols':sorted(scalar),'buffer_symbols':sorted(buffers),'buffer_valid':22,'buffer_short_refusals':22,'scalar_rows':5238,'expected_calls_per_actual_guarded_consumer':5282,'expected_distinct_exports':312,'source_inputs':{'old_catalog_sha256':sha(OLD.read_bytes()),'smoke_sha256':sha(SMOKE.read_bytes()),'old_scalar_corpus_sha256':sha(corpus)},'generated':{n.name:{'sha256':sha(n.read_bytes()),'bytes':n.stat().st_size} for n in sorted(OUT.iterdir())},'actual_pack_static_proof_yet':False,'actual_consumer_executed':False}
(OUT/'prepared.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:summary[k] for k in ('scalar_rows','buffer_valid','buffer_short_refusals','expected_calls_per_actual_guarded_consumer','expected_distinct_exports','actual_consumer_executed')}))
