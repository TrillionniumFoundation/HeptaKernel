#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real paired cost for exact four-byte exchange candidate, reviewed stack alternate and original C sort."""
import argparse,ctypes,hashlib,itertools,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_sort_s32_kunit_native_v1 as base
R=base.ROOT;run=base.run;sha=base.sha
F=R/'tests/fixtures/linux_sort_s32_common_cost_v1'

def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--alt-root',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMPILER_SHA
 prior=R/'validation/native-linux-sort-s32-kunit-v1-20261224/report.json';assert sha(prior.read_bytes())=='a36e4fad6e5a8f5a1c35aa525625d49ba8a4a5117c0c4f72116997103115347c';old=json.loads(prior.read_bytes());src=(R/'src/linux_sort_s32_values_v1.hepta').read_bytes();assert sha(src)==base.SOURCE_SHA
 alt_receipt=a.alt_root/'validation/native-linux-priority-arrays-stack-alt-v1-20261224/report.json';assert sha(alt_receipt.read_bytes())=='0fe8ccfbb0a6d57bc1120314a5c6ebb638bf6faf28eadd5620af05853f7eea86';alt_report=json.loads(alt_receipt.read_bytes());alt_src=(a.alt_root/'src/linux_sort_s32_stack_alt_v1.hepta').read_bytes();alt_source,alt_object=alt_report['new_sources_and_objects']['sort'];assert (alt_source,alt_object)==('5d00c70c51b77cde2f99f2055e2af0eb161969f114e3c1005ef544cfc9a6ac09','26d50e74f7d1f6fd6076368fbc245493dfd378ebbf4078923115413c77eb0d57') and sha(alt_src)==alt_source;assert alt_report['replay']['sort']['same_generic_transcript_sha256']==old['generic_differential']['transcript_sha256'] and alt_report['replay']['stack']['new_engineering_hold']==0
 swap4_receipt=R/'validation/native-linux-sort-s32-swap4-alt-v1-20261225/semantics_a.json';assert sha(swap4_receipt.read_bytes())=='7ace1c2ad1b8369a7a866058b295400366709af029cd0f841e60e2189f193995';hr=json.loads(swap4_receipt.read_bytes());swap4_src=(R/'src/linux_sort_s32_swap4_alt_v1.hepta').read_bytes();swap4_source='4dab40f99dfc97d717ce808147123889bd9b1af7ee08abe3a2ae5858cf1575cf';swap4_object='c46b6fdf2385139cf19897b36104091eb0c9359b38f3b3b2db82aad103ec659b';assert sha(swap4_src)==swap4_source and hr['static_iteration_receipts'][-1]['object_sha256']==swap4_object and hr['static_iteration_receipts'][-1]['stack']['engineering_pass']==1
 original,header=base.locked('sort'),base.locked('header');base.locked('test')
 seed=[-(1<<31),-1,0,1,(1<<31)-1];rng=random.Random(20261224)
 corpus=[list(t) for n in range(5) for t in itertools.product(seed,repeat=n)];corpus += [[rng.randint(-(1<<31),(1<<31)-1) for j in range(n)] for n in [rng.randrange(129) for i in range(120)]]
 for n in (127,128,129,999,1000,8191,8192):
  q=[seed[i%len(seed)] for i in range(n)];rng.shuffle(q);corpus.append(q)
 stream=hashlib.sha256();rows=bytearray();counts=[0]*4;elems=[0]*4
 for i,vals in enumerate(corpus):
  n=len(vals);data=struct.pack('<'+'i'*n,*vals);tail=b'tail' if len(data)+4<=32768 else b'';expect=struct.pack('<'+'i'*n,*sorted(vals))+tail;off=i%8
  stream.update(struct.pack('<QQ',n,off));stream.update(data+tail);stream.update(expect);rows+=struct.pack('<III',n,len(data+tail),off)+data+tail+expect;band=0 if n<5 else 1 if n<=128 else 2 if n<=1000 else 3;counts[band]+=1;elems[band]+=n
 assert stream.hexdigest()==old['generic_differential']['transcript_sha256'] and len(corpus)==old['generic_differential']['rows']==908
 profiles=[];timing=[];neg=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'rows.bin').write_bytes(rows);exe=d/'bench';run('cc','-std=gnu11','-O2',F/'bench.c','-ldl','-o',exe);libs={}
  for cold in ('a','b'):
   q=d/cold;q.mkdir();shim=q/'linux';shim.mkdir();(shim/'types.h').write_text('''#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;typedef uint64_t u64;
typedef int (*cmp_func_t)(const void *,const void *);
typedef void (*swap_func_t)(void *,void *,int);
typedef int (*cmp_r_func_t)(const void *,const void *,const void *);
typedef void (*swap_r_func_t)(void *,void *,int,const void *);
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
''');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n');(shim/'sched.h').write_text('#include <stdlib.h>\n#define cond_resched() abort()\n');(shim/'sort.h').write_bytes(header);(q/'original.c').write_bytes(original);(q/'reference.c').write_bytes((F/'reference.c').read_bytes());_,pin=base.native(comp,src,q,'native',base.OBJECT_SHA);libs[cold,'HIA']=q/'native.so';profiles.append({'cold':cold,'profile':'HIA',**pin});_,ap=base.native(comp,alt_src,q,'alternate',alt_object);libs[cold,'ALT']=q/'alternate.so';profiles.append({'cold':cold,'profile':'ALT',**ap});_,hp=base.native(comp,swap4_src,q,'swap4',swap4_object);libs[cold,'SWAP4']=q/'swap4.so';profiles.append({'cold':cold,'profile':'SWAP4',**hp})
   for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
    so=q/(label+'.so');run('cc','-std=gnu11','-fno-builtin','-fno-strict-aliasing','-DCONFIG_64BIT=1','-I.','-ffile-prefix-map='+str(q)+'=.','-fwrapv','-shared','-fPIC','-Wl,-Bsymbolic',*flags,'original.c','reference.c','-o',so.name,cwd=q);libs[cold,label]=so;profiles.append({'cold':cold,'profile':label,'elf_sha256':sha(so.read_bytes())})
  assert all(libs['a',k].read_bytes()==libs['b',k].read_bytes() for k in ('HIA','ALT','SWAP4','O0','O2','UBSan'))
  for (cold,label),so in libs.items():
   f=ctypes.CDLL(str(so)).native_linux_sort_s32_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
   for size,count in ((7,2),(32,8193),(32769,2)):
    data=b'\x91'*size;own=base.Owned(data);assert f(own.ptr,size,count)==base.INVALID;own.check(data)
   for count in (0,1):
    assert f(None,0,count)==0
   neg.append({'cold':cold,'profile':label,'invalid_no_write':3,'trivial_null_empty':2})
  def execute(left,right,cold,sequence):
   r=json.loads(run(exe,d/'rows.bin',libs[cold,left],libs[cold,right],sequence));assert len({b['checksum'] for b in r['blocks']})==1;assert all([x['calls'] for x in b['bands']]==counts and [x['elements'] for x in b['bands']]==elems for b in r['blocks']);return r
  correctness=[]
  for label in ('O0','O2','UBSan'):
   r=execute(label,'SWAP4','a','ABBA');correctness.append({'profile':label,'checksums':[b['checksum'] for b in r['blocks']],'actual_calls':len(corpus)*4})
  for left,right in [('ALT','SWAP4'),('HIA','SWAP4'),('O2','SWAP4'),('O2','ALT')]:
   for i in range(4):
    cold='a' if i<2 else 'b';seq='ABBA' if i%2==0 else 'BAAB';timing.append({'comparison':right+'_over_'+left,'cold':cold,'sequence':seq,'raw':execute(left,right,cold,seq)})
 summary=[]
 for comparison in ('SWAP4_over_ALT','SWAP4_over_HIA','SWAP4_over_O2','ALT_over_O2'):
  for band in range(5):
   ratios=[];arm_times={'A':[],'B':[]}
   for rec in timing:
    if rec['comparison']!=comparison:continue
    t={'A':[],'B':[]}
    for b in rec['raw']['blocks']:
     v=b['bands'][band]['ns'] if band<4 else sum(x['ns'] for x in b['bands']);t[b['arm']].append(v);arm_times[b['arm']].append(v)
    ratios.append(statistics.mean(t['B'])/statistics.mean(t['A']))
   summary.append({'comparison':comparison,'band':('0–4','5–128','129–1000','1001–8192','all')[band],'paired_candidate_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios,'reference_ns_per_sweep_median':statistics.median(arm_times['A']),'candidate_ns_per_sweep_median':statistics.median(arm_times['B'])})
 report={'schema':'ordinary-sort-s32-swap4-alt-v1-common-cost-v1','swap4_source_sha256':swap4_source,'swap4_object_sha256':swap4_object,'swap4_semantics_sha256':sha(swap4_receipt.read_bytes()),'alternate_source_sha256':alt_source,'alternate_object_sha256':alt_object,'alternate_original_receipt_sha256':sha(alt_receipt.read_bytes()),'status':'REAL_COMMON_CALLER_COST','source_sha256':base.SOURCE_SHA,'compiler_sha256':base.COMPILER_SHA,'original_files':old['original_files'],'original_strict_wrapped_body_status_preserved':old['strict_original_C_UBSan'],'prior_receipt_sha256':sha(prior.read_bytes()),'prior_transcript_sha256':stream.hexdigest(),'source_fixture_sha256':sha(rows),'fixture_files_sha256':{k:sha((F/k).read_bytes()) for k in ('bench.c','reference.c')},'rows':len(corpus),'count_bands':counts,'elements_bands':elems,'real_timed_calls':len(corpus)*4*len(timing),'real_timed_elements':sum(elems)*4*len(timing),'two_root_actual_elf_equal':True,'build_profiles':profiles,'correctness_profiles':correctness,'invalid_and_empty_controls':neg,'raw_timing':timing,'summary':summary,'scope':'Exact prior bounded anonymous signed32 ordinary value arrays only; stock whole C sort with fixed defined signed comparator as in prior differential; no stock KUnit or actual kernel, scheduling or production. C adapter preserves current HIA cap/refusal order. Times exclude input clone and output check, include per-call clock overhead especially in small bands; all expected bytes and both canaries checked. No original overflow diagnostic suppressed or changed.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'real_timed_calls':report['real_timed_calls'],'summary':summary}))
if __name__=='__main__':main()
