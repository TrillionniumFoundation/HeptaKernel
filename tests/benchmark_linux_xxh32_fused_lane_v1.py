#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed known noncryptographic supplied anonymous byte values, common C caller."""
import argparse,hashlib,json,random,struct,subprocess,tempfile,importlib.util,statistics,ast
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**k):
 p=subprocess.run([str(v) for v in a],capture_output=True,**k)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr[-4000:]))
 return p.stdout
def mod(n):
 p=R/'tests'/n;s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();comp=a.compiler.resolve()
 M=mod('linux_xxh32_supplied_values_native_v1.py');A=mod('linux_xxh32_supplied_stack_alt_v1.py');assert sha(comp.read_bytes())==M.COMP
 base=A.BASE.read_bytes();ref=A.REF.read_bytes();assert sha(base)=='a3c42d2ffdbf904e68ba61749caa3b34a23423736166634b0a6e877fb03217ed' and sha(ref)=='cad3b6b77a5dd44846256d0ee00dfd3046c944858b4590a7d2ffec1ea1ccc212'
 hist=json.loads(ref);alt_raw=(R/'validation/native-linux-xxh32-supplied-stack-alt-v1-20261224/report.json').read_bytes();alt=json.loads(alt_raw);assert alt['baseline_receipt_sha256']==sha(ref)
 fused_receipt=(R/'validation/native-linux-xxh32-fused-lane-v1-20261225/a.json').read_bytes();assert sha(fused_receipt)=='b597a1462e39900fd65906cbcc20459574f22b8a54168defdfe757b97c6fbd31';fr=json.loads(fused_receipt);assert fr['same_transcript_sha256']==hist['full_transcript_sha256'] and fr['new_stack']['old_16KiB_engineering_bound_pass'];fp=tuple(fr['new_source_object'])
 c=M.orig('lib/xxhash.c');h=M.orig('include/linux/xxhash.h');assert b'xxh32(' in h
 macro=c[c.index(b'#define xxh_rotl32'):c.index(b'#define xxh_rotl64')];constants=c[c.index(b'static const uint32_t PRIME32_1'):c.index(b'static const uint64_t PRIME64_1')];body=c[c.index(b'static uint32_t xxh32_round('):c.index(b'EXPORT_SYMBOL(xxh32);')]
 for k,v in [('macro',macro),('constants',constants),('body',body)]:assert sha(v)==hist['exact_original_'+k+'_sha256']
 pre=next(ast.literal_eval(x.value) for x in ast.walk(ast.parse(base)) if isinstance(x,ast.Assign) and any(isinstance(y,ast.Name) and y.id=='pre' for y in x.targets))
 shim=b'\nuint64_t native_linux_xxh32_supplied_values_v1(const void *p,uint64_t n,uint64_t seed){return xxh32(p,n,(uint32_t)seed);}\n'
 rng=random.Random(20261224);rows=[(b'',0,0),(b'a',0,1),(b'abc',0,2)]
 for n in range(4097):rows.append((rng.randbytes(n),rng.getrandbits(32),n%8))
 for n in [0,1,3,4,7,8,15,16,17,31,32,33,63,64,65,127,128,129,4095,4096]:
  for q in range(8):
   for seed in (0,M.MASK):rows.append((bytes((i*53+q)%256 for i in range(n)),seed,q))
 st=hashlib.sha256();raw=[]
 for b,seed,align in rows:
  want=M.model(b,seed);st.update(struct.pack('<IIBI',len(b),seed,align,want)+hashlib.sha256(b).digest());raw.append(struct.pack('<4I4136s',len(b),seed,align,want,b'\xa5'*(16+align)+b+b'\x73'*16))
 corpus=b''.join(raw);assert len(rows)==hist['actual_native_calls'] and st.hexdigest()==hist['full_transcript_sha256']==alt['same_transcript_sha256']
 assert sum(len(b) for b,s,q in rows)==hist['generated_bytes']
 with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+macro+constants+body+shim)
  profiles={}
  for n,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*opts,'-shared','-fPIC',d/'original.c','-o',d/('C'+n+'.so'));profiles['C'+n]=sha((d/('C'+n+'.so')).read_bytes())
  for label,name,pins in [('old','linux_xxh32_supplied_values_v1',(A.OLD,A.OLD_OBJ)),('alt','linux_xxh32_supplied_stack_alt_v1',(A.NEW,A.NEW_OBJ)),('fused','linux_xxh32_fused_lane_v1',fp)]:
   src=(R/'src'/(name+'.hepta')).read_bytes();assert sha(src)==pins[0];b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==pins[1];o=d/(name+'.o');o.write_bytes(b);so=d/(label+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);profiles[label]=sha(so.read_bytes())
  bench=R/'tests/fixtures/linux_xxh32_existing_alt_performance_v1/bench.c';run('cc','-O2','-std=gnu11',bench,'-ldl','-o',d/'bench')
  def measure(label,rounds):return json.loads(run(d/'bench',d/(label+'.so'),len(rows),rounds,input=corpus))
  correct={n:measure(n,1) for n in profiles};assert len({x['checksum'] for x in correct.values()})==1
  timings=[]
  for X,Y in [('alt','fused'),('old','fused'),('CO2','fused')]:
   rr=[dict(label=n,**measure(n,3)) for n in [X,Y,Y,X,Y,X,X,Y]*2];assert len({x['checksum'] for x in rr})==1
   sums={n:{metric:statistics.median(z[metric]/(len(rows)*(3 if metric=='hot_ns' else 1)) for z in rr if z['label']==n) for metric in ('first_ns','hot_ns')} for n in (X,Y)}
   paired={}
   for metric in ('first_ns','hot_ns'):
    ratios=[]
    for i in range(0,len(rr),4):
     v=rr[i:i+4];ratios.append(statistics.mean(z[metric] for z in v if z['label']==Y)/statistics.mean(z[metric] for z in v if z['label']==X))
    paired[metric]={'median':statistics.median(ratios),'range':[min(ratios),max(ratios)],'all_pairs':ratios}
   timings.append(dict(pair=[X,Y],runs=rr,ns_per_checked_call=sums,paired=paired))
  out=dict(schema='ordinary-xxh32-fused-lane-cost-v1',fused_receipt_sha256=sha(fused_receipt),fused_source_object=list(fp),fused_strict=fr['new_stack']['old_engineering_formula_bytes'],status='REAL_MATCHED_NUMERIC_LANE_COST',baseline_receipt_sha256=sha(ref),alternate_receipt_sha256=sha(alt_raw),original_body_pins={k:sha(v) for k,v in [('macro',macro),('constants',constants),('body',body)]},original_pre_sha256=sha(pre),synthetic_c_adapter_sha256=sha(shim),source_object_pins={'old':[A.OLD,A.OLD_OBJ],'alt':[A.NEW,A.NEW_OBJ]},profiles=profiles,caller_source_sha256=sha(bench.read_bytes()),caller_exe_sha256=sha((d/'bench').read_bytes()),rows=len(rows),generated_bytes=hist['generated_bytes'],corpus_sha256=sha(corpus),historical_transcript=st.hexdigest(),correctness=correct,timings=timings,old_strict=alt['old_stack']['old_engineering_formula_bytes'],alt_strict=alt['new_stack']['old_engineering_formula_bytes'],prior_guard=alt['same_guard'],scope='Anonymous supplied noncryptographic byte values only. Exact original body and padded backing; direct C assumes legal domain, HIA preserves full preflight. Common caller checks every numeric result in timed loop; compares all supplied backing bytes after each round outside timer. First pass fresh process, not cache flush. Null-empty native-only and malformed refusal preserved as historical, not measured as C. No actual system or security use. Existing strict gates unchanged.')
  a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
