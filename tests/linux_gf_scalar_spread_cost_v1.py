#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exact original scalar GF C excerpts vs three known ordinary HIA objects; no table export."""
import argparse,ctypes,hashlib,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_gf_mktables_supplied_native_v1 as base
import linux_gf_mktables_supplied_compact_native_v1 as compact
R=base.R;run=base.run;sha=base.sha;F=R/'tests/fixtures/linux_gf_scalar_original_cost_v1'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 paths=[R/'validation/native-linux-gf-mktables-values-v1-20261224/receipt.json',R/'validation/native-linux-gf-mktables-compact-v1-20261224/receipt.json'];assert [sha(p.read_bytes()) for p in paths]==['306976959f327a44ca8689a97e317c2ae6ffa573a6750f8076627be7569a344b','b34f7fa9d666b636c137b87a56de96f776bf9fbbe4032f33eed2082c7819ba82'];old,new=[json.loads(p.read_bytes()) for p in paths]
 sem=R/'validation/native-linux-gf-scalar-spread-v3-20261225/semantics_a.json';assert sha(sem.read_bytes())=='cfeb634ff7ed6fbc8bb7e8037abe3abd2cda0aed69dea5d705d24d417075a41b';sr=json.loads(sem.read_bytes());assert sr['candidate_source_sha256']=='79a58165d5d1d6ad4e6e2c962dcb712c87416c73dbc09eeee71476f9406cc776' and sr['candidate_object_sha256']=='6ee2f9c36dff90472c4cb94d4722cec3529307be652ef1628cf5519147775315'
 orig=base.REF.read_bytes();assert (base.blob(orig),sha(orig))==base.PIN;code=base.body(orig,b'static uint8_t gfmul(')+b'\n'+base.body(orig,b'static uint8_t gfpow(');assert sha(code)==old['exact_original_excerpts_sha256']==new['exact_original_excerpts_sha256']
 # Ordinary scalar model only: don't invoke original generator or name/emit data symbols.
 mul=[bytes(base.cmul(x,y) for y in range(256)) for x in range(256)];powers=[]
 for x in range(256):
  v=1;b=[]
  for i in range(255):b.append(v);v=mul[v][x]
  powers.append(bytes(b))
 rng=random.Random(20261224);edges=[-2147483648,-2147483647,-65536,-256,-255,-254,-1,0,1,254,255,256,65536,2147483646,2147483647]
 rows=[(x,y,edges[(x+y)%len(edges)] if (x+y)%3==0 else rng.randrange(-2147483648,2147483648)) for x in range(256) for y in range(256)];rows.extend((x,rng.randrange(256),e) for x in range(256) for e in range(-255,256));records=b''.join(struct.pack('<BBiBB',x,y,e,mul[x][y],powers[x][e%255]) for x,y,e in rows);assert sha(records)==old['input_transcript_sha256']==new['input_transcript_sha256'] and len(rows)==old['actual_rows']==new['actual_rows']
 profiles=[];timing=[];controls=[];correctness=[]
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);(d/'rows.bin').write_bytes(records);libs={}
  for k in ('a','b'):
   q=d/k;q.mkdir();(q/'parts.inc').write_bytes(code+b'\n');(q/'reference.c').write_bytes((F/'reference.c').read_bytes());
   for label,flags in [('C_O0',['-O0']),('C_O2',['-O2']),('C_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
    so=q/(label+'.so');run('cc','-std=gnu11','-shared','-fPIC','-fno-builtin','-ffile-prefix-map='+str(q)+'=.','-Wl,-Bsymbolic',*flags,'reference.c','-o',so.name,cwd=q);libs[k,label]=so;profiles.append({'cold':k,'arm':label,'elf_sha256':sha(so.read_bytes())})
   for label,ss,os,name in [('old',base.SOURCE,base.OBJ,'linux_gf_mktables_supplied_v1'),('compact',compact.SOURCE,compact.OBJ,'linux_gf_mktables_supplied_compact_v1'),('spread',sr['candidate_source_sha256'],sr['candidate_object_sha256'],'linux_gf_scalar_spread_v3')]:
    src=(R/'src'/(name+'.hepta')).read_bytes();assert sha(src)==ss;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os and obj==run(comp,input=src,env={'PATH':''});o=q/(label+'.o');o.write_bytes(obj);so=q/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip();libs[k,label]=so;profiles.append({'cold':k,'arm':label,'object_sha256':os,'elf_sha256':sha(so.read_bytes())})
  assert all(libs['a',k].read_bytes()==libs['b',k].read_bytes() for k in ('C_O0','C_O2','C_UBSan','old','compact','spread'))
  for (cold,label),so in libs.items():
   l=ctypes.CDLL(str(so));u=ctypes.c_uint64;f=l.native_linux_gfmul_supplied_v1;g=l.native_linux_gfpow_supplied_v1;f.argtypes=[u,u];f.restype=u;g.argtypes=[u,ctypes.c_int64];g.restype=u
   assert f(256,0)==base.BAD and f(0,256)==base.BAD and g(256,0)==base.BAD and g(1,-2147483649)==base.BAD and g(1,2147483648)==base.BAD;controls.append({'cold':cold,'arm':label,'actual_invalid_refusals':5})
  exe=d/'bench';run('cc','-std=gnu11','-O2',F/'bench.c','-ldl','-o',exe)
  def exercise(cold,a,b,seq):
   r=[json.loads(x) for x in run(exe,d/'rows.bin',libs[cold,a],libs[cold,b],seq).splitlines()];assert len(r)==8
   for op in (0,1):
    x=[v for v in r if v['op']==op];assert [v['arm'] for v in x]==list(seq) and all(v['calls']==len(rows) for v in x) and len({v['checksum'] for v in x})==1
   return r
  for label in ('C_O0','C_O2','C_UBSan'):
   r=exercise('a',label,'spread','ABBA');correctness.append({'profile':label,'actual_checked_calls':sum(x['calls'] for x in r),'checksums':[x['checksum'] for x in r]})
  pairs=[('compact','spread'),('old','spread'),('C_O2','spread')]
  for left,right in pairs:
   for i in range(4):
    cold='a' if i<2 else 'b';seq='ABBA' if i%2==0 else 'BAAB';timing.append({'comparison':right+'_over_'+left,'cold':cold,'sequence':seq,'raw':exercise(cold,left,right,seq)})
 summary=[]
 for left,right in pairs:
  name=right+'_over_'+left
  for op in (0,1):
   ratios=[];times={'A':[],'B':[]}
   for t in timing:
    if t['comparison']!=name:continue
    x={'A':[r['ns'] for r in t['raw'] if r['op']==op and r['arm']=='A'],'B':[r['ns'] for r in t['raw'] if r['op']==op and r['arm']=='B']};ratios.append(statistics.mean(x['B'])/statistics.mean(x['A']));times['A']+=x['A'];times['B']+=x['B']
   summary.append({'comparison':name,'op':('mul','pow')[op],'paired_candidate_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios,'reference_ns_per_sweep_median':statistics.median(times['A']),'candidate_ns_per_sweep_median':statistics.median(times['B'])})
 report={'schema':'ordinary-gf-scalar-spread-cost-v1','candidate_semantics_sha256':sha(sem.read_bytes()),'candidate_source_sha256':sr['candidate_source_sha256'],'candidate_object_sha256':sr['candidate_object_sha256'],'status':'REAL_MATCHED_SCALAR_COST','compiler_sha256':base.COMP,'original_excerpts_sha256':sha(code),'original_file_pin':list(base.PIN),'prior_receipt_sha256':[sha(p.read_bytes()) for p in paths],'old_object_sha256':base.OBJ,'compact_object_sha256':compact.OBJ,'input_transcript_sha256':sha(records),'rows':len(rows),'actual_timed_calls':sum(x['calls'] for t in timing for x in t['raw']),'two_root_elf_equal':True,'reference_correctness':correctness,'invalid_controls':controls,'profiles':profiles,'fixture_sha256':{k:sha((F/k).read_bytes()) for k in ('bench.c','reference.c')},'raw_timing':timing,'summary':summary,'scope':'Only prior exact ordinary anonymous scalar finite-field multiplication/exponent numerical rows. Never invoke original table generator, no data symbol or table output, no actual RAID/ECC/storage/device, no system/kernel/production. Original C O0/O2/UBSan exact scalar excerpts, same bounded scalar ABI wrappers and checked caller, full independent original corpus; paired host timings include checksum overhead. Old underlying table entry still HOLD; scoped compact previous strict PASS unchanged.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_timed_calls':report['actual_timed_calls'],'summary':summary}))
if __name__=='__main__':main()
