#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched ordinary copied-prefix cost against true original x64 C, not compression."""
import argparse,hashlib,importlib.util,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_lz4_count_supplied_values_native_v1 as base
R=base.R;run=base.run;sha=base.sha;F=R/'tests/fixtures/linux_lz4_count_direct_cost_v1'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(base.BASE.read_bytes())=='74b0364dd9fc2c555ef4a2372e63579d66b931c534972e7d99875c0c75c3116e';sp=importlib.util.spec_from_file_location('scalar_ref',base.BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 pr=R/'validation/native-linux-lz4-count-supplied-values-v1-20261224/report.json';sem=R/'validation/native-linux-lz4-count-direct8-values-v1-20261225/a.json';assert sha(pr.read_bytes())=='a245fb43105c4ac8eec6c1745a24d29bef565616c91af7c6a049f7285c8a66a9' and sha(sem.read_bytes())=='2de7613ecce5ff7f4b05cf40aa540b8cb8b7476b7cdab5f01942cad6e6d821ea';old=json.loads(pr.read_bytes());sr=json.loads(sem.read_bytes());assert sr['status']=='PASS_LOCAL_ANONYMOUS_PREFIX'
 c,defs,h=(m.orig(p) for p in m.PINS);arch=defs[defs.index(b'#if defined(CONFIG_64BIT)'):defs.index(b'/*-************************************\n *\tConstants')];code=arch+b'\n'+b'\n'.join(m.body(defs,x) for x in (b'static FORCE_INLINE U16 LZ4_read16(',b'static FORCE_INLINE U32 LZ4_read32(',b'static FORCE_INLINE size_t LZ4_read_ARCH(',b'static FORCE_INLINE unsigned int LZ4_NbCommonBytes(',b'static FORCE_INLINE unsigned int LZ4_count('));assert sha(code)==old['exact_original_excerpts_sha256'];fixture=R/'tests/fixtures/linux_lz4_scalar_v1/count_target.c';assert sha(fixture.read_bytes())=='f05375817714e09f6f7cdad5e82e8457a7770e6ebf567bb3c301b725fa5481b8';prefix=fixture.read_bytes().split(b'extern const U8 rows_begin[],rows_end[];')[0]
 rng=random.Random(20261224);rows=[(n,first,rng.getrandbits(32),n%8,first%8) for n in range(65) for first in {0,n//2,n}];rows.extend((n,first,rng.getrandbits(32),first%8,n%8) for n in [127,128,129,255,256,257,4095,4096] for first in [0,1,3,4,7,8,n-1,n]);rows.extend((n,rng.randrange(n+1),rng.getrandbits(32),rng.randrange(8),rng.randrange(8)) for n in [rng.randrange(4097) for _ in range(512)]);records=b''.join(struct.pack('<IIIBBI',*r,r[1]) for r in rows);assert sha(records)==old['independent_prefix_length_input_sha256']==sr['input_transcript_sha256']
 src0=(R/'src/linux_lz4_count_supplied_values_v1.hepta').read_bytes();src1=(R/'src/linux_lz4_count_direct8_values_v1.hepta').read_bytes();srcd=(R/'src/linux_lz4_count_direct_values_v1.hepta').read_bytes();assert sha(srcd)=='7050f38fb40ae4217153373bdcb93e52c6d1d5fb5bc279d4bf14e0eed049e2e8';prov=(R/'src/linux_lz4_supplied_scalar_v1.hepta').read_bytes();assert sha(src0)==base.SOURCE and sha(src1)==sr['source_sha256'] and sha(prov)==m.SOURCE
 profiles=[];timing=[];correctness=[]
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);(d/'rows.bin').write_bytes(records);libs={}
  for cold in ('a','b'):
   q=d/cold;q.mkdir();(q/'parts.inc').write_bytes(code+b'\n');(q/'reference.c').write_bytes(prefix+(F/'reference_wrapper.c').read_bytes());
   for label,flags in [('C_O0',['-O0']),('C_O2',['-O2']),('C_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
    so=q/(label+'.so');run('cc','-std=gnu11','-shared','-fPIC','-fno-builtin','-DTARGET_WIDTH=64','-Wl,-Bsymbolic','-ffile-prefix-map='+str(q)+'=.',*flags,'reference.c','-o',so.name,cwd=q);libs[cold,label]=so;profiles.append({'cold':cold,'arm':label,'elf_sha256':sha(so.read_bytes())})
   def obj(name,src,os):
    b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==os;o=q/(name+'.o');o.write_bytes(b);return o
   a0=obj('old',src0,base.OBJ);a1=obj('direct8',src1,sr['object_sha256']);ad=obj('direct',srcd,'56825e8aaa7a2bf90284d85b4d0bac819bab1790822fcd8beb68713cbdce2ef7');ap=obj('provider',prov,m.OBJ)
   for label,objs in [('old',[a0,ap]),('direct',[ad]),('direct8',[a1])]:
    so=q/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);libs[cold,label]=so;profiles.append({'cold':cold,'arm':label,'elf_sha256':sha(so.read_bytes())})
  assert all(libs['a',x].read_bytes()==libs['b',x].read_bytes() for x in ('C_O0','C_O2','C_UBSan','old','direct','direct8'))
  exe=d/'bench';run('cc','-std=gnu11','-O2',F/'bench.c','-ldl','-o',exe)
  def exercise(cold,left,right,seq,profile):
   rr=[json.loads(x) for x in run(exe,d/'rows.bin',libs[cold,left],libs[cold,right],seq,str(profile)).splitlines()];assert len(rr)==(16 if profile==4 else 4)
   for pp in (range(4) if profile==4 else (profile,)):
    v=[x for x in rr if x['profile']==pp];assert [x['arm'] for x in v]==list(seq) and all(x['calls']==len(rows) and x['bytes']==sum(r[0] for r in rows) and x['call_ns']<=x['ns'] for x in v) and len({x['checksum'] for x in v})==1
   return rr
  for label in ('C_O0','C_O2','C_UBSan'):
   r=exercise('a',label,'direct8','ABBA',0);correctness.append({'profile':label,'actual_checked_calls':sum(x['calls'] for x in r)})
  pairs=[('direct','direct8',4),('old','direct8',4),('C_O2','direct8',0)]
  for l,r,prof in pairs:
   for i in range(4):
    cold='a' if i<2 else 'b';seq='ABBA' if i%2==0 else 'BAAB';timing.append({'comparison':r+'_over_'+l,'cold':cold,'sequence':seq,'profile_selection':prof,'raw':exercise(cold,l,r,seq,prof)})
 summary=[]
 for l,r,prof in pairs:
  name=r+'_over_'+l
  for p0 in range(4) if prof==4 else (0,):
   for metric in ('ns','call_ns'):
    ratios=[]
    for t in timing:
     if t['comparison']!=name:continue
     v={x:[b[metric] for b in t['raw'] if b['profile']==p0 and b['arm']==x] for x in ('A','B')};ratios.append(statistics.mean(v['B'])/statistics.mean(v['A']))
    summary.append({'comparison':name,'profile':p0,'metric':metric,'paired_candidate_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-lz4-count-direct8-cost-v1','status':'REAL_MATCHED_ANONYMOUS_PREFIX_COST','compiler_sha256':m.COMP,'prior_receipt_sha256':sha(pr.read_bytes()),'candidate_semantics_sha256':sha(sem.read_bytes()),'original_excerpts_sha256':sha(code),'input_transcript_sha256':sha(records),'original_source_object': [base.SOURCE,base.OBJ],'candidate_source_object':[sr['source_sha256'],sr['object_sha256']],'unchanged_provider_source_object':[m.SOURCE,m.OBJ],'rows':len(rows),'two_root_elf_equal':True,'fixture_sha256':{name:sha((F/name).read_bytes()) for name in ('bench.c','reference_wrapper.c')},'actual_fresh_C_reference_correctness':correctness,'build_profiles':profiles,'actual_timed_calls':sum(x['calls'] for t in timing for x in t['raw']),'raw_timing':timing,'summary':summary,'scope':'Only original anonymous copied immutable byte prefix rows, exact known source+provider and direct candidate, actual fresh x64 C O0/O2/UBSan using original defined padded backing. Original C timed only profile0 x64 LE; all four HIA profiles compared independently. Whole caller metric includes checks and each actual call clock; call-only metric sums clock intervals and has measurement overhead. All supplied content/canaries remain equal. Not a compressor/decompressor, no actual file, network, device/security, system/kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'calls':report['actual_timed_calls'],'summary':summary}))
if __name__=='__main__':main()
