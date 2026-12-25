#!/usr/bin/env python3
"""Matched original-bound-two CP932 host caller cost; never actual file encoding or registry."""
import argparse,hashlib,json,os,statistics,subprocess,tempfile
from pathlib import Path
import linux_nls_cp932_table2_values_native_v1 as locked
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,MASK
from linux_ordinary_graph_builder_v3 import build_graph
FIX=locked.FIX/'cost.c'
REC=ROOT/'validation/native-linux-nls-cp932-table2-values-v1-20261224/report.json'
def budget():
 s=os.statvfs(ROOT);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000
def expected_checksum(t,repeats=1,seed=0):
 x=0x9e3779b97f4a7c15
 for it in range(repeats):
  for i in range(65536):
   v=(i*40503+seed+it*8191)&65535
   r=t[4*v:4*v+4]
   rc=((r[0]-256) if r[0]>=128 else r[0])&MASK
   for j,(a,b) in enumerate(locked.POISONS):
    o0=r[2] if r[1]&1 else a;o1=r[3] if r[1]&2 else b
    x=((x^((rc+(o0<<16)+(o1<<24)+v+j)&MASK))*1099511628211)&MASK
 return x
def image_checksum(t):
 x=1469598103934665603
 for v in t:x=((x^v)*1099511628211)&MASK
 return x
def main():
 p=argparse.ArgumentParser()
 for x in ('linux','compiler','report'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();budget();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 raw=REC.read_bytes();assert sha(raw)=='6c3a12ddd5f98b05300e4da40df2dc2752341c8782c6f6fb2775cc4060d5b933'
 prior=json.loads(raw);assert prior['actual_guard']['status']=='PASS' and prior['original_C_actual_calls']==786432 and prior['native_actual_calls']==262144
 orig=locked.gen.original(a.linux);src=locked.SRC.read_bytes();assert sha(src)==locked.S
 tables={}
 for op in ('encode','decode'):
  paths=locked.fixture_paths(op);buf=b''.join(p.read_bytes() for p in paths);assert len(buf)==locked.SIZE and sha(buf)==prior['table_identity'][op]
  assert locked.shards(op,buf,False)==prior['table_shards'][op];tables[op]=buf
 verify_expected=[expected_checksum(tables[k]) for k in ('encode','decode')]
 table_expected=[image_checksum(tables[k]) for k in ('encode','decode')]
 inputs={k:[expected_checksum(tables[k],4,b*1237) for b in range(4)] for k in ('encode','decode')}
 with tempfile.TemporaryDirectory(prefix='cp932-bound2-cost-',dir='/tmp') as tmp:
  d=Path(tmp);(d/'c').mkdir();(d/'h').mkdir();_,_,tu=locked.prior.cbuild(d/'c',orig);assert tu==prior['original_C_TU_sha256']
  profiles=[];paths=[]
  for i,(opt,ub) in enumerate((('-O0',False),('-O2',False),('-O2',True))):
   budget();name=f'canonical{i}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
   run('cc','-shared','-fPIC',opt,*flags,'original.c','-o',name,cwd=d/'c')
   so=d/'c'/name;record={'opt':opt,'ubsan':ub,'sha256':sha(so.read_bytes())};assert record==prior['original_C_profiles'][2*i]['profile'];profiles.append(record);paths.append(so)
  roster=[dict(module=locked.SRC.stem,source=src,source_sha256=locked.S,object_sha256=locked.O)]
  fs,graph=build_graph(a.compiler,roster,d/'h',2,0);assert graph==prior['graph']
  so=d/'h'/'ordinary-lib.so';(d/'host.c').write_bytes(FIX.read_bytes())
  for op,t in tables.items():(d/(op+'.bin')).write_bytes(t)
  run('cc','-std=gnu11','-O2','-fno-lto','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','host.c','-ldl','-o','host',cwd=d)
  results=[];verification=[]
  for process in (0,1):
   budget();proc=subprocess.run([str(d/'host'),str(process),*map(str,paths),str(so),str(d/'encode.bin'),str(d/'decode.bin')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
   assert proc.returncode==0,(process,proc.returncode,proc.stderr.decode(errors='replace'));rows=proc.stdout.decode().splitlines();assert len(rows)==33 and rows[-1].startswith('V ')
   grouped={}
   for line in rows[:-1]:
    k,b,arm,hia,elapsed,checksum=map(int,line[2:].split());assert line.startswith('T ') and 0<=k<2 and 0<=b<4 and 0<=arm<4 and hia in (0,1) and elapsed>0
    op=('encode','decode')[k];assert checksum==inputs[op][b];grouped.setdefault((op,b),[]).append({'arm':arm,'hia':bool(hia),'elapsed_ns':elapsed,'checksum':checksum})
   assert len(grouped)==8
   for (op,b),arms in sorted(grouped.items()):
    assert [x['arm'] for x in arms]==list(range(4))
    swap=(b+process)&1;assert [x['hia'] for x in arms]==[bool(swap),not bool(swap),not bool(swap),bool(swap)]
    c_ns=sum(x['elapsed_ns'] for x in arms if not x['hia']);h_ns=sum(x['elapsed_ns'] for x in arms if x['hia'])
    results.append(dict(process=process,op=op,block=b,ABBA='HCCH' if swap else 'CHHC',raw=arms,paired_HIA_over_C=h_ns/c_ns,C_ns=c_ns,HIA_ns=h_ns,calls_per_arm=524288))
   vc,tc,e,dv,et,dt=map(int,rows[-1][2:].split());assert vc==2097152 and tc==16777216 and [e,dv]==verify_expected and [et,dt]==table_expected
   verification.append(dict(process=process,actual_full_pre_post_calls=vc,actual_timed_calls=tc,full_domain_checksum={'encode':e,'decode':dv},read_only_table_image_checksum={'encode':et,'decode':dt},all_per_call_returns_full_poison_canaries_and_input=True))
  summary=[]
  for op in ('encode','decode'):
   pmed=[]
   for process in (0,1):
    q=[r['paired_HIA_over_C'] for r in results if r['op']==op and r['process']==process];assert len(q)==4
    pmed.append(dict(process=process,median=statistics.median(q),min=min(q),max=max(q)))
   rr=[r['paired_HIA_over_C'] for r in results if r['op']==op];assert len(rr)==8
   summary.append(dict(op=op,paired_median=statistics.median(rr),paired_min=min(rr),paired_max=max(rr),fresh_processes=pmed))
  budget()
  report={'status':'MEASURED_HOST_CALLER_COST_NOT_KERNEL','prior_value_commit':'a1c890fe4564a3b9e073487f5f7b4e570312f449','prior_value_receipt_sha256':sha(raw),'prior_remote_cold_commit':'b5d1fef5e3f9ea02b6e3d63e83ce88eb179ec67b','original_C_TU_sha256':tu,'original_whole_git_blob':locked.gen.BLOB,'original_whole_sha256':locked.gen.SHA,'compiler_sha256':COMPILER_SHA,'original_C_profiles_exact':profiles,'native_graph_exact':graph,'table_identity':prior['table_identity'],'table_shards_exact':prior['table_shards'],'prior_actual_guard':prior['actual_guard'],'host_source_sha256':sha(FIX.read_bytes()),'host_elf_sha256':sha((d/'host').read_bytes()),'verified_full_pre_post_calls':sum(v['actual_full_pre_post_calls'] for v in verification),'actual_timed_calls':sum(v['actual_timed_calls'] for v in verification),'independent_full_checksum_expected':dict(zip(('encode','decode'),verify_expected)),'verification':verification,'raw_paired_blocks':results,'summary':summary,'measurement_scope':'Same caller adapters, both original O2 C and existing HIA timed only after warmup, exact finite 65536 keys × two poison outputs per operation per iteration, 4 iterations per arm. Two independent fresh host processes, four ABBA blocks per operation each process, balanced CHHC/HCCH and operation order. Every timed call verifies original rc, physical 2B write/preserved poison, both input/output canaries and full input. Whole C O0/O2/UBSan and HIA checked before and after timing. Explicit fixed table identity and readonly RAM; table build/load excluded. Host shared CPU timing, includes same caller adapter/checksum/check work, not isolated machine instruction or kernel cost. No actual filesystem encoding, registry, other page, target kernel or default path.','whole_linux_acceptance':'HOLD'}
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  print(json.dumps({'timed_calls':report['actual_timed_calls'],'verified_full_pre_post_calls':report['verified_full_pre_post_calls'],'summary':summary},sort_keys=True))
if __name__=='__main__':main()
