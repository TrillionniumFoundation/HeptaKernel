#!/usr/bin/env python3
"""Matched costs of original C, old HIA and one independent supplied scalar alternative."""
import argparse,hashlib,json,statistics,struct,subprocess,tempfile
from pathlib import Path
import linux_crc16_byte_linear_values_native_v1 as base
R=base.R;MASK=base.MASK;sha=base.sha;run=base.run
FIX=R/'tests/fixtures/linux_crc16_byte_linear_cost_v1/bench.c'
SEM=R/'validation/native-linux-crc16-byte-linear-values-v1-20261225/semantics.json'
def sum_expected(raw,repeats):
 x=0x9e3779b97f4a7c15
 for j in range(repeats):
  for m,s,b,w in struct.iter_unpack('<4Q',raw):x=((x^((w+s+b+m)&MASK))*1099511628211)&MASK
 return x
def image(raw):
 x=1469598103934665603
 for v in raw:x=((x^v)*1099511628211)&MASK
 return x
def main():
 p=argparse.ArgumentParser()
 for k in ('compiler','provider-root','report'):p.add_argument('--'+k,required=True,type=Path)
 a=p.parse_args();base.budget();assert sha(a.compiler.read_bytes())==base.COMP
 sem=json.loads(SEM.read_bytes());assert sem['new_strict_static']['engineering_pass']==2
 old,prev,lock,c,guard,m=base.load_provider(a.provider_root);new=(R/'src/linux_crc16_byte_linear_values_v1.hepta').read_bytes();assert sha(new)==base.NEW_S
 with tempfile.TemporaryDirectory(prefix='crc16-byte-cost-',dir='/tmp') as tmp:
  d=Path(tmp);builds=base.compile_graph(a.compiler,d,old,new);assert builds==sem['same_ABI_separate_objects']
  refs,profiles=base.compile_reference(d,c);assert profiles==sem['original_C_profiles']
  counts,hist,stream=base.generate_corpus(d/'corpus.bin',m);assert counts==sem['corpus_counts'] and hist==sem['prior_corpus_sha256'] and stream==sem['full_corpus_sha256']
  # Split the exact numeric records by mode, preserving original order within each.
  modebuf=[bytearray(),bytearray()]
  with (d/'corpus.bin').open('rb') as f:
   for raw in iter(lambda:f.read(32),b''):modebuf[raw[0]].extend(raw)
  nrows=[len(b)//32 for b in modebuf];assert sum(nrows)==sem['rows']
  paths=[d/'mode0.bin',d/'mode1.bin']
  for p,b in zip(paths,modebuf):p.write_bytes(b)
  v=[sum_expected(b,1) for b in modebuf];timed=[sum_expected(b,2) for b in modebuf];checks=[image(b) for b in modebuf]
  run('cc','-O2','-fno-lto','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',FIX,'-ldl','-o',d/'bench')
  results=[];ver=[];perms=[(0,1,2),(0,2,1),(1,0,2),(1,2,0),(2,0,1),(2,1,0)]
  for proc in (0,1):
   base.budget();z=subprocess.run([str(d/'bench'),str(proc),*map(str,refs),str(d/'old.so'),str(d/'new.so'),*map(str,paths)],capture_output=True,timeout=180)
   assert z.returncode==0,(z.returncode,z.stderr);lines=z.stdout.decode().splitlines();assert len(lines)==73 and lines[-1].startswith('V ')
   groups={}
   for line in lines[:-1]:
    mode,b,j,arm,elapsed,x=map(int,line[2:].split());assert line.startswith('T ') and 0<=mode<2 and 0<=b<6 and 0<=j<6 and elapsed>0 and x==timed[mode]
    groups.setdefault((mode,b),[]).append(dict(position=j,arm=arm,ns=elapsed,checksum=x))
   for (mode,b),arms in sorted(groups.items()):
    p=perms[(b+proc*3)%6];order=list(p+p[::-1]);assert [r['arm'] for r in arms]==order and [r['position'] for r in arms]==list(range(6))
    totals=[sum(r['ns'] for r in arms if r['arm']==i) for i in range(3)]
    results.append(dict(process=proc,mode=mode,block=b,calls_per_arm=2*nrows[mode],arms=arms,C_ns=totals[0],old_ns=totals[1],new_ns=totals[2],new_over_C=totals[2]/totals[0],new_over_old=totals[2]/totals[1],old_over_C=totals[1]/totals[0]))
   vc,tc,v0,v1,h0,h1=map(int,lines[-1][2:].split());assert vc==10*sum(nrows) and tc==6*6*2*sum(nrows) and [v0,v1]==v and [h0,h1]==checks
   ver.append(dict(process=proc,pre_post_verified_calls=vc,timed_calls=tc,checksum=[v0,v1],read_only_array_checksum=[h0,h1]))
  summary=[]
  for mode in (0,1):
   for ratio in ('new_over_C','new_over_old','old_over_C'):
    rr=[q[ratio] for q in results if q['mode']==mode];pp=[]
    for proc in (0,1):
     zz=[q[ratio] for q in results if q['process']==proc and q['mode']==mode];assert len(zz)==6
     pp.append({'process':proc,'median':statistics.median(zz),'min':min(zz),'max':max(zz)})
    summary.append(dict(mode=('CCITT-reflected','ITU-T-forward')[mode],ratio=ratio,paired_median=statistics.median(rr),paired_min=min(rr),paired_max=max(rr),fresh_processes=pp))
  base.budget()
  report={'scope':'Anonymous supplied scalar values, matched C O2/old HIA/new HIA same signature and caller pointer, symmetric paired six orders and reverse across two fresh host processes. Every timed call checks exact expected return, same read-only exact historical + additional masked numeric corpus and checksum. All three C profiles and both HIA arms fully checked before/after. No actual packet, file processing, device, networking, security or kernel. Shared-host time includes common caller verification; not kernel cost.','original_provider_commit':base.OLD_C,'semantic_receipt_sha256':sha(SEM.read_bytes()),'same_ABI_mutually_exclusive':builds,'original_C_profiles':profiles,'full_corpus_sha256':stream,'per_mode_corpus_sha256':[sha(b) for b in modebuf],'per_mode_rows':nrows,'timed_calls':sum(q['timed_calls'] for q in ver),'pre_post_verified_calls':sum(q['pre_post_verified_calls'] for q in ver),'verification':ver,'raw_paired_blocks':results,'summary':summary,'caller_fixture_sha256':sha(FIX.read_bytes()),'caller_elf_sha256':sha((d/'bench').read_bytes()),'whole_linux_acceptance':'HOLD','old_provider_not_replaced':True}
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'timed_calls':report['timed_calls'],'pre_post_verified_calls':report['pre_post_verified_calls'],'summary':summary},sort_keys=True))
if __name__=='__main__':main()
