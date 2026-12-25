#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched v8 ordinary supplied-byte cost; original benchmark stays excluded."""
import argparse,hashlib,json,statistics,tempfile
from pathlib import Path
import linux_base64_kunit_native_v1 as base
R=base.ROOT;run=base.run;sha=base.sha;F=R/'tests/fixtures/linux_base64_stack_cost_v1'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMPILER_SHA
 prior=R/'validation/native-linux-base64-kunit-v1-20261224/report.json';assert sha(prior.read_bytes())=='39ad00a07c78c91f012fcbf9e23b6d0ea8351ff0791e5720e5cb2d2809e16c0a';pr=json.loads(prior.read_bytes());sem=R/'validation/native-linux-base64-stack-joint-v1-20261225/guard_a.json';assert sha(sem.read_bytes())=='d34f234d58664e6b240e916d97fb6845a3f507530c1ce65abcbb702d938845fc';sr=json.loads(sem.read_bytes());assert sr['joint_static']['engineering_pass']==2
 v8sem=R/'validation/native-linux-base64-stream-v8-20261225/guard_a.json';assert sha(v8sem.read_bytes())=='e879ab81b8568ab683b1fabdfaedde479c14d79116d68d1681caf51c52248459';vr=json.loads(v8sem.read_bytes());assert vr['candidate_static']['engineering_pass']==2;src8=(R/'src/linux_base64_decode_stream_v8.hepta').read_bytes();assert sha(src8)==vr['candidate_source_sha256']
 src0=base.SOURCE.read_bytes();src1=(R/'src/linux_base64_stack_joint_v1.hepta').read_bytes();assert sha(src0)==base.SOURCE_SHA and sha(src1)==sr['joint_source_sha256'];original=base.locked('base64');header=base.locked('header');base.locked('kunit')
 profiles=[];timings=[]
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);libs={}
  for k in ('a','b'):
   q=d/k;q.mkdir();shim=q/'linux';shim.mkdir();(shim/'types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t u8;typedef uint32_t u32;typedef int8_t s8;typedef int32_t s32;\n');(shim/'kernel.h').write_text('#define likely(x) (x)\n#define unlikely(x) (x)\n');(shim/'export.h').write_text('#define EXPORT_SYMBOL_GPL(x)\n');(shim/'string.h').write_text('#include <string.h>\n');(shim/'base64.h').write_bytes(header);(q/'original.c').write_bytes(original);(q/'reference.c').write_bytes((F/'reference.c').read_bytes())
   for label,opt,signed in [('C_O0','-O0','-fsigned-char'),('C_O2','-O2','-fsigned-char'),('C_U2','-O2','-funsigned-char')]:
    obj=q/(label+'.o');out=q/(label+'.so');run('cc','-std=gnu11',opt,signed,'-fno-builtin','-fPIC','-I.','-ffile-prefix-map='+str(q)+'=.','-Dbase64_encode=original_base64_encode','-Dbase64_decode=original_base64_decode','-c','original.c','-o',obj.name,cwd=q);run('cc','-std=gnu11',opt,signed,'-fno-builtin','-shared','-fPIC','-Wl,-Bsymbolic','-I.','-ffile-prefix-map='+str(q)+'=.','reference.c',obj.name,'-o',out.name,cwd=q);libs[k,label]=out;profiles.append({'cold':k,'arm':label,'elf_sha256':sha(out.read_bytes())})
   for label,src,objsha in [('old',src0,base.OBJECT_SHA),('joint',src1,sr['joint_object_sha256']),('v8',src8,vr['candidate_object_sha256'])]:
    raw=run(comp,input=src,env={'PATH':''});assert raw==run(comp,input=src,env={'PATH':''}) and sha(raw)==objsha;obj=q/(label+'.o');obj.write_bytes(raw);so=q/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);libs[k,label]=so;profiles.append({'cold':k,'arm':label,'object_sha256':objsha,'elf_sha256':sha(so.read_bytes())})
  assert all(libs['a',k].read_bytes()==libs['b',k].read_bytes() for k in ('C_O0','C_O2','C_U2','old','joint','v8'))
  exe=d/'bench';run('cc','-std=gnu11','-O2',F/'bench.c','-ldl','-o',exe)
  def execute(cold,left,right,seq):
   x=json.loads(run(exe,libs[cold,left],libs[cold,right],libs['a','C_O2'],seq));assert [b['arm'] for b in x['blocks']]==list(seq)
   for b in x['blocks']:
    assert len(b['rows'])==8 and all(r['calls']>0 and r['ns']>0 and r['bytes']>0 for r in b['rows'])
   shape=[(r['op'],r['band'],r['calls'],r['bytes']) for r in x['blocks'][0]['rows']];assert all([(r['op'],r['band'],r['calls'],r['bytes']) for r in b['rows']]==shape for b in x['blocks']);return x
  correctness=[]
  # Actual original C signedness and optimization profiles, without pretending its strict signed-shift diagnostic passed.
  for label in ('C_O0','C_O2','C_U2'):
   r=execute('a',label,'v8','ABBA');correctness.append({'profile':label,'actual_calls':sum(x['calls'] for b in r['blocks'] for x in b['rows'])})
  pairs=[('joint','v8'),('old','v8'),('C_O2','v8')]
  for left,right in pairs:
   for i in range(4):
    cold='a' if i<2 else 'b';seq='ABBA' if i%2==0 else 'BAAB';timings.append({'comparison':right+'_over_'+left,'cold':cold,'sequence':seq,'raw':execute(cold,left,right,seq)})
 summary=[]
 for left,right in pairs:
  name=right+'_over_'+left
  for op in ('E','D','all'):
   for band in (0,1,2,3,'all') if op!='all' else ('all',):
    ratios=[];times={'A':[],'B':[]}
    for t in timings:
     if t['comparison']!=name:continue
     q={'A':[],'B':[]}
     for b in t['raw']['blocks']:
      elapsed=sum(r['ns'] for r in b['rows'] if (op=='all' or r['op']==op) and (band=='all' or r['band']==band));q[b['arm']].append(elapsed);times[b['arm']].append(elapsed)
     ratios.append(statistics.mean(q['B'])/statistics.mean(q['A']))
    summary.append({'comparison':name,'op':op,'band':band,'paired_candidate_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios,'reference_ns_per_sweep_median':statistics.median(times['A']),'candidate_ns_per_sweep_median':statistics.median(times['B'])})
 report={'schema':'ordinary-base64-stack-v8-cost-v1','v8_semantics_sha256':sha(v8sem.read_bytes()),'v8_source_sha256':sha(src8),'status':'REAL_MATCHED_ANONYMOUS_COPIED_BYTE_COST','compiler_sha256':base.COMPILER_SHA,'original_reference':pr['original_files'],'original_strict_c_ubsan_failure_preserved':pr['strict_original_C_UBSan'],'prior_candidate_semantics_sha256':sha(sem.read_bytes()),'old_source_sha256':sha(src0),'joint_source_sha256':sha(src1),'two_root_elf_equal':True,'fixture_sha256':{x:sha((F/x).read_bytes()) for x in ('bench.c','reference.c')},'profiles':profiles,'actual_reference_correctness':correctness,'actual_timed_calls':sum(r['calls'] for t in timings for b in t['raw']['blocks'] for r in b['rows']),'actual_timed_supplied_bytes':sum(r['bytes'] for t in timings for b in t['raw']['blocks'] for r in b['rows']),'raw_timing':timings,'summary':summary,'scope':'Local deterministic anonymous copied buffers only. Original excluded benchmark using allocator, random/time remains excluded; independent common caller uses 0,1,2,3,64,1024,65534,65535,65536 encode sizes, derived valid encodings, and maximum 262144 decode size. Original exact C bodies and plain C O0/O2 signedness; strict original UB failure preserved. Timing is around every actual call; complete output/tail/canaries checked against exact original C for each timed call. Timings include per-call clock overhead. C adapter restricted to sufficient-cap valid rows, no malformed claims from this benchmark. Original complete malformed/partial C replay and guard evidence separate. No actual kernel/files/network/security/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_timed_calls':report['actual_timed_calls'],'actual_timed_supplied_bytes':report['actual_timed_supplied_bytes'],'summary':[x for x in summary if x['band']=='all']}))
if __name__=='__main__':main()
