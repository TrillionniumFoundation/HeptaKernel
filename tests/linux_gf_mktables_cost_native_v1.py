#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Paired old/compact pure finite field numeric scalar and table cost; no actual RAID."""
import argparse,ctypes,hashlib,json,os,random,statistics,struct,subprocess,tempfile
from pathlib import Path
import linux_gf_mktables_supplied_native_v1 as base
import linux_gf_mktables_supplied_compact_native_v1 as compact
R=Path(__file__).resolve().parents[1];sha=base.sha;run=base.run
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 mul,powers,tables=base.models();rng=random.Random(20261224);edges=[-2147483648,-2147483647,-65536,-256,-255,-254,-1,0,1,254,255,256,65536,2147483646,2147483647]
 rows=[(x,y,edges[(x+y)%len(edges)] if (x+y)%3==0 else rng.randrange(-2147483648,2147483648)) for x in range(256) for y in range(256)]
 rows.extend((x,rng.randrange(256),e) for x in range(256) for e in range(-255,256))
 records=b''.join(struct.pack('<BBiBB',x,y,e,mul[x][y],powers[x][e%255]) for x,y,e in rows);all_tables=b''.join(tables)
 prior=json.loads((R/'validation/native-linux-gf-mktables-values-v1-20261224/receipt.json').read_bytes());new=json.loads((R/'validation/native-linux-gf-mktables-compact-v1-20261224/receipt.json').read_bytes())
 assert sha(records)==prior['input_transcript_sha256']==new['input_transcript_sha256'] and [sha(v) for v in tables]==[x['sha256'] for x in prior['actual_HIA_table_rows']]==[x['sha256'] for x in new['actual_HIA_table_rows']]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[]
  for side,mod,name in [(0,base,'linux_gf_mktables_supplied_v1'),(1,compact,'linux_gf_mktables_supplied_compact_v1')]:
   source=(R/'src'/f'{name}.hepta').read_bytes();assert sha(source)==mod.SOURCE
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==mod.OBJ
   o=d/f'{side}.o';o.write_bytes(obj);so=d/f'{side}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);libs.append(so)
  (d/'scalars.bin').write_bytes(records);(d/'tables.bin').write_bytes(all_tables)
  fixture=R/'tests/fixtures/linux_gf_mktables_values_v1/bench.c';exe=d/'bench';run('cc','-std=gnu11','-O2','-ffile-prefix-map='+str(d)+'=.',fixture,'-ldl','-o',exe)
  observations=[]
  for reverse in (0,1):
   out=run(exe,*libs,d/'scalars.bin',d/'tables.bin',str(reverse));rr=[json.loads(line) for line in out.splitlines()];assert len(rr)==48
   for r in rr:r['reverse_process']=reverse
   observations.extend(rr)
  summaries=[]
  for kind,name in enumerate(['mul','pow','table_rows']):
   group=[r for r in observations if r['kind']==kind];assert len(group)==32 and len({r['checksum'] for r in group})==1 and len({r['calls'] for r in group})==1
   olds=[r['elapsed_ns'] for r in group if r['side']==0];news=[r['elapsed_ns'] for r in group if r['side']==1]
   paired=[]
   for rev in (0,1):
    for block in range(4):
     q=[r for r in group if r['reverse_process']==rev and r['block']==block]
     assert [r['side'] for r in q]==([0,1,1,0] if rev==0 else [1,0,0,1])
     old=statistics.mean(r['elapsed_ns'] for r in q if r['side']==0);new=statistics.mean(r['elapsed_ns'] for r in q if r['side']==1);paired.append(new/old)
   summaries.append({'kind':name,'old_median_ns':statistics.median(olds),'compact_median_ns':statistics.median(news),'paired_compact_over_old_median':statistics.median(paired),'paired_blocks':paired,'calls_per_sample':group[0]['calls'],'common_checksum':group[0]['checksum']})
  report={'schema':'ordinary-gf-mktables-paired-host-cost-v1','status':'PASS_NUMERICAL_COMPARISON','scope':'Non-isolated shared host ordinary numeric costs only; same scalar corpus and six anonymous value arrays, exact comparisons+checksums included. Does not measure C vs HIA, real RAID, storage, devices, actual codec or kernel performance. Timing samples intentionally not deterministic.','compiler_sha256':base.COMP,'old_object_sha256':base.OBJ,'compact_object_sha256':compact.OBJ,'old_receipt_sha256':sha((R/'validation/native-linux-gf-mktables-values-v1-20261224/receipt.json').read_bytes()),'compact_receipt_sha256':sha((R/'validation/native-linux-gf-mktables-compact-v1-20261224/receipt.json').read_bytes()),'consumer_sha256':sha(fixture.read_bytes()),'scalar_transcript_sha256':sha(records),'table_transcript_sha256':sha(all_tables),'timed_calls_total':sum(x['calls'] for x in observations),'warmup_calls_total':4*sum(s['calls_per_sample'] for s in summaries),'observations':observations,'summaries':summaries}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'timed_calls':report['timed_calls_total'],'summaries':summaries}))
if __name__=='__main__':main()
