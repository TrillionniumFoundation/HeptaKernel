#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact approved anonymous numeric caller full original corpus cost only."""
import argparse,hashlib,json,os,statistics,struct,subprocess,sys
from pathlib import Path
def sha(x):return hashlib.sha256(x).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();b=a.build.resolve();r=base/'original';cur=base/'current'
 fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 raw=(b/'semantic.json').read_bytes();assert sha(raw)=='2a1d8d4d18309a374f6a26a7236d4d6620d67e77ceb5ab73acd11419af6812bd';hist=json.loads(raw);assert hist['strict_all_before_invocation']
 sys.path.insert(0,str(r/'tests'));import linux_count_order_values_v1_compare as count;import linux_bit_scan_v1_reference as ref;import linux_priority_arrays_stack_v1 as stack
 assert sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';stack.NAMES=set(count.NAMES+list(ref.EXPORTS))
 graphs={k:b/(k+'.so') for k in hist['results']};assert len(graphs)==8
 for k,so in graphs.items():
  st=stack.analyze(so,7);assert st['engineering_pass']==7 and st['engineering_hold']==0 and st==hist['results'][k]['static'] and sha(so.read_bytes())==hist['results'][k]['linked_sha256']
 fixture=cur/'tests/fixtures/linux_count_order_ffs_projection_v4_joint_cost_v1/bench.c';assert sha(fixture.read_bytes())=='5735833eadadd0d3927189fa9e7db85dcb07911f2c6e72f7bc8e3be4b7eb2ed8'
 bench=b/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',bench)
 corpus=(b/'count.bin').read_bytes();assert sha(corpus)==hist['original_corpus_sha256'];rows=list(struct.iter_unpack('<3Q',corpus));group=[[struct.pack('<3Q',*z) for z in rows if z[0]==k] for k in (0,1)];sizes=list(map(len,group));payload=b''.join(map(b''.join,group));rounds=16
 raw=json.loads(run(bench,graphs['old_forward'],graphs['v3_forward'],graphs['v5_forward'],b/'C-O2.so',*sizes,rounds,input=payload));rr=raw['samples'];assert raw['precheck_calls']==4*len(rows) and raw['timed_calls']==32*len(rows)*(rounds+1) and len(rr)==64
 groups={};paired={}
 for mode in (0,1):
  q=[x for x in rr if x['mode']==mode];n=sizes[mode];assert len(q)==32
  slots={(a,s):sum(z['arm']==a and z['slot']==s for z in q) for a in range(4) for s in range(4)};assert set(slots.values())=={2}
  adj={(a,c):0 for a in range(4) for c in range(4) if a!=c};ratios={k:[] for k in ('old/v5','v3/v5','C/v5')}
  for block in range(8):
   z=sorted([x for x in q if x['block']==block],key=lambda x:x['slot']);assert len(z)==4 and len({x['checksum'] for x in z})==1 and all(x['calls']==n*(rounds+1) for x in z)
   for x,y in zip(z,z[1:]):adj[x['arm'],y['arm']]+=1
   t={x['arm']:x for x in z}
   for label,k,l in [('old/v5',0,2),('v3/v5',1,2),('C/v5',3,2)]:ratios[label].append(t[k]['hot_ns']/t[l]['hot_ns'])
  assert set(adj.values())=={2}
  groups[str(mode)]={k:dict(first_ns_per_call=statistics.median([x['first_ns']/n for x in q if x['arm']==i]),hot_ns_per_call=statistics.median([x['hot_ns']/(n*rounds) for x in q if x['arm']==i])) for i,k in enumerate(('old','v3','v5','C'))}
  paired[str(mode)]={k:dict(hot_ratios=v,median=statistics.median(v)) for k,v in ratios.items()}
 report=dict(status='MATCHED_ORDINARY_COST_NO_ADOPTION',semantic_sha256=sha((b/'semantic.json').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(bench.read_bytes()),original_corpus_sha256=sha(corpus),grouped_payload_sha256=sha(payload),counts=sizes,rounds=rounds,raw=raw,groups=groups,paired=paired,balanced_slots_each=2,balanced_directed_adjacency_each=2,scope='Original anonymous supplied scalar cost, same process balanced arm order, all calls checked, first sweep not physical cache flush. No system or default change.')
 (b/'cost.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(groups=groups,paired={m:{k:v['median'] for k,v in x.items()} for m,x in paired.items()},calls=raw['timed_calls'])))
if __name__=='__main__':main()
