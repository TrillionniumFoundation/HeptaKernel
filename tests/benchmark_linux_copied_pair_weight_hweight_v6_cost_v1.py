#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only supplied four-word anonymous numeric prefix-count cost."""
import argparse,hashlib,json,os,statistics,subprocess,sys
from pathlib import Path
HEAD='dce343c88e80cc8278d498089eb2a430a89dd004'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
JOINT='9233d363a9e17ee0e66d9e3863097e4caa9512cee15bab9020f35033b86b6b97'
FIX=Path(__file__).resolve().parent/'fixtures/linux_copied_pair_weight_hweight_v6_cost_v1'
PINS={
'old':('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),
'v4':('linux_hweight_nibble8_v4','a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe'),
'v5':('linux_hweight_width_projection_elided_v5','5af2a09c3f12a7ec8e5c303173640435d70d8a2790ec7e672520cff282ab816f','ce07a6307fbe638c74f1b139d7ce348013ad0b6eee83f8b0fa0dac10b7bf965a'),
'caller':('linux_copied_bitmap_weight_values_v1','242539536e3aab81e627f462668bba4ff9cb7cdbca70e169b5f930833b52783b','cc95a985af481de987ab7aaaa6a73e28f365eb7bf79dd14f47cccaf359bcea85')}
def sha(x):return hashlib.sha256(x).hexdigest()
def git(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','compiler','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();r=base/'prior';current=base/'prior';b=a.build.resolve();co=a.compiler.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP
 for e in json.loads((base/'inputs.json').read_bytes()):
  x=(r/e['path']).read_bytes();assert (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['blob'])
 raw=(b/'semantic.json').read_bytes();assert sha(raw)==JOINT;hist=json.loads(raw);assert hist['all_mutant_graphs_strict_before_execution'] and hist['status']=='PASS_ORDINARY_DIRECT_COPIED_PAIR_PROVIDER_V6_JOINT'
 assert sha((base/'decoder.py').read_bytes())==DEC
 sys.path.insert(0,str(base));import decoder as stack
 sys.path.insert(0,str(r/'tests'));import linux_copied_bitmap_pair_weight_direct_v2_compare as cmp
 stack.NAMES=set(cmp.NAMES)|{f'native_linux_hweight{w}_value_v1' for w in (8,16,32,64)}
 graphs={}
 for k,items in hist['all_complete_graphs'].items():
  for i,x in enumerate(items):
   tag=k+str(i);p=b/(tag+'.so');st=stack.analyze(p,7);assert st['engineering_pass']==6 and st['engineering_hold']==0 and x['strict']==st and sha(p.read_bytes())==x['elf']['sha256'];graphs[tag]=p
 assert len(graphs)==6
 fix=r/'tests/fixtures/linux_copied_bitmap_pair_weight_values_v1';oldfix=r/'tests/fixtures/linux_copied_bitmap_weight_values_v1';costrefs={}
 oracle=(fix/'oracle.c').read_bytes();adapter=(FIX/'c_adapter.inc').read_bytes();same=b/'cost-oracle.c';same.write_bytes(oracle+b'\n'+adapter)
 for tag,ext in [('slow',[]),('fast',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
  ca=b/(tag+'-cost.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-I',fix,'-I',oldfix,*ext,same,'-o',ca);costrefs[tag]=ca
 payload=(b/'canonical0.bin').read_bytes();assert all((b/(tag+'.bin')).read_bytes()==payload for tag in graphs);assert sha(payload)==hist['comparison'][0]['result']['corpus_sha256']
 bench=b/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',FIX/'bench.c','-ldl','-o',bench)
 rounds=5;n=hist['comparison'][0]['result']['actual_native_calls'];assert n==21744 and len(payload)==n*56
 raw=json.loads(run(bench,graphs['canonical0'],graphs['v40'],graphs['v60'],costrefs['slow'],costrefs['fast'],n,rounds,input=payload));rr=raw['samples'];assert len(rr)==50 and raw['precheck_calls']==5*n and raw['timed_calls']==50*n*(rounds+1) and raw['refusals']==72
 slots={(arm,slot):sum(x['arm']==arm and x['slot']==slot for x in rr) for arm in range(5) for slot in range(5)};assert set(slots.values())=={2}
 adjacency={(i,j):0 for i in range(5) for j in range(5) if i!=j}
 ratios={k:[] for k in ('canonical/v6','v4/v6','slow-C/v6','fast-C/v6')};first={k:[] for k in ratios}
 for block in range(10):
  q=sorted([x for x in rr if x['block']==block],key=lambda x:x['slot']);assert len(q)==5 and len({x['arm'] for x in q})==5 and len({x['checksum'] for x in q})==1 and all(x['calls']==n*(rounds+1) for x in q)
  for x,y in zip(q,q[1:]):adjacency[x['arm'],y['arm']]+=1
  t={x['arm']:x for x in q}
  for k,i in [('canonical/v6',0),('v4/v6',1),('slow-C/v6',3),('fast-C/v6',4)]:
   ratios[k].append(t[i]['hot_ns']/t[2]['hot_ns']);first[k].append(t[i]['first_ns']/t[2]['first_ns'])
 assert set(adjacency.values())=={2}
 labels=['canonical','v4','v6','slow-C','fast-C']
 groups={k:dict(first_ns_per_call=statistics.median([x['first_ns']/n for x in rr if x['arm']==i]),hot_ns_per_call=statistics.median([x['hot_ns']/(n*rounds) for x in rr if x['arm']==i])) for i,k in enumerate(labels)}
 out=dict(status='MATCHED_FULL_FOUR_WORD_CALLER_COST_NO_ADOPTION',fixed_head=HEAD,semantic_sha256=sha((b/'semantic.json').read_bytes()),original_corpus_sha256=sha(payload),caller_fixture_sha256=sha((FIX/'bench.c').read_bytes()),caller_exe_sha256=sha(bench.read_bytes()),cost_images={k:sha(v.read_bytes()) for k,v in {'canonical':graphs['canonical0'],'v4':graphs['v40'],'v6':graphs['v60'],'slow-C':costrefs['slow'],'fast-C':costrefs['fast']}.items()},rounds=rounds,arm_labels=labels,balanced_slots_each=2,balanced_directed_adjacency_each=2,groups=groups,paired_hot_ratios=ratios,paired_first_ratios=first,paired_hot_medians={k:statistics.median(v) for k,v in ratios.items()},paired_first_medians={k:statistics.median(v) for k,v in first.items()},raw=raw,scope='Full original paired anonymous scalar words, both modes, complete corpus including 72 refusal rows. C wrapper rejects invalid prefix before original C, valid rows call original exactly. Same-process interleaved balanced blocks, all calls checked; first per block not a physical cache-cold measure. No actual bitmap/memory/system behavior, no adoption.')
 (b/'cost.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],groups=groups,paired_hot=out['paired_hot_medians'],calls=raw['timed_calls'])))
if __name__=='__main__':main()
