#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only supplied four-word anonymous numeric prefix-count cost."""
import argparse,hashlib,json,os,statistics,subprocess,sys
from pathlib import Path
HEAD='d9eb4c3bd620824a2b6c7fea401a3e72d7dc0111'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
JOINT='53ef82ef40b18ce0c5d6b880e7418db8579a40057221033e76fc9cec610681ae'
FIX=Path(__file__).resolve().parent/'fixtures/linux_copied_word_weight_hweight_v5_cost_v1'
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
 a=p.parse_args();base=a.input_root.resolve();r=base/'original';current=base/'current';b=a.build.resolve();co=a.compiler.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP
 for manifest in ('inputs.json','current-inputs.json'):
  for e in json.loads((base/manifest).read_bytes()):
   path=e.get('dest',e['path']);x=(base/e['folder']/path).read_bytes();assert (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['blob'])
 joint=current/'validation/native-linux-copied-word-weight-hweight-v5-joint-v1-20261225';assert (joint/'files.json').read_bytes()==(base/'inputs.json').read_bytes()
 raw=(joint/'report.json').read_bytes();assert sha(raw)==JOINT;hist=json.loads(raw);rec=json.loads((joint/'receipt.json').read_bytes());assert rec['semantic_sha256']==JOINT and rec['strict_all_graphs_and_mutants_before_invocation'] and rec['status']=='PASS_ORDINARY_FOUR_WORD_WEIGHT_HWEIGHT_V5'
 sys.path.insert(0,str(r/'tests'));import linux_priority_arrays_stack_v1 as stack;import linux_copied_bitmap_weight_values_v1_compare as cmp
 assert sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;stack.NAMES={cmp.NAME,*[f'native_linux_hweight{w}_value_v1' for w in (8,16,32,64)]}
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 src={k:(current/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(src[k])==v[1] for k,v in PINS.items())
 objects={}
 for k,x in src.items():
  raw=run(co,input=x,env={'PATH':''});assert raw==run(co,input=x,env={'PATH':''}) and sha(raw)==PINS[k][2]
  o=b/(k+'.o');o.write_bytes(raw);objects[k]=o
 rel=run('readelf','-Wr',objects['caller']);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_hweight64_value_v1' in rel
 for k in ('old','v4','v5'):assert b'There are no relocations' in run('readelf','-Wr',objects[k])
 graphs={};strict={}
 for k in ('old','v4','v5'):
  for order,oo in [('F',[objects[k],objects['caller']]),('R',[objects['caller'],objects[k]])]:
   tag=k+order;so=b/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*oo,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,6);gate=st['engineering_pass']==5 and st['engineering_hold']==0;strict[tag]=dict(strict_pass=gate,static=st,linked_sha256=sha(so.read_bytes()));graphs[tag]=so
   assert strict[tag]['linked_sha256']==hist['results'][tag]['linked_sha256'] and st==hist['results'][tag]['static']
 pass_all=all(v['strict_pass'] for v in strict.values());(b/'strict.json').write_text(json.dumps(dict(status='PASS' if pass_all else 'HOLD',strict=strict,actual_invocations=0),sort_keys=True,indent=2)+'\n')
 if not pass_all:print('HOLD');return
 # Complete six original full graphs before any actual call, no new source
 # mutation. All negative witnesses remain fixed in prior semantic report.
 fix=r/'tests/fixtures/linux_copied_bitmap_weight_values_v1';refs={};costrefs={}
 oracle=(fix/'oracle.c').read_bytes();adapter=(FIX/'c_adapter.inc').read_bytes();same=b/'cost-oracle.c';same.write_bytes(oracle+b'\n'+adapter)
 for tag,ext in [('slow',[]),('fast',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
  so=b/(tag+'-semantic.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*ext,fix/'oracle.c','-o',so);refs[tag]=so
  ca=b/(tag+'-cost.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-I',fix,*ext,same,'-o',ca);costrefs[tag]=ca
 guard=b/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_copied_bitmap_weight_values_v1_stack.c','-o',guard,'-ldl')
 results={}
 for tag,so in graphs.items():
  output=b/(tag+'.json');corpus=b/(tag+'.bin');run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--original-slow',refs['slow'],'--original-fast',refs['fast'],'--output',output,'--corpus',corpus);z=json.loads(output.read_bytes());g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert z==hist['results'][tag]['comparison'] and g==hist['results'][tag]['guard'];results[tag]=dict(comparison=z,guard=g)
 payload=(b/'oldF.bin').read_bytes();assert all((b/(tag+'.bin')).read_bytes()==payload for tag in graphs);assert sha(payload)==hist['results']['oldF']['comparison']['corpus_sha256']
 semantic=dict(status='PASS',strict=strict,comparison=results,original_semantic_report_sha256=JOINT,prior_source_controls_retained=len(hist['compiled_source_controls']),actual_source_mutants_not_repeated=True,oracle_source_sha256=sha(oracle),adapter_source_sha256=sha(adapter),cost_oracle_source_sha256=sha(same.read_bytes()))
 (b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\n')
 bench=b/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',FIX/'bench.c','-ldl','-o',bench)
 rounds=5;n=hist['results']['oldF']['comparison']['actual_native_calls'];assert n==18028 and len(payload)==n*48
 raw=json.loads(run(bench,graphs['oldF'],graphs['v4F'],graphs['v5F'],costrefs['slow'],costrefs['fast'],n,rounds,input=payload));rr=raw['samples'];assert len(rr)==50 and raw['precheck_calls']==5*n and raw['timed_calls']==50*n*(rounds+1) and raw['refusals']==42
 slots={(arm,slot):sum(x['arm']==arm and x['slot']==slot for x in rr) for arm in range(5) for slot in range(5)};assert set(slots.values())=={2}
 adjacency={(i,j):0 for i in range(5) for j in range(5) if i!=j}
 ratios={k:[] for k in ('old/v5','v4/v5','slow-C/v5','fast-C/v5')};first={k:[] for k in ratios}
 for block in range(10):
  q=sorted([x for x in rr if x['block']==block],key=lambda x:x['slot']);assert len(q)==5 and len({x['arm'] for x in q})==5 and len({x['checksum'] for x in q})==1 and all(x['calls']==n*(rounds+1) for x in q)
  for x,y in zip(q,q[1:]):adjacency[x['arm'],y['arm']]+=1
  t={x['arm']:x for x in q}
  for k,i in [('old/v5',0),('v4/v5',1),('slow-C/v5',3),('fast-C/v5',4)]:
   ratios[k].append(t[i]['hot_ns']/t[2]['hot_ns']);first[k].append(t[i]['first_ns']/t[2]['first_ns'])
 assert set(adjacency.values())=={2}
 labels=['old','v4','v5','slow-C','fast-C']
 groups={k:dict(first_ns_per_call=statistics.median([x['first_ns']/n for x in rr if x['arm']==i]),hot_ns_per_call=statistics.median([x['hot_ns']/(n*rounds) for x in rr if x['arm']==i])) for i,k in enumerate(labels)}
 out=dict(status='MATCHED_FULL_FOUR_WORD_CALLER_COST_NO_ADOPTION',fixed_head=HEAD,semantic_sha256=sha((b/'semantic.json').read_bytes()),original_corpus_sha256=sha(payload),caller_fixture_sha256=sha((FIX/'bench.c').read_bytes()),caller_exe_sha256=sha(bench.read_bytes()),cost_images={k:sha(v.read_bytes()) for k,v in {'old':graphs['oldF'],'v4':graphs['v4F'],'v5':graphs['v5F'],'slow-C':costrefs['slow'],'fast-C':costrefs['fast']}.items()},rounds=rounds,arm_labels=labels,balanced_slots_each=2,balanced_directed_adjacency_each=2,groups=groups,paired_hot_ratios=ratios,paired_first_ratios=first,paired_hot_medians={k:statistics.median(v) for k,v in ratios.items()},paired_first_medians={k:statistics.median(v) for k,v in first.items()},raw=raw,scope='Full original four copied scalar words, original complete corpus including 42 refusal rows. C wrapper rejects invalid prefix before original C, valid rows call original exactly. Same-process interleaved balanced blocks, all calls checked; first per block not a physical cache-cold measure. No actual bitmap/memory/system behavior, no adoption.')
 (b/'cost.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],groups=groups,paired_hot=out['paired_hot_medians'],calls=raw['timed_calls'])))
if __name__=='__main__':main()
