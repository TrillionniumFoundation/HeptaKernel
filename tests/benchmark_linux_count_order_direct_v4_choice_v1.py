#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full original direct-vs-linked scalar count-order choice; only anonymous values."""
import argparse,hashlib,json,os,statistics,struct,subprocess,sys
from pathlib import Path
HEAD='b01ef862579870300a93f342fc3227141ed895cf'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
PINS={
'canonical':('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),
'v4':('linux_ffs_projection_elided_v4','f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6','3ca1f8b4ce14a5f32b0286a2efb593ebcfdfb5eb304228385a8424eb7ef4d20b'),
'original':('linux_count_order_values_v1','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998'),
'direct':('linux_count_order_fixed_stages_v2','8bea150a22a40daad4fb9222ca9478a408600e1c0ad64a88a0b3d45ccdaf0363','e0f914b1b7ea28b4e42548021e5e1d9afd8b2cce9da8c630cbabd5fc083cb523')}
PINS['direct-v3']=('linux_count_order_dead_select_v3','df43badeb8998f12c94069ceacc99e148c589d3f52da308e61793a9685c68223','b2db8b0f72959004bc74e7c2c7383699d467054c6bd37ebc0fa79c16893256da')
PINS['direct-v4']=('linux_count_order_zero_seed_v4','1441cefe9866fa68224b7abcfa45d8d466de288d980c223b05b3bed3bbf91668','ce3dc3fa5c6b1671cc0d619af4b601e54528aa5c74de8d04d7d91a7803d18ded')
def sha(x):return hashlib.sha256(x).hexdigest()
def git(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','compiler','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();r=base/'original';current=base/'current';b=a.build.resolve();co=a.compiler.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP
 for manifest in ('inputs.json','current-inputs.json'):
  for e in json.loads((base/manifest).read_bytes()):
   d=(base/e['folder']/e.get('dest',e['path'])).read_bytes();assert (len(d),sha(d),git(d))==(e['bytes'],e['sha256'],e['blob'])
 prior=json.loads((r/'docs/evidence/native-linux-count-order-values-v1.json').read_bytes());directp=current/'validation/native-linux-count-order-fixed-stages-v2-20261225/report.json';assert sha(directp.read_bytes())=='d709a2322bc52ae36de295301e700297eb7c579a9a5e9e17b585528059c335b1';direct=json.loads(directp.read_bytes())
 jdir=current/'validation/native-linux-count-order-original-caller-ffs-projection-v4-joint-v1-20261225';assert (jdir/'files.json').read_bytes()==(base/'inputs.json').read_bytes();jointp=jdir/'semantic.json';assert sha(jointp.read_bytes())=='e8a240c567b5f5d2cb8abc084e98329c05d8f434736d636e96a884e33e2a7bfe';joint=json.loads(jointp.read_bytes());assert joint['strict_all_graphs_and_mutants_before_invocation']
 v3p=current/'validation/native-linux-count-order-dead-select-v3-20261225/report.json';assert sha(v3p.read_bytes())=='12f673c0d5bf9bfebe2a3ba332a1dbfde66ba537220cb689c373e4dd10234d5b';v3=json.loads(v3p.read_bytes())
 v4p=current/'validation/native-linux-count-order-zero-seed-v4-20261225/report.json';assert sha(v4p.read_bytes())=='0fca64237b4ea67d129a5b83206ad1f0783ad02eb4d5c4ea49aac797e1e93953';v4=json.loads(v4p.read_bytes())
 oldchoices=[]
 for name in ('cost_a.json','cost_b.json'):
  d=(current/'validation/native-linux-count-order-two-choices-cost-v3-20261225'/name).read_bytes();j=json.loads(d);assert j['status']=='ORDINARY_THREE_CANDIDATE_COST_NO_ADOPTION' and j['semantic_report_sha256']==sha(directp.read_bytes());oldchoices.append(sha(d))
 sys.path.insert(0,str(r/'tests'));import linux_count_order_values_v1_compare as count;import linux_bit_scan_v1_reference as ref;import linux_priority_arrays_stack_v1 as stack
 assert sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;stack.NAMES=set(count.NAMES+list(ref.EXPORTS));assert len(stack.NAMES)==7
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 src={k:(current/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(src[k])==v[1] for k,v in PINS.items())
 objects={}
 for k,v in src.items():
  raw=run(co,input=v,env={'PATH':''});assert raw==run(co,input=v,env={'PATH':''}) and sha(raw)==PINS[k][2];o=b/(k+'.o');o.write_bytes(raw);objects[k]=o
 for k in ('canonical','v4','direct','direct-v3','direct-v4'):assert b'There are no relocations' in run('readelf','-Wr',objects[k])
 rel=run('readelf','-Wr',objects['original']);assert rel.count(b'R_X86_64_PLT32')==2 and b'native_linux_fls32_v1' in rel and b'native_linux_fls64_v1' in rel
 choices={'direct-v4':('canonical','direct-v4'),'direct-v3':('canonical','direct-v3'),'linked-v4':('v4','original')};graphs={};strict={}
 for tag,(prov,caller) in choices.items():
  for n,order in [(1,'forward'),(2,'reverse')]:
   oo=[objects[prov],objects[caller]];so=b/(tag+str(n)+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if n==1 else oo[::-1]),'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,7);gate=st['engineering_pass']==7 and st['engineering_hold']==0
   if tag=='direct':
    h=direct['replay']['new_'+order];assert st==h['static_stack'] and sha(so.read_bytes())==h['linked_sha256']
   elif tag=='direct-v3':
    h=v3['replay']['elided_'+order];assert st==h['static_stack'] and sha(so.read_bytes())==h['linked_sha256']
   elif tag=='direct-v4':
    h=v4['replay']['seeded_'+order];assert st==h['static_stack'] and sha(so.read_bytes())==h['linked_sha256']
   else:
    h=joint['results'][('old' if tag=='old' else 'v4')+str(n)];assert st==h['static'] and sha(so.read_bytes())==h['linked_sha256']
   graphs[tag,n]=so;strict[tag+str(n)]=dict(static=st,strict_pass=gate,linked_sha256=sha(so.read_bytes()))
 gate=all(x['strict_pass'] for x in strict.values());(b/'strict.json').write_text(json.dumps(dict(status='PASS' if gate else 'HOLD',strict=strict,actual_invocations=0),sort_keys=True,indent=2)+'\n')
 if not gate:print('HOLD');return
 # Complete all original-sized independently qualified 7-export graphs
 # before any actual call. Original locked control evidence retained.
 fix=r/'tests/fixtures/linux_count_order_values_v1';refs={}
 for tag,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  so=b/f'C-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',fix,'-I',r,fix/'oracle.c','-o',so);refs[tag]=count.bind(so,['original32','original_long'])
 rows=[(m,x,count.model(m,x)) for m,x in count.cases()];corpus=b''.join(struct.pack('<3Q',*z) for z in rows);assert len(rows)==12828 and sha(corpus)==prior['comparison']['corpus_sha256']==joint['original_corpus_sha256'];(b/'count.bin').write_bytes(corpus)
 guard=b/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_count_order_values_v1_stack.c','-o',guard,'-ldl');results={}
 for (k,n),so in graphs.items():
  f=count.native(so)
  for m,x,w in rows:assert f[m](x)==w and all(v[m](x)==w for v in refs.values())
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,b/'count.bin'));assert g==prior['actual_protected_thread'];results[k+str(n)]=dict(rows=len(rows),C_profiles=3,zero_minus_one_rows=sum(w==((1<<64)-1) for m,x,w in rows),guard=g)
 semantic=dict(status='PASS',strict=strict,comparison=results,original_corpus_sha256=sha(corpus),prior_direct_v4_semantic_sha256=sha(v4p.read_bytes()),prior_direct_v3_semantic_sha256=sha(v3p.read_bytes()),prior_direct_semantic_sha256=sha(directp.read_bytes()),prior_linked_v4_semantic_sha256=sha(jointp.read_bytes()),prior_two_choices_cost_sha256=oldchoices,original_prior_i386_controls_pinned=True,source_controls_not_repeated=True,all_original_graph_sources_unchanged=True,scope='Full original anonymous scalar count-order choice, no actual system, no graph shrink.',full_linux='HOLD')
 (b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\n')
 # Exact previously pushed common checked caller; only arm identities
 # differ from preceding v2/v4 matched comparison.
 fixture=current/'tests/fixtures/linux_count_order_ffs_projection_v4_joint_cost_v1/bench.c';assert sha(fixture.read_bytes())=='5735833eadadd0d3927189fa9e7db85dcb07911f2c6e72f7bc8e3be4b7eb2ed8'
 bench=b/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',bench)
 group=[[struct.pack('<3Q',m,x,w) for m,x,w in rows if m==k] for k in (0,1)];sizes=list(map(len,group));assert sizes==prior['comparison']['native_by_mode'];payload=b''.join(map(b''.join,group));rounds=16
 raw=json.loads(run(bench,graphs['direct-v3',1],graphs['direct-v4',1],graphs['linked-v4',1],b/'C-O2.so',*sizes,rounds,input=payload));rr=raw['samples'];assert raw['precheck_calls']==4*len(rows) and raw['timed_calls']==32*len(rows)*(rounds+1) and len(rr)==64
 groups={};paired={}
 for mode in (0,1):
  q=[x for x in rr if x['mode']==mode];n=sizes[mode];assert len(q)==32
  slots={(a,s):sum(z['arm']==a and z['slot']==s for z in q) for a in range(4) for s in range(4)};assert set(slots.values())=={2}
  adj={(a,c):0 for a in range(4) for c in range(4) if a!=c};ratios={k:[] for k in ('v3/v4','v3/linked-v4','linked-v4/v4','C/v4','C/linked-v4')}
  for block in range(8):
   z=sorted([x for x in q if x['block']==block],key=lambda x:x['slot']);assert len(z)==4 and len({x['checksum'] for x in z})==1 and all(x['calls']==n*(rounds+1) for x in z)
   for x,y in zip(z,z[1:]):adj[x['arm'],y['arm']]+=1
   t={x['arm']:x for x in z}
   for name,k,l in [('v3/v4',0,1),('v3/linked-v4',0,2),('linked-v4/v4',2,1),('C/v4',3,1),('C/linked-v4',3,2)]:ratios[name].append(t[k]['hot_ns']/t[l]['hot_ns'])
  assert set(adj.values())=={2}
  groups[str(mode)]={k:dict(first_ns_per_call=statistics.median([x['first_ns']/n for x in q if x['arm']==i]),hot_ns_per_call=statistics.median([x['hot_ns']/(n*rounds) for x in q if x['arm']==i])) for i,k in enumerate(('direct-v3','direct-v4','linked-v4','C'))}
  paired[str(mode)]={k:dict(hot_ratios=v,median=statistics.median(v)) for k,v in ratios.items()}
 strata={str(m):dict(count1=sum((x&((1<<(32 if m==0 else 64))-1))==1 for k,x,w in rows if k==m),zero=sum(w==((1<<64)-1) for k,x,w in rows if k==m),other_valid=sum((x&((1<<(32 if m==0 else 64))-1))>1 for k,x,w in rows if k==m)) for m in (0,1)}
 assert sum(sum(v.values()) for v in strata.values())==len(rows)
 report=dict(strata=strata,stratified_timing='Not estimated: fixed corpus contains only 35/2 count1 rows for 32/64, insufficient robust timed stratum; aggregate retains all rows.',status='MATCHED_DIRECT_V3_V4_VS_LINKED_V4_SELECTION_NO_ADOPTION',fixed_head=HEAD,semantic_sha256=sha((b/'semantic.json').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(bench.read_bytes()),original_corpus_sha256=sha(corpus),grouped_payload_sha256=sha(payload),counts=sizes,rounds=rounds,raw=raw,groups=groups,paired=paired,balanced_slots_each=2,balanced_directed_adjacency_each=2,scope='Exact original copied count order values only. Direct caller retains full canonical provider despite zero imports; linked v4 actual FLS32/64. Same-process balanced arm order, every result checked, first block sweep not hardware cold flush. Original LP64 O2 C. No actual system or default change.')
 (b/'cost.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=report['status'],groups=groups,paired={m:{k:v['median'] for k,v in x.items()} for m,x in paired.items()},calls=raw['timed_calls'])))
if __name__=='__main__':main()
