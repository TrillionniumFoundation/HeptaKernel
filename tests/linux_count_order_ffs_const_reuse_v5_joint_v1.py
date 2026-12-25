#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original copied scalar count-order caller with three fixed providers."""
import argparse,hashlib,json,os,re,statistics,struct,subprocess,sys
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={
'old':('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),
'v2':('linux_fls_fixed_stages_v2','a5e6d46c72aa1e5b1ffd88afd40f93acb812c29175a4d19ce7e320989244a956','241f67b089242ee0d25b04c83b43e5c28604f3acb0da51b4e382b6940474e514'),
'v4':('linux_ffs_projection_elided_v4','f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6','3ca1f8b4ce14a5f32b0286a2efb593ebcfdfb5eb304228385a8424eb7ef4d20b'),
'caller':('linux_count_order_values_v1','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998')}
PINS['v5']=('linux_ffs_const_reuse_v5','692a320c60ec2e5eb6b4930e78e3745ce7669ebbcaf54fe46c736b25544372f8','c9d51ec4e815b9682334a738a597cab97ece4143c54e192ac4fc00372e60305b')
def sha(x):return hashlib.sha256(x).hexdigest()
def git(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','compiler','qemu-i386','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();r=base/'original';up=base/'upstream';b=a.build.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP and sha(q.read_bytes())==Q
 for e in json.loads((base/'inputs.json').read_bytes()):
  x=(base/e['folder']/e['dest']).read_bytes();assert (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['blob'])
 sys.path.insert(0,str(r/'tests'));import linux_count_order_values_v1_compare as count;import linux_bit_scan_v1_cases as cases;import linux_bit_scan_v1_reference as ref;import linux_priority_arrays_stack_v1 as stack
 assert sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;stack.NAMES=set(count.NAMES+list(ref.EXPORTS));assert len(stack.NAMES)==7
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 lockp=r/'compatibility/native-linux-count-order-values-v1-source-lock.json';lock=json.loads(lockp.read_bytes());oldlock=r/lock['prior_source_lock']['path'];assert sha(oldlock.read_bytes())==lock['prior_source_lock']['sha256']
 for e in json.loads(oldlock.read_bytes())['files']:
  x=(r/e['local_path']).read_bytes();y=(up/Path(e['origin_path']).name).read_bytes();assert x==y and (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['git_blob'])
 fix=r/'tests/fixtures/linux_count_order_values_v1';x=(fix/'order.inc').read_bytes();y=(up/'bitops.h').read_bytes();e=lock['original_bitops'];assert x in y and ident(x)==lock['original_extra_excerpt'] and (len(y),sha(y),git(y))==(e['bytes'],e['sha256'],e['git_blob'])
 priorp=r/'docs/evidence/native-linux-count-order-values-v1.json';prior=json.loads(priorp.read_bytes());assert prior['comparison']['actual_native_calls']==12828
 for path,e in prior['harnesses'].items():
  if path.endswith('_run.py'):continue
  assert ident((r/path).read_bytes())==e
 brp=r/'validation/native-linux-bit-scan-v1-20261224/summary.json';assert sha(brp.read_bytes())=='206a07e0e7d48359fb4457fe081492b85c47a0e66f9a6b02655264d923f58c7b';br=json.loads(brp.read_bytes())
 prior_dir=r/'validation/native-linux-count-order-original-caller-fls-fixed-v2-20261225';oldst=json.loads((prior_dir/'static.json').read_bytes());oldsem=json.loads((prior_dir/'portable-semantic.json').read_bytes());assert oldst['strict_all']
 v4recp=r/'validation/native-linux-ffs-projection-elided-v4-20261225/receipt.json';v4rec=json.loads(v4recp.read_bytes());assert v4rec['compiler_tested_object_sha256']==PINS['v4'][2]
 v5rp=r/'validation/native-linux-ffs-const-reuse-v5-20261225/receipt.json';assert sha(v5rp.read_bytes())=='3cdd02aec1059702533a9b23ec3656a841e85cf9e5c1be6904c81b75e3d65441';assert json.loads(v5rp.read_bytes())['v5_object_sha256']==PINS['v5'][2]
 j4p=r/'validation/native-linux-count-order-original-caller-ffs-projection-v4-joint-v1-20261225/semantic.json';assert sha(j4p.read_bytes())=='e8a240c567b5f5d2cb8abc084e98329c05d8f434736d636e96a884e33e2a7bfe';j4=json.loads(j4p.read_bytes())
 src={k:(r/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(src[k])==v[1] for k,v in PINS.items())
 def obj(tag,s,pin=None):
  raw=run(co,input=s,env={'PATH':''});assert raw==run(co,input=s,env={'PATH':''}) and (pin is None or sha(raw)==pin)
  o=b/(tag+'.o');o.write_bytes(raw);ab=b/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),o,b/(tag+'-copy.o'));assert o.read_bytes()==raw;return o,ab.read_bytes(),sha(raw)
 objects={k:obj(k,x,PINS[k][2]) for k,x in src.items()};assert objects['old'][1]==objects['v2'][1]==objects['v4'][1]==objects['v5'][1]
 rel=run('readelf','-Wr',objects['caller'][0]);assert rel.count(b'R_X86_64_PLT32')==2 and b'native_linux_fls32_v1' in rel and b'native_linux_fls64_v1' in rel
 for k in ('old','v4','v5'):assert b'There are no relocations' in run('readelf','-Wr',objects[k][0])
 def link(tag,osrc,oo):
  so=b/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*oo,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
  nf=sum(len(re.findall(rb'^fn ',x,re.M)) for x in osrc);st=stack.analyze(so,nf);return so,st,st['engineering_pass']==7 and st['engineering_hold']==0
 graphs={};tags=('old','v4','v5')
 for k in tags:
  for n in (1,2):
   oo=[objects[k][0],objects['caller'][0]];graphs[(k,n)]=link(k+str(n),[src[k],src['caller']],oo if n==1 else oo[::-1])
   if k in ('old','v4'):
    row=j4['results'][k+str(n)];assert sha(graphs[k,n][0].read_bytes())==row['linked_sha256'] and graphs[k,n][1]==row['static']
 def mutate(s,entry,x,y):
  i=s.index(b'fn '+entry.encode()+b'(');j=s.index(b'\nend\n',i)+5;t=s[i:j];assert t.count(x)==1;return s[:i]+t.replace(x,y)+s[j:]
 controls=[];muts=[('wrong32-zero',0,b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}'),('wrong32-narrow',0,b'{"value":4294967295}',b'{"value":18446744073709551615}'),('wrong64-decrement',1,b'int.sub.wrap(x,one)',b'int.add.wrap(x,one)')]
 for k in tags:
  for label,mode,x,y in muts:
   s=mutate(src['caller'],count.NAMES[mode],x,y);o,ab,h=obj(k+'-'+label,s);assert ab==objects['caller'][1];controls.append((k,label,mode,h,link(k+'-'+label,[src[k],s],[objects[k][0],o])))
  for mode in (0,1):
   label='accepted-wrong-fls'+str(32 if mode==0 else 64)+'-provider';entry=ref.EXPORTS[mode];s=mutate(src[k],entry,b'absent_result:u64 = const() {"value":0}',b'absent_result:u64 = const() {"value":1}')
   o,ab,h=obj(k+'-'+label,s);assert ab==objects[k][1];controls.append((k,label,mode,h,link(k+'-'+label,[s,src['caller']],[o,objects['caller'][0]])))
 strict=all(v[2] for v in list(graphs.values())+[t[4] for t in controls]);(b/'static.json').write_text(json.dumps(dict(status='PASS' if strict else 'HOLD',strict_all_graphs_before_invocation=True,graphs={k+str(n):v[1] for (k,n),v in graphs.items()},controls=[dict(provider=k,label=l,mode=m,object_sha256=h,strict=p[1],strict_pass=p[2]) for k,l,m,h,p in controls],actual_invocations=0),sort_keys=True,indent=2)+'\n')
 if not strict:print('HOLD');return
 # All six original complete 7-export graph images and fifteen full
 # source mutant graphs strict before the first actual native/original C.
 rows=[(m,v,count.model(m,v)) for m,v in count.cases()];corpus=b''.join(struct.pack('<3Q',*z) for z in rows);assert len(rows)==12828 and sha(corpus)==prior['comparison']['corpus_sha256']==oldsem['count_original_corpus_sha256'];(b/'count.bin').write_bytes(corpus)
 inc=''.join(f'{{0x{v:x}ULL,0x{w:x}ULL}},\n' for m,v,w in rows if m==0).encode();assert ident(inc)==prior['i386_rows_source'];(b/'rows.inc').write_bytes(inc)
 flsrows=[(z,ref.evaluate(z['entry'],z['args'][0])) for z in cases.selected_cases()];flscorpus=b''.join(struct.pack('<3Q',ref.EXPORTS.index(z['entry']),z['args'][0],w) for z,w in flsrows);assert len(flsrows)==10295 and sha(flscorpus)==oldsem['fls_corpus_sha256'];(b/'fls.bin').write_bytes(flscorpus)
 def bind_fls(p):return dict(zip(ref.EXPORTS,count.bind(p,ref.EXPORTS)))
 cref={};fref={}
 for tag,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  s=b/f'count-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',fix,'-I',r,fix/'oracle.c','-o',s);cref[tag]=count.bind(s,['original32','original_long'])
  s=b/f'fls-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',r,'-I',r/'tests/fixtures/linux_bit_scan_v1_oracle',r/'tests/linux_bit_scan_v1_linux_oracle.c','-o',s);fref[tag]=bind_fls(s)
 i386=[]
 for tag,opt,bad in [('O0','-O0',False),('O2','-O2',False),('wrong','-O2',True)]:
  exe=b/f'i386-{tag}';run('gcc','-m32','-DTARGET32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*(['-DWRONG_EXPECT'] if bad else []),'-I',b,'-I',fix,'-I',r,fix/'oracle.c','-o',exe)
  hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;z=subprocess.run([str(q),str(exe)],capture_output=True);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;i386.append(dict(tag=tag,status=z.returncode,elf_sha256=sha(exe.read_bytes()),calls=0 if bad else 13084))
 assert i386==oldsem['i386']
 guards={}
 for label,f in [('count','linux_count_order_values_v1_stack.c'),('fls','linux_fls_fixed_stages_v2_stack.c')]:
  exe=b/('guard-'+label);run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests'/f,'-o',exe,'-ldl');guards[label]=exe
 results={};fs={}
 for (k,n),(so,st,_) in graphs.items():
  f=count.native(so);fl=bind_fls(so);fs[k,n]=f
  for m,x,w in rows:assert f[m](x)==w and all(v[m](x)==w for v in cref.values())
  hh=hashlib.sha256()
  for z,w in flsrows:
   name=z['entry'];x=z['args'][0];assert fl[name](x)==w and all(v[name](x)==w for v in fref.values())
   hh.update((json.dumps(dict(id=z['id'],entry=name,word=x,linux_original=w,hia_native=w,python_reference=w),sort_keys=True,separators=(',',':'))+'\n').encode())
  assert hh.hexdigest()==br['original_differential']['comparison_rows']['sha256']
  g={}
  for label,nn in [('count',12828),('fls',10295)]:
   z=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guards[label],so,b/(label+'.bin')));assert z==dict(status='PASS',actual_native_calls=nn,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);g[label]=z
  rr=dict(arm=k,cold=n,count_rows=len(rows),fls_rows=len(flsrows),C_count_profiles_per_row=3,C_fls_profiles_per_row=3,FLS_original_digest=hh.hexdigest(),guards=g)
  if k in ('old','v4'):
   expected=j4['results'][k+str(n)];assert all(expected[z]==v for z,v in rr.items())
  results[k+str(n)]=dict(**rr,static=st,linked_sha256=sha(so.read_bytes()))
 bad={}
 for tag,label,mode,h,(so,st,_) in controls:
  f=count.native(so);witness=None
  for m,x,w in rows:
   o=f[m](x)
   if o!=w:
    assert m==mode and all(z[m](x)==w for z in fs.values()) and all(z[m](x)==w for z in cref.values());witness=dict(mode=m,value=x,expected=w,observed=o);break
  assert witness is not None
  if label in prior['semantic_mutants']:assert all(witness[k]==prior['semantic_mutants'][label][k] for k in witness)
  bad[tag+'-'+label]=dict(witness=witness,strict=st,object_sha256=h)
  if tag in ('old','v4'):assert bad[tag+'-'+label]==j4['compiled_source_controls'][tag+'-'+label]
 refusals=[]
 for k in tags:
  for name,oo in [('missing',[objects['caller'][0]]),('duplicate',[objects[k][0],objects[k][0],objects['caller'][0]])]:
   z=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'refused.so'),*map(str,oo)],capture_output=True);assert z.returncode;refusals.append(dict(variant=k,kind=name,exit=z.returncode))
 for k,l in [('old','v4'),('old','v5'),('v4','v5')]:
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'refused.so'),str(objects[k][0]),str(objects[l][0]),str(objects['caller'][0])],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr;refusals.append(dict(variant=k+'/'+l,kind='alternative_duplicate',exit=z.returncode))
 semantic=dict(status='PASS_ORDINARY_COUNT_ORDER_FFS_CONST_REUSE_V5_JOINT',pins=PINS,compiler_sha256=COMP,decoder_sha256=DEC,qemu_sha256=Q,prior_caller_report_sha256=sha(priorp.read_bytes()),prior_provider_report_sha256=sha(brp.read_bytes()),prior_v2_static_sha256=sha((prior_dir/'static.json').read_bytes()),prior_v2_semantic_sha256=sha((prior_dir/'portable-semantic.json').read_bytes()),prior_v4_receipt_sha256=sha(v4recp.read_bytes()),prior_v5_receipt_sha256=sha(v5rp.read_bytes()),prior_v4_joint_sha256=sha(j4p.read_bytes()),exact_provider_abi_sha256=sha(objects['v4'][1]),unchanged_caller_abi_sha256=sha(objects['caller'][1]),caller_imports=['native_linux_fls32_v1','native_linux_fls64_v1'],caller_typed_relocations=2,caller_reaches_ffs=False,strict_all_graphs_and_mutants_before_invocation=True,results=results,original_corpus_sha256=sha(corpus),provider_corpus_sha256=sha(flscorpus),original_i386_C=i386,compiled_source_controls=bad,ordinary_link_refusals=refusals,scope='Anonymous supplied scalar count-order and provider values only; no actual bitmap/memory/state/system/kernel; no FFS caller effect claim',full_linux='HOLD')
 (b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\n')
 # Matched cost for two original caller exports only, not isolated provider.
 bench=b/'bench';fixture=Path(__file__).resolve().parent/'fixtures/linux_count_order_ffs_projection_v4_joint_cost_v1/bench.c';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',bench)
 grouped=[[struct.pack('<3Q',m,x,w) for m,x,w in rows if m==k] for k in (0,1)];sizes=list(map(len,grouped));assert sizes==prior['comparison']['native_by_mode'];pay=b''.join(map(b''.join,grouped));rounds=16
 cso=b/'count-cost.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-I',fix,'-I',r,fix/'oracle.c','-o',cso)
 raw=json.loads(run(bench,graphs['old',1][0],graphs['v4',1][0],graphs['v5',1][0],cso,*sizes,rounds,input=pay));assert raw['precheck_calls']==4*len(rows) and raw['timed_calls']==32*len(rows)*(rounds+1);rr=raw['samples'];assert len(rr)==64
 groups={};ratios={}
 for mode in (0,1):
  q=[x for x in rr if x['mode']==mode];n=sizes[mode];assert len(q)==32
  slots={(a,s):sum(z['arm']==a and z['slot']==s for z in q) for a in range(4) for s in range(4)};assert set(slots.values())=={2}
  adj={(a,c):0 for a in range(4) for c in range(4) if a!=c};ratio={k:[] for k in ('old/v5','v4/v5','C/v5')}
  for block in range(8):
   z=sorted([x for x in q if x['block']==block],key=lambda x:x['slot']);assert len(z)==4 and len({x['checksum'] for x in z})==1 and all(x['calls']==n*(rounds+1) for x in z)
   for x,y in zip(z,z[1:]):adj[x['arm'],y['arm']]+=1
   tt={x['arm']:x for x in z}
   for name,k in [('old/v5',0),('v4/v5',1),('C/v5',3)]:ratio[name].append(tt[k]['hot_ns']/tt[2]['hot_ns'])
  assert set(adj.values())=={2}
  groups[str(mode)]={k:dict(first_ns_per_call=statistics.median([x['first_ns']/n for x in q if x['arm']==i]),hot_ns_per_call=statistics.median([x['hot_ns']/(n*rounds) for x in q if x['arm']==i])) for i,k in enumerate(('old','v4','v5','C'))}
  ratios[str(mode)]={k:dict(paired_hot=v,median=statistics.median(v)) for k,v in ratio.items()}
 cost=dict(status='MATCHED_ORIGINAL_COUNT_ORDER_COST_NO_ADOPTION',semantic_sha256=sha((b/'semantic.json').read_bytes()),fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(bench.read_bytes()),C_image_sha256=sha(cso.read_bytes()),original_corpus_sha256=sha(corpus),grouped_payload_sha256=sha(pay),counts=sizes,rounds=rounds,balanced_slots_each=2,balanced_directed_adjacency_each=2,raw=raw,groups=groups,paired=ratios,scope='Actual original count-order caller only FLS32/FLS64 imports; no FFS speed claim. Same-process balanced interleaved blocks all checked; first in block not physical cache flush; no adoption.')
 (b/'cost.json').write_text(json.dumps(cost,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=semantic['status'],controls=len(bad),groups=groups,paired={m:{k:v['median'] for k,v in z.items()} for m,z in ratios.items()},calls=raw['timed_calls'])))
if __name__=='__main__':main()
