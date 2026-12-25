#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only original anonymous numeric count-order; exact original graphs, strict first."""
import argparse,hashlib,json,os,struct,subprocess,sys
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={
 'old':('linux_count_order_values_v1','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998'),
 'v2':('linux_count_order_fixed_stages_v2','8bea150a22a40daad4fb9222ca9478a408600e1c0ad64a88a0b3d45ccdaf0363','e0f914b1b7ea28b4e42548021e5e1d9afd8b2cce9da8c630cbabd5fc083cb523'),
 'v3':('linux_count_order_dead_select_v3','df43badeb8998f12c94069ceacc99e148c589d3f52da308e61793a9685c68223','b2db8b0f72959004bc74e7c2c7383699d467054c6bd37ebc0fa79c16893256da'),
 'provider':('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')}
def sha(x):return hashlib.sha256(x).hexdigest()
def git(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def mutate(s,entry,x,y):
 i=s.index(b'fn '+entry.encode()+b'(');j=s.index(b'\nend\n',i)+5;t=s[i:j];assert t.count(x)==1;return s[:i]+t.replace(x,y)+s[j:]
def transform(s):
 for w,entry,k in [(32,'native_linux_count_order32_value_v1',b'k4'),(64,'native_linux_count_order64_value_v1',b'k5')]:
  i=s.index(b'fn '+entry.encode()+b'(');j=s.index(b'\nend\n',i)+5;t=s[i:j];stage=t.index(b'block stages(');u=t[stage:];line=b'  '+k+b':u64 = const() {"value":1}\n'
  assert u.count(line)==1 and u.count(k)==3 and u.count(b'idx0:u64 = const() {"value":1}')==1
  u=u.replace(line,b'').replace(b','+k+b')',b',idx0)').replace(b','+k+b',',b',idx0,')
  assert k not in u;s=s[:i]+t[:stage]+u+s[j:]
 return s
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','candidate','compiler','qemu-i386','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();r=base/'original';cur=base/'current';b=a.build.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve()
 fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP and sha(q.read_bytes())==Q
 for mf in ('inputs.json','current-inputs.json'):
  for e in json.loads((base/mf).read_bytes()):
   x=(base/e['folder']/e.get('dest',e['path'])).read_bytes();assert (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['blob'])
 sys.path.insert(0,str(r/'tests'));import linux_count_order_values_v1_compare as count;import linux_bit_scan_v1_reference as ref;import linux_priority_arrays_stack_v1 as stack
 stack.NAMES=set(count.NAMES+list(ref.EXPORTS));assert len(stack.NAMES)==7 and sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 b.mkdir(exist_ok=False)
 prior=json.loads((r/'docs/evidence/native-linux-count-order-values-v1.json').read_bytes());lock=json.loads((r/'compatibility/native-linux-count-order-values-v1-source-lock.json').read_bytes())
 raw=(r/lock['prior_source_lock']['path']).read_bytes();assert sha(raw)==lock['prior_source_lock']['sha256']
 for e in json.loads(raw)['files']:
  x=(r/e['local_path']).read_bytes();y=(base/'upstream'/Path(e['origin_path']).name).read_bytes();assert x==y and (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['git_blob'])
 fix=r/'tests/fixtures/linux_count_order_values_v1';x=(fix/'order.inc').read_bytes();y=(base/'upstream/bitops.h').read_bytes();e=lock['original_bitops'];assert x in y and ident(x)==lock['original_extra_excerpt'] and (len(y),sha(y),git(y))==(e['bytes'],e['sha256'],e['git_blob'])
 hp=cur/'validation/native-linux-count-order-dead-select-v3-20261225/report.json';assert sha(hp.read_bytes())=='12f673c0d5bf9bfebe2a3ba332a1dbfde66ba537220cb689c373e4dd10234d5b';hist=json.loads(hp.read_bytes())
 src={k:(cur/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(src[k])==v[1] for k,v in PINS.items())
 src['v5']=a.candidate.read_bytes();assert transform(src['v3'])==src['v5']
 def obj(tag,s,pin=None):
  raw=run(co,input=s,env={'PATH':''});assert raw==run(co,input=s,env={'PATH':''}) and (pin is None or sha(raw)==pin)
  o=b/(tag+'.o');o.write_bytes(raw);ab=b/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),o,b/(tag+'-copy.o'));assert o.read_bytes()==raw;return o,ab.read_bytes(),sha(raw)
 objects={k:obj(k,s,PINS[k][2] if k in PINS else None) for k,s in src.items()};assert objects['v2'][1]==objects['v3'][1]==objects['v5'][1]
 assert run('readelf','-Wr',objects['old'][0]).count(b'R_X86_64_PLT32')==2
 for k in ('provider','v2','v3','v5'):assert b'There are no relocations' in run('readelf','-Wr',objects[k][0])
 def link(tag,oo):
  so=b/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*oo,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
  st=stack.analyze(so,7);return so,st,st['engineering_pass']==7 and st['engineering_hold']==0
 graphs={}
 for k in ('old','v2','v3','v5'):
  for order in ('forward','reverse'):
   oo=[objects['provider'][0],objects[k][0]];tag=k+'_'+order;graphs[tag]=link(tag,oo if order=='forward' else oo[::-1])
   if k!='v5':
    h=hist['replay'][{'old':'old','v2':'new','v3':'elided'}[k]+'_'+order];assert graphs[tag][1]==h['static_stack'] and sha(graphs[tag][0].read_bytes())==h['linked_sha256']
 controls={};muts=[('wrong32-zero',0,b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}'),('wrong32-narrow',0,b'{"value":4294967295}',b'{"value":18446744073709551615}'),('wrong64-decrement',1,b'int.sub.wrap(x,one)',b'int.add.wrap(x,one)')]
 for k in ('v2','v3','v5'):
  rows=muts+[('wrong-stage',0,b'delta4:u64 = select(take4,'+(b'idx0' if k=='v5' else b'k4')+b',z0)',b'delta4:u64 = select(take4,z0,z0)')]
  for label,m,x,y in rows:
   s=mutate(src[k],count.NAMES[m],x,y);tag=k+'-'+label;o=obj(tag,s);assert o[1]==objects[k][1];controls[tag]=link(tag,[objects['provider'][0],o[0]])
 wrong=mutate(src['provider'],'native_linux_fls32_v1',b'absent_result:u64 = const() {"value":0}',b'absent_result:u64 = const() {"value":1}');bad=obj('wrong-provider',wrong);assert bad[1]==objects['provider'][1]
 for k in ('old','v2','v3','v5'):controls[k+'-wrong-provider']=link(k+'-wrong-provider',[bad[0],objects[k][0]])
 strict=all(v[2] for v in list(graphs.values())+list(controls.values()));(b/'static.json').write_text(json.dumps(dict(status='PASS' if strict else 'HOLD',actual_invocations=0,graphs={k:v[1] for k,v in graphs.items()},controls={k:v[1] for k,v in controls.items()}),sort_keys=True,indent=2)+'\n')
 if not strict:print('HOLD');return
 # Only after every complete graph and source-control graph passed strict.
 refs={}
 for tag,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  s=b/f'C-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',fix,'-I',r,fix/'oracle.c','-o',s);refs[tag]=count.bind(s,['original32','original_long'])
 rows=[(m,v,count.model(m,v)) for m,v in count.cases()];corpus=b''.join(struct.pack('<3Q',*z) for z in rows);assert len(rows)==12828 and sha(corpus)==prior['comparison']['corpus_sha256'];(b/'count.bin').write_bytes(corpus)
 inc=''.join(f'{{0x{v:x}ULL,0x{w:x}ULL}},\n' for m,v,w in rows if m==0).encode();assert ident(inc)==prior['i386_rows_source'];(b/'rows.inc').write_bytes(inc)
 i386={}
 for tag,opt,bad in [('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)]:
  exe=b/f'i386-{tag}';run('gcc','-m32','-DTARGET32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*(['-DWRONG_EXPECT'] if bad else []),'-I',b,'-I',fix,'-I',r,fix/'oracle.c','-o',exe)
  hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
  i386[tag]=dict(exit=z.returncode,elf_sha256=sha(exe.read_bytes()),actual_C_calls=0 if bad else prior['comparison']['actual_original_i386_calls_per_successful_build'])
 assert i386==hist['actual_i386_C']
 guard=b/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_count_order_values_v1_stack.c','-o',guard,'-ldl');results={}
 for tag,(so,st,_) in graphs.items():
  f=count.native(so)
  for m,x,w in rows:assert f[m](x)==w and all(v[m](x)==w for v in refs.values())
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,b/'count.bin'));assert g==prior['actual_protected_thread'];results[tag]=dict(rows=len(rows),C_profiles=3,guard=g,linked_sha256=sha(so.read_bytes()),static=st)
 neg={};independent={}
 for tag,(so,st,_) in controls.items():
  f=count.native(so);k=tag.split('-')[0]
  if tag.endswith('wrong-provider') and k!='old':
   assert all(f[m](x)==w for m,x,w in rows);independent[tag]=len(rows);continue
  for m,x,w in rows:
   got=f[m](x)
   if got!=w:
    assert count.native(graphs[k+'_forward'][0])[m](x)==refs['ubsan'][m](x)==w
    v=dict(mode=m,value=x,expected=w,observed=got,strict_pass=st['engineering_pass'])
    name='historical-wrong-provider-with-old-caller' if k=='old' else tag.split('-',1)[1];assert v==hist['actual_compiled_controls'][name]
    neg[tag]=v;break
  else:raise AssertionError(tag)
 refusals=[]
 for label,oo in [('old-missing',[objects['old'][0]])]+[(k+'-duplicate',[objects['provider'][0],objects['provider'][0],objects[k][0]]) for k in ('v2','v3','v5')]:
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'refused.so'),*map(str,oo)],capture_output=True);assert z.returncode;refusals.append(label)
 report=dict(status='PASS_ORDINARY_COUNT_ORDER_COMMON_CONST_V5',strict_all_before_invocation=True,source_pins=PINS,candidate=ident(src['v5']),candidate_object_sha256=objects['v5'][2],candidate_abi_sha256=sha(objects['v5'][1]),original_corpus_sha256=sha(corpus),results=results,i386=i386,source_controls=neg,wrong_provider_independence=independent,link_refusals=refusals,scope='Anonymous original scalar integer only. All complete original two-object seven-export graphs retained, no actual system or kernel, no default change.',full_linux='HOLD')
 (b/'semantic.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=report['status'],candidate_object_sha256=objects['v5'][2],controls=len(neg),independent=len(independent))))
if __name__=='__main__':main()
