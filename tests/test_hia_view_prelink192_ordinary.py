#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent 192-object neutral metadata profile and protected ordinary user stack."""
from __future__ import annotations
import argparse,ctypes as C,json,mmap,os,random,struct,subprocess,sys,time,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import hia_view_prelink192 as profile
import hia_view_prelink64 as previous
import author_hia_view_prelink192 as author
from hia_link_scalar_support import elf,sha
from hia_link_views_support import HEADER,module,call_module,bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import records,ident,VIEW_CC
from test_hia_view_prelink32 import no_touch_child
import check_disk_init_boot_stack as stack
MASK=(1<<64)-1;CAP=192;OUT=1600;WORK=131072
STACK_SOURCE=ROOT/'tests/fixtures/hia_prelink192_ordinary/stack.c'
STACK_CASES={'chain-192-order-1','full-192-1024-records','chain-193-refused','record-1025-refused'}
def oracle(raws,output,ws=None):
 n=len(raws);exports={};imports=[];rec=rel=0
 for i,r in enumerate(raws):
  rr,rl=records(r);rec+=len(rr);rel+=rl
  for k,name,sig in rr:
   if k==2:assert name not in exports;exports[name]=(i,sig)
   else:assert k==1;imports.append((i,name,sig))
 deps=[set() for _ in raws]
 for i,name,sig in imports:
  q,qs=exports[name];assert sig==qs;deps[i].add(q)
 done=set();order=[]
 while len(done)<n:
  old=len(done)
  for i in range(n):
   if i not in done and deps[i]<=done:done.add(i);order.append(i)
  assert len(done)>old
 assert output[:8]==b'HIALVO01' and struct.unpack_from('<QQQ',output,8)==(n,rec,rel)
 assert list(struct.unpack_from('<'+'Q'*n,output,32))==order and output[32+8*n:]==bytes(len(output)-32-8*n)
 if ws is not None:
  assert len(ws)==WORK
  matrix=bytearray(CAP*CAP)
  for i,g in enumerate(deps):
   for j in g:matrix[i*CAP+j]=1
  assert ws[73728:110592]==matrix
  assert ws[111000:111192]==b'\x01'*n+bytes(CAP-n)
  assert list(struct.unpack_from('<'+'Q'*n,ws,111200))==order
  assert ws[111200+8*n:112736]==bytes(112736-111200-8*n)
  for a,b in [(37120,40960),(110592,111000),(111192,111200),(112736,131072)]:assert ws[a:b]==bytes(b-a)
 return {'objects':n,'records':rec,'relocations':rel,'typed_imports':len(imports),'unique_edges':sum(map(len,deps)),'exact_oracle_order':order,'all_providers_before_users':True,'unused_output_zero':True,'exact_workspace_matrix_flags_order_gaps':ws is not None}
def start_guard(f,raw):
 system=C.CDLL(None,use_errno=True);system.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];system.mprotect.restype=C.c_int;roots=[]
 try:
  for q,readonly,salt in ((raw,True,0x63),(b'\xa5'*OUT,False,0xa5),(b'\x5a'*WORK,False,0x5a)):
   extent=max(mmap.PAGESIZE,((len(q)+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE)
   mm=mmap.mmap(-1,extent+2*mmap.PAGESIZE,prot=mmap.PROT_READ|mmap.PROT_WRITE);base=C.addressof(C.c_ubyte.from_buffer(mm));addr=base+mmap.PAGESIZE
   mm[mmap.PAGESIZE:mmap.PAGESIZE+extent]=bytes([salt])*extent;mm[mmap.PAGESIZE:mmap.PAGESIZE+len(q)]=q
   assert system.mprotect(base,mmap.PAGESIZE,0)==0 and system.mprotect(addr+extent,mmap.PAGESIZE,0)==0
   if readonly:assert system.mprotect(addr,extent,mmap.PROT_READ)==0
   roots.append((mm,base,addr,len(q),extent,salt))
  code=f(*[x for _,_,addr,n,_,_ in roots for x in (addr,n)])
  v=[C.string_at(q[2],q[3]) for q in roots];assert v[0]==raw
  for q,b in zip(roots,v):
   mm,base,addr,n,e,s=q;assert mm[mmap.PAGESIZE:mmap.PAGESIZE+e]==b+bytes([s])*(e-n)
  return code,v[1],v[2],{'exact_start_guard_all_three':True,'read_only_input':True,'canaries_unchanged':True}
 finally:
  for mm,base,*_ in roots:assert system.mprotect(base,len(mm),mmap.PROT_READ|mmap.PROT_WRITE)==0;mm.close()
def stack_delta(old,new):
 ss=[];decoded=[]
 for p in [old,new]:
  e=elf(p.read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'));si={'f0':e['symbols']['f0']['value']}
  # Analysis restricted to this ordinary user-space gate, never boot mode.
  an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],si,-1,131072);x=an.function(si['f0'])
  ss.append({'raw':x['bytes'],'engineering_3x_plus_4096':3*(x['bytes']+8)+4096,'chain':x['chain'],'frames':len(an.functions),'reachable_instructions':len(an.decoded_reachable),'text_bytes':len(t['data'])});decoded.append(ins)
 assert ss[0]==ss[1] and ss[0]['engineering_3x_plus_4096']<=131072
 x,y=decoded;assert x.keys()==y.keys() and all(x[k].operation==y[k].operation and len(x[k].raw)==len(y[k].raw) for k in x)
 changes=[{'address':k,'old':x[k].operands,'new':y[k].operands,'operation':x[k].operation} for k in x if x[k].raw!=y[k].raw]
 assert len(changes)==23 and all(q['operation']=='movabs' and q['old'].split(',')[0]==q['new'].split(',')[0] for q in changes)
 return {'old_and_new':ss,'changed_machine_immediates':changes,'exact_control_flow_frame_shape_and_stack_unchanged':True,'scope':'ordinary protected user-space gate only; not kernel stack qualification'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--core-compiler',required=True,type=Path);p.add_argument('--view-compiler',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args();assert __debug__
 out=a.output.resolve();assert not out.exists() and not out.is_relative_to(ROOT)
 st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>=5.3*(1<<30) and st.f_favail>=70000
 cc=a.view_compiler.resolve();assert sha(cc.read_bytes())==VIEW_CC
 lock=profile.load_lock();out.mkdir()
 r={'status':'FAIL','profile':lock['profile'],'ordinary_neutral_fixtures_only':True,'candidate_object_executions':0,'giant_274_linked':False,'actual_kernel_or_production_changed':False,'whole_linux_acceptance':'HOLD','layout':lock['workspace_layout'],'observations':[],'old_parity':[],'no_touch':[],'compiled_objects':[],'protected_host_stack':[],'stage_cap_bytes':12*(1<<20)}
 def save(): (out/'report.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
 def resource():
  st=os.statvfs(out);assert st.f_bavail*st.f_frsize>=5*(1<<30) and st.f_favail>=70000
  n=sum(p.stat().st_size for p in out.rglob('*') if p.is_file());assert n<=12*(1<<20);return n
 def compile(name,source):
  resource();d=out/'fixtures';d.mkdir(exist_ok=True);z=subprocess.run([str(cc)],input=source,env={'PATH':''},capture_output=True,timeout=30)
  assert z.returncode==0 and z.stdout[:4]==b'\x7fELF',(name,z.returncode)
  (d/(name+'.o')).write_bytes(z.stdout);rr,rel=records(z.stdout);r['compiled_objects'].append({'name':name,'source':ident(source),'object':ident(z.stdout),'records':len(rr),'relocations':rel})
  return z.stdout
 def observe(name,raws,want,fn=None,output_size=OUT,scratch_size=WORK,starts=False,raw_payload=None):
  resource();payload=bundle(raws) if raw_payload is None else raw_payload;f=gate if fn is None else fn;t=time.monotonic()
  if starts:assert output_size==OUT and scratch_size==WORK;code,ans,ws,mem=start_guard(f,payload)
  else:code,ans,ws,mem=gate_call_guarded(f,payload,output_size=output_size,scratch_size=scratch_size)
  row={'name':name,'expected':want,'actual':code,'input':ident(payload),'output':ident(ans),'workspace':ident(ws),'output_unchanged':ans==b'\xa5'*output_size,'workspace_initial_unchanged':ws==b'\x5a'*scratch_size,'memory':{k:{q:v for q,v in d.items() if q!='payload_hex'} if isinstance(d,dict) else d for k,d in mem.items()},'elapsed_ms':round((time.monotonic()-t)*1000,3)}
  r['observations'].append(row);save();assert code==want,(name,code,want)
  if want:assert row['output_unchanged'],name
  else:row['positive_oracle']=oracle(raws,ans,ws if output_size==OUT else None);save()
  if name in STACK_CASES:
   d=out/'stack-cases';d.mkdir(exist_ok=True);paths=[d/(name+'.bundle'),d/(name+'.output'),d/(name+'.workspace')]
   for p,b in zip(paths,[payload,ans,ws]):p.write_bytes(b)
   z=subprocess.run([str(out/'stack-test'),str(out/'gate-a/gate.so'),*map(str,paths),str(want)],capture_output=True,timeout=60)
   assert z.returncode==0,(name,z.returncode,z.stderr)
   q=json.loads(z.stdout);assert q=={'status':'PASS','actual_gate_calls':1,'actual_stack_bytes':131072,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'observed_return_code':want,'exact_output_workspace':True,'read_only_input':True}
   r['protected_host_stack'].append({'name':name,**q})
  print(name,code,flush=True);return row,ans
 try:
  for tag in ['gate-a','gate-b','old64']:(out/tag).mkdir()
  la,gate,ga=profile.load_gate(out/'gate-a',a.core_compiler.resolve());lb,gate2,gb=profile.load_gate(out/'gate-b',a.core_compiler.resolve());lc,old,go=previous.load_gate(out/'old64',a.core_compiler.resolve())
  assert ga==gb and (out/'gate-a/gate.o').read_bytes()==(out/'gate-b/gate.o').read_bytes() and (out/'gate-a/gate.so').read_bytes()==(out/'gate-b/gate.so').read_bytes()
  r.update(new_gate=ga,old64_gate=go,new_gate_cold_identical=True,stack_delta=stack_delta(out/'old64/gate.so',out/'gate-a/gate.so'))
  z=subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-pthread',str(STACK_SOURCE),'-o',str(out/'stack-test'),'-ldl'],capture_output=True,timeout=30);assert z.returncode==0,z.stderr
  r['stack_harness_source']=ident(STACK_SOURCE.read_bytes());r['stack_harness_elf']=ident((out/'stack-test').read_bytes())
  chain=[]
  for i in range(CAP+1):
   n=f'neutral192_node_{i:03}';src=module(n,['u64'],'u64','  ret(a0)\n') if i==0 else call_module(n,f'neutral192_node_{i-1:03}',['u64'])
   chain.append(compile(n,src))
  for count in (1,32,64,65,128,191,192):
   orders=[list(range(count)),list(reversed(range(count)))]
   if count in [64,192]:
    q=list(range(count));random.Random(19264+count).shuffle(q);orders.append(q)
   for i,order in enumerate(orders):
    name=f'chain-{count}-order-{i}';objs=[chain[j] for j in order];_,ans=observe(name,objs,0)
    if count<=64:
     _,oldans=observe(name+'-old64',objs,0,fn=old,output_size=576,scratch_size=65536)
     assert ans[:576]==oldans and ans[576:]==bytes(1024);r['old_parity'].append({'name':name,'exact_576_prefix':True,'extra_1024_zero':True})
    if count==65:
     z,_=observe(name+'-old64-capacity',objs,2,fn=old,output_size=576,scratch_size=65536);assert z['workspace_initial_unchanged']
  z,_=observe('chain-193-refused',chain,2);assert z['workspace_initial_unchanged']
  observe('chain-192-cold-gate-b',chain[:CAP],0,fn=gate2)
  observe('chain-192-exact-start-guard',list(reversed(chain[:CAP])),0,starts=True)
  dense=[]
  def dense_source(i,count):
   names=[f'neutral192_dense_{i:03}_{j:02}' for j in range(count)]
   return (HEADER+'exports('+','.join(names)+')\n'+''.join(f'fn {n}() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n' for j,n in enumerate(names))).encode()
  for i in range(CAP):dense.append(compile(f'dense-{i:03}',dense_source(i,6 if i<64 else 5)))
  z,_=observe('full-192-1024-records',dense,0);assert z['positive_oracle']['records']==1024
  extra=compile('dense-overflow',dense_source(CAP-1,6));observe('record-1025-refused',dense[:-1]+[extra],5)
  provider=compile('typed-provider',module('neutral192_provider',['u64'],'u64','  ret(a0)\n',effects='trap'))
  caller=compile('typed-caller',call_module('neutral192_caller','neutral192_provider',['u64'],effects='trap'))
  prefix=dense[:190];observe('late-typed-pair',prefix+[caller,provider],0)
  wrong_type=compile('wrong-type',module('neutral192_provider',['u32'],'u64','  v:u64 = int.cast(a0) {"mode":"wrap"}\n  ret(v)\n',effects='trap'))
  wrong_effect=compile('wrong-effect',module('neutral192_provider',['u64'],'u64','  ret(a0)\n'))
  observe('last-object-type-mismatch',prefix+[caller,wrong_type],8);observe('last-object-effect-mismatch',prefix+[caller,wrong_effect],8)
  observe('last-object-duplicate',prefix+[provider,provider],9)
  missing=compile('missing-caller',call_module('neutral192_missing','neutral192_nonexistent',['u64']));observe('last-object-unresolved',prefix+[provider,missing],10)
  cy1=compile('cycle-a',call_module('neutral192_cycle_a','neutral192_cycle_b',['u64']));cy2=compile('cycle-b',call_module('neutral192_cycle_b','neutral192_cycle_a',['u64']));observe('late-cycle',prefix+[cy1,cy2],11)
  late=bundle(prefix+[provider,caller]);start=struct.unpack_from('<Q',late,16+191*16)[0];sections=elf(caller)['sections'];abi=start+sections['.hia.abi']['offset'];rela=start+sections['.rela.text']['offset'];calloff=struct.unpack_from('<Q',late,rela)[0]
  for name,at,value,width,want in [('elf-class',start+4,1,1,3),('abi-record-count',abi+16,MASK,8,5),('relocation-offset',rela,MASK,8,7),('relocation-type',rela+8,1,4,7),('call-opcode',start+sections['.text']['offset']+calloff-1,144,1,7)]:
   z=bytearray(late);z[at:at+width]=int(value).to_bytes(width,'little');observe('malformed-last-'+name,[],want,raw_payload=bytes(z))
  z=bytearray(late);struct.pack_into('<Q',z,24+191*16,1048577);observe('object-length-1MiB-plus-one',[],2,raw_payload=bytes(z))
  for name,z in [('trailing-byte',late+b'\0'),('truncated-object',late[:-1])]:observe(name,[],2,raw_payload=z)
  for n in (0,320,576,1599,1601,MASK):
   z=no_touch_child(gate,input_size=MASK,output_size=n,workspace_size=WORK);assert z['actual']==1;r['no_touch'].append({'name':'output-shape-'+str(n),**z})
  for n in (0,65536,131071,131073,MASK):
   z=no_touch_child(gate,input_size=MASK,output_size=OUT,workspace_size=n);assert z['actual']==1;r['no_touch'].append({'name':'workspace-shape-'+str(n),**z})
  for n in (0,15,31,16777217,MASK):
   z=no_touch_child(gate,input_size=n,output_size=OUT,workspace_size=WORK);assert z['actual']==2;r['no_touch'].append({'name':'input-length-'+str(n),**z})
  for name,header in [('bad-magic',bytes(32)),('count-zero',b'HIALVS01'+bytes(24)),('count-193',b'HIALVS01'+struct.pack('<Q',193)+bytes(16))]:
   z=no_touch_child(gate,input_size=32,output_size=OUT,workspace_size=WORK,header=header);assert z['actual']==2;r['no_touch'].append({'name':name,**z})
  assert profile.load_lock()==lock and sha(cc.read_bytes())==VIEW_CC and {x['name'] for x in r['protected_host_stack']}==STACK_CASES
  r.update(status='PASS_INDEPENDENT_ORDINARY_PRELINK192',actual_positive_cases=sum(x['expected']==0 for x in r['observations']),actual_negative_cases=sum(x['expected']!=0 for x in r['observations']),old64_parity_cases=len(r['old_parity']),protected_no_touch_cases=len(r['no_touch']),actual_protected_stack_calls=len(r['protected_host_stack']),stage_before_final_receipt=resource())
 finally:save()
 print(json.dumps({k:r[k] for k in ['status','actual_positive_cases','actual_negative_cases','old64_parity_cases','protected_no_touch_cases','actual_protected_stack_calls','stage_before_final_receipt']},sort_keys=True))
if __name__=='__main__':main()
