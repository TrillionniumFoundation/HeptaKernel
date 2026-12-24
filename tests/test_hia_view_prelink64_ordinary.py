#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary neutral typed object metadata profile; fixtures never run."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,mmap,os,random,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import hia_view_prelink64 as profile
import hia_view_prelink32 as previous
import author_hia_view_prelink64 as author
from hia_link_scalar_support import elf,sha,load_gate as raw_load
from hia_link_views_support import HEADER,module,call_module,bundle,gate_call_guarded
from test_hia_view_prelink32 import no_touch_child
VIEW_CC='58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
MASK=(1<<64)-1
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def records(raw):
 e=elf(raw);head=e['sections']['.hia.abi']['data'];assert head[:8]==b'HIALVW01'
 ver,n,stride=struct.unpack_from('<QQQ',head,8);assert ver==1 and stride==320 and len(head)==32+n*320
 result=[]
 for i in range(n):
  off=32+i*320;k,size,argc,ret,eff=struct.unpack_from('<5Q',head,off)
  name=head[off+168:off+168+size].decode();params=struct.unpack_from('<'+'Q'*argc,head,off+40)
  result.append((k,name,(params,ret,eff)))
 return result,e['sections'].get('.rela.text',{}).get('size',0)//24
def oracle(raws,output,workspace=None):
 n=len(raws);exports={};imports=[];rec=rel=0
 for i,r in enumerate(raws):
  rr,rl=records(r);rec+=len(rr);rel+=rl
  for k,name,sig in rr:
   if k==2:assert name not in exports;exports[name]=(i,sig)
   else:assert k==1;imports.append((i,name,sig))
 deps=[set() for _ in raws]
 for i,name,sig in imports:
  p,psig=exports[name];assert sig==psig;deps[i].add(p)
 done=set();order=[]
 while len(done)<n:
  before=len(done)
  for i in range(n):
   if i not in done and deps[i]<=done:done.add(i);order.append(i)
  assert len(done)>before,'cyclic fixture in positive oracle'
 assert output[:8]==b'HIALVO01' and struct.unpack_from('<QQQ',output,8)==(n,rec,rel)
 assert list(struct.unpack_from('<'+'Q'*n,output,32))==order
 assert output[32+8*n:]==bytes(len(output)-32-8*n)
 if workspace is not None:
  assert len(workspace)==65536
  matrix=bytearray(64*64)
  for i,g in enumerate(deps):
   for j in g:matrix[i*64+j]=1
  assert workspace[49152:53248]==matrix
  assert workspace[53300:53364]==b'\x01'*n+bytes(64-n)
  assert list(struct.unpack_from('<'+'Q'*n,workspace,53400))==order
  assert workspace[53400+8*n:53912]==bytes(53912-53400-8*n)
  for begin,end in [(12544,16384),(53248,53300),(53364,53400),(53912,65536)]:
   assert workspace[begin:end]==bytes(end-begin),'layout gap modified'
 return {'objects':n,'records':rec,'relocations':rel,'typed_imports':len(imports),'unique_edges':sum(map(len,deps)),'exact_oracle_order':order,'all_providers_before_users':True,'unused_output_zero':True,'independent_workspace_matrix_and_gaps_exact':workspace is not None}
def start_guard(f,raw):
 # Distinct private mappings, PROT_NONE immediately before logical starts and after pages.
 system=C.CDLL(None,use_errno=True);system.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];system.mprotect.restype=C.c_int
 roots=[]
 try:
  for v,readonly,salt in ((raw,True,0x63),(b'\xa5'*576,False,0xa5),(b'\x5a'*65536,False,0x5a)):
   extent=max(mmap.PAGESIZE,((len(v)+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE)
   mm=mmap.mmap(-1,extent+2*mmap.PAGESIZE,prot=mmap.PROT_READ|mmap.PROT_WRITE);base=C.addressof(C.c_ubyte.from_buffer(mm));start=base+mmap.PAGESIZE
   mm[mmap.PAGESIZE:mmap.PAGESIZE+extent]=bytes([salt])*extent;mm[mmap.PAGESIZE:mmap.PAGESIZE+len(v)]=v
   assert system.mprotect(base,mmap.PAGESIZE,0)==0 and system.mprotect(start+extent,mmap.PAGESIZE,0)==0
   if readonly:assert system.mprotect(start,extent,mmap.PROT_READ)==0
   roots.append((mm,base,start,len(v),extent,salt))
  code=f(*[z for _,_,addr,sz,_,_ in roots for z in (addr,sz)])
  values=[C.string_at(q[2],q[3]) for q in roots];assert values[0]==raw
  for q,v in zip(roots,values):
   mm,base,addr,sz,extent,salt=q
   assert mm[mmap.PAGESIZE:mmap.PAGESIZE+extent]==v+bytes([salt])*(extent-sz)
  return code,values[1],values[2],{'exact_start_guard_all_three':True,'read_only_input':True,'canaries_unchanged':True}
 finally:
  for mm,base,*_ in roots:assert system.mprotect(base,len(mm),mmap.PROT_READ|mmap.PROT_WRITE)==0;mm.close()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--core-compiler',required=True,type=Path);p.add_argument('--view-compiler',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 assert __debug__;out=a.output.resolve();assert not out.exists() and not out.is_relative_to(ROOT)
 st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>=5.3*(1<<30) and st.f_favail>=70000
 cc=a.view_compiler.resolve();assert sha(cc.read_bytes())==VIEW_CC
 lock=profile.load_lock();out.mkdir();r={'status':'FAIL','profile':lock['profile'],'ordinary_neutral_fixtures_only':True,'candidate_object_executions':0,'actual_kernel_or_production_changed':False,'whole_linux_acceptance':'HOLD','giant_274_linked':False,'layout':lock['workspace_layout'],'observations':[],'old_parity':[],'protected_no_touch':[],'compiled_objects':[],'resource_stage_cap_bytes':12*(1<<20)}
 def resource():
  st=os.statvfs(out);assert st.f_bavail*st.f_frsize>=5*(1<<30) and st.f_favail>=70000
  n=sum(p.stat().st_size for p in out.rglob('*') if p.is_file());assert n<=12*(1<<20);return n
 def save(): (out/'report.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
 def compile(name,src):
  resource();p=out/'fixtures';p.mkdir(exist_ok=True)
  z=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30)
  assert z.returncode==0 and z.stdout[:4]==b'\x7fELF',(name,z.returncode)
  # Only one retained object copy. Actual second cold compilation for each fixture is unnecessary;
  # gate itself is independently compiled twice, and all fixtures are immutable receipt-bound inputs.
  (p/(name+'.o')).write_bytes(z.stdout)
  info,rel=records(z.stdout)
  r['compiled_objects'].append({'name':name,'source':ident(src),'object':ident(z.stdout),'records':len(info),'relocations':rel})
  return z.stdout
 def observe(name,raws,want,fn=None,output_size=576,scratch_size=65536,starts=False,raw_payload=None):
  resource();payload=bundle(raws) if raw_payload is None else raw_payload
  f=gate if fn is None else fn
  t=time.monotonic()
  if starts:
   assert output_size==576 and scratch_size==65536;code,answer,ws,mem=start_guard(f,payload)
  else:code,answer,ws,mem=gate_call_guarded(f,payload,output_size=output_size,scratch_size=scratch_size)
  row={'name':name,'actual':code,'expected':want,'input':ident(payload),'output':ident(answer),'workspace':ident(ws),'output_unchanged':answer==b'\xa5'*output_size,'workspace_initial_unchanged':ws==b'\x5a'*scratch_size,'memory':{k:{q:v for q,v in d.items() if q!='payload_hex'} if isinstance(d,dict) else d for k,d in mem.items()},'elapsed_ms':round((time.monotonic()-t)*1000,3)}
  r['observations'].append(row);save();assert code==want,(name,code,want)
  if want:assert row['output_unchanged'],name
  else:row['positive_oracle']=oracle(raws,answer,ws if output_size==576 else None);save()
  print(name,code,flush=True);return row,answer
 try:
  for tag in ['gate-a','gate-b','old32']:
   (out/tag).mkdir()
  la,gate,ga=profile.load_gate(out/'gate-a',a.core_compiler.resolve())
  lb,gate2,gb=profile.load_gate(out/'gate-b',a.core_compiler.resolve())
  assert ga==gb and (out/'gate-a/gate.o').read_bytes()==(out/'gate-b/gate.o').read_bytes() and (out/'gate-a/gate.so').read_bytes()==(out/'gate-b/gate.so').read_bytes()
  lc,old,oldr=previous.load_gate(out/'old32',a.core_compiler.resolve())
  r.update(new_gate=ga,old32_gate=oldr,new_gate_cold_identical=True)
  chain=[]
  for i in range(65):
   name=f'neutral64_node_{i:02}'
   src=module(name,['u64'],'u64','  ret(a0)\n') if i==0 else call_module(name,f'neutral64_node_{i-1:02}',['u64'])
   chain.append(compile(name,src))
  for count in (1,16,24,32,33,48,63,64):
   orders=[list(range(count)),list(reversed(range(count)))]
   if count in (32,64):
    q=list(range(count));random.Random(7183+count).shuffle(q);orders.append(q)
   for i,order in enumerate(orders):
    objs=[chain[j] for j in order];name=f'chain-{count}-order-{i}'
    row,ans=observe(name,objs,0)
    if count<=32:
     _,oldans=observe(name+'-old32',objs,0,fn=old,output_size=320)
     assert ans[:320]==oldans and ans[320:]==bytes(256)
     r['old_parity'].append({'name':name,'exact_320_prefix':True,'extra_256_zero':True})
    if count==33:
     q,_=observe(name+'-old32-capacity',objs,2,fn=old,output_size=320);assert q['workspace_initial_unchanged']
  over,_=observe('chain-65-refused',chain,2);assert over['workspace_initial_unchanged']
  observe('chain-64-cold-gate-b',chain[:64],0,fn=gate2)
  observe('chain-64-start-guard',list(reversed(chain[:64])),0,starts=True)
  # Fully occupied record pool and last legal object row; no actual fixture calls.
  dense=[]
  def dense_source(i,count):
   names=[f'neutral_dense_{i:02}_{j:02}' for j in range(count)]
   return (HEADER+'exports('+','.join(names)+')\n'+''.join(f'fn {n}() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n' for j,n in enumerate(names))).encode()
  for i in range(64):dense.append(compile(f'dense-{i:02}',dense_source(i,16)))
  z,_=observe('full-64-1024-records',dense,0);assert z['positive_oracle']['records']==1024
  # An additional record in the final object, still 64 objects, must refuse.
  extra=compile('dense-last-over',dense_source(63,17))
  observe('record-1025-refused',dense[:-1]+[extra],5)
  # Type and effect mismatch at the last two ordinary object slots.
  provider=compile('typed-provider',module('neutral_edge_provider',['u64'],'u64','  ret(a0)\n',effects='trap'))
  caller=compile('typed-caller',call_module('neutral_edge_caller','neutral_edge_provider',['u64'],effects='trap'))
  observe('late-typed-pair',dense[:62]+[caller,provider],0)
  wrong_type=compile('wrong-type',module('neutral_edge_provider',['u32'],'u64','  v:u64 = int.cast(a0) {"mode":"wrap"}\n  ret(v)\n',effects='trap'))
  wrong_effect=compile('wrong-effect',module('neutral_edge_provider',['u64'],'u64','  ret(a0)\n'))
  observe('last-object-type-mismatch',dense[:62]+[caller,wrong_type],8)
  observe('last-object-effect-mismatch',dense[:62]+[caller,wrong_effect],8)
  observe('last-object-duplicate',dense[:62]+[provider,provider],9)
  missing=compile('missing-caller',call_module('neutral_missing_caller','neutral_missing_provider',['u64']))
  observe('last-object-unresolved',dense[:62]+[provider,missing],10)
  cyc1=compile('cycle-a',call_module('neutral_cycle_a','neutral_cycle_b',['u64']))
  cyc2=compile('cycle-b',call_module('neutral_cycle_b','neutral_cycle_a',['u64']))
  observe('late-cycle',dense[:62]+[cyc1,cyc2],11)
  # Actual mutated ordinary ELF metadata, never execute it.
  late=bundle(dense[:62]+[provider,caller]);start=struct.unpack_from('<Q',late,16+63*16)[0]
  sections=elf(caller)['sections'];abi=start+sections['.hia.abi']['offset'];rela=start+sections['.rela.text']['offset'];calloff=struct.unpack_from('<Q',late,rela)[0]
  for name,at,value,width,want in [('elf-class',start+4,1,1,3),('abi-record-count',abi+16,MASK,8,5),('relocation-offset',rela,MASK,8,7),('relocation-type',rela+8,1,4,7),('call-opcode',start+sections['.text']['offset']+calloff-1,144,1,7)]:
   z=bytearray(late);z[at:at+width]=int(value).to_bytes(width,'little');observe('malformed-last-'+name,[],want,raw_payload=bytes(z))
  z=bytearray(late);struct.pack_into('<Q',z,24+63*16,1048577);observe('object-length-1MiB-plus-one',[],2,raw_payload=bytes(z))
  for name,z in [('trailing-byte',late+b'\0'),('truncated-object',late[:-1])]:observe(name,[],2,raw_payload=z)
  for size in (0,320,575,577,MASK):
   q=no_touch_child(gate,input_size=MASK,output_size=size);assert q['actual']==1;r['protected_no_touch'].append({'name':'output-shape-'+str(size),**q})
  for size in (0,65535,65537,MASK):
   q=no_touch_child(gate,input_size=MASK,output_size=576,workspace_size=size);assert q['actual']==1;r['protected_no_touch'].append({'name':'workspace-shape-'+str(size),**q})
  for size in (0,15,31,16777217,MASK):
   q=no_touch_child(gate,input_size=size,output_size=576);assert q['actual']==2;r['protected_no_touch'].append({'name':'input-length-'+str(size),**q})
  for name,header in [('bad-magic',bytes(32)),('count-zero',b'HIALVS01'+bytes(24)),('count-65',b'HIALVS01'+struct.pack('<Q',65)+bytes(16))]:
   q=no_touch_child(gate,input_size=32,output_size=576,header=header);assert q['actual']==2;r['protected_no_touch'].append({'name':name,**q})
  assert profile.load_lock()==lock and sha(cc.read_bytes())==VIEW_CC
  r.update(status='PASS_INDEPENDENT_ORDINARY_PRELINK64',gate_cold_compiles=2,original_32_gate_unchanged=True,old32_parity_cases=len(r['old_parity']),actual_positive_cases=sum(q['expected']==0 for q in r['observations']),actual_negative_cases=sum(q['expected']!=0 for q in r['observations']),protected_no_touch_cases=len(r['protected_no_touch']),stage_bytes_before_final_receipt=resource())
 finally:save()
 print(json.dumps({k:r[k] for k in ['status','old32_parity_cases','actual_positive_cases','actual_negative_cases','protected_no_touch_cases','stage_bytes_before_final_receipt']},sort_keys=True))
if __name__=='__main__':main()
