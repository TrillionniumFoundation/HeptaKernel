#!/usr/bin/env python3
"""Only original E8 neutral metadata and exact reviewed one-object E9 allowlist."""
import collections,hashlib,json,os,random,struct,subprocess,sys,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate,elf,sha
from hia_link_views_support import HEADER,bundle,gate_call_guarded
from test_hia_view_prelink32 import inspect_order,start_guard_call,no_touch_child
from test_hia_view_prelink64_ordinary import ident,records
from test_hia_view_prelink192_ordinary import stack
from test_hia_link_views import malformed_bundles
import hia_view_prelink32 as old
import author
SOURCE=ROOT/'src/hia_view_prelink32_exact_neutral_tail.hepta'
SOURCE_SHA='41b61024c0c7192405a764f7d0890300ad65f1391aecf3c78f6a522149bf81c2'
OBJECT_SHA='5d070418888733e30f30e96a471875153676d5674ea72ea2ca11dd0a1cb3cff9'
TEXT_SHA='9d559e017889bbbc694ac02aa8418791ef40d765d8a86677dec2caea3035e44a'
MASK=(1<<64)-1
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();assert not o.exists() and not o.is_relative_to(ROOT);budget(o.parent,True)
 assert SOURCE.read_bytes()==author.source() and sha(SOURCE.read_bytes())==SOURCE_SHA
 root=w/'hk_root_20261224/link-abi-envelope-stage';rr=(root/'validation/hia-neutral-typed-tail-transform-v1-20261224/receipt.json').read_bytes();assert sha(rr)=='9dc1d41c299a18a49a77c6d58b78934db8d4e588bba08b0cd783378a01b55527'
 origin=json.loads(rr);fix=root/'tests/fixtures/hia_neutral_typed_tail_transform_v1'
 o.mkdir();(o/'old').mkdir();(o/'new-a').mkdir();(o/'new-b').mkdir()
 cc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
 core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 assert sha(cc.read_bytes())==origin['compiler_sha256']
 def compile_pin(name,source_hash,object_hash):
  src=(fix/name).read_bytes();assert sha(src)==source_hash
  z=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0 and sha(z.stdout)==object_hash;return z.stdout
 orig=compile_pin('forward.hepta','1d61b197ccd69b782c7dd33b14ad5630f5dc418730f2026779de451d2224ddf6','3d686827f1cd5ef342963b0971a027f6924b23675cbabb22fee9767261e70a13')
 providers=[compile_pin('provider_a.hepta','ec230e11ec59628547086eceb1a397fb4058b0af20090d0d39491108bfb98325','cf411c9aa78b3d19959a9d9092470912c9d506c6c7137b30bf0dc09b8b8f2c91'),compile_pin('provider_b.hepta','5e127385913a5ef09a2a751f583818a7d2fcca87f66b16b2b23f0cb3c5fa6a65','bd9d01ba0f210dfe4acfebbe1c4f99fc54006081f13442fc49f4e745a382d3b1')]
 pat=author.object_bytes();derived=bytearray(orig);derived[64:194]=b'\x90'*130;derived[145:150]=bytes.fromhex('e900000000');struct.pack_into('<Q',derived,440,0x52);assert bytes(derived)==pat and sha(pat)==origin['transformed_object_sha256']
 assert orig[464:1136]==pat[464:1136] and struct.unpack_from('<QQq',pat,440)==(82,0x300000004,-4)
 lo,fo,go=old.load_gate(o/'old',core);la,fa,ga=load_gate(o/'new-a',SOURCE,core);lb,fb,gb=load_gate(o/'new-b',SOURCE,core)
 assert go==origin['old_native_gate_receipt'] and ga==gb and ga['object_sha256']==OBJECT_SHA and ga['loaded_complete_text_sha256']==TEXT_SHA and (o/'new-a/gate.so').read_bytes()==(o/'new-b/gate.so').read_bytes()
 def call(f,data,out=320,work=65536,start=False):
  if start:assert (out,work)==(320,65536)
  code,a,b,m=start_guard_call(f,data) if start else gate_call_guarded(f,data,output_size=out,scratch_size=work)
  assert all(v['complete_mapping_matches'] for v in m.values());return code,a,b
 def ids(v):return {'status':v[0],'output':ident(v[1]),'workspace':ident(v[2])}
 controls=[];tail=[];scases=[]
 def parity(label,raws=None,want=None,data=None,out=320,work=65536,start=False):
  if data is None:data=bundle(raws)
  v=call(fo,data,out,work,start);a=call(fa,data,out,work,start);b=call(fb,data,out,work,start)
  assert v==a==b,(label,v[0],a[0],b[0]);assert want is None or v[0]==want,(label,v[0],want)
  if v[0]:assert v[1]==b'\xa5'*out
  elif raws is not None:inspect_order(raws,v[1])
  controls.append({'name':label,'input':ident(data),**ids(v),'both_new_cold_exact_old':True,'all_guarded':True});return v
 def reviewed(label,baseline,changed,want,start=False):
  x=bundle(baseline);y=bundle(changed);base=call(fo,x,start=start);oldbad=call(fo,y,start=start);a=call(fa,y,start=start);b=call(fb,y,start=start)
  assert base==a==b and a[0]==want and oldbad[0]==7 and oldbad[1]==b'\xa5'*320,(label,base[0],a[0],b[0],oldbad[0])
  if want:assert a[1]==b'\xa5'*320
  else:inspect_order(changed,a[1])
  tail.append({'case':label,'original_E8_input':ident(x),'reviewed_E9_input':ident(y),'old_E9':ids(oldbad),'new_E9_and_old_E8':ids(a),'two_cold_exact':True,'exact_start_guard':start})
  return y,a
 for i,p in enumerate(providers):
  for order in (0,1):
   a=[orig,p] if order==0 else [p,orig];b=[pat,p] if order==0 else [p,pat]
   parity(f'old-original-provider-{i}-order-{order}',a,0)
   y,v=reviewed(f'exact-tail-provider-{i}-order-{order}',a,b,0,start=order==1)
   if i==0 and order==0:scases.append(('accepted-exact',y,v))
 p=providers[0]
 reviewed('tail-missing-provider',[orig],[pat],10)
 reviewed('tail-duplicate-provider',[orig,p,p],[pat,p,p],9)
 reviewed('tail-duplicate-export',[orig,orig,p],[pat,pat,p],9)
 # Explicit exact metadata-only type/effect corruptions of the provider,
 # old E8 baseline establishes rejection and complete workspace exactly.
 off=elf(p)['sections']['.hia.abi']['offset']+32
 for tag,at,val in [('type',off+40,3),('effect',off+32,0)]:
  z=bytearray(p);struct.pack_into('<Q',z,at,val);reviewed('tail-wrong-'+tag,[orig,bytes(z)],[pat,bytes(z)],8)
 # Unknown E9 inserted into a normal ordinary E8 wrapper: no approval.
 z=bytearray(orig);z[64+0x2f-1]=233;parity('unknown-E9-original-call-site',[bytes(z),p],7)
 z=bytearray(pat);z[64]=0x91;v=parity('unknown-E9-changed-nop',[bytes(z),p],7);scases.append(('rejected-mutated-tail',bundle([bytes(z),p]),v))
 # Every byte of the allowlisted object is changed by one bit. The sole E9->E8
 # opcode change must retain the original E8 gate result, not force refusal.
 mutation_digest=hashlib.sha256();hist=collections.Counter();e8_accept=[];status7=0
 for i in range(len(pat)):
  z=bytearray(pat);z[i]^=1;data=bundle([bytes(z),p])
  v=call(fo,data);a=call(fa,data);b=call(fb,data);assert v==a==b,(i,v[0],a[0],b[0])
  if v[0]:assert v[1]==b'\xa5'*320
  else:e8_accept.append(i);assert i==145
  hist[v[0]]+=1;status7+=v[0]==7
  mutation_digest.update(struct.pack('<QI',i,v[0])+hashlib.sha256(data).digest()+hashlib.sha256(v[1]).digest()+hashlib.sha256(v[2]).digest())
 assert e8_accept==[145]
 # All eight one-bit changes to the single E9 opcode, plus precise displacement,
 # offset and relocation type/addend/metadata shape corruption.
 for bit in range(8):
  z=bytearray(pat);z[145]^=1<<bit;parity('opcode-bit-'+str(bit),[bytes(z),p],0 if bit==0 else 7)
 for name,at,val,size in [('displacement',146,1,4),('offset',440,81,8),('type',448,1,4),('addend',456,MASK-1,8),('metadata-name',464+32+168,0,1)]:
  z=bytearray(pat);z[at:at+size]=val.to_bytes(size,'little');parity('tail-'+name,[bytes(z),p])
 # Exact archived neutral E8 fixtures and prior old32 parser malformed controls.
 aa=w/'hk_bit_scan_20261224/prelink192-native-qualification-r2';rr=(aa/'report.json').read_bytes();assert sha(rr)=='0514e50712e9a8c86dbd9c5c26c79e61601e1ccbc002691f685062da814baa41';pp={x['name']:x for x in json.loads(rr)['compiled_objects']}
 def obj(n):
  b=(aa/'fixtures'/(n+'.o')).read_bytes();assert ident(b)==pp[n]['object'];return b
 chain=[obj(f'neutral192_node_{i:03}') for i in range(33)]
 for n in (1,16,32,33):
  for name,c in [('forward',chain[:n]),('reverse',chain[:n][::-1])]:parity(f'old-chain-{n}-{name}',c,0 if n<=32 else 2)
 seq=chain[:32];random.Random(7207).shuffle(seq);parity('old-chain-shuffle',seq,0)
 pre=[obj(f'dense-{i:03}') for i in range(30)];pro=obj('typed-provider');caller=obj('typed-caller')
 for tag,raws,code in [('late-type',[caller,obj('wrong-type')],8),('late-effect',[caller,obj('wrong-effect')],8),('late-duplicate',[pro,pro],9),('late-missing',[pro,obj('missing-caller')],10),('late-cycle',[obj('cycle-a'),obj('cycle-b')],11)]:parity('old-'+tag,pre+raws,code)
 (o/'provider.o').write_bytes(pro);(o/'caller.o').write_bytes(caller)
 for name,data,want,out,work in malformed_bundles(o/'provider.o',o/'caller.o'):
  parity('old-parser-'+name,data=data,want=want,out=320 if out==256 else 319,work=work)
 # Same original 32-profile dense fixture generator, exact 1024/1025 counts.
 # These are anonymous neutral metadata objects only; no code is linked or run.
 view=w/'hk_bit_scan_20261224/qualified_tools/views/compiler-rebuilt-2';assert sha(view.read_bytes())=='58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
 p_dense=[]
 def dense(i,n):
  names=[f'dense_{i:02}_{j:03}' for j in range(n)]
  source=HEADER+'exports('+','.join(names)+')\n'+''.join(f'fn {name}() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n' for j,name in enumerate(names))
  z=subprocess.run([str(view)],input=source.encode(),env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0;return z.stdout
 for i,n in enumerate([128]*7+[5]*24+[8]):p_dense.append(dense(i,n))
 assert sum(len(records(x)[0]) for x in p_dense)==1024
 parity('old-record-capacity-1024',p_dense,0);parity('old-record-capacity-1025',p_dense[:-1]+[dense(31,9)],5)
 no=[]
 def nt(label,**kw):
  v=no_touch_child(fo,**kw);a=no_touch_child(fa,**kw);b=no_touch_child(fb,**kw);assert v==a==b;no.append({'name':label,**a})
 for n in (0,255,256,288,319,321,MASK):nt('output-'+str(n),input_size=MASK,output_size=n)
 for n in (0,65535,65537,MASK):nt('workspace-'+str(n),input_size=MASK,workspace_size=n)
 for n in (0,15,31,16777217,MASK):nt('input-'+str(n),input_size=n)
 for name,h in [('bad-magic',bytes(32)),('zero-count',b'HIALVS01'+bytes(24)),('count33',b'HIALVS01'+struct.pack('<Q',33)+bytes(16)),('count-overflow',b'HIALVS01'+struct.pack('<Q',MASK)+bytes(16)),('truncated32-table',b'HIALVS01'+struct.pack('<Q',32)+bytes(16))]:nt(name,input_size=32,header=h)
 # Same previously qualified neutral-user-stack harness, only root lengths
 # adapted to fixed original32 output/work shape; host stack remains 131072.
 stack_src=(ROOT/'tests/fixtures/hia_prelink192_ordinary/stack.c').read_text()
 assert stack_src.count('OUTPUT=1600, WORK=131072')==1
 stack_src=stack_src.replace('OUTPUT=1600, WORK=131072','OUTPUT=320, WORK=65536')
 (o/'stack.c').write_text(stack_src);exe=o/'stack-test'
 z=subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-pthread',str(o/'stack.c'),'-o',str(exe),'-ldl'],capture_output=True,timeout=30);assert z.returncode==0,z.stderr
 stack_obs=[]
 for name,data,v in scases:
  paths=[o/(name+'.'+k) for k in ('bundle','output','workspace')]
  for path,x in zip(paths,(data,v[1],v[2])):path.write_bytes(x)
  for tag in ('new-a','new-b'):
   z=subprocess.run([str(exe),str(o/tag/'gate.so'),*map(str,paths),str(v[0])],capture_output=True,timeout=60);assert z.returncode==0,(name,z.stderr)
   q=json.loads(z.stdout);assert q=={'status':'PASS','actual_gate_calls':1,'actual_stack_bytes':131072,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'observed_return_code':v[0],'exact_output_workspace':True,'read_only_input':True};stack_obs.append({'name':name,'arm':tag,**q})
 static=[]
 for tag in ('old','new-a','new-b'):
  e=elf((o/tag/'gate.so').read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'));si={'f0':e['symbols']['f0']['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],si,-1,131072);v=an.function(si['f0']);static.append({'arm':tag,'raw':v['bytes'],'engineering_3x_plus_4096':3*(v['bytes']+8)+4096,'frames':len(an.functions),'reachable_instructions':len(an.decoded_reachable)})
 assert all(x['raw']==35896 and x['engineering_3x_plus_4096']==111808 for x in static)
 budget(o);stage_bytes=sum(p.stat().st_size for p in o.rglob('*') if p.is_file());assert stage_bytes<=12*(1<<20)
 r={'scope':'One exact reviewed anonymous neutral 1648-byte tail object, only native metadata gate. No generic jmp admission, no actual input candidate execution/link, real kernel or giant. Original32 lock unchanged.','root_receipt_commit':'a3c09057b59726608aa410f4091fcc920c2feb6d','root_receipt':{'sha256':'9dc1d41c299a18a49a77c6d58b78934db8d4e588bba08b0cd783378a01b55527'},'reviewed_object':ident(pat),'original_forwarder':ident(orig),'provider_objects':[ident(p) for p in providers],'old_gate':go,'new_gate':ga,'both_new_cold_identical':True,'reviewed_tail_metadata_cases':tail,'old_behavior_parity_cases':controls,'one_bit_per_byte_mutation':{'count':len(pat),'three_arms_actual_calls':3*len(pat),'status_histogram_per_arm':dict(hist),'only_E8_opcode_changed_accept_indices':e8_accept,'ordered_input_status_output_workspace_digest_sha256':mutation_digest.hexdigest()},'no_touch_per_new_gate':no,'static_stack':static,'protected_stack':stack_obs,'stack_harness_source':ident(stack_src.encode()),'stage_bytes':stage_bytes,'input_fixture_compilations':36,'candidate_execution_count':0,'candidate_link_count':0,'whole_linux_acceptance':'HOLD'}
 (o/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'reviewed_tail_cases':len(tail),'old_parity_cases':len(controls),'mutations':r['one_bit_per_byte_mutation'],'no_touch':len(no),'stack':len(stack_obs),'static':static},indent=2))
if __name__=='__main__':main()
