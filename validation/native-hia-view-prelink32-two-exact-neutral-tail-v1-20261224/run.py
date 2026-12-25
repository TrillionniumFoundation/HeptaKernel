#!/usr/bin/env python3
"""Only two exact previously reviewed neutral E9 objects and existing E8 neutral controls."""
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
import hia_view_prelink32_exact_neutral_tail as prior
import author
SOURCE=ROOT/'src/hia_view_prelink32_two_exact_neutral_tail.hepta'
SOURCE_SHA='f0b224f3c486685121d93a7d254c4eaf941074d66bde9532e5538bebe38e9bd5'
OBJECT_SHA='485413f7dfe889dad28ed5a38f132be5c409b2290336926e302ca861d2c83be0'
PINS=[
 ('hia_neutral_i386_scalar_object_v1','6a6df3946c3db67cc2be922f7738b1976623b70adcce64b807006834d0da7293','3a6b8d17ee73d17c2e1f6b215ceae51c1fd79300ab63da7e032aa994597f2db0'),
 ('hia_neutral_i386_binary_object_v1','b13ea9d47f08beb529bd2dedff59cc5b96f55c366f8e0734b3fcb784c8678eac','4b6a20281589c15f91e88835d185258e9e0d78d377272618eedbb5e3c6a52ad7'),
 ('hia_neutral_i386_chain_object_compact_v1','924a7e6ec3ab2b2b0f2e253288b844b34cabaaddc7bc49a5238b9c321a8c0264','c509766b76ee2091e9547fd3635f82e426f83bf30bfe0b0a6c891bb245498c4a'),
 ('hia_neutral_i386_branch_object_direct_v1','c221cdf5cd566a9a947c6ecddabf3fff7205f57fec1f3e34c0e2569e7a997f8c','d58f8c500c32c525b7156f454842de739d4c2bd383064fdea3e7e47900cc778d'),
 ('hia_neutral_i386_loop_object_v1','a1796e73cf04ff9ff097fc608d0d40479673db9e84ff152e27e97a9f6a194d6a','7f00b4c71e85aeedd19d63b7ccf8a11dcc5dc9f7ac8c442afd52ad7d48b80cd4'),
 ('hia_neutral_i386_call_object_v1','b931b2b93aea719c7516b81bb5083538ca451cd99ed1f979c883d7068e4e850a','74c8d0d53dfc9a5a537ce9ecdb5e4e7c4867dd45e9a25706fceabe09c3f63bd2'),
 ('hia_neutral_i386_dataref_object_v1','eda5e8d5912a52a5a56932e95f16639fb88569bbb49b3c06cf6c8698e3327de0','cddb84fe76f723d6476bf3cd4cb79c547591dbbf4220e7d83a792349ea154bbd'),
 ('hia_neutral_rodata_elf32_object_v1','1da94215f95d6755d33c2b057e82b594583e5d53464c1a2c46e67137ca5eef1a','86b68cc742f79c5ddef48ea50330e58039dd5ac4a89e8ce23855be930f13adc2')]
MASK=(1<<64)-1
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();data_source=Path(sys.argv[3]).resolve();assert not o.exists() and not o.is_relative_to(ROOT);budget(o.parent,True)
 assert SOURCE.read_bytes()==author.source() and sha(SOURCE.read_bytes())==SOURCE_SHA
 root=w/'hk_root_20261224/link-abi-envelope-stage';rr=(root/'validation/hia-neutral-typed-dispatch-tail-transform-v1-20261224/receipt.json').read_bytes();assert sha(rr)=='650759a4f92da5d1f2085137965dc719135889fff62d7138c38168baef0182cb';origin=json.loads(rr)
 o.mkdir();(o/'prior').mkdir();(o/'new-a').mkdir();(o/'new-b').mkdir()
 cc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 assert sha(cc.read_bytes())==origin['compiler_sha256']
 def compile_pin(path,source_hash,object_hash):
  src=path.read_bytes();assert sha(src)==source_hash
  z=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0 and sha(z.stdout)==object_hash;return z.stdout
 orig=compile_pin(root/'src/hia_neutral_i386_codegen_dispatch_v1.hepta','b2af8cf7781a06a382d7431d7ee868143a5e9213dfd6a6dab218fa57d9437add',origin['original_typed_dispatch_object_sha256'])
 assert len(orig)==9608
 # Compare root-reviewed exact mechanical transformation without executing it.
 asm=o/'reference.o';text=o/'reference.bin'
 subprocess.run(['cc','-c',str(root/'tests/fixtures/hia_neutral_i386_tail_dispatch_v1/reference.S'),'-o',str(asm)],check=True)
 subprocess.run(['objcopy','-O','binary','--only-section=.text',str(asm),str(text)],check=True);code=text.read_bytes();assert len(code)==251 and sha(code)==origin['tail_text_sha256']
 patched=author.object_bytes();derived=bytearray(orig);derived[64:5271]=b'\x90'*5207;derived[64:315]=code;struct.pack_into('<QQ',derived,5328,0,251)
 for i,at in enumerate(author.OFFS):struct.pack_into('<Q',derived,5992+24*i,at)
 assert bytes(derived)==patched and sha(patched)==origin['transformed_object_sha256'] and orig[6184:9096]==patched[6184:9096]
 assert all(patched[64+x-1]==233 and patched[64+x:64+x+4]==bytes(4) for x in author.OFFS)
 b=data_source.read_bytes();assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='bc9c4527557cdef49ce23fc429ebd933e6ffb2da'
 providers=[compile_pin(data_source if i==7 else root/'src'/(name+'.hepta'),s,h) for i,(name,s,h) in enumerate(PINS)]
 small=bytes.fromhex((HERE.parent/'native-hia-view-prelink32-exact-neutral-tail-v1-20261224/reviewed-object.hex').read_text());assert len(small)==1648 and sha(small)=='ae8607d5ecc36701d5be8bbd51e11168c0ac95a9db31fc3b9df3750787ded0aa'
 fix=root/'tests/fixtures/hia_neutral_typed_tail_transform_v1'
 sp=compile_pin(fix/'provider_a.hepta','ec230e11ec59628547086eceb1a397fb4058b0af20090d0d39491108bfb98325','cf411c9aa78b3d19959a9d9092470912c9d506c6c7137b30bf0dc09b8b8f2c91')
 so=compile_pin(fix/'forward.hepta','1d61b197ccd69b782c7dd33b14ad5630f5dc418730f2026779de451d2224ddf6','3d686827f1cd5ef342963b0971a027f6924b23675cbabb22fee9767261e70a13')
 lo,fo,go=prior.load_gate(o/'prior',core);la,fa,ga=load_gate(o/'new-a',SOURCE,core);lb,fb,gb=load_gate(o/'new-b',SOURCE,core)
 assert ga==gb and ga['object_sha256']==OBJECT_SHA and (o/'new-a/gate.so').read_bytes()==(o/'new-b/gate.so').read_bytes()
 def call(f,data,out=320,work=65536,start=False):
  code,a,b,m=start_guard_call(f,data) if start else gate_call_guarded(f,data,output_size=out,scratch_size=work)
  assert all(v['complete_mapping_matches'] for v in m.values());return code,a,b
 def ids(v):return {'status':v[0],'output':ident(v[1]),'workspace':ident(v[2])}
 controls=[];reviewed=[];scases=[]
 def parity(label,raws=None,want=None,data=None,out=320,work=65536,start=False):
  if data is None:data=bundle(raws)
  v=call(fo,data,out,work,start);a=call(fa,data,out,work,start);b=call(fb,data,out,work,start)
  assert v==a==b,(label,v[0],a[0],b[0]);assert want is None or v[0]==want,(label,v[0],want)
  if v[0]:assert v[1]==b'\xa5'*out
  elif raws is not None:inspect_order(raws,v[1])
  controls.append({'name':label,'input':ident(data),**ids(v),'both_new_cold_exact_prior':True});return v
 def accept(label,base,changed,want,start=False):
  x=bundle(base);y=bundle(changed);v=call(fo,x,start=start);oldbad=call(fo,y,start=start);a=call(fa,y,start=start);b=call(fb,y,start=start)
  assert v==a==b and a[0]==want and oldbad[0]==7 and oldbad[1]==b'\xa5'*320,(label,v[0],a[0],b[0],oldbad[0])
  if want:assert a[1]==b'\xa5'*320
  else:inspect_order(changed,a[1])
  reviewed.append({'case':label,'original_E8_input':ident(x),'reviewed_E9_input':ident(y),'prior_E9':ids(oldbad),'new_E9_and_prior_E8':ids(a),'two_cold_exact':True,'start_guard':start})
  return y,a
 full=[orig,*providers];new=[patched,*providers]
 for tag,order in [('forward',list(range(9))),('reverse',list(range(8,-1,-1))),('shuffle',[1,3,6,0,8,2,7,5,4])]:
  parity('old-dispatch-'+tag,[full[i] for i in order],0)
  y,v=accept('exact-dispatch-'+tag,[full[i] for i in order],[new[i] for i in order],0,start=tag=='reverse')
  if tag=='forward':scases.append(('dispatch-accepted',y,v))
 accept('dispatch-missing-provider',full[:-1],new[:-1],10)
 accept('dispatch-duplicate-provider',full+[providers[0]],new+[providers[0]],9)
 accept('dispatch-duplicate-export',full+[orig],new+[patched],9)
 p=providers[0];off=elf(p)['sections']['.hia.abi']['offset']+32
 for name,at,val in [('type',off+40,3),('effect',off+32,0)]:
  z=bytearray(p);struct.pack_into('<Q',z,at,val)
  accept('dispatch-wrong-'+name,[orig,bytes(z),*providers[1:]],[patched,bytes(z),*providers[1:]],8)
 # Preserve first allowlist, both exact neutral objects together.
 for tag,ls in [('prior-small-forward',[small,sp]),('prior-small-reverse',[sp,small]),('prior-small-missing',[small]),('prior-small-duplicate',[small,sp,sp])]:
  parity(tag,ls,0 if 'forward' in tag or 'reverse' in tag else (10 if 'missing' in tag else 9))
 accept('both-reviewed-forward',[small,sp,*full],[small,sp,*new],0)
 accept('both-reviewed-reverse',[*full[::-1],sp,small],[*new[::-1],sp,small],0)
 # Original E8 or malformed unknown E9 are unchanged.
 z=bytearray(orig);at=struct.unpack_from('<Q',orig,5992)[0];assert z[64+at-1]==232;z[64+at-1]=233;parity('unknown-E9-at-old-dispatch-call',[bytes(z),*providers],7)
 z=bytearray(small);z[64]^=1;parity('prior-small-unknown-E9',[bytes(z),sp],7)
 # Full reviewed dispatch equality: one bit at every byte, predecessor and both
 # cold new gates must have exact same status/output/workspace for every mutation.
 hist=collections.Counter();digest=hashlib.sha256()
 for i in range(len(patched)):
  z=bytearray(patched);z[i]^=1;data=bundle([bytes(z)])
  x=call(fo,data);y=call(fa,data);v=call(fb,data);assert x==y==v and x[0] and x[1]==b'\xa5'*320,(i,x[0],y[0],v[0])
  hist[x[0]]+=1;digest.update(struct.pack('<QI',i,x[0])+hashlib.sha256(data).digest()+hashlib.sha256(x[1]).digest()+hashlib.sha256(x[2]).digest())
 # Explicit all eight opcode sites, last-byte mutation and displacement mismatch.
 for i,at in enumerate(author.OFFS):
  for tag,offset,value in [('E8',64+at-1,232),('nop',64+at-1,144),('displacement',64+at,1)]:
   z=bytearray(patched);z[offset]=value;parity(f'dispatch-{i}-{tag}',[bytes(z),*providers],7)
 z=bytearray(patched);z[-1]^=1;v=parity('dispatch-last-byte-changed',[bytes(z),*providers]);scases.append(('dispatch-rejected',bundle([bytes(z),*providers]),v))
 aa=w/'hk_bit_scan_20261224/prelink192-native-qualification-r2';r0=(aa/'report.json').read_bytes();assert sha(r0)=='0514e50712e9a8c86dbd9c5c26c79e61601e1ccbc002691f685062da814baa41';pp={x['name']:x for x in json.loads(r0)['compiled_objects']}
 def obj(n):
  b=(aa/'fixtures'/(n+'.o')).read_bytes();assert ident(b)==pp[n]['object'];return b
 chain=[obj(f'neutral192_node_{i:03}') for i in range(33)]
 for n in (1,16,32,33):
  for name,c in [('forward',chain[:n]),('reverse',chain[:n][::-1])]:parity(f'old-chain-{n}-{name}',c,0 if n<=32 else 2)
 pro=obj('typed-provider');caller=obj('typed-caller');pre=[obj(f'dense-{i:03}') for i in range(30)]
 for tag,rs,want in [('late-type',[caller,obj('wrong-type')],8),('late-effect',[caller,obj('wrong-effect')],8),('late-duplicate',[pro,pro],9),('late-missing',[pro,obj('missing-caller')],10),('late-cycle',[obj('cycle-a'),obj('cycle-b')],11)]:parity('old-'+tag,pre+rs,want)
 (o/'provider.o').write_bytes(pro);(o/'caller.o').write_bytes(caller)
 for name,data,want,out,work in malformed_bundles(o/'provider.o',o/'caller.o'):parity('old-parser-'+name,data=data,want=want,out=320 if out==256 else 319,work=work)
 # Exact original 32-profile dense source generator, 1024/1025 bounded.
 view=w/'hk_bit_scan_20261224/qualified_tools/views/compiler-rebuilt-2';assert sha(view.read_bytes())=='58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
 def dense(i,n):
  names=[f'dense_{i:02}_{j:03}' for j in range(n)]
  source=HEADER+'exports('+','.join(names)+')\n'+''.join(f'fn {name}() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n' for j,name in enumerate(names))
  z=subprocess.run([str(view)],input=source.encode(),env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0;return z.stdout
 ds=[dense(i,n) for i,n in enumerate([128]*7+[5]*24+[8])];assert sum(len(records(x)[0]) for x in ds)==1024
 parity('old-record-capacity-1024',ds,0);parity('old-record-capacity-1025',ds[:-1]+[dense(31,9)],5)
 no=[]
 def nt(label,**kw):
  a=no_touch_child(fo,**kw);b=no_touch_child(fa,**kw);c=no_touch_child(fb,**kw);assert a==b==c;no.append({'name':label,**a})
 for n in (0,255,256,288,319,321,MASK):nt('output-'+str(n),input_size=MASK,output_size=n)
 for n in (0,65535,65537,MASK):nt('workspace-'+str(n),input_size=MASK,workspace_size=n)
 for n in (0,15,31,16777217,MASK):nt('input-'+str(n),input_size=n)
 for name,h in [('bad-magic',bytes(32)),('zero-count',b'HIALVS01'+bytes(24)),('count33',b'HIALVS01'+struct.pack('<Q',33)+bytes(16)),('count-overflow',b'HIALVS01'+struct.pack('<Q',MASK)+bytes(16)),('truncated32-table',b'HIALVS01'+struct.pack('<Q',32)+bytes(16))]:nt(name,input_size=32,header=h)
 # Exact previous reviewed32 protected user-space harness (same lengths).
 src=(w/'hk_bit_scan_20261224/prelink32-neutral-tail-r1/stack.c').read_bytes()
 oldreceipt=json.loads((w/'hk_bit_scan_20261224/prelink32-neutral-tail-r1/receipt.json').read_text());assert ident(src)==oldreceipt['stack_harness_source']
 (o/'stack.c').write_bytes(src);exe=o/'stack-test'
 z=subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-pthread',str(o/'stack.c'),'-o',str(exe),'-ldl'],capture_output=True,timeout=30);assert z.returncode==0,z.stderr
 guarded=[]
 for name,data,v in scases:
  paths=[o/(name+'.'+k) for k in ('bundle','output','workspace')]
  for path,x in zip(paths,(data,v[1],v[2])):path.write_bytes(x)
  for tag in ('new-a','new-b'):
   z=subprocess.run([str(exe),str(o/tag/'gate.so'),*map(str,paths),str(v[0])],capture_output=True,timeout=60);assert z.returncode==0,(name,z.stderr)
   q=json.loads(z.stdout);assert q=={'status':'PASS','actual_gate_calls':1,'actual_stack_bytes':131072,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'observed_return_code':v[0],'exact_output_workspace':True,'read_only_input':True};guarded.append({'name':name,'arm':tag,**q})
 static=[]
 for tag in ('prior','new-a','new-b'):
  e=elf((o/tag/'gate.so').read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'));si={'f0':e['symbols']['f0']['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],si,-1,131072);v=an.function(si['f0']);static.append({'arm':tag,'raw':v['bytes'],'engineering_3x_plus_4096':3*(v['bytes']+8)+4096,'frames':len(an.functions),'reachable_instructions':len(an.decoded_reachable)})
 assert all(x['raw']==35896 and x['engineering_3x_plus_4096']==111808 for x in static)
 budget(o);stage_bytes=sum(p.stat().st_size for p in o.rglob('*') if p.is_file());assert stage_bytes<=12*(1<<20)
 r={'scope':'Exact two previously approved anonymous neutral objects only. No generic E9, no candidate input execution or linking, actual kernel or giant. Original/full prior gate and locks unchanged.','root_receipt_commit':'4e424b9b18df0f185b50396abfa6b594fa0ea5ab','root_receipt':ident(rr),'reviewed_dispatch':ident(patched),'original_dispatch':ident(orig),'provider_pins':[{'name':n,'source_sha256':s,'object_sha256':h,'actual':ident(b)} for (n,s,h),b in zip(PINS,providers)],'prior_small':ident(small),'new_gate':ga,'prior_gate':go,'both_new_cold_identical':True,'exact_match_runs':len(author.runs()),'exact_qwords':1201,'reviewed_dispatch_cases':reviewed,'old_behavior_parity_cases':controls,'one_bit_per_byte_mutation':{'count':len(patched),'three_arms_actual_calls':3*len(patched),'status_histogram_per_arm':dict(hist),'ordered_input_status_output_workspace_digest_sha256':digest.hexdigest()},'no_touch_per_new_gate':no,'protected_stack':guarded,'static_stack':static,'stage_bytes':stage_bytes,'candidate_execution_count':0,'candidate_link_count':0,'whole_linux_acceptance':'HOLD'}
 (o/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'new_gate':ga,'reviewed_dispatch_cases':len(reviewed),'old_parity':len(controls),'mutations':r['one_bit_per_byte_mutation'],'no_touch':len(no),'stack':guarded,'static':static,'stage_bytes':stage_bytes},indent=2))
if __name__=='__main__':main()
