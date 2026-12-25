#!/usr/bin/env python3
"""Only exact prior #438 131 metadata graph and one exact reviewed dispatcher substitution."""
import hashlib,json,os,random,struct,subprocess,sys,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate,elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import ident,records
from test_hia_view_prelink192_ordinary import oracle,stack
from test_hia_view_prelink32 import no_touch_child,raw_objects
import hia_view_prelink192_index as previous
import author
SOURCE=ROOT/'src/hia_view_prelink192_index_two_exact_neutral_tail.hepta'
SOURCE_SHA='870aabe18328ae36acf57655e653f990ff041fcb5a5363873f6da81d11051857'
OBJECT_SHA='2204bc267f31185ae5940b85525233438b5a83b1ccc904314feb155bc98c2e96'
MASK=(1<<64)-1
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve()
 p=w/'hk_lib_string_20261224/repo/tests/hia_neutral_codegen_prelink131_metadata_v1.py'
 raw=p.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='faf74a8c3e43ff91d945c0ed77f196365c6cb299'
 prior=p.parent.parent/'validation/native-hia-neutral-codegen-prelink131-v1-20261224/report.json'
 pr=prior.read_bytes();assert sha(pr)=='4b3e0594d5d2891a4b919eb1073ad79daaf45a7cbec18f2d536b383781e3ffcb'
 # Reuse exact approved 131 materialization prefix; no previous gate execution.
 prefix=raw.decode().split('  import hia_view_prelink192 as basegate',1)[0]
 suffix="""  complete(w,o,rows,objects,allrec,fresh,new_rows,new_rr)
 ns['finish']=finish
 prefix=raw.decode().split(' # No candidate shared object or executable is produced.',1)[0]
 exec(compile(prefix+'\\n finish(w,o,rows,objects,allrec,prior15)\\n',str(p),'exec'),ns)
 ns['main']()
"""
 ns={'__file__':str(p),'__name__':'fixed_131_materializer','complete':lambda w,o,rows,objects,allrec,fresh,new_rows,new_rr:complete(w,o,rows,objects,allrec,fresh,new_rows,new_rr,pr)}
 exec(compile(prefix+suffix,str(p),'exec'),ns);ns['main']()
def complete(w,o,rows,objects,allrec,fresh,new_rows,new_rr,pr):
 # Prior prefix already appends the fixed nine to objects.
 prior=json.loads(pr);assert len(objects)==131 and prior['objects']==new_rows
 assert SOURCE.read_bytes()==author.source() and sha(SOURCE.read_bytes())==SOURCE_SHA
 assert prior['combined_records']==527 and prior['combined_exports']==298 and prior['combined_import_records']==229 and prior['combined_plt32']==519
 dispatch=next(r for r in new_rows if r['key']=='dispatcher');assert dispatch['ordinal']==128
 patched=bytes.fromhex((HERE.parent/'native-hia-view-prelink32-two-exact-neutral-tail-v1-20261224/reviewed-dispatch-object.hex').read_text())
 assert len(patched)==9608 and sha(patched)=='6e343848f7e58c4b6e18fecf20205e30d351370ba126a5fcccfd081a53169c23'
 orig=objects[128];assert ident(orig)==dispatch['object'] and len(orig)==len(patched)
 assert orig[6184:9096]==patched[6184:9096] and records(orig)==records(patched)
 assert all(struct.unpack_from('<QQq',orig,5992+24*i)[1:]==struct.unpack_from('<QQq',patched,5992+24*i)[1:] for i in range(8))
 substituted=objects.copy();substituted[128]=patched
 assert sum(a!=b for a,b in zip(objects,substituted))==1
 o.mkdir();(o/'old').mkdir();(o/'new-a').mkdir();(o/'new-b').mkdir()
 core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
 lo,fo,go=previous.load_gate(o/'old',core);la,fa,ga=load_gate(o/'new-a',SOURCE,core);lb,fb,gb=load_gate(o/'new-b',SOURCE,core)
 assert go==prior['gates']['index-a'] and ga==gb and ga['object_sha256']==OBJECT_SHA and (o/'new-a/gate.so').read_bytes()==(o/'new-b/gate.so').read_bytes()
 past={r['name']:r for r in prior['observations'] if r['arm']=='index-a'}
 orig122=list(range(122));s122=orig122.copy();random.Random(192122).shuffle(s122)
 full=list(range(131));shuf=full.copy();random.Random(131192).shuffle(shuf);extra=list(range(122,131));provider=126
 cases=[('prior-forward',orig122,0),('prior-reverse',orig122[::-1],0),('prior-shuffle',s122,0),('new-nine-forward',extra,0),('new-nine-reverse',extra[::-1],0),('combined-forward',full,0),('combined-reverse',full[::-1],0),('combined-shuffle',shuf,0),('missing-new-provider',[i for i in full if i!=provider],10),('duplicate-new-provider',full+[provider],9),('missing-prior-provider',[i for i in full if i!=74],10),('duplicate-prior-provider',full+[74],9),('post-controls',full,0)]
 def call(f,data):
  code,output,ws,mem=gate_call_guarded(f,data,output_size=1600,scratch_size=131072);assert all(x['complete_mapping_matches'] for x in mem.values());return code,output,ws
 def ids(t):return {'status':t[0],'output':ident(t[1]),'workspace':ident(t[2])}
 oldobs=[];newobs=[];saved=[]
 for name,seq,want in cases:
  r=[objects[i] for i in seq];data=bundle(r);a=call(fo,data);b=call(fa,data);c=call(fb,data)
  assert a==b==c and a[0]==want and ident(data)==past[name]['input'] and ident(a[1])==past[name]['output'] and ident(a[2])==past[name]['workspace'],name
  if want:assert a[1]==b'\xa5'*1600
  else:oracle(r,a[1],a[2])
  oldobs.append({'case':name,'input':ident(data),**ids(a),'both_cold_exact_prior_receipt':True})
  if 128 not in seq:continue
  r2=[substituted[i] for i in seq];data2=bundle(r2);old=call(fo,data2);b=call(fa,data2);c=call(fb,data2)
  assert old[0]==7 and old[1]==b'\xa5'*1600 and a==b==c,name
  if want:assert b[1]==b'\xa5'*1600
  else:oracle(r2,b[1],b[2])
  newobs.append({'case':name,'exact_dispatch_replacement_input':ident(data2),'old_index_E9':ids(old),'new_E9_and_old_E8':ids(b),'both_cold_exact':True})
  if name=='combined-forward':saved.append(('combined-replacement',data2,b))
 # Same previously approved isolated 1648 object and exact provider from prior
 # guarded32 case, not added to the 131 graph.
 s=w/'hk_bit_scan_20261224/prelink32-neutral-tail-r1/accepted-exact.bundle'
 small,sp=raw_objects(s.read_bytes());assert sha(small)=='ae8607d5ecc36701d5be8bbd51e11168c0ac95a9db31fc3b9df3750787ded0aa' and sha(sp)=='cf411c9aa78b3d19959a9d9092470912c9d506c6c7137b30bf0dc09b8b8f2c91'
 # Original E8 small forwarder is reproduced exactly from already pinned source;
 # no execution or linkage of it. Compare final bytes through old indexed gate.
 source=w/'hk_root_20261224/link-abi-envelope-stage/tests/fixtures/hia_neutral_typed_tail_transform_v1/forward.hepta'
 src=source.read_bytes();assert sha(src)=='1d61b197ccd69b782c7dd33b14ad5630f5dc418730f2026779de451d2224ddf6'
 dcc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(dcc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 z=subprocess.run([str(dcc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0 and sha(z.stdout)=='3d686827f1cd5ef342963b0971a027f6924b23675cbabb22fee9767261e70a13';small_orig=z.stdout
 smallobs=[]
 for tag,raws,rs,want in [('forward',[small_orig,sp],[small,sp],0),('reverse',[sp,small_orig],[sp,small],0),('missing',[small_orig],[small],10),('duplicate',[small_orig,sp,sp],[small,sp,sp],9)]:
  d=bundle(rs);a=call(fo,bundle(raws));old=call(fo,d);b=call(fa,d);c=call(fb,d);assert a==b==c and a[0]==want and old[0]==7
  if not want:oracle(rs,b[1],b[2])
  smallobs.append({'name':tag,'input':ident(d),'old_E9':ids(old),'old_E8_and_new_E9':ids(a),'both_cold_exact':True})
 # Unknown E9 in the exact 131 substituted shape rejects as old. Use one
 # mid-NOP byte mutation and eight exact known relocation sites only.
 malformed=[]
 for tag,offset,value in [('mid-NOP',2048,patched[2048]^1)]+[(f'opcode-{i}',64+at-1,144) for i,at in enumerate((99,116,144,167,187,210,230,247))]:
  v=bytearray(patched);v[offset]=value;rs=substituted.copy();rs[128]=bytes(v);data=bundle(rs)
  a=call(fo,data);b=call(fa,data);c=call(fb,data);assert a==b==c and a[0]==7 and a[1]==b'\xa5'*1600
  malformed.append({'case':tag,'input':ident(data),**ids(a),'both_cold_exact_old':True})
  if tag=='mid-NOP':saved.append(('combined-unknown-E9',data,a))
 # Original capacity/error/shape constraints: exact prior synthetic neutral
 # archives only, no added candidate execution or unknown content.
 a=w/'hk_bit_scan_20261224/prelink192-native-qualification-r2';r0=(a/'report.json').read_bytes();assert sha(r0)=='0514e50712e9a8c86dbd9c5c26c79e61601e1ccbc002691f685062da814baa41'
 pp={x['name']:x for x in json.loads(r0)['compiled_objects']}
 def obj(n):
  b=(a/'fixtures'/(n+'.o')).read_bytes();assert ident(b)==pp[n]['object'];return b
 chain=[obj(f'neutral192_node_{i:03}') for i in range(193)];dense=[obj(f'dense-{i:03}') for i in range(192)]
 capobs=[]
 for tag,rs,want in [('chain192',chain[:192],0),('chain193',chain,2),('dense1024',dense,0),('dense1025',dense[:-1]+[obj('dense-overflow')],5),('late-type',dense[:190]+[obj('typed-caller'),obj('wrong-type')],8),('late-effect',dense[:190]+[obj('typed-caller'),obj('wrong-effect')],8),('late-cycle',dense[:190]+[obj('cycle-a'),obj('cycle-b')],11)]:
  data=bundle(rs);v=call(fo,data);x=call(fa,data);y=call(fb,data);assert v==x==y and v[0]==want
  if not want:oracle(rs,v[1],v[2])
  capobs.append({'case':tag,'input':ident(data),**ids(v),'both_cold_exact_old':True})
 protected=[]
 def nt(name,**kw):
  a=no_touch_child(fo,**kw);b=no_touch_child(fa,**kw);c=no_touch_child(fb,**kw);assert a==b==c;protected.append({'name':name,**a})
 for n in (0,320,576,1599,1601,MASK):nt('output-'+str(n),input_size=MASK,output_size=n,workspace_size=131072)
 for n in (0,65536,131071,131073,MASK):nt('workspace-'+str(n),input_size=MASK,output_size=1600,workspace_size=n)
 for n in (0,15,31,16777217,MASK):nt('input-'+str(n),input_size=n,output_size=1600,workspace_size=131072)
 for tag,h in [('bad-magic',bytes(32)),('count-zero',b'HIALVS01'+bytes(24)),('count193',b'HIALVS01'+struct.pack('<Q',193)+bytes(16))]:nt(tag,input_size=32,output_size=1600,workspace_size=131072,header=h)
 # Original protected ordinary 192 harness, exact successful 131 and unknown-E9.
 harness=a/'stack-test';assert ident(harness.read_bytes())==json.loads(r0)['stack_harness_elf'];guarded=[]
 for name,data,v in saved:
  paths=[o/(name+'.'+k) for k in ('bundle','output','workspace')]
  for path,x in zip(paths,(data,v[1],v[2])):path.write_bytes(x)
  for tag in ('new-a','new-b'):
   z=subprocess.run([str(harness),str(o/tag/'gate.so'),*map(str,paths),str(v[0])],capture_output=True,timeout=60);assert z.returncode==0,(name,z.stderr)
   q=json.loads(z.stdout);assert q=={'status':'PASS','actual_gate_calls':1,'actual_stack_bytes':131072,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'observed_return_code':v[0],'exact_output_workspace':True,'read_only_input':True};guarded.append({'name':name,'arm':tag,**q})
 static=[]
 for tag in ('old','new-a','new-b'):
  e=elf((o/tag/'gate.so').read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'));si={'f0':e['symbols']['f0']['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],si,-1,131072);x=an.function(si['f0']);static.append({'arm':tag,'raw':x['bytes'],'engineering_3x_plus_4096':3*(x['bytes']+8)+4096,'frames':len(an.functions),'reachable_instructions':len(an.decoded_reachable)})
 assert all(r['raw']==35896 and r['engineering_3x_plus_4096']==111808 for r in static)
 stage=sum(p.stat().st_size for p in o.rglob('*') if p.is_file());st=os.statvfs(o);assert stage<=12*(1<<20) and st.f_bavail*st.f_frsize>=5*(1<<30) and st.f_favail>=70000
 result={'scope':'Exact already approved 131 ordinary metadata and one reviewed dispatcher replacement, isolated prior 1648 object, prior synthetic capacity fixtures only. No input code linking or execution, no giant or actual kernel.','prior_131_commit':'24a99d82964b1605e67856c10f7875d96a783279','prior_131_receipt':ident(pr),'prior_131_materializer_blob':'faf74a8c3e43ff91d945c0ed77f196365c6cb299','prior_131_new9_objects':new_rows,'unchanged_122_roster':True,'dispatcher_original':ident(orig),'dispatcher_exact_replacement':ident(patched),'replacement_ordinal':128,'combined_records':527,'combined_exports':298,'combined_import_records':229,'physical_PLT32':519,'old_index_profile':go,'new_gate':ga,'two_cold_identical':True,'original131_parity':oldobs,'substituted131':newobs,'prior_small_exact':smallobs,'malformed_unknown_E9':malformed,'capacity_error_controls':capobs,'no_touch':protected,'actual_guarded_stack':guarded,'static_stack':static,'stage_bytes':stage,'input_compiles':49,'input_links':0,'input_executions':0,'giant_touched':False,'whole_linux_acceptance':'HOLD'}
 (o/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'new_gate':ga,'old_parity':len(oldobs),'new_replacement':len(newobs),'prior_small':len(smallobs),'malformed':len(malformed),'capacity':len(capobs),'no_touch':len(protected),'static':static,'stage':stage},indent=2))
if __name__=='__main__':main()
