#!/usr/bin/env python3
"""Fixed three anonymous glyph value object metadata; never execute/link input."""
import ctypes as C,itertools,json,os,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import ident,records
from test_hia_view_prelink192_ordinary import oracle
from test_hia_view_prelink32 import inspect_order,no_touch_child
import hia_view_prelink32 as p32
import hia_view_prelink192_index as p192
PINS=[
 ('180-byte','59fc631f4c87db090bf2b54764134094c8cc4c4060d000cef25a46d4b8555b21',7144),
 ('90-270-tile-inline','6091bac3d35f320d64931252119a3ca45fd6b10eec1cc948362c1f71abb478ad',7504),
 ('mode-dispatch','1b8c598359ba4d2ae4ace460936746c6f08b289bfd02f22dad2abad98e177895',2776)]
def budget(p):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000
def gate(directory,lock):
 b=(directory/'gate.o').read_bytes();s=(directory/'gate.so').read_bytes();src=(directory/'gate.hepta').read_bytes()
 assert sha(b)==lock['object_sha256'] and sha(src)==lock['source_sha256']
 t=elf(b)['sections']['.text']['data'];assert sha(t)==lock['text_sha256'] and elf(s)['sections']['.text']['data']==t
 lib=C.CDLL(str((directory/'gate.so').resolve()));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint32
 assert C.string_at(C.cast(f,C.c_void_p).value,len(t))==t
 return lib,f,{'source':ident(src),'object':ident(b),'loaded_text_sha256':sha(t),'gate_shared':ident(s)}
def main():
 w=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();paths=list(map(Path,sys.argv[3:]));assert len(paths)==3 and not out.exists();budget(out.parent)
 raw=[];roster=[]
 names=['native_linux_font_glyph_rotate180_byte_supplied_v1','native_linux_font_glyph_rotate90_270_tile_inline_supplied_v1','native_linux_font_glyph_rotate_optimized_supplied_v1']
 sig=((6,7,1),1,14)
 for i,(path,(tag,h,n)) in enumerate(zip(paths,PINS,strict=True)):
  b=path.read_bytes();assert sha(b)==h and len(b)==n
  rr,rel=records(b);assert rr==([(2,names[i],sig)] if i<2 else [(2,names[2],sig),(1,names[0],sig),(1,names[1],sig)])
  assert rel==(2 if i==2 else 0)
  e=elf(b);relrows=[]
  for at,info,add in struct.iter_unpack('<QQq',e['sections'].get('.rela.text',{}).get('data',b'')):
   sym=e['records'][info>>32]['name'];assert info&0xffffffff==4 and add==-4 and e['sections']['.text']['data'][at-1]==232 and e['sections']['.text']['data'][at:at+4]==bytes(4)
   relrows.append({'offset':at,'type':'PLT32','addend':add,'target':sym,'opcode':'E8'})
  roster.append({'role':tag,'object':ident(b),'records':rr,'actual_relocations':relrows});raw.append(b)
 assert [(r['offset'],r['target']) for r in roster[2]['actual_relocations']]==[(586,names[0]),(671,names[1])]
 base=w/'hk_bit_scan_20261224';l32,f32,g32=gate(base/'prelink32-neutral-tail-r1/old',p32.load_lock());l192,f192,g192=gate(base/'prelink192-index-two-tail-r1/old',p192.load_lock())
 # Each approved input is an opaque metadata object; variants alter only one
 # metadata field or existing relocation, never execute or link them.
 def mutate(i,field):
  b=bytearray(raw[i]);e=elf(raw[i]);at=e['sections']['.hia.abi']['offset']+32+(56 if field=='type' else 32);old=struct.unpack_from('<Q',b,at)[0];new=3 if field=='type' else 6
  assert old==(1 if field=='type' else 14);struct.pack_into('<Q',b,at,new);return bytes(b)
 v0t=mutate(0,'type');v1t=mutate(1,'type');v0e=mutate(0,'effect');v1e=mutate(1,'effect')
 a,b,c=raw
 scenarios=[]
 for seq in itertools.permutations(range(3)):scenarios.append(('all-permutation-'+''.join(map(str,seq)),[raw[i] for i in seq],0))
 scenarios += [
 ('missing-180',[c,b],10),('missing-tile',[c,a],10),('missing-both',[c],10),
 ('duplicate-180',[c,a,a,b],9),('duplicate-tile',[c,a,b,b],9),('duplicate-dispatcher',[c,c,a,b],9),
 ('wrong-180-type',[c,v0t,b],8),('wrong-tile-type',[c,a,v1t],8),('wrong-180-effect',[c,v0e,b],8),('wrong-tile-effect',[c,a,v1e],8),
 ('missing-180-before-duplicate-tile',[c,b,b],10),('duplicate-180-before-missing-tile',[c,a,a],9),('type-180-before-duplicate-tile',[c,v0t,b,b],8),('duplicate-tile-before-missing-180',[b,b,c],9),('first-import-binds-then-second-missing',[c,a],10),('first-import-binds-then-second-effect',[c,a,v1e],8)]
 # Exact original callable grammar negative controls.
 e=elf(c);text=e['sections']['.text']['offset'];rel=e['sections']['.rela.text']['offset']
 for label,offset,val,width in [('unknown-E9',text+585,233,1),('nonzero-displacement',text+586,1,4),('wrong-reloc-type',rel+8,1,4),('wrong-reloc-addend',rel+16,(1<<64)-1,8)]:
  z=bytearray(c);z[offset:offset+width]=val.to_bytes(width,'little');scenarios.append((label,[a,b,bytes(z)],7))
 cases=[]
 def call(f,data,shape):
  code,o,ws,mem=gate_call_guarded(f,data,output_size=shape[0],scratch_size=shape[1]);assert all(x['complete_mapping_matches'] for x in mem.values());return code,o,ws
 for name,rs,want in scenarios:
  data=bundle(rs);results=[];row={'case':name,'input':ident(data),'expected':want,'profiles':{}}
  for arm,f,shape in [('old32',f32,(320,65536)),('indexed192',f192,(1600,131072))]:
   x=call(f,data,shape);y=call(f,data,shape);assert x==y and x[0]==want,(name,arm,x[0],want)
   if want:assert x[1]==b'\xa5'*shape[0]
   else:
    if arm=='old32':inspect_order(rs,x[1])
    else:oracle(rs,x[1],x[2])
   results.append(x);row['profiles'][arm]={'code':x[0],'output':ident(x[1]),'workspace':ident(x[2]),'two_exact_guarded_calls':True}
  assert results[0][0]==results[1][0]
  if want:assert results[0][1]==results[1][1][:320]
  else:assert results[0][1]==results[1][1][:320] and results[1][1][320:]==bytes(1280)
  cases.append(row)
 # No extra object set is included to demonstrate fixed capacity; original
 # envelope headers alone exercise the limits against inaccessible roots.
 protected=[]
 for arm,f,shape,cap in [('old32',f32,(320,65536),32),('indexed192',f192,(1600,131072),192)]:
  for name,args,want in [('wrong-output',{'input_size':(1<<64)-1,'output_size':shape[0]-1,'workspace_size':shape[1]},1),('wrong-workspace',{'input_size':(1<<64)-1,'output_size':shape[0],'workspace_size':shape[1]-1},1),('oversized-input',{'input_size':16777217,'output_size':shape[0],'workspace_size':shape[1]},2),('above-object-limit',{'input_size':32,'output_size':shape[0],'workspace_size':shape[1],'header':b'HIALVS01'+struct.pack('<Q',cap+1)+bytes(16)},2)]:
   x=no_touch_child(f,**args);assert x['actual']==want;protected.append({'profile':arm,'name':name,**x})
 # Original per-object 1MiB and ABI-record 1024 ceiling malformed declarations
 # applied only to this same three-object payload, without creating a new object.
 payload=bundle(raw);first=struct.unpack_from('<Q',payload,16)[0]
 for label,at,value,want in [('object-over-limit',24,1048577,2),('record-over-limit',first+elf(a)['sections']['.hia.abi']['offset']+16,1025,5)]:
  z=bytearray(payload);struct.pack_into('<Q',z,at,value);res={}
  for arm,f,shape in [('old32',f32,(320,65536)),('indexed192',f192,(1600,131072))]:
   v=call(f,bytes(z),shape);v2=call(f,bytes(z),shape);assert v==v2 and v[0]==want and v[1]==b'\xa5'*shape[0]
   res[arm]={'code':v[0],'output':ident(v[1]),'workspace':ident(v[2]),'two_exact_guarded_calls':True}
  cases.append({'case':label,'input':ident(z),'expected':want,'profiles':res})
 out.mkdir();r={'scope':'Only three exact reviewed anonymous copied glyph numeric objects. No input-object execution, linkage, compilation or kernel/production. Existing original32 and indexed192 locks and metadata gates unchanged.','roster':roster,'actual_combined_exports':3,'actual_combined_imports':2,'actual_combined_records':5,'actual_relocation_sites':2,'gates':{'old32':g32,'indexed192':g192},'cases':cases,'protected_no_touch':protected,'native_metadata_calls':len(cases)*4,'independent_protected_no_touch_calls':len(protected),'input_object_compiles':0,'input_object_links':0,'input_object_executions':0,'whole_linux_acceptance':'HOLD'}
 (out/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(cases),'native_metadata_calls':r['native_metadata_calls'],'no_touch':len(protected),'positive':sum(x['expected']==0 for x in cases),'negative':sum(x['expected']!=0 for x in cases)},indent=2))
if __name__=='__main__':main()
