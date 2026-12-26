#!/usr/bin/env python3
"""Apply the existing locked native prelink64 gate to independently qualified ordinary value objects."""
import argparse,ctypes,hashlib,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import hia_disjoint_ordinary_abi_envelope_v1 as abi
sha=abi.sha;run=abi.run
PINS={
'linux_lz4_supplied_scalar_v1':('253d1139b9e3dcbe2c52ef2b16f2286e74b999ba24d075641e62aca9f3d94e80','39564b4ce5b4d84d5077608db36f22613cacbfd97616c7791091fe2d3e5fca3d'),
'linux_lz4_count_supplied_values_v1':('71009dbed8841d028ff6f1b877e541e29655a8c982666e26a0d1569bcb7d3df5','dacf0803f0453e99f1e88c3a1859e1ab2be3a9c8e69dfd368d9433df40baacc7'),
'linux_lz4_bound_supplied_v1':('011b2a0a0cb5d3f323f848f1be0353e49b66e0174f47d4853da70a48a57f888d','be7c7c62a5973afa3188b3925b358b6f6c9b4ee5bb65e8b9edfcd952607fce08'),
'linux_lz4hc_hash_supplied_v1':('ceace753ee484fa7151bfc993f6b7ffa23037a2693f41e2c4c2c942704a1ce51','17ef71469e8b04ecdc0228a0b6d70bf18b89a6c19e1c1fd064d669c1d466cd05'),
'linux_lz4hc_sequence_supplied_v1':('567dc18051cf748367acacbc59c29be4c0acb27e530610b40e478b592887abf6','79c7c12ec5640473a0882ecc5335dec5bba8256fb11b1d47319a2380fa444068'),
'linux_842_bit_supplied_compact_v1':('f66a0807d33c2268ae6ef56d789a220f3b38761a6c051cc0e0111a91c74cf21a','91896b1ca160505411cd932bdd616c405e63e471f7adeaf1017ef7afe56ba56b'),
'linux_842_bit_at_supplied_v1':('7b1e1ea73b7a1b547186441037e82491482a9bfde8807e1f81937a8f8ca5377a','90849767739bf70db5c0322fc1d33a4dbcc941d334f784c09eca57388a01f4c6'),
'linux_842_template_supplied_compact_v1':('a7cbb27cd932e88caaf6288dcd7f541da4bdf259e545d39691d9d92f08c61fb6','24088a18dc1edc746043bff1430daf43f851f3a6e3a74e68401cf3a740f2f4eb'),
'linux_842_next_bits_supplied_v1':('ddc77a3d5500b012eb77827ac2dd5c7e99f411481f1bc41b4e5ed4e4322adc36','dbed1014769b585c420f18320827675c66ac270a02c13a220d95032b94a40e1f'),
'linux_842_literal_data_supplied_v1':('2d762032ddda3509a7882c9b1c216632d6371ad4c23b088ce1c99d7b4a7d4e52','c140dbdfee8d98cbc92615f2bb125db2a354585e50cb1e35b2cf244596707fbe'),
'linux_font_glyph_rotate_supplied_v1':('b1b92b46506cc036e772617f0f2d6800a191814dd6685dbc5db2e4dc119ef06f','1d6d37a1dae58a69e033cc0fb3b099c972782243416a20cbf570ca61c4085628'),
'linux_font_glyph_scalar_supplied_v1':('fcfdde275ca3af15e195d2f8b59c30662d3d6e2f543f4aaf01c84026482720ca','8c1ae1ddc564be762cbdddd45c0a1c91f2b8d76e13beabb6cb12206768b93bc0'),
'linux_gf_mktables_supplied_compact_v1':('e11eb92d8d496f1f7d745410f69309cf68caa9f9a32b72f13b103503d714d3f3','ecc8d9544545ee212ead51ab6afa9302b377d59d5425953ea4cb2152b6d10fd6'),
'hia_ordinary_packed_pair_provider_v1':('81b9d3f642892141563134991db28cc8f18786bfd1ad0eb3d5156dcc53733cdc','264be821068c3a529beb91917f8295a05816b4d977b482f8659d72ca02cfef97'),
'hia_ordinary_packed_pair_consumer_v1':('531873bbe632d5270145a10d70137a6997e70cfd53ffce85870a7bac8de7709d','253c11fe6f91bc977eb1e6ddfe4fc0aaad4b7fbe190c3ae6274b5220562e271c')}
def neutral_provider(name,typ='u64',effects='trap'):
 cast='  output:u64 = int.cast(value) {"mode":"wrap"}\n  ret(output)' if typ!='u64' else '  ret(value)'
 return ('\n'.join([abi.PROFILE,f'exports({name})',f'fn {name}(value:{typ}) -> (u64) effects({effects}) entry(start)',f'block start(value:{typ})'])+'\n'+cast+'\nend\n').encode()
def neutral_consumer(name,target,typ='u64',effects='trap'):
 return ('\n'.join([abi.PROFILE,f'exports({name})',f'import {target}({typ}) -> (u64) effects({effects})',f'fn {name}(value:{typ}) -> (u64) effects({effects}) entry(start)',f'block start(value:{typ})',f'  result:u64 = call(value) {{"function":"{target}"}}','  ret(result)','end',''])).encode()
def noarg(name,value):
 return ('\n'.join([abi.PROFILE,f'exports({name})',f'fn {name}() -> (u64) effects(trap) entry(start)','block start()',f'  result:u64 = const() {{"value":{value}}}','  ret(result)','end',''])).encode()
def main():
 ap=argparse.ArgumentParser()
 for n in ('kernel-root','ordinary-root','packed-source-dir','core-compiler','disjoint-compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();core=a.core_compiler.resolve();comp=a.disjoint_compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink64 as gate64
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 from hia_link_scalar_support import elf
 lock=gate64.load_lock()
 assert lock['object_capacity']==64 and lock['abi_record_capacity']==1024
 def decode(raws,answer):
  exports={};imports=[];records=relocations=0
  for i,raw in enumerate(raws):
   sections=elf(raw)['sections'];meta=sections['.hia.abi']['data'];count=struct.unpack_from('<Q',meta,16)[0];records+=count;relocations+=sections['.rela.text']['size']//24
   for j in range(count):
    off=32+j*320;k,n=struct.unpack_from('<QQ',meta,off);name=meta[off+168:off+168+n].decode()
    if k==2:assert name not in exports;exports[name]=i
    else:assert k==1;imports.append((i,name))
  assert answer[:8]==b'HIALVO01' and struct.unpack_from('<QQQ',answer,8)==(len(raws),records,relocations)
  order=list(struct.unpack_from('<'+'Q'*len(raws),answer,32));assert sorted(order)==list(range(len(raws))) and answer[32+8*len(raws):]==bytes(len(answer)-32-8*len(raws))
  pos={v:i for i,v in enumerate(order)};assert all(pos[exports[n]]<pos[i] for i,n in imports)
  return {'objects':len(raws),'records':records,'unique_exports':len(exports),'typed_edges':len(imports),'actual_relocations':relocations,'order':order}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'gate-a').mkdir();(d/'gate-b').mkdir();g1,f1,gr1=gate64.load_gate(d/'gate-a',core);g2,f2,gr2=gate64.load_gate(d/'gate-b',core);assert gr1==gr2
  objects={};roster=[]
  def compile(name,source,expected=None):
   data,meta=abi.compile_one(comp,source);assert data.returncode==0 and data.stdout.startswith(b'\x7fELF')
   if expected:assert (sha(source),sha(data.stdout))==expected
   path=d/(name+'.o');path.write_bytes(data.stdout);meta.update(abi.obj_meta(path));objects[name]=(path,data.stdout)
   roster.append({'name':name,'source_sha256':sha(source),'object_sha256':sha(data.stdout),'bytes':len(data.stdout),'meta':meta})
  for n,pin in PINS.items():
   path=(a.packed_source_dir/(n+'.hepta')) if n.startswith('hia_ordinary_') else (a.ordinary_root/'src'/(n+'.hepta'))
   compile(n,path.read_bytes(),pin)
  for i in range(50):compile(f'neutral_{i}',noarg(f'native_ordinary_prelink_neutral_{i}',i))
  compile('neutral_good',neutral_provider('native_ordinary_gate_target'))
  compile('neutral_bad_type',neutral_provider('native_ordinary_gate_target','u32'))
  compile('neutral_bad_effect',neutral_provider('native_ordinary_gate_target','u64',''))
  compile('neutral_caller',neutral_consumer('native_ordinary_gate_caller','native_ordinary_gate_target'))
  observations=[]
  def observe(label,keys,expected_accept,run_link=False):
   raws=[objects[k][1] for k in keys];payload=bundle(raws)
   def call(f):
    code,out,ws,mem=gate_call_guarded(f,payload,output_size=576,scratch_size=65536)
    compact={n:{k:v for k,v in row.items() if k!='payload_hex'} for n,row in mem.items()}
    return code,out,ws,compact
   x=call(f1);y=call(f2);assert x==y
   code,out,ws,mem=x
   row={'label':label,'keys':keys,'input_sha256':sha(payload),'native_gate_code':code,'output_sha256':sha(out),'workspace_sha256':sha(ws),'cold_observations_equal':True,'actual_guarded_memory':mem}
   if expected_accept:
    assert code==0,(label,code);row['order_oracle']=decode(raws,out)
    if run_link:
     paths=[objects[keys[i]][0] for i in row['order_oracle']['order']];so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*paths,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
     row['actual_link_sha256']=sha(so.read_bytes())
     if label.startswith('root'):
      lib=ctypes.CDLL(str(so));u=ctypes.c_uint64;p=ctypes.c_void_p
      tests=[('native_linux_lz4_hash4_supplied_v1',[u,u],[0x1234,2],((0x1234*2654435761)&0xffffffff)>>19),('native_linux_gfmul_supplied_v1',[u,u],[128,2],29),('native_linux_font_glyph_pitch_supplied_v1',[u],[9],2),('native_linux_842_add_bits_supplied_v1',[p,u,u,u],[ctypes.create_string_buffer(16),16,0,0],0)]
      for n,args,vals,want in tests:
       f=getattr(lib,n);f.argtypes=args;f.restype=u;assert f(*vals)==want
      ip=ctypes.create_string_buffer(struct.pack('<8Q',*range(8)),64);oo=ctypes.create_string_buffer(16)
      f=lib.native_hia_ordinary_packed_pair_consumer_v1;f.argtypes=[p,u,p,u];f.restype=u
      mix=0
      for i,v in enumerate(range(8)):mix^=v*(i+1)
      assert f(ip,64,oo,16)==16 and oo.raw==struct.pack('<2Q',28,mix)
      row['actual_safe_ordinary_smoke_calls']=5
   else:
    assert code!=0 and out==b'\xa5'*576,(label,code)
    row['refusal_output_unchanged']=True
   observations.append(row)
   return row
  keys=list(PINS)
  observe('root_forward',keys,True,True);observe('root_reverse',keys[::-1],True,True)
  keys64=keys+[f'neutral_{i}' for i in range(49)];random.Random(20261224).shuffle(keys64)
  observe('root_with_neutral_capacity64',keys64,True,True)
  over=observe('capacity65',keys64+['neutral_49'],False);assert over['native_gate_code']==2
  (d/'old32').mkdir();g0,f0,gr0=gate32.load_gate(d/'old32',core)
  payload64=bundle([objects[k][1] for k in keys64])
  code32,out32,ws32,mem32=gate_call_guarded(f0,payload64,output_size=320,scratch_size=65536)
  assert code32==2 and out32==b'\xa5'*320
  old_receipt={'gate':gr0,'code':code32,'output_unchanged':True}

  for n in ['linux_lz4_supplied_scalar_v1','linux_842_next_bits_supplied_v1','hia_ordinary_packed_pair_provider_v1']:
   observe('missing_'+n,[x for x in keys if x!=n],False)
  observe('duplicate_packed_provider',keys+['hia_ordinary_packed_pair_provider_v1'],False)
  observe('neutral_correct_pair',['neutral_good','neutral_caller'],True,True)
  for bad in ['neutral_bad_type','neutral_bad_effect']:
   observe(bad,[bad,'neutral_caller'],False)
   # Ordinary raw ld may admit incompatible typed metadata. Do not execute it.
   exe=d/(bad+'.raw-link.so')
   r=subprocess.run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',str(objects[bad][0]),str(objects['neutral_caller'][0]),'-o',str(exe)],capture_output=True)
   assert r.returncode==0 and exe.exists();observations[-1]['raw_unchecked_ld_exit']=r.returncode;observations[-1]['raw_mismatch_never_executed']=True
  report={'schema':'hia-disjoint-ordinary-native-prelink64-v1','status':'PASS_EXISTING_NATIVE_GATE_ORDINARY_ONLY','core_compiler_sha256':sha(core.read_bytes()),'disjoint_compiler_sha256':abi.COMP,'locked_gate_receipt':gr1,'old32_actual_capacity64_refusal':old_receipt,'locked_gate_object_capacity':64,'root_owned_exact_objects':len(PINS),'source_roster':roster,'actual_gate_observations':observations,'actual_gate_calls':2*len(observations),'actual_real_safe_smoke_calls':sum(x.get('actual_safe_ordinary_smoke_calls',0) for x in observations),'scope':'Applies existing untouched native prelink64 HIA gate with actual original core compiler to 15 exact independently tested ordinary value objects plus neutral synthetic capacity and typed-mismatch controls. Not a new compiler, not proof of machine-code semantics or original Linux ABI, no actual kernel/permissions/network/device/production. Raw mismatched linker objects never executed.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'root_objects':len(PINS),'gate_calls':report['actual_gate_calls'],'safe_smoke_calls':report['actual_real_safe_smoke_calls'],'codes':[(x['label'],x['native_gate_code']) for x in observations]}))
if __name__=='__main__':main()
