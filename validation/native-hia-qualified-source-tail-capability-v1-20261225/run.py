#!/usr/bin/env python3
"""Legal anonymous source self-call and external call/ret statically inspect only."""
import json,os,re,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import elf,sha
from test_hia_view_prelink64_ordinary import ident,records
PINS={'neutral-self-tail':'af3f1e0e3e1deb19593a24037898733f6412915b2f542533dcd6ff4a9eb465b3','neutral-external-tail-position':'9e76957822deb2eafa3333610983bc162040c24c00679d95e7c64b7bd8968629'}
def main():
 cc=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();assert not o.exists() and not o.is_relative_to(ROOT)
 st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>=5.3*(1<<30) and st.f_favail>=70000
 assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 lock=(ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json').read_bytes();assert sha(lock)=='c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04'
 assert json.loads(lock)['relocations']=='R_X86_64_PLT32 E8 operand with addend -4 only'
 o.mkdir();rows=[]
 for name,h in PINS.items():
  src=(HERE/(name+'.hepta')).read_bytes();runs=[]
  for _ in range(2):
   z=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0 and z.stderr==b'' and sha(z.stdout)==h;runs.append(z.stdout)
  assert runs[0]==runs[1];b=runs[0];p=o/(name+'.o');p.write_bytes(b)
  dis=subprocess.check_output(['objdump','-dr',str(p)]).decode();lines=[l for l in dis.splitlines() if re.search(r'\b(call|ret|jmp|push|sub|leave)\b',l)]
  e=elf(b);t=e['sections']['.text']['data'];rr,rel=records(b);rela=e['sections'].get('.rela.text',{}).get('data',b'')
  def reltarget(at,opcode):
   assert t[at]==opcode;return at+5+struct.unpack_from('<i',t,at+1)[0]
  def prologue(at,frame):
   assert t[at:at+4]==bytes.fromhex('554889e5') and t[at+4:at+7]==bytes.fromhex('4881ec') and struct.unpack_from('<I',t,at+7)[0]==frame
  if name=='neutral-self-tail':
   assert rr==[(2,'native_neutral_scalar_self_tail_v1',((1,1),1,0))] and rel==0 and not rela
   assert e['symbols']['native_neutral_scalar_self_tail_v1']['value']==0x164
   prologue(0,768);prologue(0x164,96)
   assert reltarget(0x15f,0xe9)==0x32 and reltarget(0x191,0xe8)==0
   assert t[0xe4:0xe6]==b'\xc9\xc3' and t[0x19d:0x19f]==b'\xc9\xc3'
   assert sum(re.search(r'\bcall\s',l) is not None for l in lines)==1
   detail={'public_wrapper_entry':0x164,'public_wrapper_frame_allocation':96,'internal_function_frame_allocation':768,'only_static_call':{'offset':0x191,'target':0},'internal_same_frame_tail_branch':{'offset':0x15f,'target':0x32},'tail_target_after_prologue_and_formal_loads':True,'native_PLT32':0,'max_stack_excursion_from_wrapper_entry':888,'conservative_including_outer_return_address':896,'engineering_3x_plus4096_user_only':6784,'no_additional_frame_per_supported_self_tail':True}
  else:
   assert rr==[(2,'native_neutral_scalar_forward_v1',((1,),1,0)),(1,'native_neutral_scalar_value_provider_v1',((1,),1,0))] and rel==1
   assert e['symbols']['native_neutral_scalar_forward_v1']['value']==0x51
   prologue(0,624);prologue(0x51,80);assert reltarget(0x74,0xe8)==0 and t[0x2e:0x33]==bytes.fromhex('e800000000')
   at,info,add=struct.unpack('<QQq',rela);assert (at,info&0xffffffff,add)==(0x2f,4,-4) and e['records'][info>>32]['name']=='native_neutral_scalar_value_provider_v1'
   assert t[0x4f:0x51]==b'\xc9\xc3' and t[0x80:0x82]==b'\xc9\xc3'
   assert sum(re.search(r'\bcall\s',l) is not None for l in lines)==2
   detail={'public_wrapper_entry':0x51,'public_wrapper_frame_allocation':80,'internal_function_frame_allocation':624,'wrapper_local_call':{'offset':0x74,'target':0},'actual_external_PLT32_E8':{'opcode_offset':0x2e,'relocation_offset':at,'addend':add,'symbol':e['records'][info>>32]['name']},'ordinary_return_and_frame_retained':True,'caller_owned_stack_prefix_including_external_call_return_address':736,'conservative_including_outer_return_address':744,'provider_frame_unknown_entire_chain_HOLD':True}
  rows.append({'name':name,'source':ident(src),'object':ident(b),'text':ident(t),'records':rr,'two_exact_native_compiles':True,'static':detail})
 r={'scope':'Only documented ordinary anonymous scalar source call/ret shapes; compiled objects statically inspected; no input execution/link, no compiler or gate change, no raw opcode transform.','compiler_sha256':sha(cc.read_bytes()),'exact_disjoint_lock_sha256':sha(lock),'profiles':rows,'actual_compiler_invocations':4,'input_object_links':0,'input_object_executions':0,'source_level_explicit_tail_opcode_supported':False,'direct_self_tail_position_supported':True,'qualified_external_tail_lowering':False,'whole_linux_acceptance':'HOLD'}
 (o/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps(r,indent=2))
if __name__=='__main__':main()
