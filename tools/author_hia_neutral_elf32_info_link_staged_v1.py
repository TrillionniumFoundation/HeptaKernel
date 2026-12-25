#!/usr/bin/env python3
"""Three independent read-only staged neutral metadata checks; no trust in prior phases."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
src=R/'src/hia_neutral_elf32_section_shape_info_link_v1.hepta'
out=R/'src/hia_neutral_elf32_info_link_staged_v1.hepta'
b=src.read_bytes();assert hashlib.sha256(b).hexdigest()=='b3c5d047f66ae017fad98d7ad77527b52da05688d7e9b7a92dc4e42a98ced1a2'
ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');ap.add_argument('--initial',action='store_true');ap.add_argument('--output',type=Path);a=ap.parse_args()
names=['native_hia_neutral_elf32_info_link_'+n+'_stage_v1' for n in ('geometry','names','relations')]
text=b.decode();common=text.split('fn native_hia_neutral_elf32_section_shape_info_link_v1(b:readbuf)',1)[1].split('block geometry(',1)[0]
head='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(names)+')\n'
# The same fixed header/length/table checks execute independently in all entries.
phases=[['geometry_pass','pair_pass'],['names_pass','type_pass','string_pass'],['symbol_pass','rel_pass']] if a.initial else [['geometry_pass','pair_pass','symbol_pass'],['names_pass','type_pass','string_pass'],['rel_pass']]
for name,checks in zip(names,phases,strict=True):
 h='fn '+name+'(b:readbuf)'+common.replace('geometry(db,v10,v14,v16)','phase(db,v10,v14,v16)')
 h+='block phase(pb:readbuf,pt:u64,pn:u64,ps:u64)\n  phase_null:bool = call(pb,pt) {"function":"null_record"}\n'
 prev='phase_null'
 for i,fn in enumerate(checks):
  args='pb,pt,pn,ps' if fn=='names_pass' else 'pb,pt,pn'
  h+=f'  phase_{i}:bool = call({args}) {{"function":"{fn}"}}\n  phase_join_{i}:bool = bool.and({prev},phase_{i})\n';prev=f'phase_join_{i}'
 h+=f'  branch {prev} yes() bad()\nblock yes()\n  pass_value:u64 = const() {{"value":1}}\n  ret(pass_value)\nblock bad()\n  fail_value:u64 = const() {{"value":0}}\n  ret(fail_value)\nend\n'
 head+=h
# Keep the exact existing phase algorithms. String edges receive an independent
# range gate because this stage cannot trust geometry stage or previous calls.
helpers='fn read4('+text.split('fn read4(',1)[1]
needle='  branch v189 bytes(sb,st,sn,si,v184,v190) bad()\n';assert helpers.count(needle)==1
helpers=helpers.replace(needle,'  sp_extent:usize = buffer.len(sb)\n  sp_extent64:u64 = int.cast(sp_extent) {"mode":"wrap"}\n  sp_min:u64 = const() {"value":52}\n  sp_offset:bool = compare.le(sp_min,v184)\n  sp_end:bool = compare.le(v190,sp_extent64)\n  sp_range:bool = bool.and(sp_offset,sp_end)\n  sp_valid:bool = bool.and(v189,sp_range)\n  branch sp_valid bytes(sb,st,sn,si,v184,v190) bad()\n')
raw=(head+helpers).encode()
target=a.output or out
if a.initial:assert a.output is not None and target!=out
if a.check:assert target.read_bytes()==raw
else:target.write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
