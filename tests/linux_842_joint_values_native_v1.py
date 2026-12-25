#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual joint ordinary 842 bit value exports; no real codec, buffer state, or decoder."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import linux_842_bit_supplied_values_native_v1 as base
import linux_842_template_supplied_native_v1 as templ
import linux_842_next_bits_supplied_native_v1 as nxt
PINS={
'linux_842_bit_supplied_compact_v1':('f66a0807d33c2268ae6ef56d789a220f3b38761a6c051cc0e0111a91c74cf21a','91896b1ca160505411cd932bdd616c405e63e471f7adeaf1017ef7afe56ba56b','native-linux-842-bit-compact-v1-20261224/receipt.json'),
'linux_842_bit_at_supplied_v1':(templ.AT_SOURCE,templ.AT_OBJ,'native-linux-842-template-compact-v1-20261224/receipt.json'),
'linux_842_template_supplied_compact_v1':('a7cbb27cd932e88caaf6288dcd7f541da4bdf259e545d39691d9d92f08c61fb6','24088a18dc1edc746043bff1430daf43f851f3a6e3a74e68401cf3a740f2f4eb','native-linux-842-template-compact-v1-20261224/receipt.json'),
'linux_842_next_bits_supplied_v1':(nxt.SOURCE,nxt.OBJ,'native-linux-842-next-bits-v1-20261224/receipt.json')}
sha=base.sha;run=base.run
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args()
 comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for size in range(9):
   for n in range(1,65):
    for value in ((1<<n)-1,rng.getrandbits(n)):
     rows.append((bit,size,n,value,rng.randbytes(16),rng.getrandbits(64)))
 ts=[]
 for k in range(4):
  for arg in ([0,1,2,7,8,63,64,65] if k<2 else [0]):
   for bit in (0,1,7):
    for size in (0,1,2,8):ts.append((k,arg,bit,size,rng.randbytes(16),rng.randbytes(7)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objects=[];symbols=set();roster=[]
  for name,(ss,oo,receipt) in PINS.items():
   src=(R/'src'/f'{name}.hepta').read_bytes();assert sha(src)==ss
   ob=run(comp,input=src,env={'PATH':''});assert sha(ob)==oo and ob==run(comp,input=src,env={'PATH':''})
   p=d/f'{name}.o';p.write_bytes(ob);objects.append(p)
   assert not run('nm','-u',p).strip() and b'R_X86_64_PLT32' not in run('readelf','-Wr',p)
   names=re.search(rb'exports\(([^)]*)\)',src).group(1).decode().split(',');assert not symbols.intersection(names);symbols.update(names)
   raw=(R/'validation'/receipt).read_bytes();j=json.loads(raw)
   if name=='linux_842_bit_at_supplied_v1':assert (ss,oo)==(j['at_source_sha256'],j['at_object_sha256'])
   else:assert (ss,oo)==(j['source_sha256'],j['object_sha256'])
   roster.append({'name':name,'source_sha256':ss,'object_sha256':oo,'receipt_sha256':sha(raw),'exports':names})
  assert len(symbols)==4
  profiles=[];transcripts=[];u=ctypes.c_uint64;p=ctypes.c_void_p
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=symbols
  for order,paths in [('forward',objects),('reverse',objects[::-1])]:
   so=d/f'{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*paths,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
   actual={line.split()[-1] for line in run('nm','-D','--defined-only',so).decode().splitlines() if ' T ' in line};assert actual==symbols
   lib=ctypes.CDLL(str(so))
   def f(name,args):
    v=getattr(lib,name);v.argtypes=args;v.restype=u;return v
   writer=f('native_linux_842_add_bits_supplied_v1',[p,u,u,u]);at=f('native_linux_842_add_bits_at_supplied_v1',[p,u,u,u]);reader=f('native_linux_842_next_bits_supplied_v1',[p,u,p,u,u]);template=f('native_linux_842_template_supplied_v1',[p,u,p,u,u])
   record=bytearray();counts={'success':0,'partial_or_untouched_capacity_refusal':0};template_headers=0;callcount=0
   for bit,size,n,value,initial,initial_read in rows:
    m=n|(bit<<8)|(size<<16);write_want,write_out,st,*_=base.expected(value,n,bit,size,initial)
    buf=ctypes.create_string_buffer(initial,16);offset_buf=ctypes.create_string_buffer(initial,16)
    assert writer(buf,16,value,m)==write_want==at(offset_buf,16,value,m) and buf.raw==offset_buf.raw==write_out
    read_want,read_value,read_st,*_=nxt.expected(write_out,n,bit,size,initial_read);out=ctypes.create_string_buffer(initial_read.to_bytes(8,'little'),8)
    assert reader(buf,16,out,8,m)==read_want and out.raw==read_value.to_bytes(8,'little') and buf.raw==write_out
    assert (write_want>>8)==(read_want>>8)
    if st==0:
     assert read_st==0 and read_value==value;counts['success']+=1
    else:
     assert st==-28 and read_st==-75 and read_value==initial_read;counts['partial_or_untouched_capacity_refusal']+=1
    record+=struct.pack('<QQ16sQ',write_want,read_want,write_out,read_value);callcount+=3
   for kind,arg,bit,size,initial,data in ts:
    m=kind|(arg<<8)|(bit<<16)|(size<<24);buf=ctypes.create_string_buffer(initial,16);ip=ctypes.create_string_buffer(data,7);want,output,attempts=templ.template(initial,kind,arg,bit,size,data)
    got=template(ip,7,buf,16,m);assert got==want and buf.raw==output and ip.raw==data;callcount+=1
    if got&255==0:
     # Only independent five-bit numeric opcode read; not a decoder or actual compressed data.
     out=ctypes.create_string_buffer(8);nmeta=5|(bit<<8)|(size<<16);r=reader(buf,16,out,8,nmeta);word=int.from_bytes(out.raw,'little')
     assert r&255==0 and word==[27,29,28,30][kind];template_headers+=1;callcount+=1
     record+=struct.pack('<QQ',r,word)
    record+=struct.pack('<Q16s',got,output)
   # The zero-width writer has defined original behavior; zero-width read is original UB,
   # so no inverse claim and candidate must visibly reject it without output writes.
   buf=ctypes.create_string_buffer(16);out=ctypes.create_string_buffer(b'\xa5'*8,8)
   assert reader(buf,16,out,8,8<<16)==nxt.BAD and out.raw==b'\xa5'*8
   guards=[]
   for name,expected_calls,expected_faults in [('guard.c',22,4),('template_guard.c',24,4),('next_guard.c',24,7)]:
    gs=R/'tests/fixtures/linux_842_bit_values_v1'/name;exe=d/f'{order}-{name}'
    run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',gs,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe)
    observed=json.loads(run(exe));assert observed['actual_calls']==expected_calls and observed['guard_faults']==expected_faults
    guards.append({'source_sha256':sha(gs.read_bytes()),'actual':observed})
   stack=sm.analyze(so,4);assert stack['engineering_pass']==4
   digest=sha(record);transcripts.append(digest);profiles.append({'order':order,'elf_sha256':sha(so.read_bytes()),'input_output_transcript_sha256':digest,'actual_entry_calls':callcount,'result_classes':counts,'successful_template_header_values':template_headers,'actual_guard_profiles':guards,'static_stack':stack})
  assert len(set(transcripts))==1
  report={'schema':'ordinary-842-joint-values-v1','status':'PASS_JOINT_ORDINARY_ONLY','compiler_sha256':base.COMP,'source_roster':roster,'selected_objects':4,'unique_exports':4,'selected_typed_imports':0,'historical_typed_template_retained_separately':True,'value_pair_rows_per_order':len(rows),'template_rows_per_order':len(ts),'actual_entry_calls_total':sum(x['actual_entry_calls'] for x in profiles),'actual_guard_calls_total':sum(g['actual']['actual_calls'] for x in profiles for g in x['actual_guard_profiles']),'actual_guard_fault_controls':sum(g['actual']['guard_faults'] for x in profiles for g in x['actual_guard_profiles']),'actual_joint_profiles':profiles,'scope':'Only selected previously qualified anonymous numeric field writer/reader, fixed scratch offset writer, four special format numerical code values counters disabled. No new original C qualification or exports; no actual codec, decompressor, dictionary, device, state, live kernel or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','selected_objects','unique_exports','actual_entry_calls_total','actual_guard_calls_total','actual_guard_fault_controls')}))
if __name__=='__main__':main()
