#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original isolated literal value projection using actual typed ordinary next_bits provider."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,resource,struct,subprocess,sys,tempfile
from pathlib import Path
import linux_842_next_bits_supplied_native_v1 as nxt
R=Path(__file__).resolve().parents[1];PINS=nxt.PINS;orig=nxt.orig;sha=nxt.sha;run=nxt.run
COMP=nxt.COMP;SOURCE='fbc4508c52e77dea2d41126628d538a3b8dac591b54923b1ee3e3c5f8ff607e8';OBJ='34426a884168d1bb748db0f662cff6cb3489e12f3f8d88b20005fe196448c074';BAD=1<<63
def expected(data,n,bit,ilen,olen,initial):
 meta=n|(bit<<8)|(ilen<<16)|(olen<<24);scratch=meta.to_bytes(8,'little')
 state=(bit<<16)|(ilen<<24)|(olen<<40)
 if n>olen:return state|228,initial,scratch,'output_capacity',0
 result,value,status,_=nxt.expected(data,n*8,bit,ilen,meta)
 if status:return result|(olen<<40),initial,scratch,'input_capacity',1
 scratch=value.to_bytes(8,'little')
 if n not in (2,4,8):return result|234|(olen<<40),initial,scratch,'invalid_width_after_read',1
 return result|(n<<32)|((olen-n)<<40),value.to_bytes(n,'big')+initial[n:],scratch,'success',1
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 ap=argparse.ArgumentParser()
 for name in ('compiler','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 m,b,k,c=(orig(p) for p in PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP'),(b,b'#define GENMASK_TYPE('),(b,b'#define GENMASK_ULL(')])
 start=c.index(b'static int next_bits(');end=c.index(b'\nstatic int __do_index(',start);code=macros+b'\n'+c[start:end]
 src=(R/'src/linux_842_literal_data_siblings_v2.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_842_literal_data_siblings_v2.py','--check').decode().strip()==SOURCE
 provider_src=(R/'src/linux_842_next_bits_supplied_v1.hepta').read_bytes();assert sha(provider_src)==nxt.SOURCE
 compact_receipt=R/'validation/native-linux-842-literal-data-compact-v1-20261224/receipt.json';assert sha(compact_receipt.read_bytes())=='9baed0bdb78587552c29d3438dcc5c60e463ae1838bcfba56127e0682881ec97';compact=json.loads(compact_receipt.read_bytes());env=None
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for ilen in range(9):
   for olen in range(9):
    for n in list(range(1,11))+[127,255]:rows.append((n,bit,ilen,olen,rng.randbytes(16),rng.randbytes(8)))
 for n in range(1,256):
  for bit,ilen,olen in [(0,0,0),(7,8,8)]:rows.append((n,bit,ilen,olen,rng.randbytes(16),rng.randbytes(8)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_842_bit_values_v1/literal_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'literal.o').write_bytes(obj)
  provider=run(comp,input=provider_src,env={'PATH':''});assert sha(provider)==nxt.OBJ and provider==run(comp,input=provider_src,env={'PATH':''});(d/'provider.o').write_bytes(provider)
  rr=run('readelf','-Wr',d/'literal.o').decode();assert 'R_X86_64_PLT32' not in rr and not run('nm','-u',d/'literal.o').strip()
  old_src=(R/'src/linux_842_literal_data_supplied_v1.hepta').read_bytes();assert sha(old_src)=='2d762032ddda3509a7882c9b1c216632d6371ad4c23b088ce1c99d7b4a7d4e52'
  old_obj=run(comp,input=old_src,env={'PATH':''});assert sha(old_obj)=='c140dbdfee8d98cbc92615f2bb125db2a354585e50cb1e35b2cf244596707fbe'
  (d/'old.o').write_bytes(old_obj)
  prior_path=R/'validation/native-linux-842-literal-data-v1-20261224/receipt.json';prior=json.loads(prior_path.read_bytes());assert sha(prior_path.read_bytes())=='b44e55bbb2b8b759657b16e4ce47d385230fb0a976eb6d1f2da4d8fed0e77823'
  rr_old=run('readelf','-Wr',d/'old.o').decode();assert rr_old.count('R_X86_64_PLT32')==1 and 'native_linux_842_next_bits_supplied_v1' in rr_old
  miss=subprocess.run(['ld','-shared','--no-undefined',str(d/'old.o'),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode and b'native_linux_842_next_bits_supplied_v1' in miss.stderr
  records=bytearray();wants=[];counts={'success':0,'output_capacity':0,'input_capacity':0,'invalid_width_after_read':0};attempts=0
  for n,bit,ilen,olen,data,initial in rows:
   want,output,scratch,cls,calls=expected(data,n,bit,ilen,olen,initial);counts[cls]+=1;attempts+=calls;wants.append((want,output,scratch))
   m=n|(bit<<8)|(ilen<<16)|(olen<<24);records+=struct.pack('<I16s8sQ8s',m,data,initial,want,output)
  assert all(counts.values())
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_842_literal_data_supplied_v1','native_linux_842_next_bits_supplied_v1'}
  pa=R/'tools/author_linux_842_literal_data_supplied_plan_v1.py';ps=importlib.util.spec_from_file_location('prior_plan',pa);pm=importlib.util.module_from_spec(ps);ps.loader.exec_module(pm);old_plan=pm.S.encode();assert sha(old_plan)=='62fd598f5d90cff4e93cf32e0b8a6d3279ef35313f54707c402cda4df858104e';plan_obj=run(comp,input=old_plan,env={'PATH':''});assert sha(plan_obj)=='042d492bd5d8da7c3e697e851bb5049dad79b9f81f92c7ad4f43df681a2cd2ae' and plan_obj==run(comp,input=old_plan,env={'PATH':''});(d/'prior-plan.o').write_bytes(plan_obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'prior-plan.o','-o',d/'prior-plan.so');sm.NAMES={'native_linux_842_literal_data_supplied_v1'};plan_static=sm.analyze(d/'prior-plan.so',2);assert plan_static['engineering_hold']==1 and plan_static['entries']['native_linux_842_literal_data_supplied_v1']['old_engineering_formula_bytes']==21112;sm.NAMES={'native_linux_842_literal_data_supplied_v1','native_linux_842_next_bits_supplied_v1'}
  native=[]
  for order,objects in [('forward',[d/'literal.o',d/'provider.o']),('reverse',[d/'provider.o',d/'literal.o'])]:
   so=d/f'{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so)
   old_so=d/f'old-{order}.so';old_objects=[d/'old.o',d/'provider.o'] if order=='forward' else [d/'provider.o',d/'old.o'];run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*old_objects,'-o',old_so)
   old_lib=ctypes.CDLL(str(old_so));of=old_lib.native_linux_842_literal_data_supplied_v1;of.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;of.restype=ctypes.c_uint64
   l=ctypes.CDLL(str(so));f=l.native_linux_842_literal_data_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64
   for (n,bit,ilen,olen,data,initial),(want,output,scratch) in zip(rows,wants):
    m=n|(bit<<8)|(ilen<<16)|(olen<<24);ip=ctypes.create_string_buffer(b'\x73'*16+data+b'\x8c'*16,48);out=ctypes.create_string_buffer(b'\xc1'*16+initial+b'\x9d'*16,40);s=ctypes.create_string_buffer(b'\xb1'*16+m.to_bytes(8,'little')+b'\xe7'*16,40)
    got=f(ctypes.addressof(ip)+16,16,ctypes.addressof(out)+16,8,ctypes.addressof(s)+16,8)
    assert got==want and out.raw==b'\xc1'*16+output+b'\x9d'*16 and ip.raw==b'\x73'*16+data+b'\x8c'*16 and s.raw==b'\xb1'*16+scratch+b'\xe7'*16,(n,bit,ilen,olen,hex(got),hex(want),s.raw[16:24].hex(),scratch.hex())
    old_out=ctypes.create_string_buffer(initial,8);old_sc=ctypes.create_string_buffer(m.to_bytes(8,'little'),8);old_ip=ctypes.create_string_buffer(data,16)
    assert of(old_ip,16,old_out,8,old_sc,8)==got and old_out.raw==output and old_sc.raw==scratch
   ip=ctypes.create_string_buffer(16);out=ctypes.create_string_buffer(b'\xa5'*8,8)
   for il,ol,sl,m in [(15,8,8,1),(16,7,8,1),(16,8,7,1),(16,8,8,1|(8<<8)),(16,8,8,1|(9<<16)),(16,8,8,1|(9<<24)),(16,8,8,1|(1<<32)),(16,8,8,8<<16)]:
    s=ctypes.create_string_buffer(m.to_bytes(8,'little'),8);assert f(ip,il,out,ol,s,sl)==BAD and out.raw==b'\xa5'*8 and s.raw==m.to_bytes(8,'little')
   guard=R/'tests/fixtures/linux_842_bit_values_v1/literal_guard.c';exe=d/f'{order}-guard'
   run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',guard,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe)
   guard_result=json.loads(run(exe));assert guard_result=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':18,'guard_faults':10}
   newstack=sm.analyze(so,6);oldstack=sm.analyze(old_so,2)
   assert newstack['engineering_hold']==0 and newstack['engineering_pass']==2 and oldstack['engineering_hold']==1 and oldstack==next(x['static_stack'] for x in prior['native_profiles'] if x['order']==order)
   native.append({'order':order,'elf_sha256':sha(so.read_bytes()),'static_stack':newstack,'old_static_stack':oldstack,'native_calls':len(rows),'actual_old_typed_provider_calls':attempts,'actual_guard':guard_result})
  needle=b'p_rev:u64 = int.sub.wrap(p_last,pi)';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'p_rev:u64 = int.sub.wrap(pi,pi)'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong)
  run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o',d/'provider.o','-o',d/'wrong.so')
  wl=ctypes.CDLL(str(d/'wrong.so'));wf=wl.native_linux_842_literal_data_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  for (n,bit,ilen,olen,data,initial),(want,output,scratch) in zip(rows,wants):
   if n!=2 or want&255:continue
   ip=ctypes.create_string_buffer(data,16);out=ctypes.create_string_buffer(initial,8);m=n|(bit<<8)|(ilen<<16)|(olen<<24);s=ctypes.create_string_buffer(m.to_bytes(8,'little'),8)
   got=wf(ip,16,out,8,s,8)
   if got!=want or out.raw!=output:witness=[n,bit,ilen,olen];break
  assert witness is not None
  profiles=[];ub=[]
  for target,w,be in [('x64',64,0)]:
   cc='cc';ee=None
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[36]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,f'-DROWS={len(rows)}',*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
   (d/'rows.bin').write_bytes(struct.pack('<I16s8sQ8s',(8<<16)|(8<<24),bytes(range(16)),b'\xa5'*8,0,b'\xa5'*8));o=f'{target}-zero.o';exe=f'{target}-zero'
   run(cc,*flags,'-DROWS=1','-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error','-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
   args=[str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode not in (0,2,3),(target,r.returncode,r.stderr)
   ub.append({'target':target,'exit':r.returncode,'elf_sha256':sha((d/exe).read_bytes())});(d/o).unlink();(d/exe).unlink()
  assert sha(records)==prior['input_transcript_sha256'] and counts==prior['result_classes']
  import re
  table={int(k):int(v) for k,v in re.findall(rb'y_tbl(\d+):u64 = const\(\) \{"value":(\d+)\}',src)}
  proof=0
  for bit in range(8):
   for n in range(1,9):
    for ilen in range(9):
     result,_,st,_=nxt.expected(bytes(16),n*8,bit,ilen,0)
     assert (st==0)==(n+(bit>0)<=ilen)
     if st:assert ((table.get(8*(bit>0)+n-1,0)>>(4*ilen))&15)==((result>>8)&255)
     proof+=1
  report={'schema':'ordinary-842-literal-data-supplied-siblings-v2' ,'status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'prior_provider_source_sha256':nxt.SOURCE,'prior_provider_object_sha256':nxt.OBJ,'compiler_sha256':COMP,'prior_compact_receipt_sha256':sha(compact_receipt.read_bytes()),'prior_original_cross_target_profiles':compact['actual_target_profiles'],'prior_original_n0_exclusions':compact['original_n0_defined_domain_exclusion_controls'],'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'fresh_x64_positive_profiles':3,'fresh_x64_negative_controls':1,'original_n0_defined_domain_exclusion_controls':ub,'actual_rows':len(rows),'actual_HIA_calls':2*len(rows),'actual_fresh_x64_C_calls':len(rows)*3,'result_classes':counts,'actual_old_typed_provider_calls':2*attempts,'actual_old_native_calls':2*len(rows),'prior_receipt_sha256':sha(prior_path.read_bytes()),'finite_failure_cursor_proof_states':proof,'prior_plan_static_only':{'source_sha256':sha(old_plan),'object_sha256':sha(plan_obj),'author_sha256':sha(pa.read_bytes()),'stack':plan_static,'executed':False},'candidate_history':'Prior compact alternative strictly HOLD and earlier plan monolith strictly HOLD, retained. New sibling read/plan/project/write structure only; fresh original C x64 profiles, prior other original target reports unchanged.','native_profiles':native,'input_transcript_sha256':sha(records),'invalid_supplied_controls_per_order':8,'actual_missing_provider_exit':miss.returncode,'guard_source_sha256':sha(guard.read_bytes()),'compiled_wrong_copy_object_sha256':sha(wrong),'wrong_copy_witness':witness,'scope':'Sibling standalone numerical alternate of original do_data literal-format value projection on anonymous padded input and disjoint copied output; caller-owned separate 8B scratch contains explicit initial parameters, then exact prior next_bits scalar on successful read (including after-read invalid widths); no output write on errors. Original local C struct only. No actual decoder or dictionary/index, device, real system or kernel operation.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'native_calls':report['actual_HIA_calls'],'actual_original_C_calls':report['actual_fresh_x64_C_calls'],'classes':counts,'typed':report['actual_old_typed_provider_calls']}))
if __name__=='__main__':main()
