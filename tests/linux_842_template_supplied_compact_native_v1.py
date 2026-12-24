#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual four original ordinary 842 special format helpers with counters disabled and explicit padded scratch."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
import linux_842_bit_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];REF=base.REF;PINS=dict(base.PINS)
PINS['lib/842/842.h']=('f9e8a5dd790f340485282d64167a39042c4cfac8','2b9658f5cb167a78db19d869375aff86546e4df9b3c3a5a71a45418d76043ab4')
COMP=base.COMP;AT_SOURCE='7b1e1ea73b7a1b547186441037e82491482a9bfde8807e1f81937a8f8ca5377a';AT_OBJ='90849767739bf70db5c0322fc1d33a4dbcc941d334f784c09eca57388a01f4c6';SOURCE='a7cbb27cd932e88caaf6288dcd7f541da4bdf259e545d39691d9d92f08c61fb6';OBJ='24088a18dc1edc746043bff1430daf43f851f3a6e3a74e68401cf3a740f2f4eb';BAD=base.BAD
sha=base.sha;run=base.run
def orig(p):
 b=(REF/p).read_bytes();assert (base.blob(b),sha(b))==PINS[p];return b
def append(initial,offset,d,n,bit,olen):
 # Independent previous recursive value oracle on a padded view; physical writes fit actual 16.
 view=initial[offset:]+bytes(offset)
 result,b,st,depth,split=base.expected(d,n,bit,olen,view)
 assert b[16-offset:]==bytes(offset)
 return result+(offset<<8),initial[:offset]+b[:16-offset]
def template(initial,kind,arg,bit,olen,data):
 cursor=0;state=(bit<<16)|(olen<<24);scratch=initial
 if kind==0:
  if not 1<=arg<=64:return state|234,scratch,0
  actions=[(27,5),(arg-1,6)]
 elif kind==1:
  if not 1<=arg<=7:return state|234,scratch,0
  actions=[(29,5),(arg,3)]+[(v,8) for v in data[:arg]]
 elif kind==2:actions=[(28,5)]
 else:actions=[(30,5)]
 attempts=0
 for d,n in actions:
  state,scratch=append(scratch,cursor,d,n,bit,olen);attempts+=1
  if state&255:break
  cursor=(state>>8)&255;bit=(state>>16)&255;olen=(state>>24)&255
 return state,scratch,attempts
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,m,b,k,h=(orig(p) for p in PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP'),(b,b'#define GENMASK_TYPE('),(b,b'#define GENMASK_ULL(')]+[(h,x) for x in (b'#define OP_REPEAT',b'#define OP_ZEROS',b'#define OP_END',b'#define OP_SHORT_DATA',b'#define OP_BITS',b'#define REPEAT_BITS\t',b'#define SHORT_DATA_BITS\t',b'#define REPEAT_BITS_MAX',b'#define SHORT_DATA_BITS_MAX')])
 start=c.index(b'static u8 bmask[8]');end=c.index(b'\nstatic int add_template(',start)
 tstart=c.index(b'static int add_repeat_template(');tend=c.index(b'\nstatic bool check_template(',tstart)
 code=macros+b'\n'+c[start:end]+b'\n'+c[tstart:tend]
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for olen in range(9):
   for kind in range(4):
    for arg in (range(256) if kind<2 else [0,255]):
     rows.append((kind,arg,bit,olen,0,rng.randbytes(16),rng.randbytes(7),0))
   for offset in range(9):
    for n in [0,1,8,9,16,17,24,32,33,56,64,65,255]:
     rows.append((offset,n,bit,olen,1,rng.randbytes(16),rng.randbytes(7),rng.getrandbits(64)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_842_bit_values_v1/template_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  for name,ss,oo in [('linux_842_bit_at_supplied_v1',AT_SOURCE,AT_OBJ),('linux_842_template_supplied_compact_v1',SOURCE,OBJ)]:
   src=(R/'src'/f'{name}.hepta').read_bytes();assert sha(src)==ss and run(sys.executable,R/'tools'/f'author_{name}.py','--check').decode().strip()==ss
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==oo and obj==run(comp,input=src,env={'PATH':''});(d/f'{name}.o').write_bytes(obj)
  at=d/'linux_842_bit_at_supplied_v1.o';t=d/'linux_842_template_supplied_compact_v1.o';rr=run('readelf','-Wr',t).decode();assert 'R_X86_64_PLT32' not in rr and not run('nm','-u',t).strip()
  old_source=(R/'src/linux_842_template_supplied_v1.hepta').read_bytes();assert sha(old_source)=='57266d82fe18a0a8e61f464584e71d1c071c6049c0aa6e909f3e08a5bd7a1ad6'
  old_obj=run(comp,input=old_source,env={'PATH':''});assert sha(old_obj)=='a8a9eb2b539e1cc05a772d30dccd814ab9d32b51fe90bd26826a3e1a5e94d8cb'
  old_t=d/'old.o';old_t.write_bytes(old_obj);assert run('readelf','-Wr',old_t).decode().count('R_X86_64_PLT32')==1
  old_path=R/'validation/native-linux-842-template-v1-20261224/receipt.json';prior=json.loads(old_path.read_bytes());assert sha(old_path.read_bytes())=='ca16848c50ded2eedddc2dc227472b7fb9ff86ef48ecdd42704efbba1d107807'
  miss=subprocess.run(['ld','-shared','--no-undefined',str(old_t),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode and b'native_linux_842_add_bits_at_supplied_v1' in miss.stderr
  records=bytearray();wants=[];counts={'template_success':0,'template_EINVAL':0,'template_ENOSPC':0,'offset_rows':0};attempts=0
  for kind,arg,bit,olen,mode,initial,data,value in rows:
   if mode==0:
    ret,output,calls=template(initial,kind,arg,bit,olen,data);attempts+=calls;counts['template_success' if ret&255==0 else 'template_EINVAL' if ret&255==234 else 'template_ENOSPC']+=1
   else:
    ret,output=append(initial,kind,value,arg,bit,olen);counts['offset_rows']+=1
   m=kind|(arg<<8)|(bit<<16)|(olen<<24);records+=struct.pack('<IQI16s7sQ16s',m,value,mode,initial,data,ret,output)
   wants.append((ret,output))
  profiles=[];native=[]
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_842_add_bits_at_supplied_v1','native_linux_842_template_supplied_v1'}
  for order,objs in [('forward',[at,t]),('reverse',[t,at])]:
   so=d/f'{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so)
   old_so=d/f'old-{order}.so';old_objs=[at,old_t] if order=='forward' else [old_t,at];run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*old_objs,'-o',old_so)
   old_lib=ctypes.CDLL(str(old_so));of=old_lib.native_linux_842_template_supplied_v1;of.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];of.restype=ctypes.c_uint64
   l=ctypes.CDLL(str(so));f=l.native_linux_842_template_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
   g=l.native_linux_842_add_bits_at_supplied_v1;g.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];g.restype=ctypes.c_uint64
   for (kind,arg,bit,olen,mode,initial,data,value),(want,output) in zip(rows,wants):
    buf=ctypes.create_string_buffer(b'\xc1'*16+initial+b'\x9d'*16,48);ip=ctypes.create_string_buffer(data,7)
    if mode==0:
     meta=kind|(arg<<8)|(bit<<16)|(olen<<24)
     got=f(ip,7,ctypes.addressof(buf)+16,16,meta)
     old_buf=ctypes.create_string_buffer(initial,16);assert of(ip,7,old_buf,16,meta)==got and old_buf.raw==output
    else:got=g(ctypes.addressof(buf)+16,16,value,arg|(bit<<8)|(olen<<16)|(kind<<24))
    assert got==want and buf.raw==b'\xc1'*16+output+b'\x9d'*16 and ip.raw==data,(kind,arg,bit,olen,mode,hex(got),hex(want),buf.raw[16:32].hex(),output.hex())
   buf=ctypes.create_string_buffer(b'\xa5'*16,16);ip=ctypes.create_string_buffer(7)
   for si,so_,meta in [(6,16,0),(7,15,0),(7,16,4),(7,16,8<<16),(7,16,9<<24),(7,16,1<<32)]:
    assert f(ip,si,buf,so_,meta)==BAD and buf.raw==b'\xa5'*16
   assert g(buf,16,0,9<<24)==BAD and buf.raw==b'\xa5'*16
   guard=R/'tests/fixtures/linux_842_bit_values_v1/template_guard.c'
   exe=d/f'{order}-guard';run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',guard,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe)
   gr=subprocess.run([str(exe)],capture_output=True);gresult={'exit':gr.returncode,'stderr':gr.stderr.decode(errors='replace')}
   if gr.returncode==0:
    gresult.update(json.loads(gr.stdout));assert gresult['actual_calls']==24 and gresult['guard_faults']==4
   assert gresult['exit']==0
   newstack=sm.analyze(so,2);oldstack=sm.analyze(old_so,2)
   assert newstack['engineering_pass']==2 and oldstack['engineering_hold']==1
   assert oldstack==next(x['static_stack'] for x in prior['native_profiles'] if x['order']==order)
   native.append({'order':order,'elf_sha256':sha(so.read_bytes()),'static_stack':newstack,'old_static_stack':oldstack,'value_calls':len(rows),'old_typed_provider_calls_in_templates':attempts,'actual_guard':gresult})
  t_src=(R/'src/linux_842_template_supplied_compact_v1.hepta').read_bytes();needle=b'h_27:u64 = const() {"value":27}';assert t_src.count(needle)==1
  wrong=run(comp,input=t_src.replace(needle,b'h_27:u64 = const() {"value":26}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','--no-undefined','-Bsymbolic',at,d/'wrong.o','-o',d/'wrong.so')
  wl=ctypes.CDLL(str(d/'wrong.so'));wf=wl.native_linux_842_template_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  for (kind,arg,bit,olen,mode,initial,data,value),(want,output) in zip(rows,wants):
   if mode:continue
   buf=ctypes.create_string_buffer(initial,16);ip=ctypes.create_string_buffer(data,7);got=wf(ip,7,buf,16,kind|(arg<<8)|(bit<<16)|(olen<<24))
   if got!=want or buf.raw!=output:witness=[kind,arg,bit,olen];break
  assert witness is not None
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[47]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  assert sha(records)==prior['input_transcript_sha256'] and counts==prior['result_classes']
  proof=0
  for bit in range(8):
   for n in (3,5,6,8):
    for olen in range(9):
     bits=bit+n;ceil=(bits+7)//8
     assert 3<=bits<=15 and ceil in (1,2) and 0<=8*ceil-bits<8
     proof+=1
  report={'schema':'ordinary-842-template-supplied-compact-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'at_source_sha256':AT_SOURCE,'at_object_sha256':AT_OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_entry_calls':2*len(rows),'actual_original_C_calls':len(rows)*12,'result_classes':counts,'actual_old_typed_provider_calls_in_templates':attempts*2,'actual_old_template_calls':2*(len(rows)-counts['offset_rows']),'prior_receipt_sha256':sha(old_path.read_bytes()),'split_elimination_proof_states':proof,'compact_history':'First no-import alternate raw4208/16744 HOLD; final merged opcode/parameter head raw3920/15880 passes unchanged strict rule. Full typed original graph and failure retained.','native_profiles':native,'input_transcript_sha256':sha(records),'invalid_supplied_controls_per_order':7,'actual_missing_provider_exit':miss.returncode,'guard_source_sha256':sha(guard.read_bytes()),'compiled_wrong_opcode_object_sha256':sha(wrong),'wrong_opcode_witness':witness,'initial_compile_history':'Source starts from exact prior typed candidate and only substitutes the proved no-split leaf write and compact opcode/parameter head; no new export.','scope':'Four original special template code format value functions with counters disabled (original C explicitly observes no increments); local supplied seven bytes and numeric parameters, independently supplied offset bit writer and exact local scratch. No actual compressor, real counters, device, kernel state, actual network, or live kernel.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'original_profiles':12,'native_calls':report['actual_HIA_entry_calls'],'actual_original_C_calls':report['actual_original_C_calls'],'classes':counts,'old_provider_calls':attempts*2}))
if __name__=='__main__':main()
