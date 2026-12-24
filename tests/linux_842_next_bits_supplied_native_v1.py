#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 next_bits and split extraction on anonymous padded bytes; no decoder or actual system."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,resource,struct,subprocess,sys,tempfile
from pathlib import Path
import linux_842_bit_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];REF=base.REF;PINS=dict(base.PINS)
del PINS['lib/842/842_compress.c']
PINS['lib/842/842_decompress.c']=('45a9815abd637f081dd0cf7e83881d646379dbdd','c1302332760341c90d09021078433bc0611defeece6e9243f2ac50cbfed0cf36')
COMP=base.COMP;SOURCE='ddc77a3d5500b012eb77827ac2dd5c7e99f411481f1bc41b4e5ed4e4322adc36';OBJ='dbed1014769b585c420f18320827675c66ac270a02c13a220d95032b94a40e1f';BAD=1<<63
sha=base.sha;run=base.run
def orig(p):
 b=(REF/p).read_bytes();assert (base.blob(b),sha(b))==PINS[p];return b
def expected(data,n,bit,ilen,initial):
 assert n>0
 cursor=0;split=0
 def read(nn):
  nonlocal cursor,bit,ilen,split
  if nn>64:return -22,0
  bits=bit+nn
  s=32 if bits>64 else 16 if ilen<8 and 32<bits<=56 else 8 if ilen<4 and 16<bits<=24 else 0
  if s:
   split+=1;assert nn>s
   r,v=read(nn-s)
   if r:return r,0
   r,w=read(s)
   if r:return r,0
   return 0,(v<<s)|w
  ceil=(bits+7)//8
  if ceil>ilen:return -75,0
  value=(int.from_bytes(data[cursor:cursor+ceil],'big')>>(8*ceil-bits))&((1<<nn)-1)
  cursor+=bits//8;ilen-=bits//8;bit=bits%8
  return 0,value
 status,value=read(n)
 return (status&255)|(cursor<<8)|(bit<<16)|(ilen<<24),(initial if status else value),status,split
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 m,b,k,c=(orig(p) for p in PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP'),(b,b'#define GENMASK_TYPE('),(b,b'#define GENMASK_ULL(')])
 start=c.index(b'static int next_bits(');end=c.index(b'\nstatic int do_data(',start);code=macros+b'\n'+c[start:end]
 src=(R/'src/linux_842_next_bits_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_842_next_bits_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for ilen in range(9):
   for n in list(range(1,72))+[127,255]:
    for _ in range(2):rows.append((n,bit,ilen,rng.randbytes(16),rng.getrandbits(64)))
 for i in range(256):rows.append((rng.randrange(1,256),rng.randrange(8),rng.randrange(9),rng.randbytes(16),rng.getrandbits(64)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_842_bit_values_v1/next_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_842_next_bits_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  records=bytearray();counts={'success':0,'EINVAL':0,'EOVERFLOW_unchanged_cursor':0,'EOVERFLOW_advanced_cursor':0};splitrows=0
  for n,bit,ilen,data,initial in rows:
   want,value,status,splits=expected(data,n,bit,ilen,initial);splitrows+=bool(splits);cls='success' if status==0 else 'EINVAL' if status==-22 else 'EOVERFLOW_advanced_cursor' if (want>>8)&255 else 'EOVERFLOW_unchanged_cursor';counts[cls]+=1
   m=n|(bit<<8)|(ilen<<16);ip=ctypes.create_string_buffer(b'\x73'*16+data+b'\x8c'*16,48);out=ctypes.create_string_buffer(b'\xc1'*16+initial.to_bytes(8,'little')+b'\x9d'*16,40)
   got=f(ctypes.addressof(ip)+16,16,ctypes.addressof(out)+16,8,m)
   assert got==want and out.raw==b'\xc1'*16+value.to_bytes(8,'little')+b'\x9d'*16 and ip.raw==b'\x73'*16+data+b'\x8c'*16,(n,bit,ilen,hex(got),hex(want),out.raw[16:24].hex(),hex(value))
   records+=struct.pack('<I16sQQQ',m,data,initial,want,value)
  assert all(counts.values())
  profiles=[];ub=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[36]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,f'-DROWS={len(rows)}',*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
   # Original n=0 reaches GENMASK_ULL(-1,0): true UB control, never accepted by candidate.
   (d/'rows.bin').write_bytes(struct.pack('<I16sQQQ',8<<16,bytes(range(16)),0xaa,0,0));o=f'{target}-zero.o';exe=f'{target}-zero'
   run(cc,*flags,'-DROWS=1','-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error','-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
   args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode not in (0,2,3),(target,r.returncode,r.stderr)
   ub.append({'target':target,'exit':r.returncode,'elf_sha256':sha((d/exe).read_bytes())});(d/o).unlink();(d/exe).unlink()
  ip=ctypes.create_string_buffer(16);out=ctypes.create_string_buffer(b'\xa5'*8,8)
  for il,ol,m in [(15,8,1),(16,7,1),(16,8,1|(8<<8)),(16,8,1|(9<<16)),(16,8,1|(1<<24)),(16,8,8<<16)]:
   assert f(ip,il,out,ol,m)==BAD and out.raw==b'\xa5'*8
  needle=b'j_mask:u64 = int.sub.wrap(j_mask0,j_one)';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'j_mask:u64 = int.sub.wrap(j_mask0,j_3)'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_842_next_bits_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  for n,bit,ilen,data,initial in rows:
   want,value,*_=expected(data,n,bit,ilen,initial);r=ctypes.create_string_buffer(initial.to_bytes(8,'little'),8);p=ctypes.create_string_buffer(data,16)
   got=wf(p,16,r,8,n|(bit<<8)|(ilen<<16))
   if got!=want or r.raw!=value.to_bytes(8,'little'):witness=[n,bit,ilen];break
  assert witness is not None
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_842_next_bits_supplied_v1'};stack=sm.analyze(d/'native.so',1);assert stack['engineering_pass']==1
  guard=R/'tests/fixtures/linux_842_bit_values_v1/next_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':24,'guard_faults':7}
  report={'schema':'ordinary-842-next-bits-supplied-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'original_n0_UBSan_controls':ub,'actual_rows':len(rows),'actual_HIA_calls':len(rows),'actual_original_C_calls':len(rows)*12,'result_classes':counts,'original_rows_with_split':splitrows,'input_transcript_sha256':sha(records),'invalid_supplied_controls':6,'compiled_wrong_mask_object_sha256':sha(wrong),'wrong_mask_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'initial_target_history':'Initial x64 O0 crashed because the isolated get_unaligned shim local in shadowed the original in argument; unique shim names corrected only the adapter. Original bodies unchanged; four actual n=0 UB traps retained.','scope':'Exact original next_bits/__split_next_bits bodies and numeric macros; reduced original in/ilen/bit local struct shim with padded anonymous bytes. n 1..255, bit 0..7, ilen 0..8, exact original value/status/partial cursor, n0 original undefined and wrapper rejects. No actual decoder, index, dictionary, device or kernel state.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'original_profiles':12,'native_calls':report['actual_HIA_calls'],'actual_original_C_calls':report['actual_original_C_calls'],'classes':counts,'ub':ub}))
if __name__=='__main__':main()
