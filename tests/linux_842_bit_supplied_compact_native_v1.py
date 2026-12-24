#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original 842 add_bits and split body with ordinary local padded value-only struct shim."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/842_bit_locked'
PINS={'lib/842/842_compress.c':('055356508d97c52f4231878403bc9b77e44d6f43','5fe4426f31a89fd1bc6094abdeeb9c93885519bffb1c09b9b507ed68e5bce21c'),'include/linux/math.h':('1e8fb3efbc8ce9099e11f43db6ff3088f1570e46','e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1'),'include/linux/bits.h':('b7509f15718e620d5508040e84c456c9ce96618f','6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c'),'include/uapi/linux/const.h':('565f309b9df8b158b8c5f91ccec25b55e957480d','806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='f66a0807d33c2268ae6ef56d789a220f3b38761a6c051cc0e0111a91c74cf21a';OBJ='91896b1ca160505411cd932bdd616c405e63e471f7adeaf1017ef7afe56ba56b';BAD=1<<63;MASK=(1<<64)-1
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (blob(b),sha(b))==PINS[p];return b
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def expected(d,n,bit,olen,initial):
 scratch=bytearray(initial);cursor=0;depthmax=0;splits=0
 def add(v,nn,depth):
  nonlocal cursor,bit,olen,depthmax,splits
  depthmax=max(depth,depthmax);bits=bit+nn
  if nn>64:return -22
  s=32 if bits>64 else 16 if olen<8 and 32<bits<=56 else 8 if olen<4 and 16<bits<=24 else 0
  if s:
   splits+=1
   if nn<=s:return -22
   status=add(v>>s,nn-s,depth+1)
   return status or add(v&((1<<s)-1),s,depth+1)
  rounded=(bits+7)//8
  if rounded>olen:return -28
  preserve=scratch[cursor]&((0xff<<(8-bit))&255)
  word=(v<<(8*rounded-bits))&MASK
  physical=1 if rounded<=1 else 2 if rounded<=2 else 4 if rounded<=4 else 8
  combined=(preserve<<(8*(physical-1)))|(word<<(8*(physical-max(1,rounded))))
  scratch[cursor:cursor+physical]=(combined&((1<<(8*physical))-1)).to_bytes(physical,'big')
  cursor+=bits//8;olen-=bits//8;bit=bits%8
  return 0
 status=add(d,n,1)
 return (status&255)|(cursor<<8)|(bit<<16)|(olen<<24),bytes(scratch),status,depthmax,splits
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,m,b,k=(orig(p) for p in PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP'),(b,b'#define GENMASK_TYPE('),(b,b'#define GENMASK_ULL(')])
 start=c.index(b'static u8 bmask[8]');end=c.index(b'\nstatic int add_template(',start);code=macros+b'\n'+c[start:end]
 src=(R/'src/linux_842_bit_supplied_compact_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_842_bit_supplied_compact_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for olen in range(9):
   for n in list(range(71))+[127,255]:
    mask=(1<<min(n,64))-1
    for d in (rng.getrandbits(64)&mask,rng.getrandbits(64)):
     rows.append((d,n,bit,olen,rng.randbytes(16)))
 for i in range(256):rows.append((rng.getrandbits(64),rng.randrange(256),rng.randrange(8),rng.randrange(9),rng.randbytes(16)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_842_bit_values_v1/target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_842_add_bits_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  old_source=(R/'src/linux_842_bit_supplied_values_v1.hepta').read_bytes();assert sha(old_source)=='1f2724d0255dfdff6a15e6f76d71edfee995f3b9c65039a8abc9ee689c480f91'
  old_object=run(comp,input=old_source,env={'PATH':''});assert sha(old_object)=='7eb782e935e1bfe29a3a08ec830356205e5369af211a01ecaac7589f74af9cf8'
  (d/'old.o').write_bytes(old_object);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'old.o','-o',d/'old.so')
  old_lib=ctypes.CDLL(str(d/'old.so'));old=old_lib.native_linux_842_add_bits_supplied_v1;old.argtypes=f.argtypes;old.restype=f.restype
  prior_path=R/'validation/native-linux-842-bit-values-v1-20261224/receipt.json';prior=json.loads(prior_path.read_bytes());assert sha(prior_path.read_bytes())=='07a11487b4fc69107b425787ebadc6d3a708278486a06fe598d88b1c5e77f82a'
  records=bytearray();counts={'success':0,'EINVAL':0,'ENOSPC_no_write':0,'ENOSPC_partial_write':0};maxdepth=0;splitrows=0
  for value,n,bit,olen,data in rows:
   want,output,status,depth,splits=expected(value,n,bit,olen,data);maxdepth=max(maxdepth,depth);splitrows+=bool(splits)
   cls='success' if status==0 else 'EINVAL' if status==-22 else 'ENOSPC_no_write' if output==data else 'ENOSPC_partial_write';counts[cls]+=1
   m=n|(bit<<8)|(olen<<16)
   out=ctypes.create_string_buffer(b'\xc1'*16+data+b'\x9d'*16,48);got=f(ctypes.addressof(out)+16,16,value,m)
   assert got==want and out.raw==b'\xc1'*16+output+b'\x9d'*16,(hex(value),n,bit,olen,hex(got),hex(want),out.raw[16:32].hex(),output.hex())
   before=ctypes.create_string_buffer(data,16);assert old(before,16,value,m)==got and before.raw==output
   records+=struct.pack('<QI16sQ16s',value,m,data,want,output)
  assert all(counts.values()) and maxdepth<=4 and sha(records)==prior['input_transcript_sha256'] and counts==prior['result_classes']
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[36]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  out=ctypes.create_string_buffer(b'\xa5'*16,16)
  for size,value,meta in [(15,0,0),(17,0,0),(16,0,8<<8),(16,0,9<<16),(16,0,1<<24)]:
   assert f(out,size,value,meta)==BAD and out.raw==b'\xa5'*16
  needle=b'v_255:u64 = const() {"value":255}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'v_255:u64 = const() {"value":254}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_842_add_bits_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  for data,n,bit,olen,initial in rows:
   want,output,*_=expected(data,n,bit,olen,initial);r=ctypes.create_string_buffer(initial,16)
   got=wf(r,16,data,n|(bit<<8)|(olen<<16))
   if got!=want or r.raw!=output:witness=[data,n,bit,olen];break
  assert witness is not None
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_842_add_bits_supplied_v1'};stack=sm.analyze(d/'native.so',1)
  guard=R/'tests/fixtures/linux_842_bit_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':22,'guard_faults':4}
  assert stack['engineering_pass']==1
  old_stack=sm.analyze(d/'old.so',1);assert old_stack==prior['static_stack'] and old_stack['engineering_hold']==1
  # Exhaustively verify split-domain algebra on every possible local bit and u8
  # n in the admitted <=64 leaf state. No original n<=s split reachable.
  split_proof=0;non_split_proof=0
  for bb in range(8):
   for nn in range(65):
    for ll in range(9):
     bits=bb+nn
     tail=32 if bits>64 else 16 if ll<8 and 32<bits<=56 else 8 if ll<4 and 16<bits<=24 else 0
     if tail:
      assert nn>tail and nn-tail>=1 and tail<=32;split_proof+=1
     else:
      ceil=(bits+7)//8;physical=1 if ceil<=1 else 2 if ceil<=2 else 4 if ceil<=4 else 8
      if ceil<=ll:
       assert 0<=(0 if bits==0 else physical*8-bits)<=63 and 8*(physical-1)<=56
       non_split_proof+=1
  report={'schema':'ordinary-842-bit-supplied-compact-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_calls':len(rows),'actual_old_same_ABI_calls':len(rows),'prior_receipt_sha256':sha(prior_path.read_bytes()),'old_static_stack':old_stack,'split_condition_proof_states':split_proof,'valid_leaf_shift_proof_states':non_split_proof,'alternate_structure':'Removed impossible n<=s split on supplied bit 0..7, merged zero-fill shifts, drop dead frame values, and after each emitted segment retain only remaining low bits (first raw data preserves all high bits). Mask shift <64 because any proper split leaves at least one bit processed; zero-width leaf remaining is zero. Initial compact attempt conservatively 16504 HOLD, final selected raw3952/15976. Old value/source/receipt preserved.','actual_original_C_calls':len(rows)*12,'result_classes':counts,'max_original_recursive_depth_observed':maxdepth,'original_rows_with_split':splitrows,'input_transcript_sha256':sha(records),'invalid_supplied_controls':5,'compiled_wrong_prefix_mask_object_sha256':sha(wrong),'wrong_mask_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'initial_target_history':'First x64 O0 C shim exited SIGSEGV because put_unaligned macro local out shadowed actual out argument; forced entry alignment alone did not resolve. Unique shim variable names made O0 pass but O2 exposed x86 freestanding entry alignment; force_align_arg_pointer then all original 12 profiles passed. No original body/arithmetic changed. Original conservative stack gate remains historical HOLD despite actual guard; alternate qualified independently.','scope':'Exact original add_bits/__split_add_bits bodies, original bmask/round_up/div and GENMASK numeric macros, reduced local struct shim with only out,olen,bit and padded scratch. Original raw d and n u8, bit 0..7, logical olen0..8. Physical trailing writes and partial error writes observed, no actual compression, dictionary, accelerator, device, live kernel or other state.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'original_profiles':12,'native_calls':report['actual_HIA_calls'],'actual_original_C_calls':report['actual_original_C_calls'],'classes':counts,'stack':stack['engineering_pass']}))
if __name__=='__main__':main()
