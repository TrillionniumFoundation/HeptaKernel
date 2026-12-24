#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original single sequence encoding with anonymous padded local scratch; no compressor state."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/lz4_scalar_locked'
PINS={'lib/lz4/lz4hc_compress.c':('91936dc3d14bca31752a361693380aad8eb3b98a','1bd9151a31bb1074e290729df8680e4138aa13944ae219f37114cf1e2d08aaf6'),'lib/lz4/lz4defs.h':('17277ec16919f3a554afc7d91ad515c493d745ca','38dc425247b3dd4d9b91a634407f973921f0d9bb67892c48e810e1cf323e1456'),'include/linux/lz4.h':('ad6042a718b5428792b795db7a8d4ad44c24a985','e8f8201156a05f9e01a20487c731d99b4914c2380b09f3e562c7aae234029f57')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='567dc18051cf748367acacbc59c29be4c0acb27e530610b40e478b592887abf6';OBJ='79c7c12ec5640473a0882ecc5335dec5bba8256fb11b1d47319a2380fa444068';BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (blob(b),sha(b))==PINS[p];return b
def body(b,m):
 i=b.index(m);return b[i:b.index(b'\n}',i)+2]
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def expected(lit,ml,dist,lim,flag,data):
 # Independent constructive transcript including original wild-copy physical tail.
 out=bytearray(b'\xa5'*2048)
 if flag and lim<lit+(lit//256)+9:return 257,bytes(out),'first_fail'
 ext=lambda x: bytes([255])*(x//255)+bytes([x%255])
 length_bytes=ext(lit-15) if lit>=15 else b''
 out[0]=min(lit,15)*16
 out[1:1+len(length_bytes)]=length_bytes
 op=1+len(length_bytes)
 n=max(8,((lit+7)//8)*8)
 out[op:op+n]=data[:n]
 op+=lit
 out[op:op+2]=dist.to_bytes(2,'little')
 op+=2
 excess=ml-4
 if flag and lim<op+excess//256+6:return 1|(op<<8),bytes(out),'second_fail'
 out[0]+=min(excess,15)
 tail=ext(excess-15) if excess>=15 else b''
 out[op:op+len(tail)]=tail
 op+=len(tail)
 return (op<<8)|(ml<<24),bytes(out),'success'
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,defs,h=(orig(p) for p in PINS)
 arch=defs[defs.index(b'#if defined(CONFIG_64BIT)'):defs.index(b'/*-************************************\n *\tConstants')]
 constants=b'\n'.join(next(l for l in defs.splitlines() if l.startswith(m)) for m in (b'#define MINMATCH',b'#define LASTLITERALS',b'#define ML_BITS',b'#define ML_MASK',b'#define RUN_BITS',b'#define RUN_MASK'))
 enum=next(l for l in defs.splitlines() if b'limitedOutput_directive;' in l)
 code=arch+b'\n'+constants+b'\n'+enum+b'\n'+b'\n'.join(body(defs,x) for x in (b'static FORCE_INLINE void LZ4_writeLE16(',b'static FORCE_INLINE void LZ4_copy8(',b'static FORCE_INLINE void LZ4_wildCopy('))+b'\n'+body(c,b'static FORCE_INLINE int LZ4HC_encodeSequence(')
 src=(R/'src/linux_lz4hc_sequence_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_lz4hc_sequence_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);rows=[]
 literals=[0,1,7,8,9,14,15,16,254,255,256,269,270,271,509,510,511,524,525,526,1023,1024]
 matches=[4,18,19,20,258,259,273,274,275,528,529,530,784,1024,4096]
 for lit in literals:
  for ml in matches:
   first=lit+(lit//256)+9;op=1+(0 if lit<15 else 1+(lit-15)//255)+lit+2;second=op+(ml-4)//256+6
   for flag,limit in [(0,0),(1,first-1),(1,max(first,second-1)),(1,max(first,second))]:
    rows.append((lit,ml,rng.choice([1,255,256,257,32768,65535]),limit,flag,rng.randbytes(1032)))
 for i in range(128):
  rows.append((rng.randrange(1025),rng.randrange(4,4097),rng.randrange(1,65536),rng.randrange(2049),rng.randrange(2),rng.randbytes(1032)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_lz4hc_sequence_v1/target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_lz4hc_sequence_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  records=bytearray();counts={'success':0,'first_fail':0,'second_fail':0}
  for lit,ml,dist,lim,flag,data in rows:
   want,output,status=expected(lit,ml,dist,lim,flag,data);counts[status]+=1
   inp=ctypes.create_string_buffer(b'\xfa'*16+data+b'\x27'*16,1064);out=ctypes.create_string_buffer(b'\xc1'*16+b'\xa5'*2048+b'\x9d'*16,2080)
   got=f(ctypes.addressof(inp)+16,1032,ctypes.addressof(out)+16,2048,lit|(ml<<32),dist|(lim<<16)|(flag<<32))
   assert got==want and out.raw==b'\xc1'*16+output+b'\x9d'*16 and inp.raw==b'\xfa'*16+data+b'\x27'*16,(lit,ml,dist,lim,flag,got,want)
   records+=struct.pack('<5I1032sQ2048s',lit,ml,dist,lim,flag,data,want,output)
  assert all(counts.values())
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for n,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[1060]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{n}.o';exe=f'{target}-{n}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,n,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':n,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  inp=ctypes.create_string_buffer(1032);out=ctypes.create_string_buffer(b'\xa5'*2048,2048)
  for il,ol,ls,meta in [(1031,2048,4<<32,1),(1032,2047,4<<32,1),(1032,2048,1025|(4<<32),1),(1032,2048,3<<32,1),(1032,2048,4097<<32,1),(1032,2048,4<<32,0),(1032,2048,4<<32,1|(2049<<16)),(1032,2048,4<<32,1|(2<<32))]:
   assert f(inp,il,out,ol,ls,meta)==BAD and out.raw==b'\xa5'*2048
  needle=b'c_mask:u64 = const() {"value":18446744073709551608}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'c_mask:u64 = const() {"value":18446744073709551600}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_lz4hc_sequence_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  # This altered loop can under-copy, but always executes its first byte.
  for lit,ml,dist,lim,flag,data in rows:
   want,output,status=expected(lit,ml,dist,lim,flag,data);p=ctypes.create_string_buffer(data);r=ctypes.create_string_buffer(b'\xa5'*2048,2048)
   got=wf(p,1032,r,2048,lit|(ml<<32),dist|(lim<<16)|(flag<<32))
   if got!=want or r.raw!=output:witness=[lit,ml,dist,lim,flag];break
  assert witness is not None
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_lz4hc_sequence_supplied_v1'};stack=sm.analyze(d/'native.so',1)
  guard=R/'tests/fixtures/linux_lz4hc_sequence_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':7}
  assert stack['engineering_pass']==1
  out={'schema':'ordinary-lz4hc-sequence-supplied-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_calls':len(rows),'actual_original_C_calls':len(rows)*12,'result_classes':counts,'input_transcript_sha256':sha(records),'invalid_supplied_controls':8,'compiled_wrong_copy_rounding_object_sha256':sha(wrong),'wrong_rounding_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Single original LZ4HC_encodeSequence bounded format encode on supplied anonymous padded byte literals, numerical offset and explicit match lengths only; exact physical scratch writes including wildCopy trailing bytes, partial output second rejection, no actual compression matching/state or general compress/decompress, no actual kernel integration.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':out['status'],'original_profiles':12,'native_calls':out['actual_HIA_calls'],'actual_original_C_calls':out['actual_original_C_calls'],'classes':counts,'stack':stack['engineering_pass']}))
if __name__=='__main__':main()
