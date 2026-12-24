#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original LZ4HC hashPtr numerical helper C across four true ABI/endian profiles."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/lz4_scalar_locked'
PINS={'lib/lz4/lz4hc_compress.c':('91936dc3d14bca31752a361693380aad8eb3b98a','1bd9151a31bb1074e290729df8680e4138aa13944ae219f37114cf1e2d08aaf6'),'lib/lz4/lz4defs.h':('17277ec16919f3a554afc7d91ad515c493d745ca','38dc425247b3dd4d9b91a634407f973921f0d9bb67892c48e810e1cf323e1456'),'include/linux/lz4.h':('ad6042a718b5428792b795db7a8d4ad44c24a985','e8f8201156a05f9e01a20487c731d99b4914c2380b09f3e562c7aae234029f57')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='ceace753ee484fa7151bfc993f6b7ffa23037a2693f41e2c4c2c942704a1ce51';OBJ='17ef71469e8b04ecdc0228a0b6d70bf18b89a6c19e1c1fd064d669c1d466cd05';BAD=1<<63
MASK32=(1<<32)-1;MASK64=(1<<64)-1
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
def expected(data,be):return ((int.from_bytes(data[:4], 'big' if be else 'little')*2654435761)&MASK32)>>17
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,defs,h=(orig(p) for p in PINS)
 constants=b'\n'.join(next(l for l in f.splitlines() if l.startswith(m)) for f,m in [(defs,b'#define MINMATCH'),(h,b'#define LZ4HC_DICTIONARY_LOGSIZE'),(h,b'#define LZ4HC_HASH_LOG')])
 i=c.index(b'#define HASH_FUNCTION');macro=c[i:c.index(b'\n#define DELTANEXTU16',i)]
 code=constants+b'\n'+macro+b'\n'+body(defs,b'static FORCE_INLINE U32 LZ4_read32(')+b'\n'+body(c,b'static U32 LZ4HC_hashPtr(')
 src=(R/'src/linux_lz4hc_hash_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_lz4hc_hash_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);values=[0,1,2,0xff,0x100,1<<24,1<<31,MASK32,0x01020304,0x01000000]+[rng.getrandbits(32) for _ in range(1014)]
 rows=[v.to_bytes(4,'little') for v in values];assert len(rows)==1024
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_lz4hc_hash_v1/target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_lz4hc_hash_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  profiles=[];datahash={}
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   records=bytearray()
   for data in rows:
    want=expected(data,be)
    p=ctypes.create_string_buffer(b'\xa5'*16+data+b'\x73'*16,36);ptr=ctypes.addressof(p)+16;assert f(ptr,4,be)==want and p.raw==b'\xa5'*16+data+b'\x73'*16
    records+=struct.pack('<4sI',data,want)
   datahash[target]=sha(records)
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}','-DROWS=1024']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for n,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[4]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{n}.o';exe=f'{target}-{n}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,n,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':n,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
  p=ctypes.create_string_buffer(bytes(4));assert f(p,3,0)==BAD and f(p,4097,0)==BAD and f(p,4,2)==BAD and f(p,0,0)==BAD
  needle=b'prime:u32 = const() {"value":2654435761}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'prime:u32 = const() {"value":2654435763}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_lz4hc_hash_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=next(data.hex() for data in rows if wf(ctypes.create_string_buffer(data),4,0)!=expected(data,0));assert witness
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_lz4hc_hash_supplied_v1'};stack=sm.analyze(d/'native.so',1);assert stack['engineering_pass']==1
  guard=R/'tests/fixtures/linux_lz4hc_hash_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':4,'guard_faults':2}
  out={'schema':'ordinary-lz4hc-hash-supplied-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows_per_target':len(rows),'actual_HIA_calls':len(rows)*4,'actual_original_C_calls':len(rows)*12,'input_transcript_pins':datahash,'invalid_supplied_controls':4,'compiled_wrong_prime_object_sha256':sha(wrong),'wrong_prime_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'initial_compile_history':'Compiler rejected two early source versions with duplicate SSA variables; unique variable names corrected without altering arithmetic.','scope':'Exact LZ4HC_hashPtr on anonymous ordinary supplied four-byte local scratch values. 4 target original C ELF ABI/endian profiles; HIA x64 host only with explicit byte order. Distinct 15-bit result from standard LZ4 hash4 table size. No actual hash chains, compressor or decompressor, file, actual kernel pointer state, networking or integration.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','original_profiles':12,'native_calls':out['actual_HIA_calls'],'actual_original_C_calls':out['actual_original_C_calls']}))
if __name__=='__main__':main()
