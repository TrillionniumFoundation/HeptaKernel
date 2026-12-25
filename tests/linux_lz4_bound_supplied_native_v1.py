#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original LZ4 raw size arithmetic on true LP64/ILP32 targets, never allocation."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_lz4_supplied_scalar_native_v1.py';SOURCE='011b2a0a0cb5d3f323f848f1be0353e49b66e0174f47d4853da70a48a57f888d';OBJ='be7c7c62a5973afa3188b3925b358b6f6c9b4ee5bb65e8b9edfcd952607fce08'
def sha(x):return hashlib.sha256(x).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def value(n,w):
 mask=(1<<32)-1;return 0 if n&mask>0x7e000000 else (n+n//255+16)&mask
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(BASE.read_bytes())=='74b0364dd9fc2c555ef4a2372e63579d66b931c534972e7d99875c0c75c3116e';sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h=m.orig('include/linux/lz4.h');macro=h[h.index(b'#define LZ4_MAX_INPUT_SIZE'):h.index(b'\n#define LZ4_ACCELERATION_DEFAULT')];func=m.body(h,b'static inline int LZ4_compressBound(');exact=macro+b'\n'+func
 src=(R/'src/linux_lz4_bound_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_lz4_bound_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee';q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};pins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==pins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);M32=(1<<32)-1;M64=(1<<64)-1;LIM=0x7e000000
 low=sorted(set([0,1,2,254,255,256]+[LIM+i for i in range(-32,33)]+[M32-i for i in range(64)]+[rng.getrandbits(32) for _ in range(2048)]))
 high=sorted(set(low+[a+b for a in [1<<32,1<<40,1<<63,0xffffffff00000000] for b in [0,1,254,255,256,LIM-1,LIM,LIM+1,M32] if a+b<=M64]+[rng.getrandbits(64) for _ in range(2048)]+[M64]))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(exact+b'\n');fixture=R/'tests/fixtures/linux_lz4_scalar_v1/bound_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_lz4_compress_bound_supplied_v1;f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
  profiles=[];datahash={};nonzero_alias=sum(n>M32 and (n&M32)<=LIM and value(n,64)!=0 for n in high)
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   values=low if w==32 else high;rows=bytearray()
   for n in values:
    expected=value(n,w);assert f(n,w)==expected
    rows+=struct.pack('<QI',n,expected)
   datahash[target]=sha(rows);cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(values)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,neg in [('O0',['-O0'],0),('O2',['-O2'],0),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],0),('wrong_expected',['-O2'],1)]:
    b=bytearray(rows)
    if neg:b[8]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}';run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1;hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if neg else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
  assert f(1<<32,32)==1<<63 and f(0,16)==1<<63 and f(0,64)==16 and f(1<<32,64)==0x1010111
  needle=b'limit:u64 = const() {"value":2113929216}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'limit:u64 = const() {"value":2113929215}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','--no-undefined',d/'wrong.o','-o',d/'wrong.so');l=ctypes.CDLL(str(d/'wrong.so'));wf=l.native_linux_lz4_compress_bound_supplied_v1;wf.argtypes=[ctypes.c_uint64]*2;wf.restype=ctypes.c_uint64;assert wf(LIM,64)==0 and f(LIM,64)==0x7e7e7e8e
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_lz4_compress_bound_supplied_v1'};stack=sm.analyze(d/'native.so',1);assert stack['engineering_pass']==1
  guard=R/'tests/fixtures/linux_lz4_scalar_v1/bound_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2}
  out={'schema':'ordinary-lz4-bound-supplied-raw-size-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_header':m.PINS['include/linux/lz4.h'],'exact_macro_function_sha256':sha(exact),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':m.COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':pins,'fixture_sha256':sha(fixture.read_bytes()),'actual_original_target_profiles':profiles,'rows_32':len(low),'rows_64':len(high),'actual_HIA_calls':2*(len(low)+len(high)),'actual_original_C_calls':6*(len(low)+len(high)),'target_transcript_pins':datahash,'raw_64_undocumented_alias_nonzero_count':nonzero_alias,'raw_example_2pow32_return':0x1010111,'malformed_width_native_reject':2,'compiled_wrong_limit_object':sha(wrong),'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Explicit original raw size_t width arithmetic and actual C int return bits in 32/64 targets; documented valid <=0x7e000000 range and separate raw out-of-domain aliases retained. Above documented size result is not a usable allocation bound; never allocate or compress or act on actual sizes, no kernel state/production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','native_calls':out['actual_HIA_calls'],'original_C_calls':out['actual_original_C_calls'],'raw_aliases':nonzero_alias}))
if __name__=='__main__':main()
