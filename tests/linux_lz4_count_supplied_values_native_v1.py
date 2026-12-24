#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original LZ4_count ordinary anonymous prefix arithmetic, actual typed existing provider."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_lz4_supplied_scalar_native_v1.py';SOURCE='71009dbed8841d028ff6f1b877e541e29655a8c982666e26a0d1569bcb7d3df5';OBJ='dacf0803f0453e99f1e88c3a1859e1ab2be3a9c8e69dfd368d9433df40baacc7';BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(BASE.read_bytes())=='74b0364dd9fc2c555ef4a2372e63579d66b931c534972e7d99875c0c75c3116e'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 c,defs,h=(m.orig(p) for p in m.PINS);arch=defs[defs.index(b'#if defined(CONFIG_64BIT)'):defs.index(b'/*-************************************\n *\tConstants')]
 code=arch+b'\n'+b'\n'.join(m.body(defs,x) for x in (b'static FORCE_INLINE U16 LZ4_read16(',b'static FORCE_INLINE U32 LZ4_read32(',b'static FORCE_INLINE size_t LZ4_read_ARCH(',b'static FORCE_INLINE unsigned int LZ4_NbCommonBytes(',b'static FORCE_INLINE unsigned int LZ4_count('))
 src=(R/'src/linux_lz4_count_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_lz4_count_supplied_values_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224)
 rows=[(n,first,rng.getrandbits(32),n%8,first%8) for n in range(65) for first in {0,n//2,n}]
 rows.extend((n,first,rng.getrandbits(32),first%8,n%8) for n in [127,128,129,255,256,257,4095,4096] for first in [0,1,3,4,7,8,n-1,n])
 rows.extend((n,rng.randrange(n+1),rng.getrandbits(32),rng.randrange(8),rng.randrange(8)) for n in [rng.randrange(4097) for _ in range(512)])
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_lz4_scalar_v1/count_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  def compile(b,name,pins):
   assert sha(b)==pins[0];o=run(comp,input=b,env={'PATH':''});assert sha(o)==pins[1] and o==run(comp,input=b,env={'PATH':''});p=d/(name+'.o');p.write_bytes(o);return p
  own=compile(src,'count',(SOURCE,OBJ));pb=(R/'src/linux_lz4_supplied_scalar_v1.hepta').read_bytes();provider=compile(pb,'scalar',(m.SOURCE,m.OBJ));rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_lz4_common_bytes_supplied_v1' in rel
  def linked(name,objects):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));f=l.native_linux_lz4_count_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return f,sha(so.read_bytes())
  native=[linked('forward',[own,provider]),linked('reverse',[provider,own])]
  miss=subprocess.run(['ld','-shared','--no-undefined',str(own),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode!=0
  records=bytearray()
  for n,first,seed,o1,o2 in rows:
   x=bytes((seed+i*53+(i>>2)*17)%256 for i in range(n));y=bytearray(x)
   if first<n:y[first]^=1
   assert next((i for i,(a,b) in enumerate(zip(x,y)) if a!=b),n)==first
   raw1=b'\xa5'*(16+o1)+x+b'\x73'*16;raw2=b'\xa5'*(16+o2)+y+b'\x73'*16;a0=ctypes.create_string_buffer(raw1,len(raw1));b0=ctypes.create_string_buffer(raw2,len(raw2))
   for f,_ in native:
    for profile in range(4):assert f(ctypes.addressof(a0)+16+o1,n,ctypes.addressof(b0)+16+o2,n,n,profile)==first
   assert a0.raw==raw1 and b0.raw==raw2;records+=struct.pack('<IIIBBI',n,first,seed,o1,o2,first)
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,neg in [('O0',['-O0'],0),('O2',['-O2'],0),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],0),('wrong_expected',['-O2'],1)]:
    data=bytearray(records)
    if neg:data[14]^=1
    (d/'rows.bin').write_bytes(data);o=f'{target}-{name}.o';exe=f'{target}-{name}';run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(data))==1;hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if neg else 0),(target,name,r.returncode,r.stderr);profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(data)})
  p=ctypes.create_string_buffer(bytes(8),8)
  for f,_ in native:
   for al,bl,n,profile in [(8,8,9,0),(7,8,8,0),(8,7,8,0),(8,8,4097,0),(8,8,8,4)]:assert f(p,al,p,bl,n,profile)==BAD
   assert f(None,0,None,0,0,0)==0
  needle=b'  offset:u64 = select(be,rev,b_i)';assert src.count(needle)==1;wr=src.replace(needle,b'  offset:u64 = select(be,b_i,rev)');wo=run(comp,input=wr,env={'PATH':''});(d/'wrong.o').write_bytes(wo);wf,_=linked('wrong',[d/'wrong.o',provider]);a0=ctypes.create_string_buffer(bytes(8),8);b0=ctypes.create_string_buffer(b'\1'+bytes(7),8);assert wf(a0,8,b0,8,8,0)!=0
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);stack=[]
  for order in ('forward','reverse'):
   so=d/(order+'.so');sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};st=sm.analyze(so,6);assert st['engineering_pass']==5;stack.append(st)
  guard=R/'tests/fixtures/linux_lz4_scalar_v1/count_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for order in ('forward','reverse'):
   exe='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',exe,cwd=d)
   g=json.loads(run(d/exe));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':30,'guard_faults':4},g;guards.append(g)
  out={'schema':'ordinary-lz4-count-supplied-values-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':m.COMP,'provider_source_and_object':[m.SOURCE,m.OBJ],'actual_PLT32_count':1,'missing_provider_exit':miss.returncode,'actual_linked_elf_sha256':[x[1] for x in native],'actual_original_target_profiles':profiles,'genuine_target_positive_profiles':12,'genuine_negative_controls':4,'rows_per_target':len(rows),'actual_original_C_calls':len(rows)*12,'actual_native_calls':len(rows)*8,'all_alignment_offsets':8,'independent_prefix_length_input_sha256':sha(records),'invalid_native_controls':10,'native_only_null_empty':2,'compiled_wrong_endianness_object':sha(wo),'static_stack_profiles':stack,'actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'outer_initial_history':'Initial all target C runs passed; host outer runner stopped before malformed controls on undefined Python BAD name, fixed constant and reran all exact C and HIA profiles.','scope':'Only two anonymous copied immutable byte views and explicit bounded n<=4096, profile width/endian mathematical prefix equality. Actual original C LZ4_count helper with locally padded backing to make original pInLimit-subtraction defined, actual target x64/i386/SPARC32/SPARC64 and exact unaligned-byte numeric shims; HIA never reads outside supplied view. No compressor/decompressor/file/match state/actual kernel/pointer/security or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':len(rows),'native_calls':out['actual_native_calls'],'original_C_calls':out['actual_original_C_calls']}))
if __name__=='__main__':main()
