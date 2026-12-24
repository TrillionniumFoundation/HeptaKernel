#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original raw u32 glyph numerical helpers, no actual drawing, allocation or device."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
import linux_font_glyph_rotate_supplied_native_v1 as base
R=Path(__file__).resolve().parents[1];PINS=base.PINS
COMP=base.COMP;SOURCE='fcfdde275ca3af15e195d2f8b59c30662d3d6e2f543f4aaf01c84026482720ca';OBJ='8c1ae1ddc564be762cbdddd45c0a1c91f2b8d76e13beabb6cb12206768b93bc0';BAD=base.BAD;MASK=(1<<32)-1
sha=base.sha;run=base.run;body=base.body;orig=base.orig
def expected(w,h,x,y,p):
 pitch=((w+7)&MASK)//8;size=(pitch*h)&MASK;bitpitch=(w+7)&(MASK-7)
 off=(x+y*p)&MASK;return pitch,size,bitpitch,off//8,128>>(off%8)
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,h,m,k=(orig(p) for p in PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP')])
 code=macros+b'\n'+body(h,b'static inline unsigned int font_glyph_pitch(')+b'\n'+body(h,b'static inline unsigned int font_glyph_size(')+b'\n'+body(c,b'static unsigned int font_glyph_bit_pitch(')+b'\n'+body(c,b'static unsigned int __font_glyph_pos(')
 src=(R/'src/linux_font_glyph_scalar_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_font_glyph_scalar_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);edge=list(range(18))+[31,32,63,64,127,128,255,256,65535,65536,1<<31]+list(range(MASK-16,MASK+1));rows=[]
 for w in edge:
  for h in edge:
   rows.append((w,h,rng.choice(edge),rng.choice(edge),rng.choice(edge)))
 for i in range(2048):rows.append(tuple(rng.getrandbits(32) for _ in range(5)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_font_glyph_values_v1/scalar_target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));fs=[]
  for n,arity in [('pitch',1),('size',2),('bit_pitch',1),('pos',3)]:
   f=getattr(l,'native_linux_font_glyph_'+n+'_supplied_v1');f.argtypes=[ctypes.c_uint64]*arity;f.restype=ctypes.c_uint64;fs.append(f)
  records=bytearray();wrap={'pitch':0,'size':0,'pos':0}
  for w,h,x,y,p in rows:
   a0,a1,a2,a3,a4=expected(w,h,x,y,p)
   assert fs[0](w)==a0 and fs[1](w,h)==a1 and fs[2](w)==a2 and fs[3](x,y,p)==a3|(a4<<32) and (a0*8)&MASK==a2
   wrap['pitch']+=w+7>MASK;wrap['size']+=a0*h>MASK;wrap['pos']+=x+y*p>MASK
   records+=struct.pack('<10I',w,h,x,y,p,a0,a1,a2,a3,a4)
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.','-DTARGET_WIDTH='+str(w),f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[20]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  bad=1<<32
  assert fs[0](bad)==BAD and fs[2](bad)==BAD and fs[1](bad,1)==BAD and fs[1](1,bad)==BAD and fs[3](bad,1,1)==BAD and fs[3](1,bad,1)==BAD and fs[3](1,1,bad)==BAD
  needle=b'q_128:u32 = const() {"value":128}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'q_128:u32 = const() {"value":64}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_font_glyph_pos_supplied_v1;wf.argtypes=fs[3].argtypes;wf.restype=fs[3].restype
  witness=next((x,y,p) for w,h,x,y,p in rows if wf(x,y,p)!=fs[3](x,y,p))
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_font_glyph_'+n+'_supplied_v1' for n in ('pitch','size','bit_pitch','pos')};stack=sm.analyze(d/'native.so',4);assert stack['engineering_pass']==4
  guard=R/'tests/fixtures/linux_font_glyph_values_v1/scalar_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2}
  report={'schema':'ordinary-font-glyph-scalar-supplied-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_calls':4*len(rows),'actual_original_C_calls':len(rows)*4*12,'raw_wrapping_rows':wrap,'input_transcript_sha256':sha(records),'invalid_supplied_controls':7,'compiled_wrong_source_mask_object_sha256':sha(wrong),'wrong_mask_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Four original raw unsigned scalar font geometry helpers, full represented u32 mathematical values including wrap; packed byte offset + bit mask are numerical values only, never used as actual pointers or allocation sizes. No font display, console, device, resource, real memory, live kernel or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'native_calls':report['actual_HIA_calls'],'actual_original_C_calls':report['actual_original_C_calls'],'raw_wrap':wrap}))
if __name__=='__main__':main()
