#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original three glyph rotations on anonymous synthetic matrices across four ABI/endian targets."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/font_glyph_locked'
PINS={'lib/fonts/font_rotate.c':('275406008823b6194a768646063b6aa49aaa96f4','78bc7e73d9e4dcfc5ba43c72e44b96d69e4781d92082dd24f5e3f4fd2c3dbf64'),'include/linux/font.h':('5e1cf9830084d51c9e477666e54b0d934b5cb6ad','f5b132c19eb697395e8817e41f9617c189c88bb9ab40770b7caead39e3bc2ede'),'include/linux/math.h':('1e8fb3efbc8ce9099e11f43db6ff3088f1570e46','e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1'),'include/uapi/linux/const.h':('565f309b9df8b158b8c5f91ccec25b55e957480d','806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='b1b92b46506cc036e772617f0f2d6800a191814dd6685dbc5db2e4dc119ef06f';OBJ='1d6d37a1dae58a69e033cc0fb3b099c972782243416a20cbf570ca61c4085628';BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (blob(b),sha(b))==PINS[p];return b
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def body(b,m):
 i=b.index(m);return b[i:b.index(b'\n}',i)+2]
def dims(w,h,mode):return (w,h) if mode==1 else (h,w)
def extent(w,h):return ((w+7)//8)*h
def expected(data,w,h,mode):
 # Forward original coordinate rule, independent of HIA inverse output-byte traversal.
 ow,oh=dims(w,h,mode);ip=(w+7)//8;op=(ow+7)//8;buf=bytearray(op*oh)
 for y in range(h):
  for x in range(w):
   if not data[y*ip+x//8]&(128>>(x%8)):continue
   if mode==0:xx,yy=h-1-y,x
   elif mode==1:xx,yy=w-1-x,h-1-y
   else:xx,yy=y,w-1-x
   buf[yy*op+xx//8]|=128>>(xx%8)
 return bytes(buf)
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
 start=c.index(b'static unsigned int font_glyph_bit_pitch(');end=c.index(b'EXPORT_SYMBOL_GPL(font_glyph_rotate_270);',start)+len(b'EXPORT_SYMBOL_GPL(font_glyph_rotate_270);')
 code=macros+b'\n'+body(h,b'static inline unsigned int font_glyph_pitch(')+b'\n'+body(h,b'static inline unsigned int font_glyph_size(')+b'\n'+c[start:end]
 src=(R/'src/linux_font_glyph_rotate_supplied_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_font_glyph_rotate_supplied_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 rng=random.Random(20261224);rows=[]
 edge=[0,1,7,8,9,15,16,17,31,32,33,63,64];shapes={(w,h) for w in range(18) for h in range(18)}|{(w,h) for w in edge for h in edge}|{(rng.randrange(65),rng.randrange(65)) for _ in range(128)}
 for i,(w,h) in enumerate(sorted(shapes)):
  for mode in range(3):
   p=(i+mode)%4;data=bytes(512) if p==0 else bytes([255])*512 if p==1 else bytes([0x55,0xaa])*256 if p==2 else rng.randbytes(512)
   rows.append((w,h,mode,data))
 for w,h in [(1,1),(7,9),(8,8),(9,7),(16,16)]:
  pitch=(w+7)//8
  for y in range(h):
   for x in range(w):
    data=bytearray(512);data[y*pitch+x//8]=128>>(x%8)
    for mode in range(3):rows.append((w,h,mode,bytes(data)))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_font_glyph_values_v1/target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_font_glyph_rotate_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  records=bytearray();padding_rows=zero_rows=0
  def rotate(data,w,h,mode):
   iw=extent(w,h);ow,oh=dims(w,h,mode);outputlen=extent(ow,oh);inp=ctypes.create_string_buffer(b'\xc1'*16+data+b'\x9d'*16,544);out=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*512+b'\x8c'*16,544)
   want=expected(data,w,h,mode);got=f(ctypes.addressof(inp)+16,iw,ctypes.addressof(out)+16,outputlen,w|(h<<8)|(mode<<16))
   assert got==outputlen and out.raw==b'\x73'*16+want+b'\xa5'*(512-outputlen)+b'\x8c'*16 and inp.raw==b'\xc1'*16+data+b'\x9d'*16,(w,h,mode,got,outputlen)
   return want
  for w,h,mode,data in rows:
   result=rotate(data,w,h,mode);padding_rows+=bool(w%8 and h);zero_rows+=bool(w==0 or h==0)
   records+=struct.pack('<I512s512s',w|(h<<8)|(mode<<16),data,result+b'\xa5'*(512-len(result)))
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[516]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  # Independent 90^4 and 90->270 compositions reproduce visible input,
  # with original padding discarded. Every intermediate output remains checked.
  composed=0
  for w,h in sorted(shapes)[::4]:
   data=rng.randbytes(512);padded=bytearray(data[:extent(w,h)])
   if w%8:
    for y in range(h):padded[y*((w+7)//8)+(w//8)]&=(255<<(8-w%8))&255
   current=data;cw,ch=w,h
   for _ in range(4):
    result=rotate(current,cw,ch,0);cw,ch=ch,cw;current=result+bytes(512-len(result));composed+=1
   assert current[:len(padded)]==padded
   result=rotate(data,w,h,0);composed+=1;back=rotate(result+bytes(512-len(result)),h,w,2);composed+=1;assert back==padded
  inp=ctypes.create_string_buffer(512);out=ctypes.create_string_buffer(b'\xa5'*512,512)
  for il,ol,m in [(0,0,65),(0,0,65<<8),(0,0,3<<16),(0,0,1<<24),(1,0,1|(1<<8)),(0,1,1|(1<<8)),(2,1,1|(1<<8)),(1,2,1|(1<<8))]:
   assert f(inp,il,out,ol,m)==BAD and out.raw==b'\xa5'*512
  needle=b'j_128:u64 = const() {"value":128}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'j_128:u64 = const() {"value":64}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');lib=ctypes.CDLL(str(d/'wrong.so'));wf=lib.native_linux_font_glyph_rotate_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  witness=None
  for w,h,mode,data in rows:
   want=expected(data,w,h,mode);p=ctypes.create_string_buffer(data,512);r=ctypes.create_string_buffer(b'\xa5'*512,512);got=wf(p,extent(w,h),r,len(want),w|(h<<8)|(mode<<16))
   if got!=len(want) or r.raw[:len(want)]!=want:witness=[w,h,mode];break
  assert witness is not None
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_font_glyph_rotate_supplied_v1'};stack=sm.analyze(d/'native.so',1);assert stack['engineering_pass']==1
  guard=R/'tests/fixtures/linux_font_glyph_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':22,'guard_faults':7}
  report={'schema':'ordinary-font-glyph-rotate-supplied-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_calls':len(rows),'actual_original_C_calls':len(rows)*12,'distinct_geometry_shapes':len(shapes),'one_hot_rows':len(rows)-3*len(shapes),'zero_dimension_rows':zero_rows,'input_padding_rows':padding_rows,'actual_composition_calls':composed,'input_transcript_sha256':sha(records),'invalid_supplied_controls':8,'compiled_wrong_source_mask_object_sha256':sha(wrong),'wrong_mask_witness':witness,'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Three exact original standalone glyph rotation routines on synthetic anonymous packed bit matrices 0..64 each dimension, arbitrary padding and caller-owned disjoint output. One mode HIA export, no actual font display, device, allocation, console, live system or kernel integration.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'original_profiles':12,'native_calls':report['actual_HIA_calls'],'actual_original_C_calls':report['actual_original_C_calls'],'composition':composed}))
if __name__=='__main__':main()
