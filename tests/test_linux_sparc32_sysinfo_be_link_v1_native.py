#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real SPARC32 BE copied sysinfo record: exact pre-existing HIA providers."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S
from test_linux_sysinfo32_values_v1_native import ROOT,ident,run,code,U64,U32,FIELDS
BAD=2**63
OFFS=(*FIELDS,52)
STATUS=U64-21
def linked(d,compiler,source,endian,lock):
 d.mkdir(parents=True,exist_ok=True);s=d/'sysinfo.o';e=d/'endian.o'
 for obj,src,k in ((s,source,lock['sysinfo_object']),(e,endian,lock['endian_provider']['object'])):
  obj.write_bytes(run([compiler],input=src,env={'PATH':''}));assert ident(obj.read_bytes())==k and b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]) and not run(['nm','-u',obj]).strip()
 so=d/'provider.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,s,e]);lib=C.CDLL(str(so));fs={}
 for end in ('le','be'):
  fn=getattr(lib,f'native_linux_get_unaligned_{end}32_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];fn.restype=C.c_uint64;fs['get',end]=fn
  fn=getattr(lib,f'native_linux_put_unaligned_{end}32_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];fn.restype=C.c_uint64;fs['put',end]=fn
 fn=lib.native_linux_sysinfo32_scale_values_v1;fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64;fs['scale']=fn
 assert len(run(['nm','-D','--defined-only',so]).splitlines())==21
 return fs,so,s,e

def model(b):
 ram,swap=(struct.unpack_from('>I',b,i)[0] for i in (16,32))
 assert struct.unpack_from('>I',b,52)[0]==4096
 if ram+swap>0xfffff:return b
 x=bytearray(b)
 for i in FIELDS:struct.pack_into('>I',x,i,(struct.unpack_from('>I',b,i)[0]<<12)&U32)
 struct.pack_into('>I',x,52,1);return bytes(x)

def compose(f,raw,ol,wrong=False):
 # Stage byte copies only. All numeric reads, endian writes and original scale
 # are actual HIA calls. Other fields remain byte-identical by construction.
 if len(raw)!=64 or ol!=64:return STATUS,b'\xa7'*ol
 def buf(x):return C.create_string_buffer(b'\xa7'*7+x+b'\xa7'*9)
 src=buf(raw);normalized=buf(raw);mid=buf(b'\xa7'*64);dest=buf(raw)
 ptr=lambda b:C.addressof(b)+7
 for i in OFFS:
  n=f['get','le' if wrong else 'be'](ptr(src),64,i);assert n!=BAD
  assert f['put','le'](ptr(normalized),64,i,n)==0
 rc=f['scale'](ptr(normalized),64,ptr(mid),64)
 assert bytes(src)[7:71]==raw
 if rc:
  assert bytes(mid)[7:71]==b'\xa7'*64
  return rc,b'\xa7'*64
 for i in OFFS:
  n=f['get','le'](ptr(mid),64,i);assert n!=BAD and f['put','be'](ptr(dest),64,i,n)==0
 for x in (src,normalized,mid,dest):assert bytes(x)[:7]==b'\xa7'*7 and bytes(x)[71:]==b'\xa7'*9+b'\0'
 return 0,bytes(dest)[7:71]

def cprog(c,rows,negative):
 lines=[]
 for i,r in enumerate(rows):
  expected=bytearray(model(r))
  if negative and i==0:expected[0]^=1
  lines.append('{{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,expected))))
 return c+'\nstruct row{unsigned char input[64],output[64];};\nstatic const struct row rows[]={\n'+'\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;memcpy(&x,rows[i].input,64);if(original(&x))return 1;for(unsigned j=0;j<64;j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}return 0;}
void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','compiler','build','sparc-root','qemu-sparc','endian-source'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc32-sysinfo-be-link-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_existing_repository_inputs'].items())
 assert '#include <asm-generic/posix_types.h>' in (a.linux_root/'arch/sparc/include/uapi/asm/posix_types.h').read_text()
 assert '#ifndef __kernel_long_t' in (a.linux_root/'include/uapi/asm-generic/posix_types.h').read_text()
 assert 'select HAVE_PAGE_SIZE_4KB' in (a.linux_root/'arch/sparc/Kconfig').read_text().split('config SPARC32\n')[1].split('config SPARC64\n')[0]
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())['sha256']=='540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'
 endian=a.endian_source.read_bytes();assert ident(endian)==lock['endian_provider']['source']
 src=(ROOT/'src/linux_sysinfo32_values_v1.hepta').read_bytes()
 providers=[linked(a.build/n,compiler,src,endian,lock) for n in ('cold_a','cold_b')]
 assert all(providers[0][i].read_bytes()==providers[1][i].read_bytes() for i in (1,2,3))
 rng=random.Random(409632);edges=(0,1,0xffffe,0xfffff,0x100000,0x100001,2**31-1,2**31,U32-1,U32)
 def row(ram,swap):
  b=bytearray(rng.randbytes(64));struct.pack_into('>I',b,16,ram);struct.pack_into('>I',b,32,swap);struct.pack_into('>I',b,52,4096);return bytes(b)
 rows=[row(x,y) for x in edges for y in edges]+[row(rng.getrandbits(19 if i%2 else 32),rng.getrandbits(19 if i%2 else 32)) for i in range(1024)]
 digest=H.sha256();changed=0;guards=0
 for r in rows:
  want=model(r);changed+=int(r!=want)
  for f,*_ in providers:assert compose(f,r,64)==(0,want)
  digest.update(want)
 for f,*_ in providers:
  for il,ol in ((0,64),(63,64),(65,64),(64,0),(64,63),(64,65)):
   assert compose(f,bytes(il),ol)==(STATUS,b'\xa7'*ol);guards+=1
  for unit in (0,1,2,4095,4097,8192,U32):
   bad=bytearray(rows[0]);struct.pack_into('>I',bad,52,unit);assert compose(f,bytes(bad),64)==(STATUS,b'\xa7'*64);guards+=1
  assert compose(f,rows[0],64,wrong=True)==(STATUS,b'\xa7'*64)
 refs={};flags=['-m32','-mcpu=v8','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  name=opt+('_negative' if neg else '');p=a.build/(name+'.c');obj=a.build/(name+'.o');exe=a.build/name;p.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',p,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[name]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'cases_per_provider':len(rows),'scaled':changed,'unscaled':len(rows)-changed,'guards':guards,'wrong_endian_route_refused':True,'transcript_sha256':digest.hexdigest(),'provider':ident(providers[0][1].read_bytes()),'native_sysinfo_object':ident(providers[0][2].read_bytes()),'endian_object':ident(providers[0][3].read_bytes()),'originals':refs,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'new_hia_exports':0,'physical_target':'HOLD; SPARC32 BE C ELF32 QEMU-user only','scope':'explicit copied 4KiB input; no actual memory observation or selected kernel configuration','live_dispatch':False}
 (a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases_per_provider':len(rows),'scaled':changed,'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
