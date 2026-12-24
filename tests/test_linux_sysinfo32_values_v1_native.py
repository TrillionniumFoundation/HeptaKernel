#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ILP32 already-copied sysinfo scaling slice, no actual system observation."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sysinfo32_values_v1 import author
U64=2**64-1;U32=2**32-1
FIELDS=(16,20,24,28,32,36,44,48)
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 t=lambda p:(linux/p).read_text();assert 'val->mem_unit = PAGE_SIZE;' in t('mm/show_mem.c') and 'PAGE_SIZE' in t('include/vdso/page.h') and 'CONFIG_PAGE_SHIFT' in t('include/vdso/page.h');s=t('kernel/sys.c');h=t('include/uapi/linux/sysinfo.h');start=s.index('mem_total = info->totalram + info->totalswap;',s.index('static int do_sysinfo('));end=s.index('\n}',start)+2;body=s[start:end];record=re.search(r'^struct sysinfo \{.*?^};',h,re.M|re.S).group()
 return '''typedef long __kernel_long_t;
typedef unsigned long __kernel_ulong_t;
typedef unsigned short __u16;
typedef unsigned int __u32;
_Static_assert(sizeof(long)==4,"ILP32");
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
'''+record+'''
_Static_assert(sizeof(struct sysinfo)==64&&__builtin_offsetof(struct sysinfo,totalram)==16&&__builtin_offsetof(struct sysinfo,totalswap)==32&&__builtin_offsetof(struct sysinfo,mem_unit)==52,"native32 layout");
static int original(struct sysinfo *info){unsigned long mem_total,sav_total;unsigned int mem_unit,bitcount;
'''+body

def model(data):
 x=bytearray(data);ram,swap=(struct.unpack_from('<I',data,i)[0] for i in (16,32));assert struct.unpack_from('<I',data,52)[0]==4096
 if ram+swap>0xfffff:return bytes(x)
 for off in FIELDS:struct.pack_into('<I',x,off,(struct.unpack_from('<I',data,off)[0]*4096)&U32)
 struct.pack_into('<I',x,52,1);return bytes(x)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();f=C.CDLL(str(so)).native_linux_sysinfo32_scale_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,o

def invoke(f,data,il=64,ol=64):
 i=C.create_string_buffer(b'\x51'*13+data+b'\x63'*16);o=C.create_string_buffer(b'\xa7'*96);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[77:]==ov[77:]
 if rc:assert v==ov
 return rc,v[13:77]
def prog(c,rows,negative,arch):
 lines=[]
 for i,r in enumerate(rows):
  out=bytearray(model(r))
  if i==0 and negative:out[0]^=1
  lines.append('{{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,out))))
 start=('void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n' if arch=='i386' else 'void _start(void){int result=evaluate();register int v0 __asm__("$2")=4001;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}\n')
 return c+'\nstruct row{unsigned char input[64],output[64];};\nstatic const struct row rows[]={\n'+'\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;memcpy(&x,rows[i].input,64);if(original(&x))return 1;for(unsigned j=0;j<64;j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}return 0;}
'''+start

def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--qemu-mipsel',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();a.qemu_i386=a.qemu_i386.resolve();root=a.mips_root.resolve();emu=a.qemu_mipsel.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sysinfo32-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='40be2a933d47494134ddc8947ce09c41af6ea29056a4e552da8e8cd8375f2229' and ident(a.qemu_i386.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443';source=(ROOT/'src/linux_sysinfo32_values_v1.hepta').read_bytes();assert source==author().encode();f,o=native(a.build,a.compiler,source,'native');rng=random.Random(409632);edge=(0,1,0xffffe,0xfffff,0x100000,0x100001,2**31-1,2**31,U32-1,U32);rows=[]
 def row(ram,swap):
  b=bytearray(rng.randbytes(64));struct.pack_into('<I',b,16,ram);struct.pack_into('<I',b,32,swap);struct.pack_into('<I',b,52,4096);return bytes(b)
 for ram in edge:
  for swap in edge:rows.append(row(ram,swap))
 for i in range(1024):rows.append(row(rng.getrandbits(19 if i%2 else 32),rng.getrandbits(19 if i%2 else 32)))
 digest=H.sha256();changed=0;unchanged=0;guards=0
 for r in rows:
  rc,v=invoke(f,r);assert rc==0 and v==model(r);digest.update(v);changed+=int(v!=r);unchanged+=int(v==r)
 for il,ol in ((0,64),(63,64),(65,64),(64,0),(64,63),(64,65)):
  assert invoke(f,rows[0],il,ol)[0]==U64-21;guards+=1
 for unit in (0,1,2,4095,4097,8192,U32):r=bytearray(rows[0]);struct.pack_into('<I',r,52,unit);assert invoke(f,bytes(r))[0]==U64-21;guards+=1
 refs={};c=code(a.linux_root)
 for arch in ('i386','mipsel'):
  flags=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if arch=='i386' else ['-mabi=32','-march=mips32r2','-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'];cc='gcc' if arch=='i386' else gcc
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=arch+'_'+opt+('_negative' if neg else '');src=a.build/(label+'.c');exe=a.build/label;src.write_text(prog(c,rows,neg,arch));run([cc,'-'+opt,*flags,src,'-o',exe],env=None if arch=='i386' else env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'little endian' in hdr and (b'Intel 80386' in hdr if arch=='i386' else b'MIPS' in hdr and b'o32' in hdr);rc=S.run([str(a.qemu_i386 if arch=='i386' else emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,before,after,r in [('sum_wrap','branch wraps unchanged(bi,bo) scale_or_not(bi,bo,fits)','branch wraps scale_or_not(bi,bo,fits) scale_or_not(bi,bo,fits)',row(U32,1)),('shift_limit','cap:u64 = const() {"value":1048575}','cap:u64 = const() {"value":1048576}',row(0x100000,0)),('wrong_shift','shift:u64 = const() {"value":12}','shift:u64 = const() {"value":11}',row(1,0)),('unit','one:u64 = const() {"value":1}','one:u64 = const() {"value":2}',row(1,0))]:
  mut=source.replace(before.encode(),after.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm,r)!=(0,model(r));mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'scaled':changed,'unscaled':unchanged,'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'physical_targets':'HOLD; real ELF32 i386 and MIPS O32 C under QEMU-user only','live_system_observation':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'scaled':changed,'unscaled':unchanged,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
