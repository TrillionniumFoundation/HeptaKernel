#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original UAPI type shape probe; no calls into kernel or target runtime."""
import argparse,hashlib as H,json,os,pathlib as P,re,subprocess as S
def iv(p):
 b=p.read_bytes();return dict(bytes=len(b),sha256=H.sha256(b).hexdigest(),git_blob_sha1=H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def run(args,**kw):return S.run([str(x) for x in args],stdout=S.PIPE,stderr=S.PIPE,check=True,**kw).stdout
FIELDS=['long_width','pointer_width','target_BE','kernel_long_width','kernel_ulong_width','daddr_width','daddr_signed','ino_width','ino_signed','old_timeval_width','old_timeval_alignment','old_timeval_sec_width','old_timeval_usec_width','old_timeval_sec_offset','old_timeval_usec_offset','arch_old_timeval_override']
def build(a):
 root=a.uapi_root.resolve();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False)
 generic=root/'include/uapi/linux/time_types.h';s=generic.read_text();start=s.index('#ifndef __kernel_old_timeval');end=s.index('#endif',start)+len('#endif')
 guard=s[start:end]
 code='''#include <asm/posix_types.h>
#ifdef __kernel_old_timeval
#define ACTUAL_ARCH_OVERRIDE 1
#else
#define ACTUAL_ARCH_OVERRIDE 0
#endif
'''+guard+'''
#define SIGNED(T) (((T)-1)<(T)0)
#define WIDTH(T) sizeof(T)
#define OFF(T,F) __builtin_offsetof(T,F)
const unsigned char legacy_layout[] __attribute__((section(".hepta_abi"),used))={
 sizeof(long),sizeof(void*),__BYTE_ORDER__==__ORDER_BIG_ENDIAN__,
 WIDTH(__kernel_long_t),WIDTH(__kernel_ulong_t),WIDTH(__kernel_daddr_t),SIGNED(__kernel_daddr_t),
 WIDTH(__kernel_ino_t),SIGNED(__kernel_ino_t),
 WIDTH(struct __kernel_old_timeval),__alignof__(struct __kernel_old_timeval),
 sizeof(((struct __kernel_old_timeval*)0)->tv_sec),sizeof(((struct __kernel_old_timeval*)0)->tv_usec),
 OFF(struct __kernel_old_timeval,tv_sec),OFF(struct __kernel_old_timeval,tv_usec),ACTUAL_ARCH_OVERRIDE};
'''
 p=d/'layout.c';p.write_text(code)
 pro=[('x86_64','x86',a.host_gcc.resolve(),['-m64'],None),('i386','x86',a.host_gcc.resolve(),['-m32'],None),('x32','x86',a.host_gcc.resolve(),['-mx32'],None)]
 p2=a.cross2_root.resolve();p3=a.cross3_root.resolve()
 for name,flags in [('mips_o32',['-mabi=32','-march=mips32r2']),('mips_n32',['-mabi=n32','-march=mips64r2']),('mips_n64',['-mabi=64','-march=mips64r2'])]:pro.append((name,'mips',p2/'usr/bin/mips64el-linux-gnuabi64-gcc-14',flags,p2))
 pro += [('sparc32','sparc',p3/'usr/bin/sparc64-linux-gnu-gcc-14',['-m32'],p3),('sparc64','sparc',p3/'usr/bin/sparc64-linux-gnu-gcc-14',['-m64'],p3),('alpha','alpha',p3/'usr/bin/alpha-linux-gnu-gcc-14',[],p3),('s390x','s390',p2/'usr/bin/s390x-linux-gnu-gcc-14',['-m64'],p2)]
 out={}
 for name,arch,gcc,flags,toolroot in pro:
  env=None if toolroot is None else dict(os.environ,PATH=str(toolroot/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(toolroot/'usr/lib/x86_64-linux-gnu'))
  argv=[gcc,*flags,'-ffreestanding','-fno-builtin','-nostdinc','-I'+str(root/'arch'/arch/'include/uapi'),'-I'+str(root/'include/uapi')]
  o=d/(name+'.o');run([*argv,'-c',p,'-o',o],env=env)
  hdr=run(['readelf','-Wh',o]).decode();expected_machine={'x86_64':'Advanced Micro Devices X86-64','i386':'Intel 80386','x32':'Advanced Micro Devices X86-64','mips_o32':'MIPS','mips_n32':'MIPS','mips_n64':'MIPS','sparc32':'Sparc','sparc64':'Sparc','alpha':'Alpha','s390x':'IBM S/390'}[name]
  assert expected_machine in hdr and 'REL (Relocatable file)' in hdr
  expected_bits=32 if name in ('i386','x32','mips_o32','mips_n32','sparc32') else 64
  assert 'ELF'+str(expected_bits) in hdr
  if name=='mips_n32':assert 'abi2' in hdr
  lines=run(['readelf','-Wx','.hepta_abi',o]).decode().splitlines()
  chunks=[]
  for line in lines:
   tok=line.split()
   if tok and re.fullmatch(r"0x[0-9a-f]+",tok[0]):
    for v in tok[1:5]:
     if re.fullmatch(r"[0-9a-f]{8}",v):chunks.append(v)
     else:break
  data=bytes.fromhex(''.join(chunks));assert len(data)==len(FIELDS),(name,lines,data)
  fields=dict(zip(FIELDS,data));assert fields['target_BE']==int(name.startswith('sparc') or name=='s390x')
  assert fields['old_timeval_usec_offset']+fields['old_timeval_usec_width']<=fields['old_timeval_width']
  # Ask original preprocessor for exact tracked header dependency closure.
  dep=run([*argv,'-M',p],env=env).decode().replace('\\\n',' ').split(':',1)[1].split()
  inputs={}
  for path in dep:
   path=P.Path(path).resolve()
   if path==p:continue
   assert path.is_relative_to(root);inputs[str(path.relative_to(root))]=iv(path)
  out[name]={'target':fields,'flags':flags,'elf_bits':expected_bits,'object':iv(o),'compiler':iv(gcc),'tracked_uapi_inputs':inputs}
 r={'status':'PASS_ACTUAL_TARGET_HEADER_SHAPE_ONLY','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','generic_time_types_identity':iv(generic),'generated_probe':iv(p),'profiles':out,'new_hia_exports':0,'scope':'original tracked UAPI type shape and object constants only; no live syscall, target execution or kernel ABI implementation'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
 if a.lock:
  expected=json.loads(a.lock.read_bytes());assert expected==r,'profile/identity mismatch against locked reference'
 print(json.dumps({k:v['target'] for k,v in out.items()},sort_keys=True))
def main():
 p=argparse.ArgumentParser()
 for q in ('uapi-root','host-gcc','cross2-root','cross3-root','build'):p.add_argument('--'+q,type=P.Path,required=True)
 p.add_argument('--lock',type=P.Path);build(p.parse_args())
if __name__=='__main__':main()
