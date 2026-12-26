#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SPARC64 BE supplied compat numeric composition, no actual resource limits."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S
from test_linux_sparc32_rlimit_be_link_v1_native import compose,ident,run,U32,U64,A
ROOT=P.Path(__file__).resolve().parents[1]
def original(linux):
 s=(linux/'kernel/sys.c').read_text();u=(linux/'include/uapi/linux/resource.h').read_text();c=(linux/'include/linux/compat.h').read_text();h=(linux/'arch/sparc/include/asm/compat.h').read_text()
 sentinel=re.search(r'^#define COMPAT_RLIM_INFINITY\s+[^\n]+',h,re.M).group()
 r=re.search(r'^struct rlimit \{.*?^};',u,re.M|re.S).group();compat=re.search(r'^struct compat_rlimit \{.*?^};',c,re.M|re.S).group()
 i=s.index('if (r32.rlim_cur == COMPAT_RLIM_INFINITY)',s.index('COMPAT_SYSCALL_DEFINE2(setrlimit'));j=s.index('\n\treturn do_prlimit',i);f=s[i:j]
 i=s.index('if (r.rlim_cur > COMPAT_RLIM_INFINITY)',s.index('COMPAT_SYSCALL_DEFINE2(getrlimit'));j=s.index('\n\n\t\tif (copy_to_user',i);back=s[i:j]
 return '#include <asm/resource.h>\n'+sentinel+'''
typedef unsigned long __kernel_ulong_t;
typedef unsigned int compat_ulong_t;
'''+r+'\n'+compat+'''
_Static_assert(sizeof(long)==8&&sizeof(struct rlimit)==16&&sizeof(struct compat_rlimit)==8,"SPARC64 copied layout");
_Static_assert(COMPAT_RLIM_INFINITY==0x7fffffffUL&&RLIM_INFINITY==~0UL,"original sentinels");
static struct rlimit forward(struct compat_rlimit r32){struct rlimit r;
'''+f+'''
return r;}
static struct compat_rlimit reverse(struct rlimit r){struct compat_rlimit r32;
'''+back+'\nreturn r32;}\n'
def model(m,x):return tuple(min(y,A) if m else U64 if y==A else y for y in x)
def linked(d,compiler,lock,endian):
 d.mkdir(parents=True,exist_ok=True);objects={}
 for n,src,want in (('endian',endian,lock['endian_provider']['object']),('old',(ROOT/'src/linux_mips32_rlimit_values_v1.hepta').read_bytes(),lock['old_forward_object']),('new',(ROOT/'src/linux_mips64el_compat_rlimit_to_32_values_v1.hepta').read_bytes(),lock['new_reverse_object'])):
  p=d/(n+'.o');p.write_bytes(run([compiler],input=src,env={'PATH':''}));assert ident(p.read_bytes())==want and not run(['nm','-u',p]).strip();objects[n]=ident(p.read_bytes())
 so=d/'provider.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[d/(n+'.o') for n in objects]]);lib=C.CDLL(str(so));fs={}
 for e in ('le','be'):
  for w in (32,64):
   f=getattr(lib,f'native_linux_get_unaligned_{e}{w}_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;fs['get',e,w]=f
   f=getattr(lib,f'native_linux_put_unaligned_{e}{w}_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;fs['put',e,w]=f
  f=getattr(lib,f'native_linux_get_unaligned_{e}64_checked_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs['checked',e,64]=f
 for m,sym in ((0,'native_linux_mips32_rlimit_native_to_rlim64_values_v1'),(1,'native_linux_mips64el_compat_rlimit_to_32_values_v1')):
  f=getattr(lib,sym);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs['scalar',m]=f
 assert len(run(['nm','-D','--defined-only',so]).splitlines())==23
 return fs,ident(so.read_bytes()),objects
def cprog(c,rows,negative):
 parts=[]
 for i,(m,raw,want) in enumerate(rows):
  v=bytearray(want)
  if negative and i==0:v[0]^=1
  parts.append('{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,raw)),','.join(map(str,v))))
 return c+'''
struct row{unsigned mode,n;unsigned char input[16],output[16];};
static const struct row rows[]={
'''+ '\n'.join(parts)+'''
};
static void copied(void*d,const void*s,unsigned n){unsigned char*a=d;const unsigned char*b=s;for(unsigned i=0;i<n;i++)a[i]=b[i];}
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[16];if(r->mode){struct rlimit x;copied(&x,r->input,16);struct compat_rlimit y=reverse(x);copied(out,&y,8);}else{struct compat_rlimit x;copied(&x,r->input,8);struct rlimit y=forward(x);copied(out,&y,16);}for(unsigned j=0;j<r->n;j++)if(out[j]!=r->output[j])return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','sparc-root','qemu-sparc64','endian-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();linux=a.linux_root.resolve();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc64-compat-rlimit-be-values-v1-source-lock.json').read_bytes())
 assert all(ident((linux/p).read_bytes())==i for p,i in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==i for p,i in {**lock['existing_sources'],**lock['existing_harness_inputs']}.items())
 table=(linux/'arch/sparc/kernel/syscalls/syscall.tbl').read_text();assert '144\tcommon\tgetrlimit\t\tsys_getrlimit\t\t\tcompat_sys_getrlimit' in table and '1\t64\texit' in table
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())==lock['qemu_sparc64']
 endian=a.endian_source.read_bytes();assert ident(endian)==lock['endian_provider']['source'];prov=[linked(d/('cold_'+i),compiler,lock,endian) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 rng=random.Random(642147483647);rows=[]
 for m in (0,1):
  edge=[0,1,A-1,A,A+1,A+2,U32-1,U32]+([U32+1,2**63-1,2**63,U64] if m else [])
  xs=[(x,y) for x in edge for y in edge]+[(rng.getrandbits(64 if m else 32),rng.getrandbits(64 if m else 32)) for _ in range(256)]
  for x in xs:rows.append((m,struct.pack('>QQ' if m else '>II',*x),struct.pack('>II' if m else '>QQ',*model(m,x))))
 sha=H.sha256();guards=0
 for m,be,want in rows:
  sha.update(want)
  for fs,*_ in prov:assert compose(fs,m,be,len(want))==(0,want)
 for fs,*_ in prov:
  for m in (0,1):
   si,so=(8,16) if m==0 else (16,8)
   for il,ol in ((0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)):
    assert compose(fs,m,bytes(il),ol)==(U64-21,b'\xa7'*ol);guards+=1
  assert compose(fs,0,struct.pack('>2I',1,2),16,wrong=True)!=(0,struct.pack('>2Q',1,2))
 flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I'+str(linux/'arch/sparc/include/uapi'),'-I'+str(linux/'include/uapi')]
 refs={};c=original(linux)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  n=opt+('_negative' if neg else '');p=d/(n+'.c');obj=d/(n+'.o');exe=d/n;p.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,*flags,'-c',p,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[n]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 r={'status':'PASS','cases_per_provider':len(rows),'guards':guards,'wrong_endian_route_detected':True,'provider':prov[0][1],'objects':prov[0][2],'originals':refs,'transcript_sha256':sha.hexdigest(),'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'new_hia_exports':0,'scope':'supplied BE compat values only; no real resource access, identity, task, permissions or user memory','physical_sparc64':'HOLD; actual SPARC64 BE C ELF64 QEMU-user; HIA x64 only'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards}))
if __name__=='__main__':main()
