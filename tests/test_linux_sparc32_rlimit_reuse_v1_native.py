#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual SPARC32 BE original C numeric oracle for existing normalized MIPS32 scalar contract (not BE wire)."""
import argparse,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from test_linux_mips32_rlimit_values_v1_native import native,invoke,model,cprog,ident,run,U32,U64,A

def original(linux):
 t=lambda p:(linux/p).read_text();s=t('kernel/sys.c');u=t('include/uapi/linux/resource.h');a=t('arch/sparc/include/uapi/asm/resource.h');assert '#define RLIM_INFINITY\t\t0x7fffffff' in a
 def record(z,n):return re.search(r'^struct '+n+r' \{.*?^};',z,re.M|re.S).group()
 def fn(n):return re.search(r'^static (?:inline bool|void) '+n+r'\(.*?^}',s,re.M|re.S).group()
 return '''typedef unsigned long __kernel_ulong_t;
typedef unsigned long long __u64;
typedef _Bool bool;
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define ULONG_MAX (~0UL)
#if !defined(__sparc__) || defined(__arch64__)
#error not SPARC32
#endif
_Static_assert(sizeof(long)==4&&__BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"SPARC32 BE");
'''+re.search(r'^#define RLIM_INFINITY.*',a,re.M).group()+'\n'+re.search(r'^#define RLIM64_INFINITY.*',u,re.M).group()+'\n'+record(u,'rlimit')+'\n'+record(u,'rlimit64')+'\n'+'\n'.join(fn(n) for n in ('rlim64_is_infinity','rlim_to_rlim64','rlim64_to_rlim'))+'''
_Static_assert(sizeof(struct rlimit)==8&&sizeof(struct rlimit64)==16,"original structure");
_Static_assert(RLIM_INFINITY==0x7fffffffUL&&RLIM64_INFINITY==0xffffffffffffffffULL,"original sentinel");
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--sparc-root',type=P.Path,required=True);p.add_argument('--qemu-sparc',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc32-rlimit-reuse-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_existing_repository_inputs'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())['sha256']=='540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387';source=(ROOT/'src/linux_mips32_rlimit_values_v1.hepta').read_bytes();fs,o=native(a.build,a.compiler,source,'existing_mips32_reused');rng=random.Random(321773);edge=(0,1,A-1,A,A+1,U32-1,U32,U32+1,2**63-1,2**63,U64);rows=[]
 for m in (0,1):
  vals=[v for v in edge if m or v<=U32];rows.extend((m,(x,y)) for x in vals for y in vals);rows.extend((m,(rng.getrandbits(64 if m else 32),rng.getrandbits(64 if m else 32))) for _ in range(768))
 digest=H.sha256();guards=0
 for m,x in rows:
  rc,v=invoke(fs[m],m,x);assert rc==0 and v==model(m,x);digest.update(struct.pack('<QQ' if m==0 else '<II',*v))
 for m in (0,1):
  si,so=(8,16) if m==0 else (16,8)
  for il,ol in ((0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)):assert invoke(fs[m],m,(1,2),il,ol)[0]==U64-21;guards+=1
 refs={};flags=['-m32','-mcpu=v8','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;v=cprog(c,rows,neg);pos=v.index('void _start(void)');v=v[:pos]+'''void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}\n''';src.write_text(v);run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'cases':len(rows),'guards':guards,'transcript_sha256':digest.hexdigest(),'reused_existing_native_object':ident(o.read_bytes()),'new_hia_exports':0,'originals':refs,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'physical_sparc32':'HOLD; real target BE ELF32 C via QEMU only','actual_be_wire_projection':'HOLD: existing HIA uses normalized LE numeric records only, not SPARC32 BE byte ABI','live_rlimit':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
