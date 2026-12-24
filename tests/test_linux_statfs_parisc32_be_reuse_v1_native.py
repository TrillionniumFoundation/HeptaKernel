#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PA-RISC32 signed public statfs copied values vs existing BE provider."""
import argparse,gzip,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc32_statfs_values_v1_native as old
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-statfs-parisc32-be-reuse-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1
def guard(build,q):
    s=os.statvfs(build)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in build.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def original(linux):
    s=(linux/'fs/statfs.c').read_text();h=(linux/'include/linux/statfs.h').read_text()
    def rec(n):return re.search(r'^struct '+n+r' \{.*?^\};',h,re.M|re.S).group()
    def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    return '''#include <asm/statfs.h>
typedef __u64 u64;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
_Static_assert(sizeof(long)==4 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"actual PA-RISC32 BE");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+rec('kstatfs')+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==88&&sizeof(struct statfs)==64&&sizeof(struct statfs64)==88,"actual target structures");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_spare)==68&&__builtin_offsetof(struct statfs64,f_spare)==68,"actual target offsets");
_Static_assert(((__typeof__(((struct statfs*)0)->f_type))-1)<0,"actual signed PA-RISC f_type");
'''
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','headers','build','parisc-root','qemu-hppa','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_hppa.resolve();guard(d,q)
    l=json.loads(LOCK.read_text());root=a.parisc_root.resolve();gcc=root/'usr/bin/hppa-linux-gnu-gcc'
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['parisc_gcc'] and iv(q)==l['qemu']
    libs=[C.CDLL(str(f.resolve())) for f in (a.joint_a,a.joint_b)];assert iv(a.joint_a)==iv(a.joint_b)==l['joint_provider']
    funcs=[]
    for lib in libs:
        fs=[]
        for n in old.EXPORTS:
            f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
        funcs.append(fs)
    rng=random.Random(321706);edge=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(88)]
    for k in range(16):
        for val in edge:
            x=[0]*16;x[k]=val if 2<=k<=6 else val&U32;xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
    for i in range(512):
        x=[rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)]
        xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
    rows=[(m,d) for m in (0,1) for d in xs];digest=H.sha256();guards=0;over=0
    for m,b in rows:
        want=old.model(m,b)
        for fs in funcs:assert old.invoke(fs[m],m,b)==want
        digest.update(struct.pack('<Q',want[0])+want[1]);over+=int(bool(want[0]))
    for m,n in enumerate((64,88)):
        for fs in funcs:
            for il,ol in ((0,n),(87,n),(89,n),(88,0),(88,n-1),(88,n+1)):
                assert old.invoke(fs[m],m,xs[0],il,ol)[0]==U64-21;guards+=1
    assert digest.hexdigest()==l['prior_sparc32_statfs_transcript_sha256']
    c=original(a.linux_root)
    def gen(neg):
        prog=old.cprog(c,rows,neg)
        return re.sub(r'void _start\(void\)\{[^\n]+\}',lambda _:r'void _start(void){int result=evaluate();register int r20 __asm__("r20")=1;register int r26 __asm__("r26")=result;__asm__ volatile("ble 0x100(%%sr2,%%r0)\n\tnop"::"r"(r20),"r"(r26):"memory");__builtin_unreachable();}',prog)
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0);dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    pos=d/'original.c';neg=d/'negative.c';pos.write_text(gen(False));guard(d,q)
    env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    flags=['-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    refs={}
    for opt,bad in [('O0',False),('O2',False),('O2',True)]:
        label=opt+('_negative' if bad else '');src=neg if bad else pos;exe=d/label
        if bad:src.write_text(gen(True));guard(d,q)
        obj=d/(label+'.o')
        core.run([gcc,'-'+opt,*flags,'-c',src.name,'-o',obj.name],env=env,cwd=d)
        core.run([gcc,*flags,obj.name,'-o',exe.name],env=env,cwd=d)
        h=core.run(['readelf','-Wh',exe]);assert b'ELF32' in h and b'HPPA' in h and b'big endian' in h
        rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0),rc
        guard(d,q);refs[label]={'source':iv(src),'elf':iv(exe),'object':iv(obj),'rc':rc}
        refs[label]['object_archive']=archive(obj);refs[label]['elf_archive']=archive(exe)
        if opt=='O2':refs[label]['source_archive']=archive(src)
        guard(d,q)
    r={'status':'PASS','new_hia_exports':0,'reused_existing_sparc32_be_statfs_exports':list(old.EXPORTS),'source_lock':iv(LOCK),'joint_provider':l['joint_provider'],'actual_linked_provider_indices':[0,1],
       'cases_per_provider':len(rows),'overflow_no_write_per_provider':over,'guards':guards,'transcript_sha256':digest.hexdigest(),'prior_sparc32_exact_transcript':True,'originals':refs,'scope':'anonymous supplied copied statfs values only; no filesystem, identity, permissions, actual user memory or API syscall','physical_parisc32_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':len(rows),'overflow':over,'guards':guards,'originals':{k:x['rc'] for k,x in refs.items()}}))
if __name__=='__main__':main()
