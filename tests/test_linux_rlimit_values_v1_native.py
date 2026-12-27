#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original C LP64/ILP32 value bodies vs native HIA; no resource calls."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_rlimit_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def extract(s,anchor):
    i=s.index(anchor);j=s.index('\n};',i)+3;return s[i:j]
def original_code(linux):
    s=(linux/'kernel/sys.c').read_text();h=(linux/'include/uapi/linux/resource.h').read_text();co=(linux/'include/linux/compat.h').read_text()
    a=s.index('if (r32.rlim_cur == COMPAT_RLIM_INFINITY)');b=s.index('\n\treturn do_prlimit(current, resource, &r, NULL);',a)
    c=s.index('if (r.rlim_cur > COMPAT_RLIM_INFINITY)');d=s.index('\n\t\tif (copy_to_user(rlim, &r32,',c)
    e=s.index('if (x.rlim_cur > 0x7FFFFFFF)');f=s.index('\n\treturn copy_to_user(rlim, &x, sizeof(x))',e)
    g=s.index('if (r.rlim_cur > 0x7FFFFFFF)');j=s.index('\n\tif (put_user(r.rlim_cur,',g)
    k=s.index('static inline bool rlim64_is_infinity(');l=s.index('\n/* rcu lock must be held */',k)
    generic=(linux/'include/asm-generic/compat.h').read_text();res=(linux/'include/uapi/asm-generic/resource.h').read_text()
    assert '#define COMPAT_RLIM_INFINITY\t0xffffffff' in generic and 'typedef u32 compat_ulong_t;' in generic
    assert '# define RLIM_INFINITY\t\t(~0UL)' in res and '#define RLIM64_INFINITY\t\t(~0ULL)' in h
    assert '__ARCH_WANT_SYS_OLD_GETRLIMIT' in (linux/'arch/x86/include/asm/unistd.h').read_text()
    return '''typedef unsigned int u32;
typedef unsigned long long __u64;
typedef unsigned long __kernel_ulong_t;
typedef u32 compat_ulong_t;
typedef _Bool bool;
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define ULONG_MAX (~0UL)
#define RLIM_INFINITY (~0UL)
#define RLIM64_INFINITY (~0ULL)
#define COMPAT_RLIM_INFINITY 0xffffffffU
'''+extract(h,'struct rlimit {')+'\n'+extract(h,'struct rlimit64 {')+'\n'+extract(co,'struct compat_rlimit {')+'''
_Static_assert(sizeof(struct rlimit)==2*sizeof(unsigned long),"native ABI");
_Static_assert(sizeof(struct rlimit64)==16,"64 ABI");
_Static_assert(sizeof(struct compat_rlimit)==8,"compat ABI");
_Static_assert(__builtin_offsetof(struct rlimit,rlim_max)==sizeof(unsigned long),"native field layout");
_Static_assert(__builtin_offsetof(struct rlimit64,rlim_max)==8,"64 field layout");
_Static_assert(__builtin_offsetof(struct compat_rlimit,rlim_max)==4,"compat field layout");
'''+s[k:l]+'''
static void original_convert(unsigned int mode,__u64 cur,__u64 max,__u64 *out) {
    struct rlimit r={0,0},x={0,0};
    struct rlimit64 v={cur,max},w={0,0};
    struct compat_rlimit r32={(u32)cur,(u32)max};
    if(mode==0) {
    '''+s[a:b]+'''
        out[0]=r.rlim_cur;out[1]=r.rlim_max;return;
    }
    if(mode==1) {
        r.rlim_cur=(unsigned long)cur;r.rlim_max=(unsigned long)max;
    '''+s[c:d]+'''
        out[0]=r32.rlim_cur;out[1]=r32.rlim_max;return;
    }
    if(mode==2) {
        r.rlim_cur=(unsigned long)cur;r.rlim_max=(unsigned long)max;
    '''+s[g:j]+'''
        out[0]=(u32)r.rlim_cur;out[1]=(u32)r.rlim_max;return;
    }
    if(mode==3 || mode==4) {
        x.rlim_cur=(unsigned long)cur;x.rlim_max=(unsigned long)max;
    '''+s[e:f]+'''
        out[0]=x.rlim_cur;out[1]=x.rlim_max;return;
    }
    if(mode==5 || mode==7) {
        r.rlim_cur=(unsigned long)cur;r.rlim_max=(unsigned long)max;
        rlim_to_rlim64(&r,&w);
        out[0]=w.rlim_cur;out[1]=w.rlim_max;return;
    }
    if(mode==6 || mode==8) {
        rlim64_to_rlim(&v,&r);
        out[0]=r.rlim_cur;out[1]=r.rlim_max;return;
    }
    __builtin_trap();
}
'''
def c64(build,code):
    p=build/'reference64.c';p.write_text(code+'''
_Static_assert(BITS_PER_LONG==64,"LP64");
void original(unsigned int mode,__u64 a,__u64 b,__u64 *out){original_convert(mode,a,b,out);}
''')
    result=[]
    for opt in ('O0','O2'):
        so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',p,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None;result.append(f)
    return result
def c32(build,code,rows,qemu):
    # A real ILP32 ELF with no libc dependency. The standalone process's sole
    # host interaction is ordinary exit(status) for the test harness; no
    # resource-limit syscall is called. All candidate/model words are checked
    # inside actual 32-bit compiled original functions.
    vectors='\n'.join('{%d,%dULL,%dULL,%dULL,%dULL},'%r for r in rows)
    p=build/'reference32.c';p.write_text(code+'''
_Static_assert(BITS_PER_LONG==32,"ILP32");
struct row {u32 mode;__u64 a,b,x,y;};
static const struct row observations[]={
'''+vectors+'''
};
__attribute__((noreturn)) static void finish(int code){
   __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
   __builtin_unreachable();
}
void _start(void) {
    for(u32 i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];__u64 v[2];
        original_convert(r->mode,r->a,r->b,v);
        if(v[0]!=r->x || v[1]!=r->y)finish(1);
    }
    finish(0);
}
''')
    exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt)
      run(['gcc','-m32','-Wall','-Wextra','-Werror','-'+opt,'-ffreestanding','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr
      assert not run(['nm','-u',exe]).strip()
      run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    # Negative actual 32-bit result: deliberately altered first expected word
    # must cause actual static reference executable to reject.
    bad=build/'reference32_negative.c';literal='{%d,%dULL,%dULL,%dULL,%dULL},'%rows[0]
    changed=list(rows[0]);changed[3]^=1;replacement='{%d,%dULL,%dULL,%dULL,%dULL},'%tuple(changed)
    text=p.read_text();assert literal in text;bad.write_text(text.replace(literal,replacement,1))
    neg=build/'ref32_negative';run(['gcc','-m32','-O2','-ffreestanding','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',bad,'-o',neg])
    assert S.run([str(qemu),str(neg)],check=False).returncode==1
    # Record the actual host-execution boundary rather than pretending
    # the emulated ILP32 qualification was a physical IA32 result.
    try:physical=S.run([str(build/'ref32_O0')],check=False).returncode
    except OSError as exc:physical={'errno':exc.errno,'message':exc.strerror}
    return exes,physical
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));result=[]
    for name,_,_,_ in PROFILES:
      f=getattr(d,'native_linux_rlimit_'+name+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def pack(row,w):return struct.pack('<'+('I' if w==4 else 'Q')*2,*row)
def call(f,row,a,b,il=None,ol=None,skew=0):
    if il is None:il=a*2
    if ol is None:ol=b*2
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+pack(row,a)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b*2:]==oo[off+b*2:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b*2]
def scalar(v,kind):
    return U64 if kind=='promote' and v==U32 else min(v,U32) if kind=='clamp32' else min(v,0x7fffffff) if kind=='clamp31' else v
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    qemu=a.qemu_i386.resolve();assert H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_rlimit_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256()
    for mode,(name,a,b,kind) in enumerate(PROFILES):
      cap=U32 if a==4 else U64
      edges=sorted({0,1,2,0x7ffffffe,0x7fffffff,0x80000000,U32-1,U32,cap-1,cap,*[v for k in range(1,a*8) for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<=cap]})
      rows=[(x,y) for x in edges for y in (0,1,cap,cap-1,0x7fffffff,U32) if y<=cap]
      rows += [(rng.getrandbits(a*8),rng.getrandbits(a*8)) for _ in range(3000)]
      for k,row in enumerate(rows):
        expected=tuple(scalar(v,kind) for v in row);v=pack(expected,b)
        for h in (f,g):assert call(h[mode],row,a,b,skew=k%8)==(0,v)
        if mode in (3,5,6):vectors32.append((mode,*row,*expected))
        else:
          for rf in refs:
            out=(C.c_uint64*2)();rf(mode,*row,out);assert tuple(out)==expected,(mode,row,expected,tuple(out))
        d.update(struct.pack('<I',mode)+pack(row,a)+v)
      counts[name]=len(rows)
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(_,a,b,_) in enumerate(PROFILES):
      row=(0,U32 if a==4 else U64)
      for il,ol in ((0,b*2),(a*2-1,b*2),(a*2+1,b*2),(a*2,0),(a*2,b*2-1),(a*2,b*2+1)):
        for h in (f,g):assert call(h[mode],row,a,b,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    controls=[
      ('promote_sentinel',b'compare.eq(x,cap)',b'compare.ne(x,cap)',0,(U32,0)),
      ('clamp32',b'cap:u64 = const() {"value":4294967295}\n  overflow',b'cap:u64 = const() {"value":4294967294}\n  overflow',1,(U32,0)),
      ('old_cap',b'{"value":2147483647}',b'{"value":2147483648}',2,(1<<32,0)),
    ]
    for label,old,new,mode,row in controls:
      assert src.count(old)==1
      bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label);_,a,b,kind=PROFILES[mode]
      expected=pack(tuple(scalar(v,kind) for v in row),b)
      assert call(bad[mode],row,a,b)!=(0,expected),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'reference64.c').read_bytes()),'original_c32_source':ident((build/'reference32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':sum(counts.values())-len(vectors32),'native_cases_per_build':sum(counts.values()),'profile_counts':counts,'guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':1,'resource_syscalls_executed':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
