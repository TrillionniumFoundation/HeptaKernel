#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original statfs conversion C, independent byte model and native HIA."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_statfs_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21;OVER=U64-74
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def fragment(s,name):
    i=s.index('static int '+name+'(');a=s.index('\n{',i)+2;b=s.index('\n\tif (copy_to_user(',a)
    return s[a:b]
def record(s,name):
    a=s.index('struct '+name+' {');b=s.index('\n}',a);e=s.index(';',b)+1;return s[a:e]
def original_code(linux):
    source=(linux/'fs/statfs.c').read_text();kernel=(linux/'include/linux/statfs.h').read_text();uapi=(linux/'include/uapi/asm-generic/statfs.h').read_text();compat=(linux/'arch/x86/include/asm/compat.h').read_text();posix=(linux/'include/uapi/asm-generic/posix_types.h').read_text();generic=(linux/'include/asm-generic/compat.h').read_text()
    assert 'int\tval[2];' in posix and 'typedef __kernel_fsid_t\tcompat_fsid_t;' in generic
    assert '#define ARCH_PACK_COMPAT_STATFS64 __attribute__((packed,aligned(4)))' in (linux/'arch/x86/include/uapi/asm/statfs.h').read_text()
    assert '#define\tEOVERFLOW\t75' in (linux/'include/uapi/asm-generic/errno.h').read_text()
    u=uapi[uapi.index('#ifndef __statfs_word'):uapi.index('#endif /* _UAPI_GENERIC_STATFS_H */')]
    code='''typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned long long u64;
typedef long __kernel_long_t;
typedef struct {int val[2];} __kernel_fsid_t;
typedef __kernel_fsid_t compat_fsid_t;
#define __BITS_PER_LONG (__SIZEOF_LONG__*8)
#define ARCH_PACK_COMPAT_STATFS64 __attribute__((packed,aligned(4)))
#define EOVERFLOW 75
static void *memcpy(void *d,const void *s,unsigned long n){unsigned char *a=d;const unsigned char *b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static void *memset(void *d,int v,unsigned long n){unsigned char *a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+record(kernel,'kstatfs')+'\n'+u+'\n'+record(compat,'compat_statfs')+'''
_Static_assert(sizeof(struct kstatfs)==(__BITS_PER_LONG==64?120:84),"native input");
_Static_assert(sizeof(struct statfs)==(__BITS_PER_LONG==64?120:64),"native statfs");
_Static_assert(sizeof(struct statfs64)==(__BITS_PER_LONG==64?120:84),"native statfs64");
_Static_assert(sizeof(struct compat_statfs)==64 && sizeof(struct compat_statfs64)==84,"compat sizes");
_Static_assert(__builtin_offsetof(struct kstatfs,f_fsid)==(__BITS_PER_LONG==64?56:48),"native fsid");
_Static_assert(__builtin_offsetof(struct kstatfs,f_frsize)==(__BITS_PER_LONG==64?72:60),"native frsize");
_Static_assert(__builtin_offsetof(struct compat_statfs,f_fsid)==28 && __builtin_offsetof(struct compat_statfs64,f_fsid)==48,"compat fsid");
_Static_assert(__builtin_offsetof(struct compat_statfs,f_spare)==48 && __builtin_offsetof(struct compat_statfs64,f_spare)==68,"compat spare");
'''
    for fn,ptr,bufname in [('do_statfs_native','struct kstatfs *st','statfs'),('do_statfs64','struct kstatfs *st','statfs64'),('put_compat_statfs','struct kstatfs *kbuf','compat_statfs'),('put_compat_statfs64','struct kstatfs *kbuf','compat_statfs64')]:
      # The original body is unmodified until user copy; only replace the
      # final external copy_to_user with a local observation of prepared bytes.
      code+=f'\nstatic int ref_{fn}({ptr},void *result) {{\n'
      if fn.startswith('put_compat_'):code+=f'\tstruct {bufname} *ubuf = (struct {bufname} *)0;\n' if fn=='put_compat_statfs' else ''
      code+=fragment(source,fn)+'\n\tmemcpy(result,&buf,sizeof(buf));return 0;\n}\n'
    code+='''int original(unsigned int mode,const void *raw,void *result) {
    struct kstatfs k;memcpy(&k,raw,sizeof(k));
    if(mode==0 || mode==4)return ref_do_statfs_native(&k,result);
    if(mode==1 || mode==5)return ref_do_statfs64(&k,result);
    if(mode==2)return ref_put_compat_statfs(&k,result);
    if(mode==3)return ref_put_compat_statfs64(&k,result);
    __builtin_trap();
}
'''
    return code
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__BITS_PER_LONG==64,"LP64");\n');result=[]
    for opt in ('O0','O2'):
      so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-fPIC','-shared',p,'-o',so])
      f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu):
    # Actual ILP32 native kstatfs/statfs/statfs64; all expected bytes checked
    # inside original C compiled for ELF32. Ordinary process exit only.
    def line(row):
      m,raw,out,rc=row
      return '{%d,%d,%d,{%s},{%s}},'%(m, len(out) if out is not None else 0,rc,','.join(map(str,raw)),','.join(map(str,out or bytes([0xaa])*84)))
    p=build/'original32.c'
    prog=code+'''
_Static_assert(__BITS_PER_LONG==32,"ILP32");
struct row{unsigned int mode,n;int rc;unsigned char input[84],output[84];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[84];memset(out,0xaa,84);
        int rc=original(r->mode,r->input,out);
        if(rc!=r->rc)finish(1);
        for(unsigned int j=0;j<84;j++){
            unsigned char expected=(rc || j>=r->n)?0xaa:r->output[j];
            if(out[j]!=expected)finish(2);
        }
    }
    finish(0);
}
'''
    p.write_text(prog);exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt)
      run(['gcc','-m32','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip()
      run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    # Mutate first successful expected prepared byte, independent actual
    # ILP32 witness must reject; code and original source are unchanged.
    r=next(r for r in rows if r[2] is not None);v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v),r[3])),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative'
    run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne])
    assert S.run([str(qemu),str(ne)],check=False).returncode==2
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
      f=getattr(d,'native_linux_statfs_'+name+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,raw,a,b,il=None,ol=None,skew=0):
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+200));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def cval(f,mode,raw,n):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(bytes([0xaa])*(n+16))
    rc=f(mode,i,o);v=bytes(o);assert v[n:]==bytes([0xaa])*16+b"\0"
    if rc:assert v[:n]==bytes([0xaa])*n;return rc&U64,None
    return 0,v[:n]
def model(raw,kind):
    if kind=='copy':return 0,raw
    if kind=='native32':
      vals=list(struct.unpack('<II5QQ3I4I',raw))[:11]
      if vals[1]>0x7fffffff or vals[9]>0x7fffffff:return OVER,None
    else:
      vals=list(struct.unpack('<15Q',raw))[:11]
      if vals[1]>U32 or vals[9]>U32:return OVER,None
    if kind!='compat64':
      if any(x>U32 for x in vals[2:5]) or any(x>U32 and x!=U64 for x in vals[5:7]):return OVER,None
      return 0,struct.pack('<7IQ3I16x',*[x&U32 for x in vals[:7]],vals[7],*[x&U32 for x in vals[8:]])
    return 0,struct.pack('<2I6Q3I16x',*[x&U32 for x in vals[:2]],*vals[2:8],*[x&U32 for x in vals[8:]])
def make(vals,a):
    if a==120:return struct.pack('<15Q',*vals)
    return struct.pack('<II5QQ3I4I',vals[0]&U32,vals[1]&U32,*vals[2:8],*[x&U32 for x in vals[8:]])
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_statfs_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256()
    for mode,(name,a,b,kind) in enumerate(PROFILES):
      rows=[]
      for k in range(15):
        for v in (0,1,0x7ffffffe,0x7fffffff,0x80000000,U32-1,U32,U32+1,1<<40,U64-1,U64):
          vals=[rng.getrandbits(16) for _ in range(15)];vals[k]=v;rows.append(make(vals,a))
      for _ in range(1800):
        vals=[rng.getrandbits(rng.choice((16,31,32,40,64))) for _ in range(15)];rows.append(make(vals,a))
      totals={'success':0,'overflow':0}
      for k,raw in enumerate(rows):
        rc,v=model(raw,kind);totals['success' if not rc else 'overflow']+=1
        for h in (f,g):assert call(h[mode],raw,a,b,skew=k%8)==(rc,v),(mode,k,raw.hex(),(rc,v),call(h[mode],raw,a,b))
        if mode in (4,5):vectors32.append((mode,raw,v,0 if rc==0 else -75))
        else:
          for rf in refs:assert cval(rf,mode,raw,b)==(rc,v)
        d.update(struct.pack('<IQ',mode,rc)+raw+(v or b''))
      counts[name]=totals
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(_,a,b,_) in enumerate(PROFILES):
      raw=make([U64]*15,a)
      for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1)):
        for h in (f,g):assert call(h[mode],raw,a,b,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    controls=[
      ('files_sentinel',b'compare.eq(x,inf)',b'compare.ne(x,inf)',2,5,U64),
      ('native32_signed_size',b'{"value":2147483647}',b'{"value":2147483648}',4,1,0x80000000),
      ('compat64_size_cap',b'{"value":4294967295}\n  bsz',b'{"value":4294967296}\n  bsz',3,1,1<<32),
    ]
    for label,old,new,mode,k,v in controls:
      assert old in src
      bad,_=native(build,compiler,src.replace(old,new), 'mutant_'+label);_,a,b,kind=PROFILES[mode]
      vals=[0]*15;vals[k]=v;raw=make(vals,a);assert call(bad[mode],raw,a,b)!=model(raw,kind),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':sum(sum(v.values()) for v in counts.values())-len(vectors32),'native_cases_per_build':sum(sum(v.values()) for v in counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'live_filesystem_reads':False,'copy_to_user':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
