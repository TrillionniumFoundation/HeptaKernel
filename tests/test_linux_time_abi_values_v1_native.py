#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original copied time ABI C bodies vs pure HIA and byte model."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_time_abi_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=s.index('struct '+name+' {');j=s.index('\n};',i)+3;return s[i:j]
def function(s,name):
    i=re.search(r'^(?:static )?int '+name+r'\(',s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    s=(linux/'kernel/time/time.c').read_text();h=(linux/'include/linux/time64.h').read_text();u=(linux/'include/uapi/linux/time_types.h').read_text();o=(linux/'include/vdso/time32.h').read_text();old=(linux/'include/linux/time32.h').read_text()
    assert 'typedef __s64 time64_t;' in h and 'typedef s32\t\told_time32_t;' in o
    assert '#define COMPAT_USE_64BIT_TIME' in (linux/'arch/x86/include/asm/compat.h').read_text()
    assert '#define COMPAT_USE_64BIT_TIME 0' in (linux/'include/linux/compat.h').read_text()
    assert 'typedef long long __kernel_time64_t;' in (linux/'include/uapi/asm-generic/posix_types.h').read_text()
    assert 'typedef __signed__ long long __s64;' in (linux/'include/uapi/asm-generic/int-ll64.h').read_text()
    c='''typedef signed long long __s64;
typedef signed int s32;
typedef signed long long __kernel_time64_t;
typedef __s64 time64_t;
typedef s32 old_time32_t;
#define __user
#define EFAULT 14
static int use_compat,old_x32;
#define COMPAT_USE_64BIT_TIME old_x32
static int in_compat_syscall(void){return use_compat;}
/* Only local copied value images. No user address access or fault simulation. */
static int copied_value(void *d,const void *s,unsigned long n){unsigned char *a=d;const unsigned char *b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_from_user copied_value
#define copy_to_user copied_value
'''+record(h,'timespec64')+'\n'+record(h,'itimerspec64')+'\n'+record(u,'__kernel_timespec')+'\n'+record(u,'__kernel_itimerspec')+'\n'+record(o,'old_timespec32')+'\n'+record(old,'old_itimerspec32')+'''
_Static_assert(sizeof(struct timespec64)==(__SIZEOF_LONG__==8?16:12),"native layout");
_Static_assert(sizeof(struct itimerspec64)==(__SIZEOF_LONG__==8?32:24),"native pair");
_Static_assert(sizeof(struct __kernel_timespec)==16&&sizeof(struct __kernel_itimerspec)==32,"modern wire");
_Static_assert(sizeof(struct old_timespec32)==8&&sizeof(struct old_itimerspec32)==16,"old wire");
_Static_assert(__builtin_offsetof(struct timespec64,tv_nsec)==8,"nsec offset");
_Static_assert(__builtin_offsetof(struct itimerspec64,it_value)==sizeof(struct timespec64),"pair offset");
'''
    for name in ('get_timespec64','put_timespec64','__get_old_timespec32','__put_old_timespec32','get_old_timespec32','put_old_timespec32','get_itimerspec64','put_itimerspec64','get_old_itimerspec32','put_old_itimerspec32'):
      c+='\n'+function(s,name)+'\n'
    c+='''union value {struct timespec64 t;struct itimerspec64 it;struct __kernel_timespec k;struct __kernel_itimerspec ik;struct old_timespec32 o;struct old_itimerspec32 io;};
int original(unsigned int mode,const void *raw,void *out){
    union value src,dst;int rc;
    switch(mode){
'''
    for mode,(name,aw,bw,trans,n,bits,comp,old64) in enumerate(PROFILES):
      isget=name.startswith('get');isold='old' in name;pair=n==2
      if pair:
        native='it';wire='io' if isold else 'ik'
        fn=('get' if isget else 'put')+('_old_itimerspec32' if isold else '_itimerspec64')
      else:
        native='t';wire='t' if old64 else 'o' if isold else 'k'
        fn=('get' if isget else 'put')+('_old_timespec32' if isold else '_timespec64')
      inp=wire if isget else native;outp=native if isget else wire
      # Both original get/put functions take native internal first. Call
      # with aligned local union members; old single pointer is void.
      args=f'&dst.{native}, &src.{wire}' if isget else f'&src.{native}, &dst.{wire}'
      c+=f'case {mode}:\n use_compat={comp};old_x32={old64};\n copied_value(&src,raw,{sum(aw)*n});\n rc={fn}({args});\n if(!rc)copied_value(out,&dst,{sum(bw)*n});\n return rc;\n'
    return c+'default:__builtin_trap();\n}\n}\n'
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result=[]
    for opt in ('O0','O2'):
      so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',p,'-o',so])
      f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu):
    def line(row):
      m,r,v=row;return '{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,r)),','.join(map(str,v)))
    p=build/'original32.c'
    prog=code+'''
_Static_assert(__SIZEOF_LONG__==4,"ILP32");
struct row{unsigned int mode,n;unsigned char input[32],output[32];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[32];
        for(unsigned int j=0;j<32;j++)out[j]=0xaa;
        if(original(r->mode,r->input,out))finish(1);
        for(unsigned int j=0;j<32;j++){
            unsigned char expected=j>=r->n?0xaa:r->output[j];
            if(out[j]!=expected)finish(2);
        }
    }
    finish(0);
}
'''
    p.write_text(prog);exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt);run(['gcc','-m32','-Wall','-Wextra','-Werror','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip()
      run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    r=rows[0];v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v))),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative'
    run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne])
    assert S.run([str(qemu),str(ne)],check=False).returncode==2
    try:physical=S.run([str(build/'ref32_O0')],check=False).returncode
    except OSError as exc:physical={'errno':exc.errno,'message':exc.strerror}
    return exes,physical
def cval(f,mode,raw,n):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(bytes([0xaa])*(n+16));rc=f(mode,i,o);v=bytes(o)
    assert rc==0 and v[n:]==bytes([0xaa])*16+b"\0";return v[:n]
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));result=[]
    for name,*_ in PROFILES:
      f=getattr(d,'native_linux_time_abi_'+name+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,raw,a,b,il=None,ol=None,skew=0):
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(raw,aw,bw,trans,n):
    # Independently interpret original signed input fields and raw output width.
    result=bytearray();pos=0
    for r in range(n):
      for a,b,t in zip(aw,bw,trans):
        val=int.from_bytes(raw[pos:pos+a],'little',signed=(t=='sign32'));pos+=a
        if t=='low32':val&=U32
        result+=(val&((1<<(8*b))-1)).to_bytes(b,'little')
    return bytes(result)
def make(vals,aw,n):
    return b''.join((v&((1<<(8*w))-1)).to_bytes(w,'little') for v,w in zip(vals,aw*n))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_time_abi_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256()
    edges=(0,1,2,999999999,1000000000,0x7ffffffe,0x7fffffff,0x80000000,U32-1,U32,U32+1,0x7fffffffffffffff,0x8000000000000000,U64-1,U64)
    for mode,(name,aw,bw,trans,n,bits,comp,old) in enumerate(PROFILES):
      a=sum(aw)*n;b=sum(bw)*n;rows=[]
      for k in range(2*n):
        for v in edges:
          vals=[rng.getrandbits(64) for _ in range(2*n)];vals[k]=v;rows.append(make(vals,aw,n))
      for _ in range(1000):rows.append(make([rng.getrandbits(64) for _ in range(2*n)],aw,n))
      for k,r in enumerate(rows):
        v=model(r,aw,bw,trans,n)
        for h in (f,g):assert call(h[mode],r,a,b,skew=k%8)==(0,v)
        if bits==32:vectors32.append((mode,r,v))
        else:
          for rf in refs:assert cval(rf,mode,r,b)==v,(mode,r.hex(),v.hex(),cval(rf,mode,r,b).hex())
        d.update(struct.pack('<I',mode)+r+v)
      counts[name]=len(rows)
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(_,aw,bw,_,n,_,_,_) in enumerate(PROFILES):
      a=sum(aw)*n;b=sum(bw)*n;r=make([U64]*(2*n),aw,n)
      for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1)):
        for h in (f,g):assert call(h[mode],r,a,b,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    controls=[
      ('compat_zero',b'{"value":4294967295}',b'{"value":2147483647}',1,[0,0x80000000]),
      ('sign_boundary',b'{"value":2147483648}',b'{"value":2147483649}',5,[0x80000000,0]),
      ('x32_raw',b'fn native_linux_time_abi_get_old_x32_v1',b'fn native_linux_time_abi_get_old_x32_v1',9,[0,U64])
    ]
    # Third negative: alter x32 raw-copy nsec offset from 8 to 0 while
    # preserving its explicit old-x32 function and all other profiles.
    for label,old,new,mode,vals in controls:
      if label=='x32_raw':
        start=src.index(b'fn native_linux_time_abi_get_old_x32_v1');end=src.index(b'\nend',start)
        section=src[start:end];assert section.count(b'i1:u64 = const() {"value":8}')==1
        changed=src[:start]+section.replace(b'i1:u64 = const() {"value":8}',b'i1:u64 = const() {"value":0}')+src[end:]
      else:assert old in src;changed=src.replace(old,new)
      bad,_=native(build,compiler,changed,'mutant_'+label);_,aw,bw,t,n,_,_,_=PROFILES[mode];r=make(vals,aw,n)
      assert call(bad[mode],r,sum(aw)*n,sum(bw)*n)!=(0,model(r,aw,bw,t,n)),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':sum(counts.values())-len(vectors32),'native_cases_per_build':sum(counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'live_clock_reads':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
