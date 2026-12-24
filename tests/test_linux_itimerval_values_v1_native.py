#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original copied itimerval C validation and signed projection."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_itimerval_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=s.index('struct '+name+' {');j=s.index('\n};',i)+3;return s[i:j]
def function(s,name):
    i=re.search(r'^static int '+name+r'\(',s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    it=(linux/'kernel/time/itimer.c').read_text();h=(linux/'include/linux/time64.h').read_text();u=(linux/'include/uapi/linux/time_types.h').read_text();o=(linux/'include/vdso/time32.h').read_text()
    assert 'typedef __s64 time64_t;' in h and 'typedef s32\t\told_time32_t;' in o
    assert '#define NSEC_PER_USEC\t1000L' in (linux/'include/vdso/time64.h').read_text()
    assert '#define USEC_PER_SEC\t1000000L' in (linux/'include/vdso/time64.h').read_text()
    assert 'typedef long\t\t__kernel_long_t;' in (linux/'include/uapi/asm-generic/posix_types.h').read_text()
    i=it.index('#define timeval_valid(t)');j=it.index('\n\n',i);macro=it[i:j]
    c='''typedef signed long long __s64;
typedef signed int s32;
typedef long __kernel_long_t;
typedef __s64 time64_t;
typedef s32 old_time32_t;
#define __user
#define EFAULT 14
#define EINVAL 22
#define USEC_PER_SEC 1000000L
#define NSEC_PER_USEC 1000L
/* Only already provided ordinary copied bytes; real user fault not modeled. */
static int copied_value(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_from_user copied_value
#define copy_to_user copied_value
'''+record(h,'timespec64')+'\n'+record(h,'itimerspec64')+'\n'+record(u,'__kernel_old_timeval')+'\n'+record(u,'__kernel_old_itimerval')+'\n'+record(o,'old_timeval32')+'\n'+record(it,'old_itimerval32')+'\n'+macro+'''
_Static_assert(sizeof(struct itimerspec64)==(__SIZEOF_LONG__==8?32:24),"native pair");
_Static_assert(sizeof(struct __kernel_old_itimerval)==4*sizeof(long),"native timeval pair");
_Static_assert(sizeof(struct old_itimerval32)==16,"compat pair");
_Static_assert(__builtin_offsetof(struct itimerspec64,it_value)==sizeof(struct timespec64),"native record offset");
_Static_assert(__builtin_offsetof(struct __kernel_old_itimerval,it_value)==2*sizeof(long),"wire record offset");
'''
    for name in ('get_itimerval','put_itimerval','get_old_itimerval32','put_old_itimerval32'):c+='\n'+function(it,name)+'\n'
    c+='''union value{struct itimerspec64 t;struct __kernel_old_itimerval v;struct old_itimerval32 o;};
int original(unsigned int mode,const void*raw,void*out){
    union value src,dst;int rc;
    switch(mode){
'''
    for mode,(name,aw,bw,kind,bits) in enumerate(PROFILES):
      wire='o' if 'compat' in name else 'v';get=kind=='get';func=('get' if get else 'put')+('_old_itimerval32' if wire=='o' else '_itimerval')
      args=f'&dst.t,&src.{wire}' if get else f'&dst.{wire},&src.t'
      c+=f'case {mode}:\n copied_value(&src,raw,{sum(aw)*2});\n rc={func}({args});\n if(!rc)copied_value(out,&dst,{sum(bw)*2});\n return rc;\n'
    return c+'default:__builtin_trap();\n}\n}\n'
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result=[]
    for opt in ('O0','O2'):
      so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',p,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu,libgcc):
    def line(row):
      m,r,v,rc=row;return '{%d,%d,%d,{%s},{%s}},'%(m,len(v) if v is not None else 0,rc,','.join(map(str,r)),','.join(map(str,v or bytes([0xaa])*32)))
    p=build/'original32.c';prog=code+'''
_Static_assert(__SIZEOF_LONG__==4,"ILP32");
struct row{unsigned int mode,n;int rc;unsigned char input[32],output[32];};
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
        int rc=original(r->mode,r->input,out);
        if(rc!=r->rc)finish(1);
        for(unsigned int j=0;j<32;j++){
            unsigned char expected=(rc || j>=r->n)?0xaa:r->output[j];
            if(out[j]!=expected)finish(2);
        }
    }
    finish(0);
}
'''
    p.write_text(prog);exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt);run(['gcc','-m32','-Wall','-Wextra','-Werror','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,libgcc,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip();run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    r=next(r for r in rows if r[2] is not None);v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v),r[3])),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative'
    run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,libgcc,'-o',ne])
    assert S.run([str(qemu),str(ne)],check=False).returncode==2
    try:physical=S.run([str(build/'ref32_O0')],check=False).returncode
    except OSError as exc:physical={'errno':exc.errno,'message':exc.strerror}
    return exes,physical
def cval(f,mode,raw,n):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(bytes([0xaa])*(n+16));rc=f(mode,i,o);v=bytes(o)
    assert v[n:]==bytes([0xaa])*16+b"\0"
    if rc:assert v[:n]==bytes([0xaa])*n;return rc&U64,None
    return 0,v[:n]
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));result=[]
    for name,*_ in PROFILES:
      f=getattr(d,'native_linux_itimerval_'+name+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,raw,a,b,il=None,ol=None,skew=0):
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(raw,aw,bw,kind):
    pos=0;values=[]
    for w in aw*2:
      values.append(int.from_bytes(raw[pos:pos+w],'little',signed=True));pos+=w
    if kind=='get' and any(values[i]<0 or (i%2 and values[i]>=1000000) for i in (2,3,0,1)):return ERR,None
    if kind=='get':out=[values[0],values[1]*1000,values[2],values[3]*1000]
    else:out=[values[0],(abs(values[1])//1000)*(-1 if values[1]<0 else 1),values[2],(abs(values[3])//1000)*(-1 if values[3]<0 else 1)]
    return 0,b''.join((v&((1<<(8*w))-1)).to_bytes(w,'little') for v,w in zip(out,bw*2))
def make(vals,aw):return b''.join((v&((1<<(8*w))-1)).to_bytes(w,'little') for v,w in zip(vals,aw*2))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--libgcc32',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();libgcc=a.libgcc32.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256'] and H.sha256(libgcc.read_bytes()).hexdigest()==lock['ilp32_libgcc']['archive_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    source=(ROOT/'src/linux_itimerval_values_v1.hepta').read_bytes();assert source==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,source,'native_a');g,ob=native(build,compiler,source,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256()
    edges=(-1,-999,-1000,-1001,0,1,999,1000,1001,999999,1000000,1000001,999999999,1000000000,0x7fffffff,0x80000000,U32,U32+1,(1<<63)-1,1<<63,U64)
    for mode,(name,aw,bw,kind,bits) in enumerate(PROFILES):
      a=sum(aw)*2;b=sum(bw)*2;rows=[]
      for k in range(4):
        for v in edges:
          vals=[rng.getrandbits(12) for _ in range(4)];vals[k]=v;rows.append(make(vals,aw))
      for _ in range(1000):
        if kind=='get' and rng.randrange(3)==0:
          vals=[rng.getrandbits(aw[0]*8-1),rng.randrange(1000000),rng.getrandbits(aw[0]*8-1),rng.randrange(1000000)]
        else:vals=[rng.getrandbits(w*8) for w in aw*2]
        rows.append(make(vals,aw))
      totals={'success':0,'invalid_value':0}
      for k,r in enumerate(rows):
        rc,v=model(r,aw,bw,kind);totals['success' if not rc else 'invalid_value']+=1
        for h in (f,g):assert call(h[mode],r,a,b,skew=k%8)==(rc,v),(mode,k,r.hex(),(rc,v),call(h[mode],r,a,b))
        if bits==32:vectors32.append((mode,r,v,0 if not rc else -22))
        else:
          for rf in refs:assert cval(rf,mode,r,b)==(rc,v)
        d.update(struct.pack('<IQ',mode,rc)+r+(v or b''))
      counts[name]=totals
    exe32,physical=c32(build,code,vectors32,qemu,libgcc)
    guards=0
    for mode,(_,aw,bw,kind,_) in enumerate(PROFILES):
      a=sum(aw)*2;b=sum(bw)*2;r=make([U64]*4,aw)
      for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1)):
        for h in (f,g):assert call(h[mode],r,a,b,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    for label,old,new,mode,vals in [
       ('usec_upper',b'{"value":1000000}',b'{"value":1000001}',2,[0,1000000,0,0]),
       ('negative_sec',b'{"value":2147483647}',b'{"value":2147483648}',4,[0x80000000,0,0,0]),
       ('put_trunc_divisor',b'pd:u64 = const() {"value":1000}',b'pd:u64 = const() {"value":1001}',1,[0,1000,0,0]),
       ('negative_rounding',b'result:u64 = int.sub.wrap(nz,nq)',b'result:u64 = int.add.wrap(nz,nq)',3,[0,U64-999,0,0])]:
      assert old in source;bad,_=native(build,compiler,source.replace(old,new),'mutant_'+label);_,aw,bw,kind,_=PROFILES[mode];r=make(vals,aw)
      assert call(bad[mode],r,sum(aw)*2,sum(bw)*2)!=model(r,aw,bw,kind),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(source),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'ilp32_libgcc':lock['ilp32_libgcc'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':sum(sum(v.values()) for v in counts.values())-len(vectors32),'native_cases_per_build':sum(sum(v.values()) for v in counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'live_timer_clock_task_reads':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
