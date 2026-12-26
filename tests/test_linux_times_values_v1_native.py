#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual Linux copied tms/time tick values vs native HIA across x86 widths."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_times_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21;HZS=(100,250,300,1000)
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=s.index('struct '+name+' {');j=s.index('\n};',i)+3;return s[i:j]
def fun(s,pattern):
    i=re.search(pattern,s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    t=(linux/'kernel/time/time.c').read_text();s=(linux/'kernel/sys.c').read_text();c=(linux/'include/linux/compat.h').read_text();tm=(linux/'include/uapi/linux/times.h').read_text()
    assert '#define __USER_HZ\t100' in (linux/'include/uapi/asm-generic/param.h').read_text()
    assert '# define USER_HZ\t__USER_HZ' in (linux/'include/asm-generic/param.h').read_text()
    assert '#define COMPAT_USER_HZ\t\t100' in (linux/'include/asm-generic/compat.h').read_text()
    assert 'typedef s32 compat_clock_t;' in (linux/'include/asm-generic/compat.h').read_text()
    assert 'typedef __kernel_long_t\t__kernel_clock_t;' in (linux/'include/uapi/asm-generic/posix_types.h').read_text()
    assert '#define NSEC_PER_SEC\t1000000000L' in (linux/'include/vdso/time64.h').read_text()
    assert '#define TICK_NSEC ((NSEC_PER_SEC+HZ/2)/HZ)' in (linux/'include/vdso/jiffies.h').read_text()
    for hz in HZS:assert 'default %d if HZ_%d'%(hz,hz) in (linux/'kernel/Kconfig.hz').read_text()
    i=c.index('#define compat_jiffies_to_clock_t(x)');j=c.index('\n\n',i);macro=c[i:j]
    k=s.index('tms->tms_utime = nsec_to_clock_t(tgutime);');l=s.index('\n}',k)
    m=s.index('tmp.tms_utime = clock_t_to_compat_clock_t');n=s.index('\n\t\tif (copy_to_user',m)
    return '''typedef unsigned long long u64;
typedef unsigned int u32;
typedef signed int s32;
typedef long clock_t;
typedef long __kernel_clock_t;
typedef s32 compat_clock_t;
#define USER_HZ 100
#define COMPAT_USER_HZ 100
#define NSEC_PER_SEC 1000000000L
#define TICK_NSEC ((NSEC_PER_SEC+HZ/2)/HZ)
#define notrace
static u64 div_u64(u64 x,u32 d){return x/d;}
static void copy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];}
'''+record(tm,'tms')+'\n'+record(c,'compat_tms')+'\n'+macro+'\n'+fun(t,r'^unsigned long clock_t_to_jiffies\(')+'\n'+fun(t,r'^notrace u64 jiffies_64_to_clock_t\(')+'\n'+fun(t,r'^u64 nsec_to_clock_t\(')+'\n'+fun(s,r'^static compat_clock_t clock_t_to_compat_clock_t\(')+'''
_Static_assert(sizeof(struct tms)==4*sizeof(long),"native layout");
_Static_assert(sizeof(struct compat_tms)==16,"compat layout");
_Static_assert(__builtin_offsetof(struct tms,tms_cstime)==3*sizeof(long),"native field offsets");
_Static_assert(__builtin_offsetof(struct compat_tms,tms_cstime)==12,"compat field offsets");
int original(unsigned int mode,const void*raw,void*out) {
  u64 a[4];struct tms t, *tms=&t;struct compat_tms tmp;
  if(mode==0){copy(a,raw,8);u64 v=nsec_to_clock_t(a[0]);copy(out,&v,8);return 0;}
  if(mode==1 || mode==2) {
    copy(a,raw,32);
    u64 tgutime=a[0],tgstime=a[1],cutime=a[2],cstime=a[3];
    '''+s[k:l]+'''
    copy(out,&t,sizeof(t));return 0;
  }
  if(mode==3) {
    struct tms tms;copy(&tms,raw,sizeof(tms));
    '''+s[m:n]+'''
    copy(out,&tmp,sizeof(tmp));return 0;
  }
  if(mode==4){copy(a,raw,8);long v=compat_jiffies_to_clock_t(a[0]);copy(out,&v,sizeof(v));return 0;}
  if(mode==5){copy(a,raw,8);long v=(long)jiffies_64_to_clock_t(a[0]);copy(out,&v,sizeof(v));return 0;}
  __builtin_trap();
}
'''
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result={}
    for hz in HZS:
      fs=[]
      for opt in ('O0','O2'):
        so=build/('ref64_%d_%s.so'%(hz,opt));run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-DHZ=%d'%hz,'-'+opt,'-fPIC','-shared',p,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;fs.append(f)
      result[hz]=fs
    return result
def c32(build,code,rows_by_hz,qemu,libgcc):
    def line(row):
      m,r,v=row;return '{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,r)),','.join(map(str,v)))
    exes={};negative=False;physical=None
    for hz,rows in rows_by_hz.items():
      p=build/('original32_%d.c'%hz)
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
      p.write_text(prog);exes[str(hz)]={}
      for opt in ('O0','O2'):
        exe=build/('ref32_%d_%s'%(hz,opt));run(['gcc','-m32','-Wall','-Wextra','-Werror','-DHZ=%d'%hz,'-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,libgcc,'-o',exe])
        hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip()
        run([qemu,exe]);exes[str(hz)][opt]=ident(exe.read_bytes())
      if hz==100:
        r=rows[0];v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v))),1);assert bad!=prog
        np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative'
        run(['gcc','-m32','-DHZ=100','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,libgcc,'-o',ne])
        assert S.run([str(qemu),str(ne)],check=False).returncode==2;negative=True
        try:physical=S.run([str(build/'ref32_100_O0')],check=False).returncode
        except OSError as exc:physical={'errno':exc.errno,'message':exc.strerror}
    assert negative
    return exes,physical
def cval(f,mode,r,n):
    i=C.create_string_buffer(r);o=C.create_string_buffer(bytes([0xaa])*(n+16));rc=f(mode,i,o);v=bytes(o)
    assert rc==0 and v[n:]==bytes([0xaa])*16+b"\0";return v[:n]
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));result=[]
    for name,*_ in PROFILES:
      f=getattr(d,'native_linux_times_'+name+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,raw,a,b,il=None,ol=None,skew=0):
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(raw,mode):
    vals=struct.unpack('<'+'Q'*(len(raw)//8),raw)
    if mode in (0,1,2):
      width=4 if mode==2 else 8;out=[v//10000000 for v in vals]
    elif mode==3:width=4;out=vals
    elif mode==4:
      x,hz=vals
      if hz not in HZS:return ERR,None
      width=8;out=[((x*100)&U64)//hz]
    else:
      x,hz=vals
      if hz not in HZS:return ERR,None
      width=4;tick=(1000000000+hz//2)//hz;out=[x if hz==100 else ((x*tick)&U64)//10000000]
    return 0,b''.join((v&((1<<(width*8))-1)).to_bytes(width,'little') for v in out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--libgcc32',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();libgcc=a.libgcc32.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256'] and H.sha256(libgcc.read_bytes()).hexdigest()==lock['ilp32_libgcc']['archive_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_times_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32={hz:[] for hz in HZS};d=H.sha256();c64count=0
    edges=sorted({0,1,9999999,10000000,10000001,U32-1,U32,U32+1,U64-1,U64,*[v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1)],*((1<<32)*10000000+i for i in (-1,0,1)),*((U64//100)+i for i in (-1,0,1)),*((1<<31)*10000000+i for i in (-1,0,1))})
    for mode,(name,a,b,kind,bits) in enumerate(PROFILES):
      rows=[]
      if mode in (4,5):
        for hz in HZS:
          rows.extend((struct.pack('<QQ',v,hz),hz) for v in edges)
          rows.extend((struct.pack('<QQ',rng.getrandbits(64),hz),hz) for _ in range(1000))
      else:
        for k in range(a//8):
          for v in edges:
            vals=[rng.getrandbits(64) for _ in range(a//8)];vals[k]=v;rows.append((struct.pack('<'+'Q'*(a//8),*vals),100))
        rows.extend((struct.pack('<'+'Q'*(a//8),*[rng.getrandbits(64) for _ in range(a//8)]),100) for _ in range(1000))
      for k,(r,hz) in enumerate(rows):
        rc,v=model(r,mode);assert rc==0
        for h in (f,g):assert call(h[mode],r,a,b,skew=k%8)==(0,v),(mode,r.hex(),v.hex(),call(h[mode],r,a,b))
        if bits==32 or mode==0:vectors32[hz].append((mode,r,v))
        if bits==64:
          for rf in refs[hz]:assert cval(rf,mode,r,b)==v
          c64count+=1
        d.update(struct.pack('<II',mode,hz)+r+v)
      counts[name]=len(rows)
    exe32,physical=c32(build,code,vectors32,qemu,libgcc)
    guards=0
    for mode,(_,a,b,kind,_) in enumerate(PROFILES):
      r=struct.pack('<'+'Q'*(a//8),*([U64]*(a//8)))
      for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1)):
        for h in (f,g):assert call(h[mode],r,a,b,il,ol,guards%8)==(ERR,None)
        guards+=1
      if mode in (4,5):
        for hz in (0,1,99,101,249,251,299,301,999,1001,1<<32|100,U64):
          r=struct.pack('<QQ',U64,hz)
          for h in (f,g):assert call(h[mode],r,a,b,skew=guards%8)==(ERR,None)
          guards+=1
    mutations=[]
    controls=[
      ('nsec_divisor',b'{"value":10000000}',b'{"value":10000001}',0,struct.pack('<Q',10000000)),
      ('compat_wrap_multiplier',b'hundred:u64 = const() {"value":100}\n  product:',b'hundred:u64 = const() {"value":101}\n  product:',4,struct.pack('<QQ',1<<63,300)),
      ('native_tick_round',b'{"value":1000000000}',b'{"value":1001000000}',5,struct.pack('<QQ',10000000,300)),
    ]
    for label,old,new,mode,r in controls:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label);_,a,b,_,_=PROFILES[mode]
      assert call(bad[mode],r,a,b)!=model(r,mode),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_sources':{str(h):ident((build/('original32_%d.c'%h)).read_bytes()) for h in HZS},'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'ilp32_libgcc':lock['ilp32_libgcc'],'actual_ilp32_cases_per_compiler':sum(map(len,vectors32.values())),'ilp32_hz_cases':{str(h):len(v) for h,v in vectors32.items()},'lp64_cases_per_compiler':c64count,'native_cases_per_build':sum(counts.values()),'profile_counts':counts,'guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'live_clock_cpu_task_reads':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
