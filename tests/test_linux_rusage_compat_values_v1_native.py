#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original rusage compat copied values and native ILP32 copied observation."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_rusage_compat_values_v1 import author,load,ident
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
NAMES=('native_linux_compat_rusage_values_v1','native_linux_compat_rusage_checked_values_v1','native_linux_rusage_ilp32_copied_values_v1','native_linux_rusage_who_value_v1')
LENS=((144,72),(148,72),(76,72),(4,0))
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=re.search(r'^struct\s+'+name+r' \{',s,re.M).start();j=s.index('\n};',i)+3;return s[i:j]
def original_code(linux):
    c=(linux/'kernel/compat.c').read_text();s=(linux/'kernel/sys.c').read_text();h=(linux/'include/uapi/linux/resource.h').read_text();compat=(linux/'include/linux/compat.h').read_text();t=(linux/'include/uapi/linux/time_types.h').read_text();old=(linux/'include/vdso/time32.h').read_text()
    assert 'typedef s32 compat_long_t;' in (linux/'include/asm-generic/compat.h').read_text()
    assert 'typedef long\t\t__kernel_long_t;' in (linux/'include/uapi/asm-generic/posix_types.h').read_text()
    assert 'typedef s32\t\told_time32_t;' in old
    i=c.index('int put_compat_rusage(');j=c.index('\n}',i)+2
    k=s.index('if (who != RUSAGE_SELF && who != RUSAGE_CHILDREN &&',s.index('SYSCALL_DEFINE2(getrusage'));l=s.index('\n\tgetrusage(current, who, &r);',k)
    condition=s[k:l]
    return '''typedef signed int s32;
typedef long __kernel_long_t;
typedef s32 compat_long_t;
typedef s32 old_time32_t;
#define __user
#define EFAULT 14
#define EINVAL 22
#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN (-1)
#define RUSAGE_THREAD 1
static int copied_value(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied_value
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+record(t,'__kernel_old_timeval')+'\n'+record(old,'old_timeval32')+'\n'+record(h,'rusage')+'\n'+record(compat,'compat_rusage')+'''
_Static_assert(sizeof(struct rusage)==18*sizeof(long),"native size");
_Static_assert(sizeof(struct compat_rusage)==72,"compat size");
_Static_assert(__builtin_offsetof(struct rusage,ru_stime)==2*sizeof(long),"native nested timeval");
_Static_assert(__builtin_offsetof(struct rusage,ru_maxrss)==4*sizeof(long),"native scalar start");
_Static_assert(__builtin_offsetof(struct rusage,ru_nivcsw)==17*sizeof(long),"native last field");
_Static_assert(__builtin_offsetof(struct compat_rusage,ru_stime)==8,"compat nested timeval");
_Static_assert(__builtin_offsetof(struct compat_rusage,ru_maxrss)==16,"compat scalar start");
_Static_assert(__builtin_offsetof(struct compat_rusage,ru_nivcsw)==68,"compat last field");
'''+c[i:j]+'''
static int who_value(int who) {
    '''+condition+'''
    return 0;
}
int original(unsigned int mode,const void*raw,void*out){
    const unsigned char *input=raw;struct rusage r;int who,rc;
    if(mode==0){copied_value(&r,raw,sizeof(r));return put_compat_rusage(&r,out);}
    copied_value(&who,input,4);rc=who_value(who);if(rc || mode==3)return rc;
    copied_value(&r,input+4,sizeof(r));
    if(mode==1)return put_compat_rusage(&r,out);
    if(mode==2)return copy_to_user(out,&r,sizeof(r))?-EFAULT:0;
    __builtin_trap();
}
'''
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result=[]
    for opt in ('O0','O2'):
      so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',p,'-o',so])
      f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu):
    def line(row):
      m,r,v,rc=row;return '{%d,%d,%d,{%s},{%s}},'%(m,len(v) if v is not None else 0,rc,','.join(map(str,r)),','.join(map(str,v or bytes([0xaa])*72)))
    p=build/'original32.c';prog=code+'''
_Static_assert(__SIZEOF_LONG__==4,"ILP32");
struct row{unsigned int mode,n;int rc;unsigned char input[76],output[72];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[72];
        for(unsigned int j=0;j<72;j++)out[j]=0xaa;
        int rc=original(r->mode,r->input,out);
        if(rc!=r->rc)finish(1);
        for(unsigned int j=0;j<72;j++){
            unsigned char expected=(rc || j>=r->n)?0xaa:r->output[j];
            if(out[j]!=expected)finish(2);
        }
    }
    finish(0);
}
'''
    p.write_text(prog);exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt);run(['gcc','-m32','-Wall','-Wextra','-Werror','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip();run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    r=next(r for r in rows if r[0]==2 and r[2]);v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v),r[3])),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative'
    run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne])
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
    for k,name in enumerate(NAMES):
      f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t] if k==3 else [C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,mode,raw,il=None,ol=None,skew=0):
    a,b=LENS[mode]
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    if mode==3:rc=f(C.addressof(i)+off,il)
    else:rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o);assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(mode,raw):
    if mode:
      who=int.from_bytes(raw[:4],'little',signed=True)
      if who not in (-1,0,1):return ERR,None
      raw=raw[4:]
    if mode==3:return 0,b''
    if mode==2:return 0,raw
    # Original signed native long -> signed compat long assignments preserve
    # the low32 two's-complement bit pattern; no saturation or field predicate.
    fields=struct.unpack('<18q',raw)
    return 0,struct.pack('<18I',*[v&U32 for v in fields])
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_rusage_compat_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256();c64n=0
    edges=(0,1,2,0x7ffffffe,0x7fffffff,0x80000000,U32-1,U32,U32+1,1<<40,(1<<63)-1,1<<63,U64-1,U64)
    who_values=(0,1,U32,U32-1,2,0x80000000,0x7fffffff,3)
    for mode in range(4):
      a,b=LENS[mode];rows=[]
      if mode==3:
        rows=[struct.pack('<I',v) for v in who_values]+[struct.pack('<I',rng.getrandbits(32)) for _ in range(3000)]
      else:
        w=4 if mode==2 else 8;fmt='<'+('I' if w==4 else 'Q')*18
        for k in range(18):
          for v in edges:
            vals=[rng.getrandbits(w*8) for _ in range(18)];vals[k]=v&((1<<(w*8))-1);record_raw=struct.pack(fmt,*vals)
            rows.append((struct.pack('<I',who_values[(k+v)%3]) if mode else b'')+record_raw)
        for k in range(2000):
          record_raw=struct.pack(fmt,*[rng.getrandbits(w*8) for _ in range(18)])
          if mode:
            who=who_values[k%len(who_values)] if k%3 else rng.getrandbits(32)
            record_raw=struct.pack('<I',who)+record_raw
          rows.append(record_raw)
      totals={'success':0,'invalid_who':0}
      for k,r in enumerate(rows):
        rc,v=model(mode,r);totals['success' if not rc else 'invalid_who']+=1
        for h in (f,g):assert call(h[mode],mode,r,skew=k%8)==(rc,v)
        if mode in (2,3):vectors32.append((mode,r,v,0 if not rc else -22))
        if mode!=2:
          for rf in refs:assert cval(rf,mode,r,b)==(rc,v)
          c64n+=1
        d.update(struct.pack('<IQ',mode,rc)+r+(v or b''))
      counts[NAMES[mode]]=totals
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(a,b) in enumerate(LENS):
      r=bytes([0xff])*a
      shapes=((0,b),(a-1,b),(a+1,b)) if mode==3 else ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1))
      for il,ol in shapes:
        for h in (f,g):assert call(h[mode],mode,r,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    controls=[
      ('wrong_who_children',b'{"value":4294967295}',b'{"value":4294967294}',1,struct.pack('<I',U32)+bytes(144)),
      ('wrong_narrow_field_stride',b'{"value":8}\n  three',b'{"value":4}\n  three',0,struct.pack('<18Q',*[i*0x1234567812345678&U64 for i in range(18)])),
      ('wrong_native32_record_offset',b'base:u64 = const() {"value":4}\n  ip:',b'base:u64 = const() {"value":0}\n  ip:',2,struct.pack('<I',0)+bytes(range(72))),
    ]
    for label,old,new,mode,r in controls:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label)
      assert call(bad[mode],mode,r)!=model(mode,r),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':c64n,'native_cases_per_build':sum(sum(v.values()) for v in counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'live_task_reads':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
