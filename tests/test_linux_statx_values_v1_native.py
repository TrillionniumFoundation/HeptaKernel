#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original statx pure value construction with supplied mapped numeric IDs."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_statx_values_v1 import author,load,ident
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
LENS=((200,256),(180,256),(8,4))
NAMES=('native_linux_statx_lp64_values_v1','native_linux_statx_ilp32_values_v1','native_linux_statx_request_values_v1')
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=re.search(r'^struct\s+'+name+r' \{',s,re.M).start();j=s.index('\n};',i)+3;return s[i:j]
def original_code(linux):
    src=(linux/'fs/stat.c').read_text();h=(linux/'include/linux/stat.h').read_text();u=(linux/'include/uapi/linux/stat.h').read_text();t=(linux/'include/linux/time64.h').read_text();k=(linux/'include/linux/uidgid_types.h').read_text();ty=(linux/'include/linux/types.h').read_text()
    assert 'typedef u32 __kernel_dev_t;' in ty and 'typedef unsigned short\t\tumode_t;' in ty
    assert 'typedef __kernel_loff_t\t\tloff_t;' in ty
    assert 'typedef struct {\n\tuid_t val;\n} kuid_t;' in k and 'typedef struct {\n\tgid_t val;\n} kgid_t;' in k
    dev=(linux/'include/linux/kdev_t.h').read_text()
    devmac='\n'.join(l for l in dev.splitlines() if re.match(r'#define (MINORBITS|MINORMASK|MAJOR\(|MINOR\()',l))
    assert len(devmac.splitlines())==4
    macros='\n'.join(l for l in h.splitlines() if l.startswith('#define STATX_CHANGE_COOKIE') or l.startswith('#define STATX_ATTR_CHANGE_MONOTONIC'))+'\n'
    macros+='\n'.join(l for l in u.splitlines() if l.startswith('#define STATX__RESERVED'))+'\n'
    macros+='\n'.join(l for l in (linux/'include/uapi/linux/fcntl.h').read_text().splitlines() if l.startswith('#define AT_STATX_SYNC_TYPE'))+'\n'
    a=src.index('static noinline_for_stack int\ncp_statx(');b=src.index('\n}',a)+2
    i=src.index('if (mask & STATX__RESERVED)',src.index('int do_statx('));j=src.index('\n\terror = vfs_statx(',i)
    return '''typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed int __s32;
typedef signed long long __s64;
typedef __u32 u32;
typedef __u64 u64;
typedef __u32 uint32_t;
typedef __u32 dev_t;
typedef unsigned short umode_t;
typedef __u32 uid_t;
typedef __u32 gid_t;
typedef signed long long loff_t;
typedef __s64 time64_t;
typedef struct {uid_t val;} kuid_t;
typedef struct {gid_t val;} kgid_t;
#define __user
#define noinline_for_stack
#define EFAULT 14
#define EINVAL 22
static unsigned int supplied_uid,supplied_gid;
/* Explicit already mapped values only. This is not a namespace or identity
 * implementation. Both parameters are deliberately ignored here. */
static void *current_user_ns(void){return (void*)0;}
static uid_t from_kuid_munged(void*ns,kuid_t id){(void)ns;(void)id;return supplied_uid;}
static gid_t from_kgid_munged(void*ns,kgid_t id){(void)ns;(void)id;return supplied_gid;}
static int copied_value(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied_value
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+devmac+'\n'+macros+record(t,'timespec64')+'\n'+record(h,'kstat')+'\n'+record(u,'statx_timestamp')+'\n'+record(u,'statx')+'''
_Static_assert(sizeof(struct kstat)==(__SIZEOF_LONG__==8?192:172),"native kstat size");
_Static_assert(sizeof(struct statx)==256 && sizeof(struct statx_timestamp)==16,"fixed statx wire");
_Static_assert(sizeof(kuid_t)==4&&sizeof(kgid_t)==4&&sizeof(dev_t)==4&&sizeof(umode_t)==2,"native widths");
_Static_assert(__builtin_offsetof(struct kstat,mode)==4 && __builtin_offsetof(struct kstat,nlink)==8 && __builtin_offsetof(struct kstat,blksize)==12 && __builtin_offsetof(struct kstat,attributes)==16 && __builtin_offsetof(struct kstat,attributes_mask)==24,"native header");
_Static_assert(__builtin_offsetof(struct kstat,ino)==32 && __builtin_offsetof(struct kstat,dev)==40 && __builtin_offsetof(struct kstat,rdev)==44 && __builtin_offsetof(struct kstat,uid)==48 && __builtin_offsetof(struct kstat,gid)==52 && __builtin_offsetof(struct kstat,size)==56,"native middle");
_Static_assert(__builtin_offsetof(struct kstat,atime)==64 && __builtin_offsetof(struct kstat,mtime)==(__SIZEOF_LONG__==8?80:76) && __builtin_offsetof(struct kstat,ctime)==(__SIZEOF_LONG__==8?96:88) && __builtin_offsetof(struct kstat,btime)==(__SIZEOF_LONG__==8?112:100),"native times");
_Static_assert(__builtin_offsetof(struct kstat,blocks)==(__SIZEOF_LONG__==8?128:112) && __builtin_offsetof(struct kstat,mnt_id)==(__SIZEOF_LONG__==8?136:120) && __builtin_offsetof(struct kstat,subvol)==(__SIZEOF_LONG__==8?152:136) && __builtin_offsetof(struct kstat,dio_mem_align)==(__SIZEOF_LONG__==8?160:144),"native tail");
_Static_assert(__builtin_offsetof(struct kstat,atomic_write_segments_max)==(__SIZEOF_LONG__==8?184:168),"native atomic tail");
_Static_assert(__builtin_offsetof(struct statx,stx_atime)==64 && __builtin_offsetof(struct statx,stx_rdev_major)==128 && __builtin_offsetof(struct statx,stx_subvol)==160 && __builtin_offsetof(struct statx,__spare3)==192,"wire offsets");
'''+src[a:b]+'''
int original(unsigned int mode,const void*raw,void*out) {
    if(mode==2) {
        unsigned int flags,mask;copied_value(&flags,raw,4);copied_value(&mask,(const unsigned char*)raw+4,4);
        '''+src[i:j]+'''
        copied_value(out,&mask,4);return 0;
    }
    struct kstat st;
    copied_value(&st,raw,sizeof(st));
    copied_value(&supplied_uid,(const unsigned char*)raw+sizeof(st),4);
    copied_value(&supplied_gid,(const unsigned char*)raw+sizeof(st)+4,4);
    return cp_statx(&st,out);
}
'''
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result=[]
    for opt in ('O0','O2'):
      so=build/('ref64_'+opt+'.so');run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',p,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu):
    def line(row):
      m,r,v,rc=row;return '{%d,%d,%d,{%s},{%s}},'%(m,len(v) if v is not None else 0,rc,','.join(map(str,r)),','.join(map(str,v or bytes([0xaa])*256)))
    p=build/'original32.c';prog=code+'''
_Static_assert(__SIZEOF_LONG__==4,"ILP32");
struct row{unsigned int mode,n;int rc;unsigned char input[180],output[256];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[256];
        for(unsigned int j=0;j<256;j++)out[j]=0xaa;
        int rc=original(r->mode,r->input,out);
        if(rc!=r->rc)finish(1);
        for(unsigned int j=0;j<256;j++){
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
    r=next(r for r in rows if r[2] is not None);v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v),r[3])),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative';run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne]);assert S.run([str(qemu),str(ne)],check=False).returncode==2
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
    for name in NAMES:
      f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,mode,raw,il=None,ol=None,skew=0):
    a,b=LENS[mode]
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+320));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(mode,raw):
    if mode==2:
      flags,mask=struct.unpack('<II',raw)
      if mask&0x80000000 or flags&0x6000==0x6000:return ERR,None
      return 0,struct.pack('<I',mask&~0x40000000)
    # Independently decode typed original native layout (not the HIA map).
    mask,modeword,nlink,blksize,attr,attrmask,ino,dev,rdev,uid,gid,size=struct.unpack_from('<I H 2x II QQQIIIIq',raw)
    pos=64;times=[];lp=mode==0
    for _ in range(4):
      sec,ns=struct.unpack_from('<qq' if lp else '<qi',raw,pos)
      times.append((sec,ns));pos+=16 if lp else 12
    blocks,mnt,cookie,subvol,memalign,offalign,readalign,atomicmin,atomicmax,atomicopt,atomicsegments=struct.unpack_from('<4Q7I',raw,pos)
    mapped_uid,mapped_gid=struct.unpack_from('<II',raw,192 if lp else 172)
    out=bytearray(256)
    struct.pack_into('<IIQIIIH',out,0,mask&~0x40000000,blksize,attr&~(1<<63),nlink,mapped_uid,mapped_gid,modeword)
    struct.pack_into('<QQQQ',out,32,ino,size&U64,blocks,attrmask)
    for i,(sec,nsec) in enumerate((times[0],times[3],times[2],times[1])):struct.pack_into('<qI',out,64+16*i,sec,nsec&U32)
    struct.pack_into('<IIIIQIIQIIIII',out,128,rdev>>20,rdev&0xfffff,dev>>20,dev&0xfffff,mnt,memalign,offalign,subvol,atomicmin,atomicmax,atomicsegments,readalign,atomicopt)
    return 0,bytes(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_statx_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256();c64n=0
    edges=(0,1,0x40000000,0x80000000,U32-1,U32)
    for mode,(a,b) in enumerate(LENS):
      rows=[]
      if mode==2:
        for flags in (0,0x2000,0x4000,0x6000,0x6001,U32):
          for mask in (0,1,0x40000000,0x80000000,0xc0000000,U32):rows.append(struct.pack('<II',flags,mask))
        rows.extend(struct.pack('<II',rng.getrandbits(32),rng.getrandbits(32)) for _ in range(2000))
      else:
        for p in range(0,a,4):
          for v in edges:
            r=bytearray(rng.randbytes(a));struct.pack_into('<I',r,p,v);rows.append(bytes(r))
        rows.extend(rng.randbytes(a) for _ in range(1500))
        # Explicit mapped IDs independent of raw kuid/gid; no identity inference.
        r=bytearray(rng.randbytes(a));r[48:56]=bytes(8);r[-8:]=struct.pack('<II',123,456);rows.append(bytes(r));r[48:56]=b'\xff'*8;rows.append(bytes(r))
        assert model(mode,rows[-1])==model(mode,rows[-2])
      totals={'success':0,'request_rejected':0}
      for k,r in enumerate(rows):
        rc,v=model(mode,r);totals['success' if not rc else 'request_rejected']+=1
        for h in (f,g):assert call(h[mode],mode,r,skew=k%8)==(rc,v),(mode,k)
        if mode in (1,2):vectors32.append((mode,r,v,0 if not rc else -22))
        if mode!=1:
          for rf in refs:assert cval(rf,mode,r,b)==(rc,v),(mode,k)
          c64n+=1
        d.update(struct.pack('<IQ',mode,rc)+r+(v or b''))
      counts[NAMES[mode]]=totals
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(a,b) in enumerate(LENS):
      r=bytes([0xff])*a
      for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1)):
        for h in (f,g):assert call(h[mode],mode,r,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[]
    # Actual same-layout compiled variants with observable mask/UID/device/
    # request error differences, not mere source-lock mismatches.
    cases=[]
    r=bytearray(200);struct.pack_into('<I',r,0,0x40000000)
    cases.append(('kernel_cookie_leak',b'{"value":3221225471}',b'{"value":4294967295}',0,bytes(r)))
    r=bytearray(200);struct.pack_into('<Q',r,16,1<<63)
    cases.append(('kernel_attr_leak',b'{"value":9223372036854775807}',b'{"value":18446744073709551615}',0,bytes(r)))
    r=bytearray(200);struct.pack_into('<I',r,48,1);struct.pack_into('<I',r,192,2)
    cases.append(('raw_id_not_mapped',b'i4:u64 = const() {"value":192}',b'i4:u64 = const() {"value":48}',0,bytes(r)))
    r=bytearray(200);struct.pack_into('<I',r,44,1<<20)
    cases.append(('device_major_width',b'{"value":20}\n  v',b'{"value":19}\n  v',0,bytes(r)))
    cases.append(('reserved_request_mask',b'{"value":2147483648}',b'{"value":1073741824}',2,struct.pack('<II',0,0x80000000)))
    for label,old,new,mode,r in cases:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label)
      assert call(bad[mode],mode,r)!=model(mode,r),label;mutations.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':c64n,'native_cases_per_build':sum(sum(v.values()) for v in counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'real_filesystem_identity_mapping':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
