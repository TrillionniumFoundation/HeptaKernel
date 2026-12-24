#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original x86 compat_stat in two explicit UID16 configs vs pure HIA."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_compat_stat_values_v1 import author,load,ident
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21;OVER=U64-74
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=re.search(r'^struct\s+'+name+r' \{',s,re.M).start();j=s.index('\n};',i)+3;return s[i:j]
def function(s,pattern):
    i=re.search(pattern,s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    s=(linux/'fs/stat.c').read_text();h=(linux/'include/linux/stat.h').read_text();t=(linux/'include/linux/time64.h').read_text();compat=(linux/'arch/x86/include/asm/compat.h').read_text();types=(linux/'include/linux/types.h').read_text()
    highuid=(linux/'include/linux/highuid.h').read_text();dev=(linux/'include/linux/kdev_t.h').read_text()
    assert 'typedef u32 __kernel_dev_t;' in types and 'typedef unsigned short\t\tumode_t;' in types
    assert 'typedef u32 compat_ino_t;' in (linux/'include/asm-generic/compat.h').read_text()
    assert 'typedef unsigned short __kernel_old_uid_t;' in (linux/'arch/x86/include/uapi/asm/posix_types_64.h').read_text()
    assert '#define\tMAX_NON_LFS\t((1UL<<31) - 1)' in (linux/'include/linux/fs.h').read_text()
    assert 'select HAVE_UID16' in (linux/'arch/x86/Kconfig').read_text() and 'depends on HAVE_UID16 && MULTIUSER' in (linux/'init/Kconfig').read_text()
    a=highuid.index('#ifdef CONFIG_UID16');b=highuid.index('\n/*\n * Everything below',a);uid=highuid[a:b]
    devmac='\n'.join(l for l in dev.splitlines() if re.match(r'#define (MINORBITS|MINORMASK|MAJOR\(|MINOR\()',l))
    code='''typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned int uint32_t;
typedef unsigned int dev_t;
typedef unsigned short umode_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short old_uid_t;
typedef unsigned short old_gid_t;
typedef unsigned int compat_ino_t;
typedef unsigned short compat_mode_t;
typedef unsigned short compat_nlink_t;
typedef unsigned short __compat_uid_t;
typedef unsigned short __compat_gid_t;
typedef long long loff_t;
typedef long long time64_t;
typedef _Bool bool;
typedef struct {uid_t val;} kuid_t;
typedef struct {gid_t val;} kgid_t;
#define __user
#define __always_inline inline
#define EFAULT 14
#define EOVERFLOW 75
#define MAX_NON_LFS ((1UL<<31) - 1)
static uid_t mapped_uid;
static gid_t mapped_gid;
static int overflowuid,overflowgid;
/* Explicit already mapped numeric values, not actual identity mapping. */
static void *current_user_ns(void){return (void*)0;}
static uid_t from_kuid_munged(void*ns,kuid_t id){(void)ns;(void)id;return mapped_uid;}
static gid_t from_kgid_munged(void*ns,kgid_t id){(void)ns;(void)id;return mapped_gid;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+devmac+'\n'+function(dev,r'^static __always_inline bool old_valid_dev\(')+'\n'+function(dev,r'^static __always_inline u32 new_encode_dev\(')+'\n'+uid+'\n'+record(t,'timespec64')+'\n'+record(h,'kstat')+'\n'+record(compat,'compat_stat')+'''
_Static_assert(__SIZEOF_LONG__==8,"compat source LP64 kernel");
_Static_assert(sizeof(struct kstat)==192&&sizeof(struct compat_stat)==64,"fixed layouts");
_Static_assert(sizeof(dev_t)==4&&sizeof(uid_t)==4&&sizeof(old_uid_t)==2,"identity numeric types");
_Static_assert(__builtin_offsetof(struct kstat,ino)==32 && __builtin_offsetof(struct kstat,dev)==40 && __builtin_offsetof(struct kstat,rdev)==44 && __builtin_offsetof(struct kstat,uid)==48 && __builtin_offsetof(struct kstat,size)==56,"native middle");
_Static_assert(__builtin_offsetof(struct kstat,atime)==64 && __builtin_offsetof(struct kstat,mtime)==80 && __builtin_offsetof(struct kstat,ctime)==96 && __builtin_offsetof(struct kstat,blocks)==128,"native times/blocks");
_Static_assert(__builtin_offsetof(struct compat_stat,st_ino)==4 && __builtin_offsetof(struct compat_stat,st_mode)==8 && __builtin_offsetof(struct compat_stat,st_nlink)==10 && __builtin_offsetof(struct compat_stat,st_uid)==12 && __builtin_offsetof(struct compat_stat,st_gid)==14 && __builtin_offsetof(struct compat_stat,st_size)==20 && __builtin_offsetof(struct compat_stat,st_blocks)==28 && __builtin_offsetof(struct compat_stat,st_atime)==32 && __builtin_offsetof(struct compat_stat,__unused4)==56,"compat field offsets");
'''+function(s,r'^static int cp_compat_stat\(')+'''
int original(const void*raw,void*out){
    struct kstat st;u64 selected;
    copied(&st,raw,sizeof(st));
    copied(&mapped_uid,(const unsigned char*)raw+192,4);
    copied(&mapped_gid,(const unsigned char*)raw+196,4);
    copied(&overflowuid,(const unsigned char*)raw+200,4);
    copied(&overflowgid,(const unsigned char*)raw+204,4);
    copied(&selected,(const unsigned char*)raw+208,8);
#ifdef CONFIG_UID16
    if(selected!=1)return -22;
#else
    if(selected!=0)return -22;
#endif
    return cp_compat_stat(&st,out);
}
'''
    return code
def oracle(build,code):
    src=build/'original.c';src.write_text(code);result={}
    for cfg in (0,1):
      refs=[]
      for opt in ('O0','O2'):
        so=build/('ref_uid16_%d_%s.so'%(cfg,opt));flags=['-DCONFIG_UID16=1'] if cfg else ['-UCONFIG_UID16']
        run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-'+opt,*flags,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_void_p];f.restype=C.c_int;refs.append(f)
      result[cfg]=refs
    return result
def cval(f,raw):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(bytes([0xaa])*80);rc=f(i,o);v=bytes(o)
    assert v[64:]==bytes([0xaa])*16+b"\0"
    if rc:assert v[:64]==bytes([0xaa])*64;return rc&U64,None
    return 0,v[:64]
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_compat_stat_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,obj
def call(f,raw,il=216,ol=64,skew=0):
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+64:]==oo[off+64:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+64]
def model(raw):
    cfg=struct.unpack_from('<Q',raw,208)[0]
    if cfg not in (0,1):return ERR,None
    mask,mode,nlink,blksize,attr,attrmask,ino,dev,rdev,uid,gid,size=struct.unpack_from('<I H 2x II QQQIIIIq',raw)
    if ino>U32 or nlink>0xffff or (size&U64)>0x7fffffff:return OVER,None
    mapped_uid,mapped_gid,overflow_uid,overflow_gid=struct.unpack_from('<IIII',raw,192)
    def id_value(x,fallback):return (fallback if cfg and x>0xffff else x)&0xffff
    def dev_value(x):major=x>>20;minor=x&0xfffff;return (minor&255)|(major<<8)|((minor&~255)<<12)
    blocks=struct.unpack_from('<Q',raw,128)[0]
    times=struct.unpack_from('<6Q',raw,64)
    return 0,struct.pack('<II4H10I8x',dev_value(dev),ino,mode,nlink,id_value(mapped_uid,overflow_uid),id_value(mapped_gid,overflow_gid),dev_value(rdev),size,blksize,blocks&U32,*[v&U32 for v in times])
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    src=(ROOT/'src/linux_compat_stat_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=oracle(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};d=H.sha256()
    def valid_random(cfg):
      r=bytearray(rng.randbytes(216));struct.pack_into('<I',r,8,rng.getrandbits(16));struct.pack_into('<Q',r,32,rng.getrandbits(32));struct.pack_into('<Q',r,56,rng.getrandbits(31));struct.pack_into('<Q',r,208,cfg);return r
    for cfg in (0,1):
      rows=[]
      targets=[(4,2),(8,4),(12,4),(32,8),(40,4),(44,4),(48,4),(52,4),(56,8),(64,8),(72,8),(80,8),(88,8),(96,8),(104,8),(128,8),(192,4),(196,4),(200,4),(204,4)]
      for off,w in targets:
        for v in (0,1,0xff,0x100,0xffff,0x10000,0x7fffffff,0x80000000,U32,U32+1,(1<<63),U64):
          r=valid_random(cfg);r[off:off+w]=(v&((1<<(8*w))-1)).to_bytes(w,'little');rows.append(bytes(r))
      for k in range(2000):
        r=valid_random(cfg)
        if k%4==0:r[:192]=rng.randbytes(192)
        # Distinct low and high mapped IDs and fallback bit patterns.
        if k%3==0:struct.pack_into('<II',r,192,rng.getrandbits(16),rng.getrandbits(16))
        rows.append(bytes(r))
      # Explicit mapped UID/GID independent of raw kuid/gid.
      r=valid_random(cfg);r[48:56]=bytes(8);struct.pack_into('<IIII',r,192,0x10000,0x12345678,0xffff0066,0x10042);rows.append(bytes(r));r[48:56]=bytes([0xff])*8;rows.append(bytes(r))
      assert model(rows[-1])==model(rows[-2])
      totals={'success':0,'overflow':0}
      for k,r in enumerate(rows):
        rc,v=model(r);totals['success' if not rc else 'overflow']+=1
        for h in (f,g):assert call(h,r,skew=k%8)==(rc,v),(cfg,k)
        for rf in refs[cfg]:assert cval(rf,r)==(rc,v),(cfg,k)
        d.update(struct.pack('<IQ',cfg,rc)+r+(v or b''))
      counts[str(cfg)]=totals
    guards=0
    for cfg in (0,1,2,3,1<<32,U64):
      r=valid_random(cfg)
      for il,ol in ((0,64),(215,64),(217,64),(216,0),(216,63),(216,65),(216,64)):
        if il==216 and ol==64 and cfg<=1:continue
        for h in (f,g):assert call(h,r,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutants=[];controls=[]
    r=bytearray(216);struct.pack_into('<Q',r,32,U32+1);controls.append(('ino_bound',b'{"value":4294967295}',b'{"value":4294967296}',bytes(r)))
    r=bytearray(216);struct.pack_into('<I',r,8,65536);controls.append(('nlink_bound',b'ncap:u64 = const() {"value":65535}',b'ncap:u64 = const() {"value":65536}',bytes(r)))
    r=bytearray(216);struct.pack_into('<Q',r,56,0x80000000);controls.append(('size_bound',b'{"value":2147483647}',b'{"value":2147483648}',bytes(r)))
    r=bytearray(216);struct.pack_into('<IIIIQ',r,192,0x10001,1,65534,65534,1);controls.append(('uid16_flag',b'compare.eq(enabled,zero)',b'compare.ne(enabled,zero)',bytes(r)))
    r=bytearray(216);struct.pack_into('<I',r,40,1<<8);controls.append(('encoded_dev_minor',b'{"value":12}\n  mp',b'{"value":11}\n  mp',bytes(r)))
    r=bytearray(216);struct.pack_into('<I',r,48,1);struct.pack_into('<I',r,192,2);controls.append(('mapped_id_not_raw',b'i4:u64 = const() {"value":192}',b'i4:u64 = const() {"value":48}',bytes(r)))
    for label,old,new,r in controls:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label)
      assert call(bad,r)!=model(r),label;mutants.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c_source':ident((build/'original.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_c_profiles':['UID16=0 GCC O0/O2','UID16=1 GCC O0/O2'],'native_builds':2,'native_cases_per_build':sum(sum(v.values()) for v in counts.values()),'profile_counts':counts,'buffer_and_profile_guard_cases_per_build':guards,'transcript_sha256':d.hexdigest(),'negative_mutants':mutants,'live_filesystem_identity_configuration_reads':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
