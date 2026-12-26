#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original old-stat / native i386 new-stat value portions (no warning/task)."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_legacy_stat_values_v1 import author,load,ident,PROFILES
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21;OVER=U64-74
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=re.search(r'^struct\s+'+name+r' \{',s,re.M).start();j=s.index('\n};',i)+3;return s[i:j]
def fn(s,pattern):
    i=re.search(pattern,s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    s=(linux/'fs/stat.c').read_text();h=(linux/'include/linux/stat.h').read_text();t=(linux/'include/linux/time64.h').read_text();u=(linux/'arch/x86/include/uapi/asm/stat.h').read_text();dev=(linux/'include/linux/kdev_t.h').read_text();high=(linux/'include/linux/highuid.h').read_text()
    assert '#define\tMAX_NON_LFS\t((1UL<<31) - 1)' in (linux/'include/linux/fs.h').read_text()
    assert 'select HAVE_UID16' in (linux/'arch/x86/Kconfig').read_text() and 'depends on HAVE_UID16 && MULTIUSER' in (linux/'init/Kconfig').read_text()
    a=high.index('#ifdef CONFIG_UID16');b=high.index('\n/*\n * Everything below',a);uid=high[a:b]
    devmac='\n'.join(l for l in dev.splitlines() if re.match(r'#define (MINORBITS|MINORMASK|MAJOR\(|MINOR\()',l))
    i=s.index('memset(&tmp, 0, sizeof(struct __old_kernel_stat));',s.index('static int cp_old_stat'));j=s.index('\n}',i)+2
    old='static int old_value(struct kstat *stat,struct __old_kernel_stat *statbuf) {\n struct __old_kernel_stat tmp;\n '+s[i:j]
    k=u.index('#define INIT_STRUCT_STAT_PADDING(st)');l=u.index('\n\n',k);pad=u[k:l]
    return '''typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned int uint32_t;
typedef unsigned int dev_t;
typedef unsigned short umode_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short old_uid_t;
typedef unsigned short old_gid_t;
typedef long long loff_t;
typedef long long time64_t;
typedef _Bool bool;
typedef struct {uid_t val;} kuid_t;
typedef struct {gid_t val;} kgid_t;
#define __user
#define __always_inline inline
#define EFAULT 14
#define EOVERFLOW 75
#define MAX_NON_LFS ((1UL<<31)-1)
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
static uid_t mapped_uid;
static gid_t mapped_gid;
static int overflowuid,overflowgid;
static void *current_user_ns(void){return (void*)0;}
static uid_t from_kuid_munged(void*ns,kuid_t id){(void)ns;(void)id;return mapped_uid;}
static gid_t from_kgid_munged(void*ns,kgid_t id){(void)ns;(void)id;return mapped_gid;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+devmac+'\n'+fn(dev,r'^static __always_inline bool old_valid_dev\(')+'\n'+fn(dev,r'^static __always_inline u16 old_encode_dev\(')+'\n'+fn(dev,r'^static __always_inline u32 new_encode_dev\(')+'\n'+uid+'\n'+record(t,'timespec64')+'\n'+record(h,'kstat')+'\n'+record(u,'__old_kernel_stat')+'''
_Static_assert(sizeof(struct kstat)==(BITS_PER_LONG==64?192:172),"native input");
_Static_assert(sizeof(struct __old_kernel_stat)==32,"old wire");
_Static_assert(__builtin_offsetof(struct __old_kernel_stat,st_rdev)==12&&__builtin_offsetof(struct __old_kernel_stat,st_size)==16&&__builtin_offsetof(struct __old_kernel_stat,st_atime)==20,"old wire offsets");
'''+old+'''
#if BITS_PER_LONG==32
#define STAT_HAVE_NSEC 1
'''+record(u,'stat')+'\n'+pad+'\n'+fn(s,r'^static int cp_new_stat\(')+'''
_Static_assert(sizeof(struct stat)==64,"native i386 stat");
_Static_assert(__builtin_offsetof(struct stat,st_size)==20&&__builtin_offsetof(struct stat,st_blocks)==28&&__builtin_offsetof(struct stat,__unused4)==56,"native i386 stat offsets");
#endif
int original(unsigned int mode,const void*raw,void*out) {
    struct kstat st;u64 selected;copied(&st,raw,sizeof(st));
    copied(&mapped_uid,(const unsigned char*)raw+sizeof(st),4);
    copied(&mapped_gid,(const unsigned char*)raw+sizeof(st)+4,4);
    copied(&overflowuid,(const unsigned char*)raw+sizeof(st)+8,4);
    copied(&overflowgid,(const unsigned char*)raw+sizeof(st)+12,4);
    copied(&selected,(const unsigned char*)raw+sizeof(st)+16,8);
#ifdef CONFIG_UID16
    if(selected!=1)return -22;
#else
    if(selected!=0)return -22;
#endif
    if(mode==0||mode==1)return old_value(&st,out);
#if BITS_PER_LONG==32
    if(mode==2)return cp_new_stat(&st,out);
#endif
    __builtin_trap();
}
'''
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(BITS_PER_LONG==64,"LP64");\n');result={}
    for cfg in (0,1):
      fs=[]
      for opt in ('O0','O2'):
        so=build/('ref64_%d_%s.so'%(cfg,opt));flags=['-DCONFIG_UID16=1'] if cfg else ['-UCONFIG_UID16']
        run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-Wno-unused-function','-'+opt,*flags,'-fPIC','-shared',p,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p];f.restype=C.c_int;fs.append(f)
      result[cfg]=fs
    return result
def c32(build,code,rows_by_cfg,qemu):
    def line(row):
      m,r,v,rc=row;return '{%d,%d,%d,{%s},{%s}},'%(m,len(v) if v is not None else 0,rc,','.join(map(str,r)),','.join(map(str,v or bytes([0xaa])*64)))
    exes={};physical=None
    for cfg,rows in rows_by_cfg.items():
      p=build/('original32_%d.c'%cfg);prog=code+'''
_Static_assert(BITS_PER_LONG==32,"ILP32");
struct row{unsigned int mode,n;int rc;unsigned char input[196],output[64];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[64];
        for(unsigned int j=0;j<64;j++)out[j]=0xaa;
        int rc=original(r->mode,r->input,out);
        if(rc!=r->rc)finish(1);
        for(unsigned int j=0;j<64;j++){
            unsigned char expected=(rc || j>=r->n)?0xaa:r->output[j];
            if(out[j]!=expected)finish(2);
        }
    }
    finish(0);
}
'''
      p.write_text(prog);exes[str(cfg)]={};flags=['-DCONFIG_UID16=1'] if cfg else ['-UCONFIG_UID16']
      for opt in ('O0','O2'):
        exe=build/('ref32_%d_%s'%(cfg,opt));run(['gcc','-m32','-Wall','-Wextra','-Werror','-Wno-unused-function','-'+opt,*flags,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
        hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip();run([qemu,exe]);exes[str(cfg)][opt]=ident(exe.read_bytes())
      if cfg==0:
        r=next(r for r in rows if r[2] is not None);v=bytearray(r[2]);v[0]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v),r[3])),1);assert bad!=prog
        np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative';run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne]);assert S.run([str(qemu),str(ne)],check=False).returncode==2
        try:physical=S.run([str(build/'ref32_0_O0')],check=False).returncode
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
      f=getattr(d,'native_linux_legacy_stat_'+name+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,mode,raw,il=None,ol=None,skew=0):
    _,native,b,_,_=PROFILES[mode];a=native+24
    if il is None:il=a
    if ol is None:ol=b
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+b:]==oo[off+b:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+b]
def model(mode,raw):
    _,native,b,bits,kind=PROFILES[mode];cfg=struct.unpack_from('<Q',raw,native+16)[0]
    if cfg not in (0,1):return ERR,None
    _,modeword,nlink,blksize,_,_,ino,dev,rdev,uid,gid,size=struct.unpack_from('<I H 2x II QQQIIIIq',raw)
    if (bits==32 and size>0x7fffffff) or ino>(0xffff if kind=='old' else U32) or nlink>0xffff:return OVER,None
    uid,gid,ofu,ofg=struct.unpack_from('<IIII',raw,native)
    def idval(x,f):return (f if cfg and x>0xffff else x)&0xffff
    def olddev(x):return (((x>>20)<<8)|(x&0xfffff))&0xffff
    def newdev(x):major=x>>20;minor=x&0xfffff;return (minor&255)|(major<<8)|((minor&~255)<<12)
    if kind=='old':
      times=[struct.unpack_from('<Q',raw,t)[0]&U32 for t in ((64,80,96) if bits==64 else (64,76,88))]
      return 0,struct.pack('<7H2x4I',olddev(dev),ino,modeword,nlink,idval(uid,ofu),idval(gid,ofg),olddev(rdev),size&U32,*times)
    times=[]
    for t in (64,76,88):sec,ns=struct.unpack_from('<QI',raw,t);times.extend((sec&U32,ns))
    blocks=struct.unpack_from('<Q',raw,112)[0]
    return 0,struct.pack('<II4H10I8x',newdev(dev),ino,modeword,nlink,idval(uid,ofu),idval(gid,ofg),newdev(rdev),size&U32,blksize,blocks&U32,*times)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_legacy_stat_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32={0:[],1:[]};d=H.sha256()
    def valid_random(mode,cfg):
      _,native_size,b,bits,kind=PROFILES[mode];r=bytearray(rng.randbytes(native_size+24));struct.pack_into('<I',r,8,rng.getrandbits(16));struct.pack_into('<Q',r,32,rng.getrandbits(16 if kind=='old' else 32));struct.pack_into('<Q',r,56,rng.getrandbits(31));struct.pack_into('<Q',r,native_size+16,cfg);return r
    for mode,(name,native_size,b,bits,kind) in enumerate(PROFILES):
      counts[name]={}
      for cfg in (0,1):
        rows=[]
        for off,w in [(4,2),(8,4),(12,4),(32,8),(40,4),(44,4),(48,4),(52,4),(56,8),(64,8),(native_size,4),(native_size+4,4),(native_size+8,4),(native_size+12,4)]:
          for v in (0,1,0xff,0x100,0xffff,0x10000,0x7fffffff,0x80000000,U32,U32+1,1<<63,U64):
            r=valid_random(mode,cfg);r[off:off+w]=(v&((1<<(8*w))-1)).to_bytes(w,'little');rows.append(bytes(r))
        for k in range(1000):
          r=valid_random(mode,cfg)
          if k%4==0:r[:native_size]=rng.randbytes(native_size)
          if k%3==0:struct.pack_into('<II',r,native_size,rng.getrandbits(16),rng.getrandbits(16))
          rows.append(bytes(r))
        # Original old stat device encodes/truncates even large device, do
        # not invent old_valid_dev refusal; signed negative native32 size.
        r=valid_random(mode,cfg);struct.pack_into('<I',r,40,U32);struct.pack_into('<Q',r,56,U64);rows.append(bytes(r))
        assert model(mode,rows[-1])[0]==0
        totals={'success':0,'overflow':0}
        for k,r in enumerate(rows):
          rc,v=model(mode,r);totals['success' if not rc else 'overflow']+=1
          for h in (f,g):assert call(h[mode],mode,r,skew=k%8)==(rc,v),(mode,cfg,k)
          if bits==32:vectors32[cfg].append((mode,r,v,0 if not rc else -75))
          else:
            for rf in refs[cfg]:assert cval(rf,mode,r,b)==(rc,v)
          d.update(struct.pack('<IIQ',mode,cfg,rc)+r+(v or b''))
        counts[name][str(cfg)]=totals
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,(_,native_size,b,_,_) in enumerate(PROFILES):
      a=native_size+24
      for cfg in (0,1,2,U64):
        r=bytes(valid_random(mode,cfg))
        for il,ol in ((0,b),(a-1,b),(a+1,b),(a,0),(a,b-1),(a,b+1),(a,b)):
          if il==a and ol==b and cfg<=1:continue
          for h in (f,g):assert call(h[mode],mode,r,il,ol,guards%8)==(ERR,None)
          guards+=1
    mutants=[];controls=[]
    r=valid_random(1,1);struct.pack_into('<Q',r,56,U64);controls.append(('signed_size_negative',b'bool.or(nonover,negative)',b'bool.and(nonover,negative)',1,bytes(r)))
    r=valid_random(0,0);struct.pack_into('<Q',r,32,65536);controls.append(('old_inode_width',b'cap:u64 = const() {"value":65535}',b'cap:u64 = const() {"value":65536}',0,bytes(r)))
    r=valid_random(0,0);struct.pack_into('<I',r,40,0x100000);controls.append(('old_dev_shift',b'm:u64 = int.shl.checked(major,eight)',b'm:u64 = int.shr.checked(major,eight)',0,bytes(r)))
    r=valid_random(2,1);struct.pack_into('<IIII',r,172,0x10001,2,65534,65534);controls.append(('uid16_flag',b'compare.eq(enabled,zero)',b'compare.ne(enabled,zero)',2,bytes(r)))
    r=valid_random(2,0);struct.pack_into('<I',r,40,1<<8);controls.append(('new_dev_minor',b'{"value":12}\n  mp',b'{"value":11}\n  mp',2,bytes(r)))
    for label,old,new,mode,r in controls:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label)
      assert call(bad[mode],mode,r)!=model(mode,r),label;mutants.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_sources':{str(c):ident((build/('original32_%d.c'%c)).read_bytes()) for c in (0,1)},'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':{str(c):len(v) for c,v in vectors32.items()},'lp64_cases_per_config_per_compiler':{c:sum(v.values()) for c,v in counts['old_lp64'].items()},'native_cases_per_build':sum(sum(sum(v.values()) for v in cs.values()) for cs in counts.values()),'profile_counts':counts,'guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutants,'ilp32_changed_expected_actual_exit':2,'live_warning_task_filesystem_identity_configuration_reads':False,'real_usercopy':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
