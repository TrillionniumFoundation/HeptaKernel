#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original native32 stat64 and IA32 successful local field-write observation."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_stat64_values_v1 import author,load,ident
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
NAMES=('native_linux_stat64_ilp32_values_v1','native_linux_stat64_ia32_values_v1')
LENS=(180,200)
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,name):
    i=re.search(r'^struct\s+'+name+r' \{',s,re.M).start();j=s.index('\n}',i);e=s.index(';',j)+1;return s[i:e]
def function(s,pattern):
    i=re.search(pattern,s,re.M).start();j=s.index('\n}',i)+2;return s[i:j]
def original_code(linux):
    s=(linux/'fs/stat.c').read_text();ia=(linux/'arch/x86/kernel/sys_ia32.c').read_text();u=(linux/'arch/x86/include/uapi/asm/stat.h').read_text();ih=(linux/'arch/x86/include/asm/ia32.h').read_text();h=(linux/'include/linux/stat.h').read_text();t=(linux/'include/linux/time64.h').read_text();dev=(linux/'include/linux/kdev_t.h').read_text();high=(linux/'include/linux/highuid.h').read_text()
    devmac='\n'.join(l for l in dev.splitlines() if re.match(r'#define (MINORBITS|MINORMASK|MAJOR\(|MINOR\()',l))
    a=high.index('#ifdef CONFIG_UID16');b=high.index('\n/*\n * Everything below',a);uid=high[a:b]
    i=u.index('#define INIT_STRUCT_STAT64_PADDING(st)');j=u.index('\n\n',i);pad=u[i:j]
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
typedef struct {uid_t val;} kuid_t;
typedef struct {gid_t val;} kgid_t;
#define __user
#define __always_inline inline
#define EFAULT 14
#define EOVERFLOW 75
static uid_t mapped_uid;
static gid_t mapped_gid;
int overflowuid=65534,overflowgid=65534;
static void *current_user_ns(void){return (void*)0;}
static uid_t from_kuid_munged(void*ns,kuid_t id){(void)ns;(void)id;return mapped_uid;}
static gid_t from_kgid_munged(void*ns,kgid_t id){(void)ns;(void)id;return mapped_gid;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+devmac+'\n'+function(dev,r'^static __always_inline u32 new_encode_dev\(')+'\n'+function(dev,r'^static __always_inline u64 huge_encode_dev\(')+'\n'+uid+'\n'+record(t,'timespec64')+'\n'+record(h,'kstat')+'''
#if __SIZEOF_LONG__==4
#define STAT64_HAS_BROKEN_ST_INO 1
'''+record(u,'stat64')+'\n'+pad+'\n'+function(s,r'^static long cp_new_stat64\(')+'''
#else
/* Original IA32 successful per-field writes observed only on the local
 * output value struct. No actual access-begin, user pointer, or fault. */
#define user_write_access_begin(p,n) (1)
#define user_access_end() do{}while(0)
#define user_write_access_end() do{}while(0)
#define unsafe_put_user(v,p,label) do { __typeof__(*(p)) local=(v); copied((void*)(p),&local,sizeof(local)); if(0)goto label; }while(0)
'''+record(ih,'stat64')+'\n'+function(ia,r'^static int cp_stat64\(')+'''
#endif
_Static_assert(sizeof(struct kstat)==(__SIZEOF_LONG__==8?192:172),"native kstat");
_Static_assert(sizeof(struct stat64)==96,"stat64 wire");
_Static_assert(__builtin_offsetof(struct stat64,st_dev)==0&&__builtin_offsetof(struct stat64,__pad0)==8&&__builtin_offsetof(struct stat64,__st_ino)==12&&__builtin_offsetof(struct stat64,st_mode)==16&&__builtin_offsetof(struct stat64,st_uid)==24&&__builtin_offsetof(struct stat64,st_rdev)==32&&__builtin_offsetof(struct stat64,__pad3)==40&&__builtin_offsetof(struct stat64,st_size)==44&&__builtin_offsetof(struct stat64,st_blocks)==56&&__builtin_offsetof(struct stat64,st_atime)==64&&__builtin_offsetof(struct stat64,st_ino)==88,"stat64 wire offsets");
int original(const void*raw,void*out){
    struct kstat st;copied(&st,raw,sizeof(st));
    copied(&mapped_uid,(const unsigned char*)raw+sizeof(st),4);
    copied(&mapped_gid,(const unsigned char*)raw+sizeof(st)+4,4);
#if __SIZEOF_LONG__==4
    return (int)cp_new_stat64(&st,out);
#else
    struct stat64 local;copied(&local,out,96);
    int rc=cp_stat64(&local,&st);
    if(!rc)copied(out,&local,96);
    return rc;
#endif
}
'''
def c64(build,code):
    p=build/'original64.c';p.write_text(code+'\n_Static_assert(__SIZEOF_LONG__==8,"LP64");\n');result=[]
    for cfg in (0,1):
      for opt in ('O0','O2'):
        so=build/('ref64_%d_%s.so'%(cfg,opt));flags=['-DCONFIG_UID16=1'] if cfg else ['-UCONFIG_UID16']
        run(['gcc','-m64','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-Wno-address-of-packed-member','-Wno-unused-function','-'+opt,*flags,'-fPIC','-shared',p,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_void_p];f.restype=C.c_int;result.append(f)
    return result
def c32(build,code,rows,qemu):
    def line(row):
      r,seed,v=row;return '{{%s},{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,seed)),','.join(map(str,v)))
    p=build/'original32.c';prog=code+'''
_Static_assert(__SIZEOF_LONG__==4,"ILP32");
struct row{unsigned char input[180],seed[96],output[96];};
static const struct row observations[]={
'''+ '\n'.join(line(r) for r in rows)+'''
};
__attribute__((noreturn)) static void finish(int code){
    __asm__ volatile("int $0x80" : : "a"(1),"b"(code) : "memory");
    __builtin_unreachable();
}
void _start(void) {
    for(unsigned int i=0;i<sizeof(observations)/sizeof(observations[0]);i++){
        const struct row *r=&observations[i];unsigned char out[96];copied(out,r->seed,96);
        if(original(r->input,out))finish(1);
        for(unsigned int j=0;j<96;j++)if(out[j]!=r->output[j])finish(2);
    }
    finish(0);
}
'''
    p.write_text(prog);exes={}
    for opt in ('O0','O2'):
      exe=build/('ref32_'+opt);run(['gcc','-m32','-Wall','-Wextra','-Werror','-Wno-unused-function','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',p,'-o',exe])
      hdr=run(['readelf','-Wh',exe]).decode();assert 'ELF32' in hdr and 'Intel 80386' in hdr and 'EXEC (Executable file)' in hdr and not run(['nm','-u',exe]).strip();run([qemu,exe]);exes[opt]=ident(exe.read_bytes())
    r=rows[0];v=bytearray(r[2]);v[8]^=1;bad=prog.replace(line(r),line((r[0],r[1],bytes(v))),1);assert bad!=prog
    np=build/'original32_negative.c';np.write_text(bad);ne=build/'ref32_negative';run(['gcc','-m32','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',np,'-o',ne]);assert S.run([str(qemu),str(ne)],check=False).returncode==2
    try:physical=S.run([str(build/'ref32_O0')],check=False).returncode
    except OSError as exc:physical={'errno':exc.errno,'message':exc.strerror}
    return exes,physical
def cval(f,raw,seed):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(seed+bytes([0xaa])*16);rc=f(i,o);v=bytes(o)
    assert rc==0 and v[96:]==bytes([0xaa])*16+b"\0";return v[:96]
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));result=[]
    for name in NAMES:
      f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;result.append(f)
    return result,obj
def call(f,mode,raw,seed,il=None,ol=96,skew=0):
    a=LENS[mode]
    if il is None:il=a
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*off+seed+b'\xaa'*64);oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+96:]==oo[off+96:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+96]
def model(mode,raw,seed):
    _,modeword,nlink,blksize,_,_,ino,dev,rdev,uid,gid,size=struct.unpack_from('<I H 2x II QQQIIIIq',raw)
    pos=64;times=[]
    for _ in range(3):
      sec,ns=struct.unpack_from('<qi' if mode==0 else '<qq',raw,pos);times.extend((sec&U32,ns&U32));pos+=12 if mode==0 else 16
    blocks=struct.unpack_from('<Q',raw,112 if mode==0 else 128)[0]
    mapped_uid,mapped_gid=struct.unpack_from('<II',raw,172 if mode==0 else 192)
    def encode(x):major=x>>20;minor=x&0xfffff;return (minor&255)|(major<<8)|((minor&~255)<<12)
    out=bytearray(seed if mode==1 else bytes(96))
    struct.pack_into('<Q',out,0,encode(dev));struct.pack_into('<5I',out,12,ino&U32,modeword,nlink,mapped_uid,mapped_gid)
    struct.pack_into('<Q',out,32,encode(rdev));struct.pack_into('<qI',out,44,size,blksize);struct.pack_into('<Q',out,56,blocks)
    struct.pack_into('<6IQ',out,64,*times,ino)
    return bytes(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256'] and H.sha256(qemu.read_bytes()).hexdigest()==lock['ilp32_emulator']['binary_sha256']
    assert run([qemu,'--version']).decode().splitlines()[0]==lock['ilp32_emulator']['version']
    src=(ROOT/'src/linux_stat64_values_v1.hepta').read_bytes();assert src==author().encode()
    code=original_code(linux);refs=c64(build,code);f,o=native(build,compiler,src,'native_a');g,ob=native(build,compiler,src,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);counts={};vectors32=[];d=H.sha256()
    for mode,a in enumerate(LENS):
      rows=[]
      for offset in range(0,a,4):
        for v in (0,0xffff,0x10000,0x7fffffff,0x80000000,U32):
          r=bytearray(rng.randbytes(a));struct.pack_into('<I',r,offset,v);rows.append((bytes(r),rng.randbytes(96)))
      rows.extend((rng.randbytes(a),rng.randbytes(96)) for _ in range(1500))
      # Same numerical value record, distinct initial output pad bytes.
      r=rng.randbytes(a);s0=bytes(96);s1=bytes([0xff])*96
      v0=model(mode,r,s0);v1=model(mode,r,s1)
      diffs=[i for i,(x,y) in enumerate(zip(v0,v1)) if x!=y]
      assert diffs==([] if mode==0 else list(range(8,12))+list(range(40,44)))
      rows.extend(((r,s0),(r,s1)))
      for k,(r,seed) in enumerate(rows):
        v=model(mode,r,seed)
        for h in (f,g):assert call(h[mode],mode,r,seed,skew=k%8)==(0,v),(mode,k)
        if mode==0:vectors32.append((r,seed,v))
        else:
          for rf in refs:assert cval(rf,r,seed)==v
        d.update(struct.pack('<I',mode)+r+seed+v)
      counts[NAMES[mode]]=len(rows)
    exe32,physical=c32(build,code,vectors32,qemu)
    guards=0
    for mode,a in enumerate(LENS):
      r=bytes([0xff])*a;seed=rng.randbytes(96)
      for il,ol in ((0,96),(a-1,96),(a+1,96),(a,0),(a,95),(a,97)):
        for h in (f,g):assert call(h[mode],mode,r,seed,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutations=[];seed=bytes([0xaa])*96
    r=bytearray(180);struct.pack_into('<Q',r,32,U64)
    cases=[('full_ino_narrow',b'ow16:u64 = const() {"value":8}',b'ow16:u64 = const() {"value":4}',0,bytes(r))]
    cases.append(('native_pad_offset',b'pad0:u64 = const() {"value":8}',b'pad0:u64 = const() {"value":9}',0,bytes(180)))
    r=bytearray(200);struct.pack_into('<I',r,48,1);struct.pack_into('<I',r,192,2)
    cases.append(('mapped_not_raw',b'i4:u64 = const() {"value":192}',b'i4:u64 = const() {"value":48}',1,bytes(r)))
    r=bytearray(200);struct.pack_into('<I',r,40,1<<8)
    cases.append(('device_encode',b'{"value":12}\n  mp',b'{"value":11}\n  mp',1,bytes(r)))
    for label,old,new,mode,r in cases:
      assert old in src;bad,_=native(build,compiler,src.replace(old,new),'mutant_'+label)
      assert call(bad[mode],mode,r,seed)!=(0,model(mode,r,seed)),label;mutations.append(label)
    # Deliberately zeroing IA32 pads is observable, not permissible.
    start=src.index(b'fn native_linux_stat64_ia32_values_v1');end=src.index(b'\nend',start)
    section=src[start:end];assert section.count(b'  ret(zero)')==1
    changed=src[:start]+section.replace(b'  ret(zero)',b'  pad0:u64 = const() {"value":8}\n  pad3:u64 = const() {"value":40}\n  four:u64 = const() {"value":4}\n  p0:u32 = call(po,pad0,zero,four) {"function":"s64_write"}\n  p3:u32 = call(po,pad3,zero,four) {"function":"s64_write"}\n  ret(zero)')+src[end:]
    bad,_=native(build,compiler,changed,'mutant_ia32_pad_zero');r=bytes(200)
    assert call(bad[1],1,r,seed)!=(0,model(1,r,seed));mutations.append('ia32_pad_zero')
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'compiler_sha256':lock['compiler_sha256'],'original_c64_source':ident((build/'original64.c').read_bytes()),'original_c32_source':ident((build/'original32.c').read_bytes()),'native_object':ident(o.read_bytes()),'actual_ilp32_elf':exe32,'ilp32_execution':'QEMU i386 user mode','physical_host_exec_probe':physical,'ilp32_emulator':lock['ilp32_emulator'],'actual_ilp32_cases_per_compiler':len(vectors32),'lp64_cases_per_compiler':counts[NAMES[1]],'lp64_profiles':['UID16 disabled O0/O2','UID16 enabled O0/O2'],'native_cases_per_build':sum(counts.values()),'profile_counts':counts,'buffer_guard_cases_per_build':guards,'native_builds':2,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'ilp32_changed_expected_actual_exit':2,'native32_padding_zero':True,'ia32_padding_untouched':True,'real_user_access':False,'real_filesystem_identity_reads':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
