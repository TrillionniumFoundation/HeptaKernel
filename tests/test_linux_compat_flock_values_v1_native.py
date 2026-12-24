#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original x86 copied compat flock projections, no actual file or lock action."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_compat_flock_values_v1 import author,PROFILES
U64=2**64-1;U32=2**32-1
FORM={16:'<hhiii',24:'<hhqqi',32:'<hh4xqqi4x'}
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
    t=lambda p:(linux/p).read_text();s=t('fs/fcntl.c');c=t('include/linux/compat.h');u=t('include/uapi/asm-generic/fcntl.h');g=t('include/asm-generic/compat.h');p=t('include/uapi/asm-generic/posix_types.h')
    assert '#define __ARCH_NEED_COMPAT_FLOCK64_PACKED' in t('arch/x86/include/asm/compat.h')
    assert '#define __ARCH_COMPAT_FLOCK64_PACK\t__attribute__((packed))' in c
    assert 'typedef s32 compat_off_t;' in g and 'typedef s64 compat_loff_t;' in g and 'typedef s32 compat_pid_t;' in g
    assert 'typedef __kernel_long_t\t__kernel_off_t;' in p and 'typedef long long\t__kernel_loff_t;' in p
    def record(z,n):return re.search(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S).group()
    def func(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    structs=record(u,'flock')+'\n'+record(u,'flock64')
    compat=record(c,'compat_flock')+'\n'+record(c,'compat_flock64')
    macro=s[s.index('#define copy_flock_fields'):s.index('static int get_compat_flock')]
    common='''typedef long __kernel_off_t;
typedef long long __kernel_loff_t;
typedef int __kernel_pid_t;
typedef int compat_off_t;
typedef long long compat_loff_t;
typedef int compat_pid_t;
#define __ARCH_COMPAT_FLOCK64_PACK __attribute__((packed))
#define COMPAT_OFF_T_MAX 0x7fffffff
#define __user
#define EFAULT 14
#define EOVERFLOW 75
#define BUILD_BUG_ON(x) _Static_assert(!(x),"size")
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_from_user copied
#define copy_to_user copied
'''+structs+'\n'+compat+'\n'+macro
    functions='\n'.join(func(n) for n in ('get_compat_flock','get_compat_flock64','put_compat_flock','put_compat_flock64','fixup_compat_flock'))
    return common,common+functions+'''
_Static_assert(sizeof(struct flock)==32&&sizeof(struct compat_flock)==16&&sizeof(struct compat_flock64)==24,"LP64");
_Static_assert(__builtin_offsetof(struct flock,l_start)==8&&__builtin_offsetof(struct flock,l_pid)==24&&__builtin_offsetof(struct compat_flock64,l_start)==4&&__builtin_offsetof(struct compat_flock64,l_pid)==20,"offsets");
int original(unsigned mode,const void*input,void*output){struct flock fl;int rc=0;
if(mode<2){copied(&fl,output,sizeof(fl));rc=mode?get_compat_flock64(&fl,input):get_compat_flock(&fl,input);if(!rc)copied(output,&fl,sizeof(fl));return rc;}
copied(&fl,input,sizeof(fl));if(mode==4){rc=fixup_compat_flock(&fl);if(rc)return rc;}
return mode==3?put_compat_flock64(&fl,output):put_compat_flock(&fl,output);}
'''
def model(mode,b,pad=0xa7):
    name,si,so=PROFILES[mode];t,w,x,y,p=struct.unpack(FORM[si],b)
    if mode==4:
        if x>2**31-1:return U64-74,bytes([pad])*so
        if y>2**31-1:y=2**31-1
    if so==16:x=((x+2**31)&U32)-2**31;y=((y+2**31)&U32)-2**31
    v=struct.pack(FORM[so],t,w,x,y,p)
    if so==32:v=v[:4]+bytes([pad])*4+v[8:28]+bytes([pad])*4
    return 0,v
def native(build,compiler,source,label):
    o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
    for p,*_ in PROFILES:
        f=getattr(d,'native_linux_compat_flock_'+p+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
    return fs,o
def invoke(f,mode,b,il=None,ol=None,pad=0xa7):
    _,si,so=PROFILES[mode];il=si if il is None else il;ol=so if ol is None else ol;i=C.create_string_buffer(b'\x42'*13+b+b'\x93'*32);o=C.create_string_buffer(bytes([pad])*80);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+so:]==ov[13+so:]
    if rc:assert v==ov
    return rc,v[13:13+so]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--linux-root',type=P.Path,required=True);ap.add_argument('--compiler',type=P.Path,required=True);ap.add_argument('--qemu-i386',type=P.Path,required=True);ap.add_argument('--build',type=P.Path,required=True);a=ap.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();a.qemu_i386=a.qemu_i386.resolve()
    lock=json.loads((ROOT/'compatibility/linux-compat-flock-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';assert ident(a.qemu_i386.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443';source=(ROOT/'src/linux_compat_flock_values_v1.hepta').read_bytes();assert source==author().encode();common,code=original(a.linux_root);rows=[];rng=random.Random(318885)
    for m,(_,si,so) in enumerate(PROFILES):
        edge=[-(2**31),-(2**31)+1,-1,0,1,2**31-2,2**31-1] if si==16 else [-2**63,-2**31-1,-2**31,-1,0,1,2**31-1,2**31,2**31+1,2**63-1]
        for x in edge:
            for y in edge:rows.append((m,struct.pack(FORM[si],-32768,32767,x,y,-2147483648)))
        for _ in range(512):rows.append((m,rng.randbytes(si)))
    fs,o=native(a.build,a.compiler,source,'native');ref=[];receipts={}
    for opt in ('O0','O2'):
        src=a.build/('original_'+opt+'.c');so=a.build/('original_'+opt+'.so');src.write_text(code);run(['gcc','-m64','-'+opt,'-ffreestanding','-fno-builtin','-shared','-fPIC',src,'-o',so]);d=C.CDLL(str(so));f=d.original;f.argtypes=[C.c_uint,C.c_void_p,C.c_void_p];f.restype=C.c_int;ref.append(f);receipts[opt]={'source':ident(src.read_bytes()),'elf':ident(so.read_bytes())}
    dig=H.sha256();errors=0;guards=0
    for m,b in rows:
        n=PROFILES[m][2];expected=model(m,b);rc,v=invoke(fs[m],m,b);assert (rc,v)==expected;dig.update(struct.pack('<Q',rc)+v);errors+=int(bool(rc))
        for f in ref:
            inp=C.create_string_buffer(b);dst=C.create_string_buffer(b'\xa7'*64);before=bytes(dst);orig=f(m,inp,dst)&U64;assert (orig,bytes(dst)[:n])==expected and before[n:]==bytes(dst)[n:]
    for m,(_,si,so) in enumerate(PROFILES):
        for il,ol in [(0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)]:
            assert invoke(fs[m],m,bytes(si),il,ol)[0]==U64-21;guards+=1
    # i386 is the actual target layout reference, not a 32-bit fake compat kernel.
    target=common+'''\n_Static_assert(sizeof(struct flock)==16&&sizeof(struct flock64)==24,"i386");
_Static_assert(__builtin_offsetof(struct flock,l_start)==4&&__builtin_offsetof(struct flock,l_pid)==12&&__builtin_offsetof(struct flock64,l_start)==4&&__builtin_offsetof(struct flock64,l_pid)==20,"offset");
struct row{unsigned m;unsigned char input[24];};static const struct row rows[]={
'''+''.join('{%d,{%s}},\n'%(m,','.join(map(str,b))) for m,b in rows if m in (0,1))+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];if(r->m==0){struct flock x;struct compat_flock y;copied(&x,r->input,16);copied(&y,r->input,16);if(x.l_start!=y.l_start||x.l_len!=y.l_len||x.l_pid!=y.l_pid||x.l_type!=y.l_type||x.l_whence!=y.l_whence)return 2;}else{struct flock64 x;struct compat_flock64 y;copied(&x,r->input,24);copied(&y,r->input,24);if(x.l_start!=y.l_start||x.l_len!=y.l_len||x.l_pid!=y.l_pid||x.l_type!=y.l_type||x.l_whence!=y.l_whence)return 2;}}return 0;}
void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
    for opt in ('O0','O2'):
        src=a.build/('i386_'+opt+'.c');exe=a.build/('i386_'+opt);src.write_text(target);run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',src,'-o',exe]);assert b'Intel 80386' in run(['readelf','-Wh',exe]);run([a.qemu_i386,exe]);receipts['i386_'+opt]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes())}
    mutants={}
    for label,old,new,m,b in [('sign','  v:u64 = bit.or(e,high)','  v:u64 = bit.or(e,e)',0,struct.pack(FORM[16],0,0,-1,-2,0)),('overflow','  limit:u64 = const() {"value":2147483648}','  limit:u64 = const() {"value":2147483649}',4,struct.pack(FORM[32],0,0,2**31,0,0)),('len_clamp','branch big_len clipped(co,c0,c1,c2,maximum,c4)','branch big_len clipped(co,c0,c1,c2,c3,c4)',4,struct.pack(FORM[32],0,0,0,2**31,0)),('pad_preserve','  out0:u64 = const() {"value":0}','  out0:u64 = const() {"value":4}',0,struct.pack(FORM[16],1,2,3,4,5))]:
        mut=source.replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm[m],m,b)!=model(m,b);mutants[label]=ident(mo.read_bytes())
    result={'cases':len(rows),'overflow_no_write':errors,'guards':guards,'native':ident(o.read_bytes()),'transcript_sha256':dig.hexdigest(),'references':receipts,'mutants':mutants,'physical_i386':'HOLD (actual target ELF32 QEMU-user only)','live_file_lock':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'overflow_no_write':errors,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
