#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied timex layout conversion; no clock invocation, modification or permission."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_timex32_values_v1 import author
U64=2**64-1;U32=2**32-1
DFMT='<I4x4qi4x8qi4x5qi44x';OLD='<I20i44x'
assert struct.calcsize(DFMT)==208 and struct.calcsize(OLD)==128
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def record(s,n):return re.search(r'^struct '+n+r' \{.*?^};',s,re.M|re.S).group()
def fn(s,n):return re.search(r'^int '+n+r'\(.*?^}',s,re.M|re.S).group()
def code(linux):
    t=lambda p:(linux/p).read_text();assert 'typedef long long __kernel_time64_t;' in t('include/uapi/asm-generic/posix_types.h');vd=t('include/vdso/time32.h');old=t('include/linux/time32.h');new=t('include/uapi/linux/timex.h');src=t('kernel/time/time.c')
    return '''typedef int s32;
typedef unsigned int u32;
typedef long long __kernel_time64_t;
typedef s32 old_time32_t;
#define __user
#define EFAULT 14
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_from_user copied
#define copy_to_user copied
'''+record(vd,'old_timeval32')+'\n'+record(old,'old_timex32')+'\n'+record(new,'__kernel_timex_timeval')+'\n'+record(new,'__kernel_timex')+'\n'+fn(src,'get_old_timex32')+'\n'+fn(src,'put_old_timex32')+'''
_Static_assert(sizeof(struct old_timex32)==128,"old");
_Static_assert(sizeof(struct __kernel_timex)==208,"new");
_Static_assert(__builtin_offsetof(struct __kernel_timex,offset)==8 && __builtin_offsetof(struct __kernel_timex,status)==40 && __builtin_offsetof(struct __kernel_timex,time)==72 && __builtin_offsetof(struct __kernel_timex,shift)==112 && __builtin_offsetof(struct __kernel_timex,tai)==160,"new offsets");
_Static_assert(__builtin_offsetof(struct old_timex32,time)==36 && __builtin_offsetof(struct old_timex32,tai)==80,"old offsets");
int original(unsigned mode,const void*i,void*o){return mode?put_old_timex32(o,i):get_old_timex32(o,i);}
'''
def model(mode,data):
    if mode==0:
        x=list(struct.unpack(OLD,data));x[-1]=0;return struct.pack(DFMT,*x)
    x=list(struct.unpack(DFMT,data));x=[x[0]]+[((v+2**31)&U32)-2**31 for v in x[1:]];return struct.pack(OLD,*x)
def native(build,compiler,source,label):
    o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();assert b'(NEEDED)' not in run(['readelf','-Wd',so]);d=C.CDLL(str(so));fs=[]
    for m in ('get','put'):
        f=getattr(d,'native_linux_timex32_'+m+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
    return fs,o
def invoke(f,m,data,il=None,ol=None):
    n=208 if m==0 else 128;il=len(data) if il is None else il;ol=n if ol is None else ol;i=C.create_string_buffer(b'\x71'*13+data+b'\x51'*32);o=C.create_string_buffer(b'\xaa'*250);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+n:]==ov[13+n:]
    if rc:assert v==ov
    return rc,v[13:13+n]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--linux-root',type=P.Path,required=True);ap.add_argument('--compiler',type=P.Path,required=True);ap.add_argument('--qemu-i386',type=P.Path,required=True);ap.add_argument('--build',type=P.Path,required=True);a=ap.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();a.qemu_i386=a.qemu_i386.resolve()
    lock=json.loads((ROOT/'compatibility/linux-timex32-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';assert ident(a.qemu_i386.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    source=(ROOT/'src/linux_timex32_values_v1.hepta').read_bytes();assert source==author().encode();original=code(a.linux_root);rows=[];rng=random.Random(2312)
    for m,n in enumerate((128,208)):
        for b in (0,1,127,128,255):rows.append((m,bytes([b])*n))
        for off in range(n):
            for b in (0x80,0xff):d=bytearray(n);d[off]=b;rows.append((m,bytes(d)))
        for _ in range(512):rows.append((m,rng.randbytes(n)))
    fs,o=native(a.build,a.compiler,source,'native');dig=H.sha256();originals={};guards=0
    for m,d in rows:
        rc,v=invoke(fs[m],m,d);assert rc==0 and v==model(m,d);dig.update(v)
    for m,n in enumerate((128,208)):
        out=208 if m==0 else 128
        for il,ol in ((0,out),(n-1,out),(n+1,out),(n,0),(n,out-1),(n,out+1),(0,0)):
            assert invoke(fs[m],m,bytes(n),il,ol)[0]==U64-21;guards+=1
    def rowline(m,d,neg):
        v=bytearray(model(m,d))
        if neg:v[0]^=1
        return '{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,d)),','.join(map(str,v)))
    for bits in (64,32):
        for opt,negative in [('O0',False),('O2',False),('O2',True)]:
            label=f'ref{bits}_{opt}'+('_negative' if negative else '');src=a.build/(label+'.c');exe=a.build/label
            prog=original+'\nstruct row{unsigned m,n;unsigned char input[208],output[208];};\nstatic const struct row rows[]={\n'+'\n'.join(rowline(m,d,negative and i==0) for i,(m,d) in enumerate(rows))+'''
};
static int evaluate(void){for(unsigned int i=0;i<sizeof(rows)/sizeof(rows[0]);i++){unsigned char out[224];for(unsigned j=0;j<224;j++)out[j]=0xaa;if(original(rows[i].m,rows[i].input,out))return 1;for(unsigned j=0;j<224;j++)if(out[j]!=(j<rows[i].n?rows[i].output[j]:0xaa))return 2;}return 0;}
'''+('void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n' if bits==32 else 'int main(void){return evaluate();}\n');src.write_text(prog);flags=['-nostdlib','-static','-fno-pie','-fno-stack-protector','-Wl,-e,_start'] if bits==32 else [];run(['gcc',f'-m{bits}','-'+opt,'-ffreestanding','-fno-builtin',*flags,src,'-o',exe]);hdr=run(['readelf','-Wh',exe]);assert (b'Intel 80386' if bits==32 else b'Advanced Micro Devices X86-64') in hdr;cmd=[a.qemu_i386,exe] if bits==32 else [exe];rc=S.run(list(map(str,cmd))).returncode;assert rc==(2 if negative else 0);originals[label]={'elf':ident(exe.read_bytes()),'source':ident(src.read_bytes()),'rc':rc}
    mutants={}
    for label,old,new,m,d in [('sign','  v:u64 = bit.or(e,high)','  v:u64 = bit.or(e,e)',0,bytes([255])*128),('padding','  octet:u8 = const() {"value":0}','  octet:u8 = const() {"value":1}',0,bytes(128)),('mapping','  out1:u64 = const() {"value":8}','  out1:u64 = const() {"value":16}',0,struct.pack('<I20i44x',0,1,*([0]*19))),('tai_put','  out20:u64 = const() {"value":80}','  out20:u64 = const() {"value":84}',1,bytes([255])*208)]:
        mut=source.replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);rc,v=invoke(fm[m],m,d);assert rc==0 and v!=model(m,d);mutants[label]=ident(mo.read_bytes())
    result={'cases':len(rows),'guards':guards,'transcript_sha256':dig.hexdigest(),'native':ident(o.read_bytes()),'originals':originals,'mutants':mutants,'live_clock':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
