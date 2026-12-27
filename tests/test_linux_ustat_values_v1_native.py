#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied ustat values only: original C target structs, no filesystem/device access."""
import argparse, ctypes as C, hashlib as H, json, os, pathlib as P, random, re, struct, subprocess as S, sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_ustat_values_v1 import author,PROFILES
U32=2**32-1;U64=2**64-1
sha=lambda p:H.sha256(P.Path(p).read_bytes()).hexdigest()
def run(*cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def ident(p):return {'sha256':sha(p),'bytes':P.Path(p).stat().st_size}
def record(s,n):return re.search(r'^struct '+n+r' \{.*?^};',s,re.M|re.S).group()
def original(linux):
    text=lambda n:(linux/n).read_text()
    assert 'typedef int\t\t__kernel_daddr_t;' in text('include/uapi/asm-generic/posix_types.h')
    assert 'typedef u32 compat_ino_t;' in text('include/asm-generic/compat.h') and 'typedef s32 compat_daddr_t;' in text('include/asm-generic/compat.h')
    assert all('select ARCH_32BIT_USTAT_F_TINODE' in text('arch/'+a+'/Kconfig') for a in ('alpha','s390'))
    assert 'select ARCH_32BIT_USTAT_F_TINODE' not in text('arch/x86/Kconfig')
    s=text('fs/statfs.c')
    def body(start,end):i=s.index(start);j=s.index(end,i);return s[i:j]
    return '''typedef unsigned long long u64;
typedef int __kernel_daddr_t;
typedef int compat_daddr_t;
typedef unsigned int compat_ino_t;
typedef struct { int val[2]; } __kernel_fsid_t;
#define UINT_MAX 4294967295U
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#ifdef CONFIG_ARCH_32BIT_USTAT_F_TINODE
#define IS_ENABLED(x) 1
#else
#define IS_ENABLED(x) 0
#endif
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];}
'''+record(text('include/linux/statfs.h'),'kstatfs')+'\n'+record(text('include/linux/types.h'),'ustat')+'\n'+record(text('include/linux/compat.h'),'compat_ustat')+'''
void original(unsigned mode,u64 free,u64 ino,void*out){struct kstatfs sbuf;sbuf.f_bfree=free;sbuf.f_ffree=ino;
if(mode==1){struct compat_ustat tmp;
'''+body('memset(&tmp, 0, sizeof(struct compat_ustat));','if (copy_to_user(u, &tmp, sizeof(struct compat_ustat)))')+'''copied(out,&tmp,sizeof(tmp));return;}
struct ustat tmp;
'''+body('memset(&tmp,0,sizeof(struct ustat));','return copy_to_user(ubuf, &tmp, sizeof(struct ustat))')+'''copied(out,&tmp,sizeof(tmp));}
'''
def model(p,a,b):
    _,n,sat,be=p;e='big' if be else 'little';v=a&U32;out=v.to_bytes(4,e)
    return (out+b'\0'*4+b.to_bytes(8,e)+b'\0'*16) if n==32 else out+(min(b,U32) if sat else b&U32).to_bytes(4,e)+b'\0'*12
def native(build,compiler,source,label):
    o=build/(label+'.o');o.write_bytes(run(compiler,input=source,env={'PATH':''}));so=build/(label+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert b'Advanced Micro Devices X86-64' in run('readelf','-Wh',o) and not run('nm','-u',o).strip();assert b'(NEEDED)' not in run('readelf','-Wd',so)
    d=C.CDLL(str(so));fs=[]
    for p in PROFILES:
        f=getattr(d,'native_linux_ustat_'+p[0]+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
    return fs,o

def invoke(f,p,a,b,il=16,ol=None,off=13):
    n=p[1];ol=n if ol is None else ol;i=C.create_string_buffer(b'\x42'*off+struct.pack('<QQ',a,b)+b'\x55'*40);o=C.create_string_buffer(b'\xaa'*80);before=bytes(o);iv=bytes(i);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);after=bytes(o)
    assert bytes(i)==iv and before[:off]==after[:off] and before[off+n:]==after[off+n:]
    if rc:assert before==after
    return rc,after[off:off+n]
def c_program(code,profile,rows,negative=False,freestanding=False):
    _,n,sat,be=profile;mode=int(profile[0]=='x64_compat');off=8 if n==32 else 4
    check='\n_Static_assert(sizeof(struct compat_ustat)==20,"compat");\n'+f'_Static_assert(sizeof(struct {"compat_ustat" if mode else "ustat"})=={n},"output");\n_Static_assert(__builtin_offsetof(struct {"compat_ustat" if mode else "ustat"},f_tinode)=={off},"offset");\n'
    lines=[]
    for i,(a,b) in enumerate(rows):
        v=bytearray(model(profile,a,b));
        if negative and i==0:v[0]^=1
        lines.append('{%dULL,%dULL,{%s}},'%(a,b,','.join(map(str,v))))
    return code+check+'\nstruct row{u64 a,b;unsigned char expected[32];};\nstatic const struct row rows[]={\n'+'\n'.join(lines)+f'''\n}};
static int evaluate(void){{for(unsigned int i=0;i<sizeof(rows)/sizeof(rows[0]);i++){{unsigned char out[48];for(unsigned j=0;j<48;j++)out[j]=0xaa;original({mode},rows[i].a,rows[i].b,out);for(unsigned j=0;j<48;j++)if(out[j]!=(j<{n}?rows[i].expected[j]:0xaa))return 2;}}return 0;}}
'''+('void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n' if freestanding else 'int main(void){return evaluate();}\n')
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--linux-root',type=P.Path,required=True);ap.add_argument('--compiler',type=P.Path,required=True);ap.add_argument('--build',type=P.Path,required=True);ap.add_argument('--qemu-i386',type=P.Path,required=True);ap.add_argument('--alpha-root',type=P.Path,required=True);ap.add_argument('--s390-root',type=P.Path,required=True);ap.add_argument('--alpha-lib',type=P.Path,required=True);ap.add_argument('--s390-lib',type=P.Path,required=True);ap.add_argument('--qemu-alpha',type=P.Path,required=True);ap.add_argument('--qemu-s390x',type=P.Path,required=True);a=ap.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True)
    assert sha(a.qemu_i386)=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert sha(a.qemu_alpha)=='fd729e90326f52e7fd0b0c46c666e50d67803a1f9fca4e524e3ce1061d9bc4d5'
    assert sha(a.qemu_s390x)=='9f97454561433373d0e0c14b6decabb0fd4c150cdd102299704498bc0fc7d7d2'
    lock=json.loads((ROOT/'compatibility/linux-ustat-values-v1-source-lock.json').read_text());assert all(sha(a.linux_root/p)==record['sha256'] for p,record in lock['files'].items());assert sha(a.compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';source=(ROOT/'src/linux_ustat_values_v1.hepta').read_bytes();assert source==author().encode();code=original(a.linux_root)
    rng=random.Random(19660);edge=[0,1,2,0x0102030405060708,0x7fffffff,0x80000000,0xfffffffe,U32,U32+1,U32+2,2**63-1,2**63,U64];rows=[(x,y) for x in edge for y in edge]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024)]
    fs,obj=native(a.build,a.compiler.resolve(),source,'native');guards=0;data={};tool={}
    for idx,p in enumerate(PROFILES):
        receipts={};n=p[1];f=fs[idx];digest=H.sha256()
        for x,y in rows:
            rc,v=invoke(f,p,x,y);assert rc==0 and v==model(p,x,y);digest.update(v)
        for il,ol in [(0,n),(15,n),(17,n),(16,0),(16,n-1),(16,n+1),(15,n+1)]:
            rc,_=invoke(f,p,1,2,il,ol);assert rc==U64-21;guards+=1
        if idx in (0,1,2):
            cc=['gcc','-m32' if idx==1 else '-m64'];emu=[a.qemu_i386.resolve()] if idx==1 else [];flags=['-nostdlib','-static','-fno-pie','-fno-stack-protector','-Wl,-e,_start'] if idx==1 else [];env=None
        else:
            arch='alpha' if idx==3 else 's390';trip='alpha-linux-gnu' if idx==3 else 's390x-linux-gnu';root=getattr(a,arch+'_root').resolve();lib=getattr(a,arch+'_lib').resolve();gcc=root/'usr/bin'/f'{trip}-gcc-14';cc=[gcc];emu=[getattr(a,'qemu_'+('alpha' if idx==3 else 's390x')).resolve()];flags=['-DCONFIG_ARCH_32BIT_USTAT_F_TINODE=1','-static','-B'+str(lib)+'/', '-L'+str(lib)];env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));tool[arch]={'compiler':ident(gcc),'compiler_version':run(gcc,'--version',env=env).decode().splitlines()[0],'qemu':ident(emu[0]),'libc':ident(lib/'libc.a'),'crt1':ident(lib/'crt1.o')}
            assert tool[arch]['compiler']['sha256']==('4f9a09111e74b022e8b21f7423631b06b778ccab13880260b19e2b1889737edb' if idx==3 else 'bae9be5c6c5e75d25b36affe34b698d3e0edf6e4026f9cf17229d76ce4a4a7cc')
        for opt,negative in [('O0',False),('O2',False),('O2',True)]:
            label=p[0]+'_'+opt+('_negative' if negative else '');src=a.build/(label+'.c');exe=a.build/label;src.write_text(c_program(code,p,rows,negative,idx==1));cobj=a.build/(label+'.o');run(*cc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',cobj,env=env);run(*cc,*flags,cobj,'-o',exe,env=env);hdr=run('readelf','-Wh',exe).decode();assert ('Intel 80386' if idx==1 else 'Alpha' if idx==3 else 'IBM S/390' if idx==4 else 'Advanced Micro Devices X86-64') in hdr;assert ('big endian' if p[3] else 'little endian') in hdr;assert ('ELF32' if idx==1 else 'ELF64') in hdr;rc=S.run([*map(str,emu),str(exe)]).returncode;assert rc==(2 if negative else 0);receipts[label]={'returncode':rc,'elf':ident(exe),'source':ident(src)}
        data[p[0]]={'cases':len(rows),'output_sha256':digest.hexdigest(),'output_bytes':n,'originals':receipts,'emulated_original':bool(emu)}
    mutants={}
    for label,old,new,idx,xy in [('saturation','  branch small keep(x) clamp(maximum)','  branch small keep(x) clamp(x)',3,(1,U32+1)),('endian','shift0:u64 = const() {"value":24}','shift0:u64 = const() {"value":0}',4,(0x1020304,1)),('padding','  empty:u8 = const() {"value":0}','  empty:u8 = const() {"value":1}',0,(1,2))]:
        mutant=source.replace(old.encode(),new.encode());assert mutant!=source;m,obj2=native(a.build,a.compiler.resolve(),mutant,label);rc,v=invoke(m[idx],PROFILES[idx],*xy);assert rc==0 and v!=model(PROFILES[idx],*xy);mutants[label]=ident(obj2)
    receipt={'cases':len(rows)*len(PROFILES),'guards':guards,'native':ident(obj),'profiles':data,'tools':tool,'mutants_detected':mutants,'physical_alpha_s390':'HOLD; original real target ELF executed under QEMU-user only','live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':receipt['cases'],'guards':guards,'mutants':len(mutants),'profiles':list(data)}))
if __name__=='__main__':main()
