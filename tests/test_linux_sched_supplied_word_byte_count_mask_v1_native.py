#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original aligned_byte_mask macro: anonymous numeric count only, no addresses."""
import argparse,ctypes as C,json,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_byte_count_mask_v1'
W='include/linux/wordpart.h';UA='src/linux_unaligned_fixed_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-byte-count-mask-v1-lock.json'
IMP={'native_linux_put_unaligned_le64_v1':1}
def model(n,m):
    w=64 if m&1 else 32
    assert 0<=n<w//8
    v=(1<<(8*n))-1
    return v<<(w-8*n) if m&2 else v
def ccode(h,width):
    pre='#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n'
    return pre+h.decode()+'''
static unsigned long long result[sizeof(unsigned long)];
static void compute(void){for(int i=0;i<(int)sizeof(unsigned long);i++){volatile int n=i;result[i]=aligned_byte_mask(n);}}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){compute();const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}__asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def badcode(h):
    return '#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n'+h.decode()+'''
static volatile int n=TEST_N;
static volatile unsigned long sink;
static void compute(void){sink=aligned_byte_mask(n);}
#if __SIZEOF_LONG__==4
__attribute__((noreturn)) void _start(void){compute();__asm__ volatile("int $0x80"::"a"(1),"b"(0):"memory");__builtin_unreachable();}
#else
int main(void){compute();return 0;}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,n,m,skew=0,length=8):
    off=8+skew;y=C.create_string_buffer(b'\xa9'*(off+8+16));old=bytes(y);rc=f(n,m,C.addressof(y)+off,length);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:off]==old[:off] and now[off+8:]==old[off+8:]
    return rc,struct.unpack_from('<Q',now,off)[0]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(data[UA],'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==lock['provider']['object_sha256']
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    count=0;profiles={};undefined={};groups={}
    for width in (32,64):
        for be in (False,True):
            mode=(1 if width==64 else 0)+(2 if be else 0);rr=list(range(width//8));want=[model(n,mode) for n in rr];count+=len(rr);key=f'{"BE" if be else "LE"}-{width}';groups[key]=len(rr)
            for n,v in zip(rr,want):assert all(call(f,n,mode,n%8)==(0,v) for f in fs)
            transcript=struct.pack('<'+'Q'*len(want),*want);cp=b/f'original-{key}.c';cp.write_text(ccode(data[W],width))
            target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
            if not be:target.append('-D__LITTLE_ENDIAN')
            for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
                elf=b/f'original-{key}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
                orig=run([q,elf] if width==32 else [elf]);assert orig==transcript;profiles[f'{key}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
            badcp=b/f'undefined-{key}.c';badcp.write_text(badcode(data[W]))
            for n in (-1,width//8):
                elf=b/f'undefined-{key}-{n}.elf';run(['gcc',*target,'-O1','-fsanitize=undefined','-fsanitize-undefined-trap-on-error',f'-DTEST_N={n}',badcp,'-o',elf])
                proc=subprocess.run([str(q),str(elf)] if width==32 else [str(elf)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=30)
                assert proc.returncode!=0 and not proc.stdout;undefined[f'{key}-{n}']={'exit':proc.returncode,'elf_sha256':sha(elf.read_bytes())}
    bad=shape=0
    for f in fs:
        for m in range(4):
            limit=8 if m&1 else 4
            for n in (limit,limit+1,256,1<<32,MAX):assert call(f,n,m)==(ERR,None);bad+=1
        for m in (4,5,MAX):assert call(f,0,m)==(ERR,None);bad+=1
        for l in (0,1,7,9,MAX):assert f(0,0,None,l)==ERR;shape+=1;assert call(f,0,0,length=l)==(ERR,None);shape+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert neg.returncode and list(IMP)[0].encode() in neg.stderr
    muts=[]
    for tag,old,new,n,m in [('limit',b'limit32:u64 = const() {"value":4}',b'limit32:u64 = const() {"value":3}',3,0),('little-shift',b'eight_k:u64 = const() {"value":8}',b'eight_k:u64 = const() {"value":7}',1,1),('big-complement',b'ff:u64 = const() {"value":255}',b'ff:u64 = const() {"value":254}',3,2)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0]],b,tag));assert call(f,n,m)!=(0,model(n,m));muts.append(tag)
    rec=dict(status='PASS',scope='original scalar aligned_byte_mask macro explicitly supplied integer count only; no actual memory, alignment, scanning, address, security, hardware or state; BE branch tested on real x86 widths, not big-endian hardware',comparison_rows=count,exhaustive_selected_defined_count_domain=True,native_calls=2*count,original_C_macro_calls=3*count,groups=groups,original_profiles=profiles,original_actual_UBSan_shift_traps=undefined,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=1,invalid_count_or_mode_no_write_calls=bad,invalid_shape_no_write_calls=shape,compiled_mutants=muts,missing_provider_refusals=1,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
