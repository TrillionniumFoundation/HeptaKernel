#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original zero_bytemask anonymous numeric macro; no scanning."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_zero_bytemask_v1'
H='include/asm-generic/word-at-a-time.h';F='include/asm-generic/bitops/__fls.h'
SCAN='src/linux_bit_scan_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-zero-bytemask-v1-lock.json'
IMP={'native_linux_fls64_nonzero_v1':1,'native_linux_put_unaligned_le64_v1':1}
def model(x,m):
    if m<2:return x
    assert x
    width=64 if m&1 else 32;k=x.bit_length()-1
    return ((1<<width)-1)^((1<<(k+1))-1)
def cases(w):
    top=(1<<w)-1;rng=random.Random(0x5a45524f+w);xs={0,top}
    for i in range(w):
        a=1<<i
        for d in range(-4,5):
            if 0<=a+d<=top:xs.add(a+d)
        for pattern in (0,a-1,0x5555555555555555,0xaaaaaaaaaaaaaaaa):
            xs.add(a|(pattern&(a-1)))
    for i in range(w//8):
        for p in range(256):xs.add(p<<(8*i))
    for m in range(1<<(w//8)):xs.add(sum(128<<(8*j) for j in range(w//8) if m>>j&1))
    for n in range(w//8+1):xs.add((1<<(8*n))-1)
    xs.update(rng.randrange(top+1) for _ in range(4096));return sorted(xs)
def ccode(h,f,rr,be):
    macros=[l for l in h.splitlines(keepends=True) if l.startswith(b'#define zero_bytemask(mask)')]
    assert len(macros)==2
    body=b''.join(l for l in f.splitlines(keepends=True) if not l.startswith(b'#include '))
    pre=b'#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n'
    return (pre+body+macros[0 if be else 1]).decode()+'''
static const unsigned long long input[]={'''+','.join(str(x)+'ULL' for x in rr)+'''};
static unsigned long long result[sizeof(input)/sizeof(input[0])];
static void compute(void){for(unsigned j=0;j<sizeof(input)/sizeof(input[0]);j++){unsigned long x=(unsigned long)input[j];result[j]=zero_bytemask(x);}}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){compute();const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}__asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,x,m,skew=0,length=8):
    off=8+skew;y=C.create_string_buffer(b'\xa9'*(off+8+16));old=bytes(y);rc=f(x,m,C.addressof(y)+off,length);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:off]==old[:off] and now[off+8:]==old[off+8:]
    return rc,struct.unpack_from('<Q',now,off)[0]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes()
    pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(data[SCAN],'scan',{}),(data[UA],'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(p[0].read_bytes()) for p in pairs[1:]]==[lock['providers'][n]['object_sha256'] for n in (SCAN,UA)]
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    groups={};profiles={};count=0;flscalls=0
    for width in (32,64):
        xs=cases(width)
        for be in (False,True):
            mode=(1 if width==64 else 0)+(2 if be else 0);rr=[x for x in xs if x or not be];want=[model(x,mode) for x in rr];count+=len(rr)
            if be:flscalls+=2*len(rr);assert {x.bit_length()-1 for x in rr}==set(range(width))
            for j,(x,v) in enumerate(zip(rr,want)):assert all(call(f,x,mode,j%8)==(0,v) for f in fs)
            transcript=struct.pack('<'+'Q'*len(want),*want);key=f'{"BE" if be else "LE"}-{width}'
            groups[key]={'rows':len(rr),'includes_zero':not be,'all_highest_bit_positions':be,'transcript_sha256':sha(transcript)}
            cp=b/f'original-{key}.c';cp.write_text(ccode(data[H],data[F],rr,be))
            target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
            for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
                elf=b/f'original-{key}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
                orig=run([q,elf] if width==32 else [elf]);assert orig==transcript;profiles[f'{key}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    bad=shape=zero=0
    for f in fs:
        for m in (2,3):assert call(f,0,m)==(ERR,None);zero+=1
        for x in (1<<32,MAX):
            for m in (0,2):assert call(f,x,m)==(ERR,None);bad+=1
        for m in (4,5,MAX):assert call(f,0,m)==(ERR,None);bad+=1
        for l in (0,1,7,9,MAX):assert f(0,0,None,l)==ERR;shape+=1;assert call(f,0,0,length=l)==(ERR,None);shape+=1
    for miss in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{miss}.so'),*[str(p[0]) for j,p in enumerate(pairs) if j!=miss]],capture_output=True);assert neg.returncode and list(IMP)[miss-1].encode() in neg.stderr
    mutants=[]
    for tag,old,new,x,m in [
      ('not-one',b'one_c:u64 = const() {"value":1}',b'one_c:u64 = const() {"value":0}',1,2),
      ('branch',b'big:bool = compare.ge(emode,two)',b'big:bool = compare.gt(emode,two)',1,2),
      ('width-mask',b'top32:u64 = const() {"value":4294967295}',b'top32:u64 = const() {"value":2147483647}',0x80000000,0)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,tag));assert call(f,x,m)!=(0,model(x,m));mutants.append(tag)
    # Compiled same-signature wrong provider: return 0 for every nonzero input.
    wrong=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_fls64_nonzero_v1)\nfn native_linux_fls64_nonzero_v1(x:u64) -> (u64) effects(trap) entry(start)\nblock start(x:u64)\n z:u64 = const() {"value":0}\n ret(z)\nend\n'
    wo=compile_hia(co,wrong,b,'wrong-scan',{});wf=native(linked([pairs[0][0],wo,pairs[2][0]],b,'wrong-scan'));assert call(wf,256,3)!=(0,model(256,3))
    rec=dict(status='PASS',scope='original zero_bytemask anonymous supplied 32/64 integer macro only; no real text scanning, state, security, pointer or system memory; BE formula on actual x86 widths not big endian hardware',comparison_rows=count,native_calls=2*count,original_C_macro_calls=3*count,native_fls_defined_domain_calls=flscalls,groups=groups,profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256={n:sha(p[0].read_bytes()) for n,p in zip((SCAN,UA),pairs[1:])},typed_relocations=2,undefined_BE_zero_no_write_calls=zero,invalid_mode_or_width_no_write_calls=bad,invalid_shape_no_write_calls=shape,missing_provider_refusals=2,compiled_mutants=mutants,compiled_wrong_fls_provider_rejected_semantically=True,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
