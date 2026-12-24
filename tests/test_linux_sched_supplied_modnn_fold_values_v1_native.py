#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied integer Mersenne remainder fold against original copied fields."""
import argparse,ctypes as C,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-sched-supplied-modnn-fold-values-v1-source-lock.json';SRC=ROOT/'src/linux_sched_supplied_modnn_fold_values_v1.hepta'
NAME='native_linux_sched_supplied_modnn_fold_values_v1';MIN=-(1<<31);MAX=(1<<31)-1;U32=(1<<32)-1;ERR=-(1<<63)
def edges(n):
    return [x for x in (MIN,MIN+1,-1,0,1,n-1,n,n+1,2*n-1,2*n,2*n+1,3*n-1,3*n,3*n+1,MAX-1,MAX) if MIN<=x<=MAX]
def signed(v):return v-(1<<32) if v>>31 else v
def fold(x,m,n):
    iterations=0;z=x
    while z>=n:
        y=z-n;new=(y>>m)+(y&n)
        assert 0<=new<=z//2 and (z-new)%n==0
        z=new;iterations+=1
    assert iterations<=31 and z==(x if x<0 else x%n)
    return z,iterations
def code(body,fields):
    return r'''
typedef unsigned int u32;typedef unsigned long long u64;
'''+fields+'\n'+body+r'''
/* Local two-integer copied projection only, never an actual codec. */
__attribute__((noinline)) int original_fold(int x,int m,int n){
    struct rs_codec local={m,n};return rs_modnn(&local,x);
}
#ifndef LIMIT
#define LIMIT 65536
#endif
static u64 output[4];
static void check(int x,int m,int n){
    int r=original_fold(x,m,n);int expect=x<0?x:x%n;
    output[2]++;if(r!=expect)output[3]++;
}
static void compute(void){
    output[0]=sizeof(int)*8;output[1]=LIMIT;
    int m,x;u32 seed=0x61c88647U;
    for(m=1;m<=30;m++){
        int n=(1<<m)-1;
        for(x=0;x<LIMIT;x++)check(x,m,n);
        long long nn=n;
        long long edges[]={(-2147483647LL-1),-2147483647LL,-1,0,1,nn-1,nn,nn+1,2*nn-1,2*nn,2*nn+1,3*nn-1,3*nn,3*nn+1,2147483646LL,2147483647LL};
        for(unsigned int i=0;i<sizeof(edges)/sizeof(edges[0]);i++)if(edges[i]>=(-2147483647LL-1)&&edges[i]<=2147483647LL)check((int)edges[i],m,n);
        for(x=0;x<1024;x++){
            seed=1664525U*seed+1013904223U;
            long long v=(long long)seed-((seed>>31)?4294967296LL:0LL);check((int)v,m,n);
        }
    }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned int n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)output;unsigned int n=sizeof(output);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
#include <stdio.h>
int main(void){compute();return fwrite(output,1,sizeof(output),stdout)!=sizeof(output);}
#endif
'''
def get(lib):
    f=getattr(lib,NAME);f.argtypes=[C.c_int64,C.c_uint64,C.c_uint64];f.restype=C.c_int64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in lock['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    h=(root/'include/linux/rslib.h').read_text();c=(root/'lib/reed_solomon/reed_solomon.c').read_text()
    start=h.index('static inline int rs_modnn(');end=h.index('\n}',start)+2;body=h[start:end]
    start=h.index('struct rs_codec {');end=h.index('\n\tuint16_t',start);fields=h[start:end]+'\n};'
    assert '\tint\t\tmm;' in fields and '\tint\t\tnn;' in fields and 'rs->nn = (1 << symsize) - 1;' in c and 'rs->mm = symsize;' in c
    cp=b/'copied-original.c';cp.write_text(code(body,fields));profiles={};orig=[]
    edge_count=sum(len(edges((1<<m)-1)) for m in range(1,31))
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64']
        for label,opt,limit,flags in [('O0','O0',4096,[]),('O2','O2',65536,[]),('UB','O1',65536,['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            out=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,f'-DLIMIT={limit}',*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if w==32 else [out]);v=struct.unpack('<4Q',raw);count=limit*30+edge_count+30*1024;assert v==(32,limit,count,0)
            profiles[f'{w}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),actual_numeric_rows=count,integer_bits=32,range_limit=limit)
            if w==64:
                so=b/f'host-{label}.so';run(['gcc','-m64','-shared','-fPIC','-'+opt,*flags,cp,'-o',so]);f=C.CDLL(str(so)).original_fold;f.argtypes=[C.c_int32,C.c_int32,C.c_int32];f.restype=C.c_int32;orig.append(f)
    source=SRC.read_bytes();objs=[objbuild(a.compiler.resolve(),source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[get(l) for l in libs]
    digest=hashlib.sha256();cases=neg=extension=0;maximum=0;seed=0x61c88647
    for m in range(1,31):
        n=(1<<m)-1
        rows=list(range(4096))+edges(n)
        for _ in range(1024):seed=(1664525*seed+1013904223)&U32;rows.append(signed(seed))
        for x in rows:
            want,steps=fold(x,m,n);assert all(f(x,m,n)==want for f in orig+fs)
            cases+=1;neg+=x<0;extension+=m>15;maximum=max(maximum,steps);digest.update(struct.pack('<iIIiI',x,m,n,want,steps))
    assert maximum==31 and neg and extension
    bad=[(0,0,0),(0,31,(1<<31)-1),(0,64,0),(0,1,0),(0,1,2),(0,30,1),(MIN-1,1,1),(MAX+1,1,1)]
    for x,m,n in bad:assert all(f(x,m,n)==ERR for f in fs)
    # A real loop mutation removes the subtraction's modular congruence
    # for an ordinary directed row; do not evaluate invalid input.
    muts={
        'fold_xor':(b'z:u64 = int.add.wrap(hi,lo)',b'z:u64 = bit.xor(hi,lo)',(8,2,3)),
        'nn_guard':(b'ok:bool = compare.eq(expected,n)',b'ok:bool = compare.ne(expected,n)',(7,2,3))}
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1;mo=objbuild(a.compiler.resolve(),source.replace(old,new),b,'mut-'+label);f=get(linked([mo],b,'mut-'+label));x,m,n=row;assert f(x,m,n)!=fold(x,m,n)[0]
    report=dict(status='PASS',scope='ordinary supplied signed int Mersenne modulus fold from exact original rs_modnn body and two copied integers; no actual codec, device, or transport',
       comparison_cases=cases,negative_original_identity_rows=neg,explicit_mathematical_mm_above_15_rows=extension,documented_symbol_width_case_range=[1,15],adapter_mathematical_mm_range=[1,30],
       actual_original_c_profiles=profiles,original_comparison_upper_iteration_bound=31,observed_model_max_iterations=maximum,mm1_intmax_tight_witness=True,compiled_mutants=list(muts),adapter_refusals=len(bad),
       source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,original_fold_body_sha256=sha(body.encode()),
       original_two_field_projection_sha256=sha(fields.encode()),source_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
       full_upstream_verified=True,live_scheduler_calls=0,actual_codec_operations=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
