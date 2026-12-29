#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay existing external pure integer provider and original test's integer subcase."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-supplied-integer-hash-public-test-v1-lock.json'
U32=(1<<32)-1;G32=0x61c88647;G64=0x61c8864680b583eb
def extract(h,t):
    start=h.index('#define GOLDEN_RATIO_32');end=h.index('static inline u32 hash_ptr')
    integer=h[start:end]
    begin=t.index('struct test_hash_params {');end=t.index('#define SIZE 256')
    subtest=t[begin:end]
    begin=t.index('\tKUNIT_EXPECT_EQ_MSG(test, hash_or[0][0]');end=t.index('\n}',begin)
    masks=t[begin:end]
    return integer,subtest,masks
def code(integer,subtest,masks,rows,negative=False):
    # Exact subtest and aggregate tail, with userspace assertion counters.
    # The string-based source of h64 and kernel/KUnit infrastructure are
    # intentionally absent. The original source is not edited.
    return r'''
typedef unsigned int u32; typedef unsigned long long u64;
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define __always_inline inline __attribute__((always_inline))
struct kunit { int marker; };
static u32 checks,failures;
#define KUNIT_EXPECT_LE_MSG(t,x,y,...) do { (void)(t); ++checks; if ((x)>(y)) ++failures; } while(0)
#define KUNIT_EXPECT_EQ_MSG(t,x,y,...) do { (void)(t); ++checks; if ((x)!=(y)) ++failures; } while(0)
'''+integer+subtest+r'''
static void check_or(struct kunit *test,u32 hash_or[2][33]){ int i;
'''+masks+r'''
}
static const u64 rows[]={'''+','.join(f'0x{x:016x}ull' for x in ([0] if negative else rows))+r'''};
#define N (sizeof(rows)/sizeof(rows[0]))
static u32 result[N*65+69];
static void compute(void) {
 u32 hash_or[2][33]={{0,}};struct kunit test={0}; unsigned int i,k,pos=0;
 for(i=0;i<N;i++){
   u64 v=rows[i]; test_int_hash(&test,v,hash_or);
   result[pos++]=__hash_32((u32)v);
   for(k=1;k<=32;k++){result[pos++]=hash_32((u32)v,k);result[pos++]=hash_64(v,k);}
 }
 check_or(&test,hash_or);
 result[pos++]=checks;result[pos++]=failures;result[pos++]=BITS_PER_LONG;
 for(i=0;i<2;i++)for(k=0;k<33;k++)result[pos++]=hash_or[i][k];
}
#if BITS_PER_LONG==32
/* Ordinary standalone stdout/exit, no actual in-kernel function call. */
static int write_out(const void *p,unsigned int n){
 int r; __asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory"); return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)result;unsigned int n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");
 __builtin_unreachable();
}
#else
#include <stdio.h>
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def model(v,k,profile):
    raw=((v&U32)*G32)&U32
    if profile==64:return raw,raw>>(32-k),(((v*G64)&MAX)>>(64-k))&U32
    weighted=(((v>>32)*G32)&U32)^(v&U32)
    return raw,raw>>(32-k),((weighted*G32)&U32)>>(32-k)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());assert lock['deployment'] is False and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for kind in ('linux','provider'):
        for name,id in lock[kind]['paths'].items():
            d=(root/name).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    hid,tid=lock['linux']['paths'];h=(root/hid).read_text();t=(root/tid).read_text();integer,subtest,masks=extract(h,t)
    provider=root/'src/linux_integer_hash_copied_values_v1.hepta';prior=json.loads((root/'docs/evidence/native-linux-integer-hash-copied-values-v1.json').read_text())
    assert prior['status']=='PASS' and prior['source_object']['source']['sha256']==sha(provider.read_bytes()) and prior['source_object']['object']['sha256']==lock['provider']['object_sha256']
    objs=[objbuild(a.compiler.resolve(),provider.read_bytes(),b,'provider-'+z) for z in ('a','b')]
    assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==lock['provider']['object_sha256']
    assert not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'native-'+str(i)) for i,o in enumerate(objs)];assert (b/'native-0.so').read_bytes()==(b/'native-1.so').read_bytes()
    fs=[]
    names=('native_linux_hash32_raw_value_v1','native_linux_hash32_slice_value_v1','native_linux_hash64_lp64_slice_value_v1','native_linux_hash64_32math_slice_value_v1')
    for lib in libs:
        funcs=[getattr(lib,n) for n in names]
        for i,f in enumerate(funcs):f.argtypes=[C.c_uint64]*(1 if i==0 else 2);f.restype=C.c_uint64
        fs.append(funcs)
    # Explicit deterministic ordinary integer corpus, including inverses
    # of odd multipliers as directed full-mask cover cases.
    rows=sorted({0,1,U32,1<<32,MAX,pow(G32,-1,1<<32)*U32&U32,pow(G64,-1,1<<64)*MAX&MAX} |
        {x for bit in range(64) for x in (1<<bit,(1<<bit)-1,MAX^(1<<bit))})
    rng=random.Random(0x34364);rows.extend(rng.getrandbits(64) for _ in range(384));rows=list(dict.fromkeys(rows))
    corpus_sha=sha(struct.pack('<'+'Q'*len(rows),*rows))
    oracle_outputs={};elfs={};csource={}
    for profile in (32,64):
        for label,opt,san in [('O0','O0',False),('O2','O2',False),('UB','O1',True),('negative','O2',False)]:
            neg=label=='negative';cp=b/f'orig-{profile}-{label}.c';out=b/f'orig-{profile}-{label}.elf';cp.write_text(code(integer,subtest,masks,rows,neg))
            flags=['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'] if san else []
            if profile==32:target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
            else:target=['-m64']
            run(['gcc',*target,'-'+opt,*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if profile==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            result=run([a.qemu_i386.resolve(),out] if profile==32 else [out]);n=1 if neg else len(rows);assert len(result)==4*(n*65+69)
            vals=struct.unpack('<'+'I'*(len(result)//4),result);counter,fail,width=vals[n*65:n*65+3];assert width==profile and counter==64*n+65
            assert fail==(65 if neg else 0)
            if not neg:
                assert vals[-66]==U32 and vals[-33]==0
                for k in range(1,33):assert vals[-66+k]==vals[-33+k]==(1<<k)-1
                if profile in oracle_outputs:assert oracle_outputs[profile]==vals
                else:oracle_outputs[profile]=vals
            elfs[f'{profile}-{label}']=dict(elf_sha256=sha(out.read_bytes()),elf_class=profile,assertions=counter,failed_assertions=fail,output_sha256=sha(result))
            csource[f'{profile}-{label}']=sha(cp.read_bytes())
    digest=hashlib.sha256();raw_cases=slice_32=slice_64=profile_deltas=0
    for i,v in enumerate(rows):
        raw=model(v,1,32)[0]
        for profile in (32,64):assert oracle_outputs[profile][65*i]==raw
        assert all(f[0](v)==raw for f in fs);raw_cases+=1
        digest.update(struct.pack('<QI',v,raw))
        for k in range(1,33):
            _,a32,b32=model(v,k,32);_,_,b64=model(v,k,64)
            assert oracle_outputs[32][65*i+2*k-1:65*i+2*k+1]==(a32,b32)
            assert oracle_outputs[64][65*i+2*k-1:65*i+2*k+1]==(a32,b64)
            assert all((f[1](v,k),f[2](v,k),f[3](v,k))==(a32,b64,b32) for f in fs)
            slice_32+=1;slice_64+=2;profile_deltas+=b32!=b64;digest.update(struct.pack('<Q4I',v,k,a32,b32,b64))
    assert profile_deltas>0
    # Existing adapter domain controls; no claim to run native i386 HIA.
    for v in (0,MAX):
        for k in (0,33,64,65,MAX):
            for f in fs:
                assert (f[1](v,k)==MAX and f[3](v,k)==MAX)
                if k in (0,65,MAX):assert f[2](v,k)==MAX
    report=dict(status='PASS',scope='existing external ordinary integer product-high-bit provider and exact original public integer test body/mask tail on independent supplied integers; no string or pointer test, no full KUnit',
       independent_supplied_integers=len(rows),corpus_sha256=corpus_sha,raw32_comparisons=raw_cases,hash32_comparisons=slice_32,hash64_profile_comparisons=slice_64,comparison_cases=raw_cases+slice_32+slice_64,actual_i386_lp64_value_differences=profile_deltas,
       actual_original_c_profiles=elfs,generated_original_wrappers_sha256=csource,exact_integer_excerpt_sha256=sha(integer.encode()),exact_public_int_test_excerpt_sha256=sha(subtest.encode()),exact_public_or_tail_excerpt_sha256=sha(masks.encode()),
       source_lock_sha256=sha(LOCK.read_bytes()),provider_source_sha256=sha(provider.read_bytes()),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
       whole_original_files_verified=True,physical_i386_hia='HOLD; real ELF32 original C under QEMU; native HIA x86-64',upstream_full_kunit='HOLD; independent supplied integers replace string-derived inputs; exact original integer helper and mask code only',live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='generated_original_wrappers_sha256'},sort_keys=True))
if __name__=='__main__':main()
