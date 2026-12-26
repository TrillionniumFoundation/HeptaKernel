#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact public ordinary integer shift tests and frozen peer HIA object."""
import argparse,ctypes as C,hashlib,json,re,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-supplied-shdi3-public-test-v1-lock.json'
NAMES=('ashldi3','ashrdi3','lshrdi3')
def excerpt(s,start,end):
    p=s.index(start);return s[p:s.index(end,p)+len(end)]
def parse_rows(s):
    cases=[]
    for n in NAMES:
        data=excerpt(s,f'static const struct shdi3_test_entry {n}_testdata[] = {{','\n};')
        rows=re.findall(r'\{\s*(0x[0-9a-fA-F]+|0)(?:LL)?,\s*(\d+),\s*(0x[0-9a-fA-F]+|0)(?:LL)?\s*\}',data)
        assert len(rows)==(18 if n=='ashldi3' else 36)
        for a,b,c in rows:cases.append((n,int(a,0),int(b),int(c,0)))
    return cases
def code(base,tests,n):
    return r'''
#define __LITTLE_ENDIAN 1
#define notrace
#define __ashldi3 original_ashldi3
#define __ashrdi3 original_ashrdi3
#define __lshrdi3 original_lshrdi3
typedef unsigned long long u64;
'''+base+r'''
#undef __ashldi3
#undef __ashrdi3
#undef __lshrdi3
#if defined(NEGATIVE)
static long long wrong_left(long long x,word_type b){return original_ashldi3(x,b)^1;}
#define __ashldi3 wrong_left
#else
#define __ashldi3 original_ashldi3
#endif
#define __ashrdi3 original_ashrdi3
#define __lshrdi3 original_lshrdi3
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
struct kunit { int marker; };
static u64 result['''+str(n*2+3)+r'''];
static unsigned int checks,failures;
#define KUNIT_EXPECT_EQ_MSG(t,a,b,...) do { (void)(t); u64 _a=(u64)(a),_b=(u64)(b);result[2*checks]=_a;result[2*checks+1]=_b;++checks;if(_a!=_b)++failures; } while(0)
'''+tests+r'''
static void compute(void){
#if defined(UB_TEST)
    volatile long long x=0x0123456789abcdefLL;
    volatile word_type b=UB_COUNT;
    volatile long long z=UB_FN(x,b);
    (void)z;
#else
    struct kunit test={0};
    shdi3_test_ashldi3(&test);
    shdi3_test_ashrdi3(&test);
    shdi3_test_lshrdi3(&test);
    result[2*checks]=checks;result[2*checks+1]=failures;result[2*checks+2]=sizeof(word_type)*8;
#endif
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned int n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)result;unsigned int n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
#include <stdio.h>
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for lane in ('linux','provider'):
        for name,id in lock[lane]['paths'].items():
            d=(root/name).read_bytes();assert (len(d),sha(d),blob(d))==(id['bytes'],id['sha256'],id['blob'])
    h=(root/'include/linux/libgcc.h').read_text();base=excerpt(h,'typedef int word_type','\n} DWunion;')+'\n'
    for name in NAMES:base+=excerpt((root/('lib/'+name+'.c')).read_text(),'long long notrace __'+name+'(','\n}')+'\n'
    test=(root/'lib/tests/shdi3_kunit.c').read_text();begin=test.index('struct shdi3_test_entry {');end=test.index('static struct kunit_case shdi3_test_cases[]')
    tests=test[begin:end];rows=parse_rows(tests);assert len(rows)==90
    cp=b/'original-public-test.c';cp.write_text(code(base,tests,len(rows)))
    provider=(root/'src/linux_libgcc_shift_compare_values_v1.hepta').read_bytes();prior=json.loads((root/'validation/native-linux-libgcc-shift-compare-values-v1-20261224/receipt.json').read_bytes())
    assert prior['source']['sha256']==sha(provider) and all(v['object_sha256']==lock['provider']['object_sha256'] for v in prior['witnesses'])
    for f,id in lock['linux']['paths'].items():
        old=json.loads((root/'compatibility/native-linux-libgcc-shift-compare-values-v1-source-lock.json').read_bytes())['upstream']
        if f in old:assert id['sha256']==old[f]['sha256'] and id['blob']==old[f]['git_blob_sha1']
    objs=[objbuild(a.compiler.resolve(),provider,b,'provider-'+v) for v in ('a','b')]
    assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==lock['provider']['object_sha256'];assert not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[];valids=[]
    for lib in libs:
        funcs={}
        for n in NAMES:
            f=getattr(lib,'native_linux_libgcc_'+n+'_v1');f.argtypes=[C.c_int64,C.c_int64] if n=='ashrdi3' else [C.c_uint64,C.c_uint64];f.restype=C.c_uint64;funcs[n]=f
        f=getattr(lib,'native_linux_libgcc_shift_count_valid_v1');f.argtypes=[C.c_int64];f.restype=C.c_bool;valids.append(f);fs.append(funcs)
    profiles={};outputs={};ub={}
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error']),('negative','O2',['-DNEGATIVE'])]:
            out=b/f'original-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if width==32 else [out]);assert len(raw)==8*(len(rows)*2+3);v=struct.unpack('<'+'Q'*(len(raw)//8),raw)
            assert v[-3:]==(90,18 if label=='negative' else 0,width)
            for i,(n,x,k,y) in enumerate(rows):assert v[2*i+1]==y and v[2*i]==(y^1 if label=='negative' and n=='ashldi3' else y)
            if label!='negative':
                if width in outputs:assert outputs[width]==v
                else:outputs[width]=v
            profiles[f'{width}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),original_assertions=v[-3],failed=v[-2],word_type_bits=v[-1])
        # Invalid shifts are deliberately outside the numeric contract;
        # actual sanitizer-trap processes are independent from all valid
        # inputs and there is no invocation of the native shift exports.
        for n in NAMES:
            for k in (-1,64):
                out=b/f'ub-{width}-{n}-{k}.elf';run(['gcc',*target,'-O1','-fsanitize=undefined','-fsanitize-undefined-trap-on-error','-DUB_TEST',f'-DUB_COUNT={k}',f'-DUB_FN=original_{n}',cp,'-o',out])
                proc=subprocess.run([str(a.qemu_i386.resolve()),str(out)] if width==32 else [str(out)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=10)
                assert proc.returncode!=0 and not proc.stdout
                ub[f'{width}-{n}-{k}']=dict(exit=proc.returncode,elf_sha256=sha(out.read_bytes()),stdout_bytes=len(proc.stdout))
    digest=hashlib.sha256()
    for i,(n,x,k,y) in enumerate(rows):
        assert 0<=k<=63 and all(f(k) for f in valids)
        signed=x-(1<<64) if x>>63 else x
        expected=(x<<k)&MAX if n=='ashldi3' else (signed>>k)&MAX if n=='ashrdi3' else x>>k
        assert expected==y and all(g[n](x,k)==y for g in fs) and outputs[32][2*i]==outputs[64][2*i]==y
        digest.update(n.encode()+struct.pack('<QIQ',x,k,y))
    for k in (-1,64):assert all(not f(k) for f in valids)
    result=dict(status='PASS',scope='complete exact public shdi3 ordinary case bodies and vectors in standalone C with original helpers, existing external native provider; not full kernel/KUnit execution or compiler-runtime replacement',
       comparisons=len(rows),rows_by_kind={n:sum(x[0]==n for x in rows) for n in NAMES},actual_original_profiles=profiles,original_ub_trap_processes=ub,original_outside_domain_positive_calls=0,native_outside_domain_shift_calls=0,
       adapter_count_invalid_cases=2,exact_original_public_test_excerpt_sha256=sha(tests.encode()),exact_original_helpers_excerpt_sha256=sha(base.encode()),generated_wrapper_sha256=sha(cp.read_bytes()),whole_upstream_verified=True,
       source_lock_sha256=sha(LOCK.read_bytes()),provider_source_sha256=sha(provider),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
       physical_i386_hia='HOLD: original true ELF32 C under QEMU; HIA native x86-64',actual_compiler_runtime_replacement_count=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
