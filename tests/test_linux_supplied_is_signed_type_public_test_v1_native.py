#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static C numeric signed-type cases and independent explicit HIA typed comparison."""
import argparse,ctypes as C,hashlib,json,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-supplied-is-signed-type-public-test-v1-lock.json'
TYPES=('i8','u8','i32','u32','i64','u64')
def code(macro,enums,body,cases):
    # Numeric-only subset of original test body, exact lines. Pointer
    # assertions remain intentionally omitted; no pointer is evaluated.
    checks='\n'.join(f'_Static_assert(is_signed_type({t})=={y},"{t} signedness");' for t,y in cases)
    return r'''
typedef _Bool bool;
#define false 0
#define true 1
#define __force
struct kunit { int marker; };
static unsigned int result[27],count,fails;
#define KUNIT_EXPECT_EQ(t,a,b) do { (void)(t); unsigned int x=(a),y=(b); result[2*count]=x;result[2*count+1]=y;++count;if(x!=y)++fails; }while(0)
'''+macro+'\n'+enums+'\n'+r'''
#ifdef STATIC_CHECK
'''+checks+r'''
#endif
'''+body+r'''
static void compute(void){struct kunit t={0};is_signed_type_test(&t);result[24]=count;result[25]=fails;result[26]=sizeof(long)*8;}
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
def hia_source():
    fs=['native_test_numeric_lt_'+x for x in TYPES]
    source='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(fs)+')\n'
    for t,f in zip(TYPES,fs):
        source+=f'fn {f}(a:{t},b:{t}) -> (bool) effects(trap) entry(start)\nblock start(a:{t},b:{t})\n  r:bool = compare.lt(a,b)\n  ret(r)\nend\n'
    return source.encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for name,id in lock['linux']['paths'].items():
        d=(root/name).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    h=(root/'include/linux/compiler.h').read_text();t=(root/'lib/tests/is_signed_type_kunit.c').read_text()
    macro=next(x for x in h.splitlines() if x.startswith('#define is_signed_type(type)'))
    start=t.index('enum unsigned_enum {');end=t.index('static void is_signed_type_test');enums=t[start:end]
    start=end;end=t.index('\n}',start)+2;whole=t[start:end]
    excluded=[line for line in whole.splitlines() if 'type(void *)' in line or 'type(const char *)' in line];assert len(excluded)==2
    body='\n'.join(line for line in whole.splitlines() if line not in excluded)
    cases=re.findall(r'is_signed_type\(([^)]+)\), (true|false)\)',body);assert len(cases)==12
    cp=b/'original-static-test.c';cp.write_text(code(macro,enums,body,cases))
    profiles={};char_negative={};expected=tuple(int(y=='true') for _,y in cases)
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64']
        for label,opt,flags in [('O0','O0',['-funsigned-char','-DSTATIC_CHECK']),('O2','O2',['-funsigned-char','-DSTATIC_CHECK']),('UB','O1',['-funsigned-char','-DSTATIC_CHECK','-fsanitize=undefined','-fsanitize-undefined-trap-on-error']),('char-negative','O2',['-fsigned-char'])]:
            out=b/f'original-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if width==32 else [out]);v=struct.unpack('<27I',raw);actual=v[:24:2];assert v[1:24:2]==expected;neg=label=='char-negative'
            aim=list(expected)
            if neg:aim[3]=1
            assert tuple(aim)==actual and v[-3:]==(12,int(neg),width)
            profiles[f'{width}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),assertions=v[-3],failed=v[-2],long_bits=v[-1],actual_flags=actual)
        bad=subprocess.run(['gcc',*target,'-O2','-fsigned-char','-DSTATIC_CHECK',str(cp),'-o',str(b/f'bad-{width}.elf')],capture_output=True);assert bad.returncode and b'char signedness' in bad.stderr
        char_negative[str(width)]=dict(exit=bad.returncode,static_assert_diagnostic=True)
    # HIA has explicit signed or unsigned scalar types, not C's compiler
    # macro, enum inference, bool-vs-integer classification or plain char.
    # Compile disposable typed comparisons only; do not publish a provider.
    src=hia_source();objs=[objbuild(a.compiler.resolve(),src,b,'hia-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes();libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    digest=hashlib.sha256();n=0;flag_checks={}
    for t in TYPES:
        sign=t[0]=='i';w=int(t[1:]);ctype=getattr(C,('c_int' if sign else 'c_uint')+str(w));mask=(1<<w)-1
        fs=[getattr(lib,'native_test_numeric_lt_'+t) for lib in libs]
        for f in fs:f.argtypes=[ctype,ctype];f.restype=C.c_bool
        assert all(f(mask,1)==sign for f in fs);flag_checks[t]=sign
        vals=range(1<<w) if w==8 else sorted({0,1,2,mask,mask-1,(1<<(w-1)),(1<<(w-1))-1,(1<<(w-1))+1})
        def num(x):return x-(1<<w) if sign and x>>(w-1) else x
        for x in vals:
            for y in vals:
                want=num(x)<num(y);assert all(f(x,y)==want for f in fs)
                digest.update(t.encode()+struct.pack('<QQB',x,y,want));n+=1
    # Deliberately mismatched signedness for a single comparison; the
    # explicit type checker ought to reject rather than infer/coerce.
    bad=src.replace(b'fn native_test_numeric_lt_i8(a:i8,b:i8)',b'fn native_test_numeric_lt_i8(a:i8,b:u8)',1).replace(b'block start(a:i8,b:i8)',b'block start(a:i8,b:u8)',1)
    assert bad!=src
    refused=subprocess.run([str(a.compiler.resolve())],input=bad,capture_output=True,env={'PATH':''});assert refused.returncode!=0 and not refused.stdout
    report=dict(status='PASS',scope='12 exact numeric-only original static type assertions compiled and executed with real C LP64/i386 unsigned-char flag; independent HIA explicitly typed bit comparisons, not C macro or inferred types',
       numeric_original_cases=len(cases),omitted_pointer_cases=2,actual_original_c_profiles=profiles,c_signed_char_static_failures=char_negative,static_type_cases=cases,
       explicit_hia_type_probe_cases=n,explicit_hia_signed_flags=flag_checks,explicit_hia_mixed_signedness_graph_refused=True,hia_probe_source_sha256=sha(src),hia_probe_object_sha256=sha(objs[0].read_bytes()),
       native_cold_objects_identical=True,linked_shared_cold_identical=True,source_lock_sha256=sha(LOCK.read_bytes()),exact_original_macro_sha256=sha(macro.encode()),exact_numeric_test_subset_sha256=sha(body.encode()),generated_c_wrapper_sha256=sha(cp.read_bytes()),
       compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),whole_upstream_verified=True,actual_kernel_type_macro_replacements=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
