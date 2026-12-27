#!/usr/bin/env python3
"""Only exact original stock get_count_order pure numerical test bodies."""
import argparse,hashlib,json,pathlib,subprocess,tempfile,re
P=pathlib.Path;here=P(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--upstream',required=True,type=P);ap.add_argument('--headers-and-providers',required=True,type=P);ap.add_argument('--compiler',required=True,type=P);ap.add_argument('--qemu',required=True,type=P);x=ap.parse_args()
 r=x.headers_and_providers.resolve();cc=x.compiler.resolve();q=x.qemu.resolve();raw=x.upstream.read_bytes();assert blob(raw)=='7fd9d697f131dfa38b5f261dc6255450dbdac156'
 assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 assert sha(q.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 header_pins={'include/linux/bitops.h':'657eab2725ceff50516fd807458620c5ea5a1b86','include/asm-generic/bitops/__fls.h':'35f33780ca6c37275b71db029b27b8c1d2f8968b','include/asm-generic/bitops/fls.h':'8eed3437edb95c1c4b2427efdec726e60847175f','include/asm-generic/bitops/fls64.h':'b5f58dd261a3707df3a69a04fb6d1b5c8e04a43c'}
 for p,b in header_pins.items():assert blob((r/p).read_bytes())==b
 bitops=(r/'include/linux/bitops.h').read_bytes()
 a=bitops.index(b'static inline unsigned int fls_long(');b=bitops.index(b'static inline int get_count_order_long(',a);e=bitops.index(b'\n}',b)+2
 excerpt=bitops[a:e]+b'\n';assert sha(excerpt)=='c238135dcd082961221f28b4121fbe87135cf396c73bc402a20aeae54ee0c3fe'
 selected=raw[raw.index(b'struct order_test_case {'):raw.index(b'static struct kunit_case bitops_test_cases[]')]
 assert all(s not in selected for s in (b'test_set_bit',b'test_change_bit',b'bitmap',b'atomic'))
 provider_pins={'linux_bit_scan_v1.hepta':('f64c03a973f19778d7dfe33166de4872fdf054fc','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),'linux_count_order_values_v1.hepta':('560702ea515c32be58c2a6300eced91aa1d94041','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998')}
 entry='''#include "selected.h"
struct fixture_stats ordinary_stats={0,0,0,0,UINT64_C(14695981039346656037)};
#ifndef NATIVE
static unsigned native_calls;
#endif
static struct kunit_case pure_cases[]={
 KUNIT_CASE_PARAM(test_get_count_order,order_gen_params),
#ifdef CONFIG_64BIT
 KUNIT_CASE_PARAM(test_get_count_order_long,order_long_gen_params),
#endif
 {}
};
static struct kunit_suite pure_suite={.name="bitops pure count order",.test_cases=pure_cases};
static int run_pure(void){
 fixture_suite(&pure_suite);
#ifdef CONFIG_64BIT
 const unsigned cases=14, assertions=21;
#else
 const unsigned cases=7, assertions=14;
#endif
 return ordinary_stats.failures||ordinary_stats.cases!=cases||ordinary_stats.assertions!=assertions||ordinary_stats.descriptions!=cases;
}
#ifndef FREESTANDING
#include <stdio.h>
#include <inttypes.h>
int main(void){int rc=run_pure();printf("{\\"cases\\":%u,\\"assertions\\":%u,\\"descriptions\\":%u,\\"failures\\":%u,\\"native_calls\\":%u,\\"digest\\":%" PRIu64 "}\\n",ordinary_stats.cases,ordinary_stats.assertions,ordinary_stats.descriptions,ordinary_stats.failures,native_calls,ordinary_stats.digest);return rc;}
#else
_Static_assert(sizeof(unsigned long)==4&&sizeof(void*)==4,"true i386");
__attribute__((noreturn)) void _start(void){int rc=run_pure();if(!rc&&ordinary_stats.digest!=EXPECTED_DIGEST)rc=2;__asm__ volatile("int $0x80"::"a"(1),"b"(rc):"memory");__builtin_unreachable();}
#endif
'''
 with tempfile.TemporaryDirectory() as td:
  t=P(td);(t/'kunit').mkdir();(t/'asm').mkdir()
  (t/'kunit/test.h').write_bytes((here/'kunit-stub.h').read_bytes())
  (t/'asm/types.h').write_text('typedef unsigned int __u32;typedef unsigned long long __u64;\n')
  (t/'native-bridge.h').write_bytes((here/'native-bridge.h').read_bytes())
  for n in ('__fls','fls','fls64'):(t/(n+'.h')).write_bytes((r/('include/asm-generic/bitops/'+n+'.h')).read_bytes())
  (t/'order.inc').write_bytes(excerpt);(t/'selected.h').write_bytes(selected)
  prefix='''#include <kunit/test.h>
#ifdef NATIVE
#include "native-bridge.h"
#else
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#include "__fls.h"
#include "fls.h"
#include "fls64.h"
#include "order.inc"
#endif
'''
  cp=t/'main.c';cp.write_text(prefix+entry)
  bad=t/'bad.c';wrong=selected.replace(b'0x00000003,  2}',b'0x00000003,  3}',1);assert wrong!=selected;(t/'selected_bad.h').write_bytes(wrong);bad.write_text(cp.read_text().replace('"selected.h"','"selected_bad.h"'))
  objs=[]
  for n,(b,h,o) in provider_pins.items():
   data=(r/n).read_bytes();assert blob(data)==b and sha(data)==h;obj=t/(n+'.o');obj.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));assert sha(obj.read_bytes())==o
   assert obj.read_bytes()==subprocess.check_output([str(cc)],input=data,env={'PATH':''});objs.append(obj)
  rel=subprocess.check_output(['readelf','-Wr',str(objs[1])],text=True);assert rel.count('R_X86_64_PLT32')==2 and rel.count('native_linux_fls32_v1')==rel.count('native_linux_fls64_v1')==1
  miss=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(t/'missing.so'),str(objs[1])],capture_output=True);assert miss.returncode!=0
  libs={}
  for name,order in [('forward',objs),('reverse',list(reversed(objs)))]:
   f=t/(name+'.so');subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(f),*map(str,order)]);assert not subprocess.check_output(['nm','-u',str(f)]).strip();libs[name]=f
  base=None;small=None;profiles=[];negs=[]
  def host(name,flags,src=cp,lib=None,smallprofile=False,expect=0):
   nonlocal base,small
   exe=t/name;cmd=['gcc','-std=gnu11',*flags,'-I',str(t),str(src)]
   if lib:cmd.extend([str(lib),'-Wl,-rpath,'+str(t)])
   subprocess.check_call([*cmd,'-o',str(exe)]);p=subprocess.run([str(exe)],capture_output=True,text=True);assert p.returncode==expect,(name,p.returncode,p.stderr,p.stdout)
   z=json.loads(p.stdout);num=14 if smallprofile else 21;cases=7 if smallprofile else 14;assert z['cases']==cases and z['assertions']==num and z['descriptions']==cases
   calls=z.pop('native_calls');assert calls==(num if lib else 0)
   item={'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':p.returncode,'actual_native_calls':calls,**z}
   if expect:assert z['failures']==2;negs.append(item)
   else:
    assert not z['failures']
    if smallprofile:
     if small is None:small=z
     assert small==z
    else:
     if base is None:base=z
     assert base==z
    profiles.append(item)
  for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:host('original-'+n,['-DCONFIG_64BIT',*flags])
  host('original-bad',['-DCONFIG_64BIT','-O2'],bad,expect=1)
  for n,lib in libs.items():
   host('native-'+n+'-lp64',['-O2','-DNATIVE','-DCONFIG_64BIT'],lib=lib)
   host('native-'+n+'-copied32',['-O2','-DNATIVE','-DPROFILE32'],lib=lib,smallprofile=True)
  host('native-bad',['-O2','-DNATIVE','-DCONFIG_64BIT'],bad,lib=libs['forward'],expect=1)
  i386=[]
  for n,flags,src,expect in [('O0',['-O0'],cp,0),('O2',['-O2'],cp,0),('bad',['-O2'],bad,1)]:
   exe=t/('i386-'+n);subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-DFREESTANDING',f'-DEXPECTED_DIGEST={small["digest"]}ULL','-I',str(t),*flags,str(src),'-o',str(exe)])
   hdr=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hdr and 'Intel 80386' in hdr
   rc=subprocess.run([str(q),str(exe)]).returncode;assert rc==expect;i386.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc,'expected_positive_copied32_digest':small['digest'],'internal_cases':7,'internal_assertions':14})
  out={'original_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_bitops_kunit_blob':blob(raw),'selected_body_sha256':sha(selected),'original_header_blobs':header_pins,'original_order_excerpt_sha256':sha(excerpt),'provider_remote_commit':'ff5e48f828d200cae8fe391ba7555d77d11a6301','provider_original_receipt_blob':'5cc3b71f42708a1abfe81876f17c0dd74fe62ab9','provider_source_object_pins':provider_pins,'native_links':{n:sha(f.read_bytes()) for n,f in libs.items()},'actual_typed_plt32_sites':2,'missing_provider_refused':True,'actual_host_profiles':profiles,'wrong_expected_profiles':negs,'actual_i386_original_profiles':i386,'scope':'Only exact stock two pure get_count_order original KUnit bodies; excluded all actual bit mutation/test operations. Actual original C and fixed already qualified native numerical count provider; host copied32 projection distinct from true original i386.'}
 print(json.dumps(out,sort_keys=True,indent=2))
if __name__=='__main__':main()
