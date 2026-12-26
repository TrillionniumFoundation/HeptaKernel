#!/usr/bin/env python3
"""Actual original pure numeric KUnit test bodies, local param/EXPECT fixture only."""
import argparse,hashlib,json,pathlib,re,shutil,subprocess,tempfile
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def function(s,name):
 p=re.search(r'^[^\n#]*\b'+name+r'\([^\n]*\)\n\{',s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
def macro(s,n):
 p=re.search(r'^#define '+n+r'\(',s,re.M);assert p;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(ls)+'\n'
def main():
 a=argparse.ArgumentParser();a.add_argument('--upstream',required=True,type=P);a.add_argument('--gcd',required=True,type=P);a.add_argument('--pack',required=True,type=P);a.add_argument('--qemu',required=True,type=P);a.add_argument('--libgcc32',required=True,type=P);x=a.parse_args()
 up=x.upstream.resolve();gcd=x.gcd.resolve();pack=x.pack.resolve();qemu=x.qemu.resolve();libgcc=x.libgcc32.resolve();r=root/'tests/linux_reference'
 assert sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 assert sha(libgcc.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
 assert sha((pack/'ordinary_math_v15.so').read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861'
 assert sha((pack/'reverse.so').read_bytes())=='0dcc463b1b5a68a3992dc604f438248f36d15838d5e873a1519c5624e23757ec'
 assert sha((pack/'ordinary_math_v15.h').read_bytes())=='1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c'
 rawhist=(root/'validation/native-linux-upstream-kunit-math-vectors-20261224/receipt.json').read_bytes();assert blob(rawhist)=='042596539edd1139e9d9bec55f81c57657e00669';hist=json.loads(rawhist)
 assert blob(gcd.read_bytes())=='62efca6787aef244b769b82a28b36aa304db2104'
 sqrt=r/'int_sqrt_locked/lib/math/int_sqrt.c';assert blob(sqrt.read_bytes())=='a8170bb9142f396263a4164db4d83ba56665bdef'
 for name,folder in [('int-pow','int_pow_locked'),('int-log','int_log_locked'),('rational-best-approximation','rational_locked'),('polynomial-calc','polynomial_locked')]:
  lock=json.loads((root/'compatibility'/f'native-linux-{name}-v1-linux-source-lock.json').read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
  for f in lock['files']:
   b=(r/folder/f['path']).read_bytes();assert blob(b)==f['git_blob'] and sha(b)==f['sha256']
 g=function(gcd.read_text(),'gcd');g,n=re.subn(r'^#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\)\n.*?^#endif\n','',g,count=1,flags=re.M|re.S);assert n==1
 pure='#include <stdint.h>\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\nunsigned warnings;\n'+g+function(sqrt.read_text(),'int_sqrt')
 with tempfile.TemporaryDirectory() as td:
  t=P(td);inc=t/'linux';asm=t/'asm';ku=t/'kunit';inc.mkdir();asm.mkdir();ku.mkdir()
  (ku/'test.h').write_bytes((here/'kunit-stub.h').read_bytes())
  (inc/'types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n')
  (inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n#define EXPORT_SYMBOL_GPL(x)\n')
  (inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n#define MODULE_AUTHOR(x)\n')
  (inc/'compiler.h').write_text('')
  (inc/'limits.h').write_text('#ifdef ULONG_MAX\n#undef ULONG_MAX\n#endif\n#ifdef PROFILE32\n#define ULONG_MAX (0xffffffffUL)\n#else\n#define ULONG_MAX (~0UL)\n#endif\n')
  (inc/'minmax.h').write_text('#define min(x,y) ((x)<(y)?(x):(y))\n')
  (inc/'kernel.h').write_text('#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define unlikely(x) (x)\n')
  (inc/'bitops.h').write_text('#include <stdint.h>\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\n')
  (asm/'bug.h').write_text('extern unsigned warnings;\n#define WARN_ON(x) ((x)?++warnings:0)\n')
  (inc/'math.h').write_text('#include <linux/types.h>\nu64 int_pow(u64,unsigned int);\nunsigned long int_sqrt(unsigned long);\n'+macro((r/'polynomial_locked/include/linux/math.h').read_text(),'mult_frac'))
  (inc/'gcd.h').write_text('unsigned long gcd(unsigned long,unsigned long);\n')
  (inc/'string.h').write_text('/* fixture strscpy defined in local KUnit shim */\n')
  for name,folder in [('polynomial','polynomial_locked'),('rational','rational_locked'),('int_log','int_log_locked')]:
   (inc/(name+'.h')).write_bytes((r/folder/'include/linux'/(name+'.h')).read_bytes())
  # Original C math sources and frozen slow GCD/sqrt body only.
  gs=t/'gs.c';gs.write_text(pure)
  originals=[r/'int_pow_locked/lib/math/int_pow.c',r/'int_log_locked/lib/math/int_log.c',r/'rational_locked/lib/math/rational.c',r/'polynomial_locked/lib/math/polynomial.c',gs]
  sources=[];counts={}
  for n in ('gcd','int_log','int_pow','int_sqrt','polynomial','rational'):
   b=(up/(n+'_kunit.c')).read_bytes();assert blob(b)==hist['upstream_test_blobs'][n]
   (t/(n+'_kunit.c')).write_bytes(b)
   w=t/(n+'_wrapper.c');w.write_text(f'#include <linux/types.h>\n#define KUNIT_ENTRY run_{n}\n#include "{n}_kunit.c"\n');sources.append(w)
  badsrc=t/'gcd_bad.c';b=(t/'gcd_kunit.c').read_bytes();assert b.count(b'{ 48, 18, 6,')==1;badsrc.write_bytes(b.replace(b'{ 48, 18, 6,',b'{ 48, 18, 7,'))
  badw=t/'gcd_bad_wrapper.c';badw.write_text('#include <linux/types.h>\n#define KUNIT_ENTRY run_gcd\n#include "gcd_bad.c"\n')
  badsources=[badw,*sources[1:]]
  entry=here/'entry.c';bridge=here/'native-bridge.c'
  profiles=[];host_digest=None;profile32_digest=None
  def host(label,flags,test_sources,refs,expect=0,project32=False):
   nonlocal host_digest,profile32_digest
   exe=t/label
   args=['gcc','-std=gnu11',*flags,'-I',str(t),' -I'+str(pack),str(entry),*map(str,test_sources),*map(str,refs),'-o',str(exe)]
   args=[q.strip() for q in args]
   subprocess.check_call(args)
   v=subprocess.run([str(exe)],capture_output=True,text=True);assert v.returncode==expect,(label,v.returncode,v.stderr,v.stdout)
   z=json.loads(v.stdout);assert z['cases']==82 and z['assertions']==90 and z['descriptions']==82 and z['failures']==expect
   if not expect:
    if project32:
     if profile32_digest is None:profile32_digest=z['digest']
     assert z['digest']==profile32_digest
    else:
     if host_digest is None:host_digest=z['digest']
     assert z['digest']==host_digest
   profiles.append({'profile':label,'ELF_sha256':sha(exe.read_bytes()),'exit':v.returncode,**z})
  for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   host('original-'+label,flags,sources,originals)
  host('original-bad',['-O2'],badsources,originals,1)
  for order in ('forward','reverse'):
   lib=pack/('ordinary_math_v15.so' if order=='forward' else 'reverse.so')
   for label,extra,project32 in [('lp64-standalone',[],False),('lp64-linked',['-DPOLY_LINKED'],False),('copied32',['-DPROFILE32'],True)]:
    host('native-'+order+'-'+label,['-O2',*extra,'-Wl,-rpath,'+str(pack)],sources,[bridge,lib],project32=project32)
  host('native-bad',['-O2','-Wl,-rpath,'+str(pack)],badsources,[bridge,pack/'ordinary_math_v15.so'],1)
  i386=[]
  for name,flags,ss,ex in [('O0',['-O0'],sources,0),('O2',['-O2'],sources,0),('bad',['-O2'],badsources,1)]:
   exe=t/('i386-'+name);subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-DFREESTANDING',f'-DEXPECTED_I386_DIGEST={profile32_digest}ULL','-I',str(t),*flags,str(entry),*map(str,ss),*map(str,originals),str(libgcc),'-o',str(exe)])
   h=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in h and 'Intel 80386' in h
   status=subprocess.run([str(qemu),str(exe)]).returncode;assert status==ex;i386.append({'profile':name,'ELF_sha256':sha(exe.read_bytes()),'exit':status,'internal_case_assertion_gate':True,'expected_positive_copied32_digest':profile32_digest})
  receipt={'upstream_test_blobs':hist['upstream_test_blobs'],'upstream_commit':hist['upstream_commit'],'original_fixture_receipt_blob':blob(rawhist),'actual_original_body_cases_per_profile':82,'actual_original_body_assertions_per_profile':90,'host_actual_profiles':profiles,'true_i386_original_profiles':i386,'native_pack_sha256':sha((pack/'ordinary_math_v15.so').read_bytes()),'native_reverse_sha256':sha((pack/'reverse.so').read_bytes()),'host_copied32_is_not_native_i386':True,'scope':'Untouched public mathematical KUnit function bodies and param arrays compiled and called in a local ordinary C param/EXPECT fixture, actual original pure C and ordinary native HIA typed bridges. Not actual KUnit framework, cache/stateful prime tests, kernel state or production.'}
 print(json.dumps(receipt,indent=2,sort_keys=True))
if __name__=='__main__':main()
