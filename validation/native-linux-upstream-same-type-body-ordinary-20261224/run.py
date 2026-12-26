#!/usr/bin/env python3
"""Original fixed integer same-type test body; no pointer expressions or values."""
import argparse,hashlib,json,pathlib,re,subprocess,tempfile
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def macro(h,n):
 p=re.search(r'^#define '+re.escape(n)+r'\(',h,re.M);assert p,n;out=[]
 for l in h[p.start():].splitlines():
  out.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(out)+'\n'
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--upstream',required=True,type=P);ap.add_argument('--compiler-header',required=True,type=P);ap.add_argument('--compiler-types-header',required=True,type=P);ap.add_argument('--pack',required=True,type=P);ap.add_argument('--qemu',required=True,type=P);ap.add_argument('--libgcc32',required=True,type=P);x=ap.parse_args()
 raw=x.upstream.read_bytes();assert blob(raw)=='19cb03b25dc57a6fcb452c2ec491560c491c8e7a';pack=x.pack.resolve()
 h=(root/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h').read_bytes();assert blob(h)=='a8cb6319b4fb7cffea42067464e4de817f8c3761'
 ch=x.compiler_header.read_bytes();cth=x.compiler_types_header.read_bytes();assert blob(ch)=='cb2f6050bdf7dcada93e394d3c5a06f3f666126c' and blob(cth)=='c5921f13900791fe4e4a5967dad70d252e6b1492'
 assert sha((pack/'ordinary_math_v15.so').read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861' and sha((pack/'reverse.so').read_bytes())=='0dcc463b1b5a68a3992dc604f438248f36d15838d5e873a1519c5624e23757ec'
 assert sha(x.qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443' and sha(x.libgcc32.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
 selected=raw[raw.index(b'static void same_type_test'):raw.index(b'static void castable_to_type_test')];assert b'void *' not in selected and b'&' not in selected
 exact=''.join(macro(ch.decode(),n) for n in ('is_signed_type','is_unsigned_type'))+macro(cth.decode(),'__same_type')+''.join(macro(h.decode(),n) for n in ('__type_half_max','__type_max','type_max','__type_min','type_min'))
 stock='#define __force\n'+exact.replace('#define __same_type(','#define stock___same_type(',1)
 # Explicit independent source count: 17 type checks per ordered pair,
 # plus seven original side-effect assertions, three extra type inquiries.
 n64=8*8;n32=6*6
 count={'64':{'assertions':n64*17+7,'traces':n64*17+3},'32':{'assertions':n32*17+7,'traces':n32*17+3}}
 entry='''static int fixture_run(void){struct kunit t={0};same_type_test(&t);rec.groups++;return rec.failures!=0;}
#ifndef FREESTANDING
int main(void){int rc=fixture_run();printf("{\\"groups\\":%u,\\"stock_info_count\\":%u,\\"assertions\\":%u,\\"failures\\":%u,\\"traces\\":%u,\\"native_calls\\":%u,\\"digest\\":%" PRIu64 "}\\n",rec.groups,rec.shift_rows,rec.assertions,rec.failures,rec.traces,rec.native_calls,rec.digest);return rc;}
#else
_Static_assert(sizeof(unsigned long)==4&&sizeof(void*)==4,"actual i386");
__attribute__((noreturn)) void _start(void){int rc=fixture_run();if(!rc&&(rec.groups!=1||rec.shift_rows!=0||rec.assertions!=619||rec.traces!=615))rc=2;__asm__ volatile("int $0x80"::"a"(1),"b"(rc):"memory");__builtin_unreachable();}
#endif
'''
 with tempfile.TemporaryDirectory() as td:
  t=P(td);(t/'fixture.h').write_bytes((here/'fixture.h').read_bytes());(t/'type-bridge.h').write_bytes((here/'type-bridge.h').read_bytes());(t/'stock.h').write_text(stock);(t/'selected.h').write_bytes(selected)
  cp=t/'main.c';cp.write_text('#include "fixture.h"\n#include "stock.h"\n#include "type-bridge.h"\n#include "selected.h"\n'+entry)
  wrong=selected.replace(b'TEST_TYPE_SETS(u8,   true,',b'TEST_TYPE_SETS(u8,   false,',1);assert wrong!=selected;(t/'selected_bad.h').write_bytes(wrong);bad=t/'bad.c';bad.write_text(cp.read_text().replace('"selected.h"','"selected_bad.h"'))
  base=None;base_trace=None;profiles=[];neg=[]
  def host(name,flags,src=cp,lib=None,ex=0):
   nonlocal base,base_trace
   e=t/name;args=['gcc','-std=gnu11',*flags,'-I',str(t),'-I',str(pack),str(src)]
   if lib:args.extend([str(lib),'-Wl,-rpath,'+str(pack)])
   args.extend(['-o',str(e)]);subprocess.check_call(args)
   z=subprocess.run([str(e)],capture_output=True,text=True);assert z.returncode==ex,(name,z.returncode,z.stdout[-300:],z.stderr[-300:])
   rows=z.stdout.splitlines();r=json.loads(rows[-1]);trace=('\n'.join(rows[:-1])+'\n').encode()
   assert r['groups']==1 and r['stock_info_count']==0 and r['assertions']==count['64']['assertions'] and r['traces']==len(rows[:-1])==count['64']['traces']
   calls=r.pop('native_calls');assert calls==(r['traces'] if lib else 0)
   if base_trace is None:base_trace=trace
   assert base_trace==trace
   q={'profile':name,'exit':z.returncode,'elf_sha256':sha(e.read_bytes()),'actual_native_calls':calls,'raw_trace_sha256':sha(trace),**r}
   if ex:assert r['failures']==9;neg.append(q)
   else:
    assert r['failures']==0
    if base is None:base=r
    assert base==r;profiles.append(q)
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:host('original-'+name,flags)
  host('original-bad',['-O2'],bad,ex=1)
  for order in ('forward','reverse'):host('native-'+order,['-O2','-DNATIVE'],lib=pack/('ordinary_math_v15.so' if order=='forward' else 'reverse.so'))
  host('native-bad',['-O2','-DNATIVE'],bad,lib=pack/'ordinary_math_v15.so',ex=1)
  i386=[]
  for name,flags,src,ex in [('O0',['-O0'],cp,0),('O2',['-O2'],cp,0),('bad',['-O2'],bad,1)]:
   e=t/('i386-'+name);subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-DFREESTANDING',*flags,'-I',str(t),str(src),str(x.libgcc32),'-o',str(e)])
   hh=subprocess.check_output(['readelf','-h',str(e)],text=True);assert 'ELF32' in hh and 'Intel 80386' in hh
   status=subprocess.run([str(x.qemu),str(e)]).returncode;assert status==ex;i386.append({'profile':name,'elf_sha256':sha(e.read_bytes()),'exit':status,'count_gate':count['32']})
  out={'original_test_blob':blob(raw),'selected_original_body_sha256':sha(selected),'original_macro_extraction_sha256':sha(exact.encode()),'width_specific_expected_counts':count,'actual_host_profiles':profiles,'wrong_expected_profiles':neg,'actual_i386_original_profiles':i386,'raw_trace_sha256':sha(base_trace),'raw_trace_bytes':len(base_trace),'native_pack_sha256':sha((pack/'ordinary_math_v15.so').read_bytes()),'scope':'Only original stock same_type_test fixed scalar integer type sets and local unevaluated variable expression checks. C typeof preserves classification; HIA only explicit numeric type identity projection, no general C type inference, aliases with same width/sign, pointer type/value or production kernel.'}
 print(json.dumps(out,sort_keys=True,indent=2))
if __name__=='__main__':main()
