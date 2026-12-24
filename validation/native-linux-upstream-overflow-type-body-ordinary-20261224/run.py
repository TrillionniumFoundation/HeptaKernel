#!/usr/bin/env python3
"""Execute selected exact stock type numeric bodies; no pointer/type-set test."""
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
 pack=x.pack.resolve();raw=x.upstream.read_bytes();assert blob(raw)=='19cb03b25dc57a6fcb452c2ec491560c491c8e7a'
 h=(root/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h').read_bytes();assert blob(h)=='a8cb6319b4fb7cffea42067464e4de817f8c3761'
 ch=x.compiler_header.read_bytes();cth=x.compiler_types_header.read_bytes()
 assert blob(ch)=='cb2f6050bdf7dcada93e394d3c5a06f3f666126c' and blob(cth)=='c5921f13900791fe4e4a5967dad70d252e6b1492'
 assert sha((pack/'ordinary_math_v15.so').read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861' and sha((pack/'reverse.so').read_bytes())=='0dcc463b1b5a68a3992dc604f438248f36d15838d5e873a1519c5624e23757ec'
 assert sha(x.qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443' and sha(x.libgcc32.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
 a=raw[raw.index(b'static void overflows_type_test'):raw.index(b'static void same_type_test')]
 b=raw[raw.index(b'static void castable_to_type_test'):raw.index(b'struct foo {')]
 selected=a+b
 def body_count(width):
  f=lambda z:z.decode() if width==64 else re.sub(r'^#if BITS_PER_LONG == 64\n.*?^#endif\n','',z.decode(),flags=re.M|re.S)
  aa,bb=f(a),f(b)
  n=len(re.findall(r'^\s+TEST_OVERFLOWS_TYPE\(',aa,re.M))*4+len(re.findall(r'^\s+__TEST_OVERFLOWS_TYPE\(',aa,re.M))-4
  m=[len(re.findall(r'^\s+TEST_CASTABLE_TO_TYPE\(',macro(bb,k),re.M)) for k in ('TEST_CASTABLE_TO_TYPE_VAR','TEST_CASTABLE_TO_TYPE_RANGE')]
  nv=len(re.findall(r'^\s+TEST_CASTABLE_TO_TYPE_VAR\(',bb,re.M));nr=len(re.findall(r'^\s+TEST_CASTABLE_TO_TYPE_RANGE\(',bb,re.M));direct=len(re.findall(r'^\s+TEST_CASTABLE_TO_TYPE\(',bb,re.M))-sum(m)
  return n+direct+m[0]*nv+m[1]*nr
 assert body_count(64)==761 and body_count(32)==453
 assert b'same_type_test' not in selected and b'void *' not in selected and b'__counted_by' not in selected
 names=['__type_half_max','__type_max','type_max','__type_min','type_min','__overflows_type_constexpr','__overflows_type','check_add_overflow','overflows_type','castable_to_type']
 macros=''.join(macro(ch.decode(),n) for n in ('is_signed_type','is_unsigned_type','__is_constexpr'))+macro(cth.decode(),'__same_type')+''.join(macro(h.decode(),n) for n in names)
 prefix='#define __force\nstatic inline bool __must_check_overflow(bool x){return x;}\n'+''.join(macro(ch.decode(),n) for n in ('is_signed_type','is_unsigned_type','__is_constexpr'))+macro(cth.decode(),'__same_type')
 # Rename only two internal original macro declaration labels; preserve
 # outer original overflows_type, and classify original constexpr with exact compiler.h.
 prefix+=''.join(macro(h.decode(),n).replace('#define '+n+'(','#define stock_'+n+'(',1) if n in ('__overflows_type_constexpr','__overflows_type') else macro(h.decode(),n) for n in names if n!='castable_to_type')
 entry='''static int fixture_run(void){struct kunit t={0};overflows_type_test(&t);rec.groups++;castable_to_type_test(&t);rec.groups++;return rec.failures!=0;}
#ifndef FREESTANDING
int main(void){int rc=fixture_run();printf("{\\"groups\\":%u,\\"body_rows\\":%u,\\"assertions\\":%u,\\"failures\\":%u,\\"traces\\":%u,\\"native_calls\\":%u,\\"digest\\":%" PRIu64 "}\\n",rec.groups,rec.shift_rows,rec.assertions,rec.failures,rec.traces,rec.native_calls,rec.digest);return rc;}
#else
_Static_assert(sizeof(unsigned long)==4&&sizeof(void*)==4,"actual i386");
__attribute__((noreturn)) void _start(void){int rc=fixture_run();if(!rc&&(rec.groups!=2||rec.assertions!=EXPECTED_I386_COUNT||rec.assertions!=rec.shift_rows||rec.assertions!=rec.traces))rc=2;__asm__ volatile("int $0x80"::"a"(1),"b"(rc):"memory");__builtin_unreachable();}
#endif
'''
 with tempfile.TemporaryDirectory() as td:
  t=P(td)
  fix=(here/'fixture.h').read_text();fix=fix.replace('#define S32_MAX ((s32)2147483647)','#define S32_MAX ((s32)2147483647)\n#ifndef INT_MAX\n#define INT_MAX 2147483647\n#endif')
  (t/'fixture.h').write_text(fix);(t/'type-bridge.h').write_bytes((here/'type-bridge.h').read_bytes());(t/'stock.h').write_text(prefix);(t/'selected.h').write_bytes(selected)
  cp=t/'main.c';cp.write_text('#include "fixture.h"\n#include "stock.h"\n#include "type-bridge.h"\n#include "selected.h"\n'+entry)
  wrong=selected.replace(b'TEST_OVERFLOWS_TYPE(u8, u8, U8_MAX, false);',b'TEST_OVERFLOWS_TYPE(u8, u8, U8_MAX, true);',1);assert wrong!=selected;(t/'selected_bad.h').write_bytes(wrong);bad=t/'bad.c';bad.write_text(cp.read_text().replace('"selected.h"','"selected_bad.h"'))
  base=None;base_trace=None;pos=[];badrows=[]
  def host(name,flags,src=cp,lib=None,expect=0):
   nonlocal base,base_trace
   e=t/name;cmd=['gcc','-std=gnu11',*flags,'-I',str(t),'-I',str(pack),str(src)]
   if lib:cmd.extend([str(lib),'-Wl,-rpath,'+str(pack)])
   cmd.extend(['-o',str(e)]);subprocess.check_call(cmd)
   p=subprocess.run([str(e)],capture_output=True,text=True);assert p.returncode==expect,(name,p.returncode,p.stderr[-1000:],p.stdout[-500:])
   lines=p.stdout.splitlines();z=json.loads(lines[-1]);trace=('\n'.join(lines[:-1])+'\n').encode();assert z['groups']==2 and z['body_rows']==z['assertions']==z['traces']==len(lines[:-1])==body_count(64) and all(q.startswith('T ') for q in lines[:-1])
   nc=z.pop('native_calls');assert nc==(z['traces'] if lib else 0)
   if base_trace is None:base_trace=trace
   assert trace==base_trace
   v={'profile':name,'exit':p.returncode,'elf_sha256':sha(e.read_bytes()),'actual_native_calls':nc,'raw_trace_sha256':sha(trace),**z}
   if expect:assert z['failures']==4;badrows.append(v)
   else:
    assert z['failures']==0
    if base is None:base=z
    assert z==base;pos.append(v)
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:host('original-'+name,flags)
  host('original-bad',['-O2'],bad,expect=1)
  for order in ('forward','reverse'):host('native-'+order,['-O2','-DNATIVE'],lib=pack/('ordinary_math_v15.so' if order=='forward' else 'reverse.so'))
  host('native-bad',['-O2','-DNATIVE'],bad,lib=pack/'ordinary_math_v15.so',expect=1)
  i386=[]
  for name,flags,src,expect in [('O0',['-O0'],cp,0),('O2',['-O2'],cp,0),('bad',['-O2'],bad,1)]:
   e=t/('i386-'+name);subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-DFREESTANDING',f'-DEXPECTED_I386_COUNT={body_count(32)}',*flags,'-I',str(t),str(src),str(x.libgcc32),'-o',str(e)])
   hdr=subprocess.check_output(['readelf','-h',str(e)],text=True);assert 'ELF32' in hdr and 'Intel 80386' in hdr
   status=subprocess.run([str(x.qemu),str(e)]).returncode;assert status==expect;i386.append({'name':name,'elf_sha256':sha(e.read_bytes()),'exit':status,'internal_case_trace_assertion_gate':True,'expected_count':body_count(32)})
  mode_counts={}
  for line in base_trace.decode().splitlines():
   _,op,mode,*rest=line.split();key=op+':'+mode;mode_counts[key]=mode_counts.get(key,0)+1
  out={'width_specific_original_assertion_counts':{'64':body_count(64),'32':body_count(32)},'per_operation_mode_trace_counts':mode_counts,'upstream_commit' :'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_test_blob':blob(raw),'selected_bodies_sha256':sha(selected),'original_macro_extraction_sha256':sha(macros.encode()),'original_header_blobs':{'overflow.h':blob(h),'compiler.h':blob(ch),'compiler_types.h':blob(cth)},'actual_host_profiles':pos,'bad_profiles':badrows,'base':base,'raw_trace_sha256':sha(base_trace),'raw_trace_bytes':len(base_trace),'actual_i386_original_profiles':i386,'native_scope':'Numeric result projection only: original C constant-expression classification and non-evaluation of variable identity remain C. No actual compiler type inference in HIA, source lexical capture, pointer values, type-set or kernel state.'}
 print(json.dumps(out,sort_keys=True,indent=2))
if __name__=='__main__':main()
