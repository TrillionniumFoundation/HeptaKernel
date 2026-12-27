#!/usr/bin/env python3
"""Exact original stock ordinary overflow arithmetic macro bodies; no allocation/range/state tests."""
import argparse,hashlib,json,pathlib,re,subprocess,tempfile
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def macro(h,n):
 lines=[]
 for l in h[h.index('#define '+n+'('):].splitlines():
  lines.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(lines)+'\n'
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--upstream',required=True,type=P);ap.add_argument('--pack',required=True,type=P);ap.add_argument('--qemu',required=True,type=P);ap.add_argument('--libgcc32',required=True,type=P)
 x=ap.parse_args();pack=x.pack.resolve();raw=x.upstream.read_bytes();assert blob(raw)=='19cb03b25dc57a6fcb452c2ec491560c491c8e7a'
 assert sha((pack/'ordinary_math_v15.so').read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861'
 assert sha((pack/'reverse.so').read_bytes())=='0dcc463b1b5a68a3992dc604f438248f36d15838d5e873a1519c5624e23757ec'
 assert sha(x.qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 assert sha(x.libgcc32.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
 lock=json.loads((root/'compatibility/native-linux-integer-overflow-v1-linux-source-lock.json').read_bytes())
 assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
 for f in lock['files']:
  b=(root/f['path']).read_bytes();assert sha(b)==f['sha256'] and blob(b)==f['git_blob']
 h=(root/lock['files'][0]['path']).read_text()
 selected=raw[raw.index(b'#define SKIP(cond, reason)'):raw.index(b'#undef TEST_ONE_SHIFT')+len(b'#undef TEST_ONE_SHIFT')]+b'\n'
 assert b'overflow_allocation_test' not in selected and b'alloc_GFP' not in selected and b'DEFINE_FLEX' not in selected
 check=re.search(r'static __always_inline bool __must_check __must_check_overflow\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0)
 names=['check_add_overflow','check_sub_overflow','check_mul_overflow','check_shl_overflow','wrapping_add','wrapping_sub','wrapping_mul']
 exact_macros=''.join(macro(h,n) for n in names+['wrapping_assign_add','wrapping_assign_sub'])
 renamed=check+'\n'+''.join(macro(h,n).replace('#define '+n+'(','#define stock_'+n+'(',1) for n in names)
 assign=''.join(macro(h,n) for n in ('wrapping_assign_add','wrapping_assign_sub'))
 calls=['u8_u8__u8','s8_s8__s8','u16_u16__u16','s16_s16__s16','u32_u32__u32','s32_s32__s32','u64_u64__u64','s64_s64__s64','u32_u32__u8','u32_u32__int','u8_u8__int','int_int__u8']
 entry='''static int fixture_run(void){struct kunit test={0};
'''+''.join(f'{n}_overflow_test(&test);rec.groups++;\n' for n in calls)+''.join(f'shift_{n}_test(&test);rec.groups++;\n' for n in ('sane','overflow','truncate','nonsense'))+'''
return rec.failures!=0;}
#ifndef FREESTANDING
#include <stdio.h>
#include <inttypes.h>
int main(void){int rc=fixture_run();printf("{\\"groups\\":%u,\\"arithmetic_rows\\":%u,\\"shift_rows\\":%u,\\"assertions\\":%u,\\"failures\\":%u,\\"traces\\":%u,\\"native_calls\\":%u,\\"digest\\":%" PRIu64 "}\\n",rec.groups,rec.arithmetic_rows,rec.shift_rows,rec.assertions,rec.failures,rec.traces,rec.native_calls,rec.digest);return rc;}
#else
_Static_assert(sizeof(unsigned long)==4&&sizeof(void*)==4,"actual i386");
__attribute__((noreturn)) void _start(void){int rc=fixture_run();if(!rc&&(rec.groups!=16||rec.arithmetic_rows!=EXPECTED_ARITH||rec.shift_rows!=EXPECTED_SHIFT||rec.traces!=EXPECTED_TRACE||rec.assertions!=EXPECTED_ASSERT))rc=2;__asm__ volatile("int $0x80"::"a"(1),"b"(rc):"memory");__builtin_unreachable();}
#endif
'''
 # Compose only selected arithmetic body and exact original macros.
 with tempfile.TemporaryDirectory() as td:
  t=P(td);(t/'fixture.h').write_bytes((here/'fixture.h').read_bytes());(t/'macro-bridge.h').write_bytes((here/'macro-bridge.h').read_bytes());(t/'stock.h').write_text(renamed);(t/'assign.h').write_text(assign);(t/'selected.h').write_bytes(selected)
  cp=t/'main.c';cp.write_text('#include "fixture.h"\n#include "stock.h"\n#include "macro-bridge.h"\n#include "assign.h"\n#include "selected.h"\n'+entry)
  bad=t/'bad.c';wrong=selected.replace(b'{0, 0, 0, 0, 0, false, false, false}',b'{0, 0, 1, 0, 0, false, false, false}',1);assert wrong!=selected;(t/'selected_bad.h').write_bytes(wrong);bad.write_text(cp.read_text().replace('"selected.h"','"selected_bad.h"'))
  positives=[];base=None;base_trace=None;badrows=[]
  def host(name,flags,src=cp,link=None,expect=0):
   nonlocal base,base_trace
   e=t/name;args=['gcc','-std=gnu11',*flags,'-I',str(t),'-I',str(pack),str(src)]
   if link:args.extend([str(link),'-Wl,-rpath,'+str(pack)])
   args.extend(['-o',str(e)]);subprocess.check_call(args)
   p=subprocess.run([str(e)],capture_output=True,text=True);assert p.returncode==expect,(name,p.returncode,p.stderr[-1000:],p.stdout)
   lines=p.stdout.splitlines();z=json.loads(lines[-1]);assert z['groups']==16 and len(lines[:-1])==z['traces'] and all(line.startswith('T ') for line in lines[:-1])
   trace=('\n'.join(lines[:-1])+'\n').encode()
   actual_calls=z.pop('native_calls');assert actual_calls==(z['traces'] if link else 0)
   if base_trace is None:base_trace=trace
   assert trace==base_trace
   native_summary={'actual_native_calls':actual_calls,'raw_trace_sha256':sha(trace)}
   if expect:assert z['failures']>0;badrows.append({'profile':name,'exit':p.returncode,'elf_sha256':sha(e.read_bytes()),**z,**native_summary})
   else:
    assert not z['failures']
    if base is None:base=z
    assert z==base,(name,z,base)
    positives.append({'profile':name,'exit':p.returncode,'elf_sha256':sha(e.read_bytes()),**z,**native_summary})
  kern=['-fno-strict-overflow']
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan-wrap',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:host('original-'+name,[*kern,*flags])
  host('original-bad',[*kern,'-O2'],bad,expect=1)
  for order in ('forward','reverse'):
   lib=pack/('ordinary_math_v15.so' if order=='forward' else 'reverse.so')
   host('native-'+order,[*kern,'-O2','-DNATIVE'],link=lib)
  host('native-bad',[*kern,'-O2','-DNATIVE'],bad,link=pack/'ordinary_math_v15.so',expect=1)
  assert badrows[0]['failures']==badrows[1]['failures']
  # Original body intentionally exercises C signed wrap; strict UBSan
  # without the kernel wrap compilation profile is separately recorded.
  strict=t/'strict';subprocess.check_call(['gcc','-std=gnu11','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',str(t),str(cp),'-o',str(strict)])
  srun=subprocess.run([str(strict)],capture_output=True,text=True)
  assert srun.returncode!=0 and 'runtime error' in srun.stderr
  i386=[]
  defs=[f'-DEXPECTED_ARITH={base["arithmetic_rows"]}',f'-DEXPECTED_SHIFT={base["shift_rows"]}',f'-DEXPECTED_TRACE={base["traces"]}',f'-DEXPECTED_ASSERT={base["assertions"]}']
  for name,flags,src,ex in [('O0',['-O0'],cp,0),('O2',['-O2'],cp,0),('bad',['-O2'],bad,1)]:
   e=t/('i386-'+name)
   subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-DFREESTANDING',*defs,*kern,*flags,'-I',str(t),str(src),str(x.libgcc32),'-o',str(e)])
   hdr=subprocess.check_output(['readelf','-h',str(e)],text=True);assert 'ELF32' in hdr and 'Intel 80386' in hdr
   status=subprocess.run([str(x.qemu),str(e)]).returncode;assert status==ex;i386.append({'profile':name,'elf_sha256':sha(e.read_bytes()),'exit':status,'internal_count_gate':True})
  receipt={'upstream_commit':lock['commit'],'upstream_test_blob':blob(raw),'selected_exact_body_sha256':sha(selected),'original_macro_extraction_sha256':sha(exact_macros.encode()),'selected_test_groups':16,'base_counts':base,'actual_host_profiles':positives,'wrong_expected_profiles':badrows,'strict_ubsan_original_unsupported_profile':{'exit':srun.returncode,'runtime_error':True,'diagnostic':srun.stderr.split('runtime error:',1)[1].strip().splitlines()[0]},'raw_trace_sha256':sha(base_trace),'raw_trace_bytes':len(base_trace),'host_all_raw_traces_byte_identical':True,'actual_i386_original_profiles':i386,'ordinary_native_pack_sha256':sha((pack/'ordinary_math_v15.so').read_bytes()),'scope':'Only exact original arithmetic/shift stock body region through #undef TEST_ONE_SHIFT. No allocator, pointer/range, size/device, type-set or actual kernel state tests. Native ordinary numerical bridge maps C operand widths and values; original expression sequencing verified in local caller, no production C macro replacement.'}
 print(json.dumps(receipt,indent=2,sort_keys=True))
if __name__=='__main__':main()
