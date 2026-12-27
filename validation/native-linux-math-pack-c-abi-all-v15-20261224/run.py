#!/usr/bin/env python3
"""C compiler independent ABI use of every exact ordinary math v15 export."""
import hashlib,json,pathlib,re,shutil,subprocess,sys,tempfile
P=pathlib.Path
pack,smoke=map(P,sys.argv[1:3]);pack=pack.resolve();smoke=smoke.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
lib=pack/'ordinary_math_v15.so';header=pack/'ordinary_math_v15.h';cat=pack/'catalog.json'
assert [sha(p.read_bytes()) for p in (lib,header,cat)]==["6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8","1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c","5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"]
assert blob(smoke.read_bytes())=="785fbad27dbff2df2263e60c8fc8a70bac32d759"
records=json.loads(smoke.read_bytes())['records'];catalog=json.loads(cat.read_text())['exports'];assert len(records)==291 and len(catalog)==221
ctype={'u64':'uint64_t','i64':'int64_t','u32':'uint32_t','i32':'int32_t','u8':'uint8_t','bool':'bool'}
M=2**64-1
def literal(t,v):
 if t=='bool':return 'true' if v else 'false'
 return '('+ctype[t]+')UINT64_C('+str(int(v)&M)+')'
def byteslit(b):return '{'+','.join(str(x) for x in b)+'}'
lines=['#include "ordinary_math_v15.h"','#include <string.h>','_Static_assert(sizeof(void*)==8 && sizeof(size_t)==8 && sizeof(uint64_t)==8,"ordinary LP64");','int main(void){']
buffers={};used=set();scalar_count=0;positive_count=0;negative_count=0
for i,r in enumerate(records):
 n=r['symbol'];d=catalog[n];used.add(n)
 if 'args' in r:
  arg=','.join(literal(t,v) for t,v in zip(d['hia_arguments'],r['args']));expected=literal(d['hia_result'],r['expected'])
  assert len(r['args'])==len(d['hia_arguments'])
  lines.append(f'if({n}({arg})!={expected})return {i%200+1};');scalar_count+=1
 elif r['case']=='short_output_refusal':
  p,e=buffers[n];ib=byteslit(b'x'*8+p+b'x'*8);ob=byteslit(b'x'*8+e+b'x'*8)
  lines.extend([f'{{uint8_t in[]={ib},out[]={ob};const uint8_t expect_in[]={ib},expect_out[]={ob};',f'if({n}(in+8,{len(p)},out+8,{len(e)-1})!=UINT64_C({r["actual_status"]}))return {i%200+1};',f'if(memcmp(in,expect_in,sizeof(in))||memcmp(out,expect_out,sizeof(out)))return {i%200+1};}}'])
  negative_count+=1
 else:
  p=bytes.fromhex(r['input_hex']);e=bytes.fromhex(r['expected_output_hex']);buffers[n]=(p,e);ib=byteslit(b'x'*8+p+b'x'*8);ob=byteslit(b'x'*(len(e)+16));eb=byteslit(b'x'*8+e+b'x'*8)
  lines.extend([f'{{uint8_t in[]={ib},out[]={ob};const uint8_t expect_in[]={ib},expect_out[]={eb};',f'if({n}(in+8,{len(p)},out+8,{len(e)})!=0)return {i%200+1};',f'if(memcmp(in,expect_in,sizeof(in))||memcmp(out,expect_out,sizeof(out)))return {i%200+1};}}'])
  positive_count+=1
lines.append('return 0;}');text='\n'.join(lines)+'\n';assert used==set(catalog) and (positive_count,negative_count)==(22,22)
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(header,d/header.name)
 assert sha((d/lib.name).read_bytes())==sha(lib.read_bytes())
 profiles=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  cp=d/(name+'.c');code=text
  if name=='bad':
   idx=next(i for i,l in enumerate(lines) if l.startswith('if(native_linux_'))
   changed=lines[idx].replace(')!=',')==',1);assert changed!=lines[idx]
   code='\n'.join(lines[:idx]+[changed]+lines[idx+1:])+'\n'
  cp.write_text(code);exe=d/name
  subprocess.check_call(['gcc','-std=c11','-Wall','-Wextra','-Werror',*flags,str(cp),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  dyn=subprocess.check_output(['readelf','-Wd',str(exe)],text=True);assert lib.name in dyn and '$ORIGIN' in dyn
  # Direct C linkage, not ctypes. Dynamic symbol table must show each
  # independent exported native symbol actually referenced by consumer.
  symbols=subprocess.check_output(['nm','-D','-u',str(exe)],text=True)
  actual={x.split()[-1] for x in symbols.splitlines() if x.strip() and x.split()[-1].startswith('native_linux_')}
  assert actual==used,(name,used-actual)
  r=subprocess.run([str(exe)],env={'PATH':''},capture_output=True);assert (r.returncode!=0)==(name=='bad'),(name,r.returncode,r.stderr)
  profiles.append({'name':name,'actual_native_import_references':len(actual),'exit':r.returncode,'elf_sha256':sha(exe.read_bytes())})
 print(json.dumps({'pack_sha256':sha(lib.read_bytes()),'generated_C_header_sha256':sha(header.read_bytes()),'catalog_sha256':sha(cat.read_bytes()),'prior_all_export_smoke_blob':blob(smoke.read_bytes()),'generated_C_consumer_sha256':sha(text.encode()),'actual_export_imports_per_C_profile':len(used),'scalar_calls':scalar_count,'valid_buffer_calls':positive_count,'short_buffer_exact_status_and_no_write_calls':negative_count,'total_native_calls_per_positive_profile':len(records),'actual_C_consumer_profiles':profiles,'scope':'Actual ordinary userspace C compiler consumer independently references and executes every exported exact HIA math pack symbol; LP64 O0/O2/UBSan C consumer wrapper only, not a new original C semantic reference suite or sanitizer instrumentation of machine code. Caller-owned ordinary copied data, no kernel/device/state, no native i386 HIA or production replacement.'},indent=2,sort_keys=True))
