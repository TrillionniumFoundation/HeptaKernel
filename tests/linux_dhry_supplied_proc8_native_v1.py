#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original Dhrystone benchmark Proc_8 on copied local numerical arrays only."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py'
SOURCE='fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1';OBJ='83bb8846ed5f7b47c696a4556ebb0b1cc2ae5a434f6d8460cce3d4c0765cf7b4'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h,main,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'typedef struct record')];body=m.body(orig2,b'void Proc_8(')
 assert b'dhry_assert_int_eq(Arr_1_Glob[8], 7);' in main and b'dhry_assert_int_eq(Arr_2_Glob[8][7], Number_Of_Runs + 10);' in main
 src=(R/'src/linux_dhry_supplied_proc8_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_supplied_proc8_v1.py','--check').decode().strip()==SOURCE
 pre=b'#include <stdint.h>\n#include <stdbool.h>\n'+decl+b'\nstatic int Int_Glob;\n'
 wrapper=b'\nint ref_proc8(int*a,int*b,int x,int y){Int_Glob=-123;Proc_8(a,(int(*)[50])b,x,y);return Int_Glob;}\n'
 def model(raw,a,b):
  out=bytearray(raw);loc=a+5;idx=(50+loc*50+loc-1)*4
  for i,v in [(loc,b),(loc+1,b),(loc+30,loc),(50+loc*50+loc,loc),(50+loc*50+loc+1,loc),(50+(loc+20)*50+loc,b)]:struct.pack_into('<I',out,4*i,v&m.MASK)
  old=struct.unpack_from('<I',raw,idx)[0];struct.pack_into('<I',out,idx,(old+1)&m.MASK);return bytes(out),old!=m.MAX
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+body+wrapper)
  def native(raw,name,pin=None):
   o=run(comp,input=raw,env={'PATH':''});assert o==run(comp,input=raw,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_proc8_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int64,ctypes.c_int64];f.restype=ctypes.c_uint64;return f,sha(o),sha(so.read_bytes())
  f,ob,elf=native(src,'native',OBJ);refs=[]
  for name,flags,strict in [('O0wrap',['-O0','-fwrapv'],False),('O2wrap',['-O2','-fwrapv'],False),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],True)]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);lib=ctypes.CDLL(str(so));x=lib.ref_proc8;x.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int];x.restype=ctypes.c_int;refs.append((name,strict,x))
  rng=random.Random(20261224);rows=[]
  for x in range(-4,15):
   for j in range(64):
    raw=bytearray(rng.randbytes(10200));y=[m.MIN,m.MAX,-1,0,1][j] if j<5 else rng.randrange(m.MIN,m.MAX+1);loc=x+5;idx=(50+loc*50+loc-1)*4
    if j==0:struct.pack_into('<I',raw,idx,m.MAX)
    if j==1:struct.pack_into('<I',raw,idx,m.MIN&m.MASK)
    rows.append((bytes(raw),x,y))
  stream=hashlib.sha256();origcalls=strictcalls=0;changed=0
  def probe(b,x,y,expect):
   p=ctypes.create_string_buffer(b'\xa7'*16+b+b'\x83'*16,10232);ptr=ctypes.addressof(p)+16;assert f(ptr,10200,x,y)==5 and p.raw==b'\xa7'*16+expect+b'\x83'*16
  for raw,x,y in rows:
   want,valid=model(raw,x,y);probe(raw,x,y,want);changed+=sum(a!=b for a,b in zip(raw,want))
   for name,strict,r in refs:
    if strict and not valid:continue
    p=ctypes.create_string_buffer(b'\xa7'*16+raw+b'\x83'*16,10232);ptr=ctypes.addressof(p)+16;assert r(ptr,ptr+200,x,y)==5 and p.raw==b'\xa7'*16+want+b'\x83'*16;origcalls+=1;strictcalls+=int(strict)
   stream.update(struct.pack('<ii',x,y)+hashlib.sha256(raw).digest()+hashlib.sha256(want).digest())
  # Real benchmark's documented 10-start cell and repeated local state feedback.
  state=bytearray(10200);struct.pack_into('<I',state,(50+8*50+7)*4,10);raw=bytes(state)
  for _ in range(128):
   want,valid=model(raw,3,7);assert valid;probe(raw,3,7,want);raw=want
  assert struct.unpack_from('<I',raw,8*4)[0]==7 and struct.unpack_from('<I',raw,(50+8*50+7)*4)[0]==138
  bad=[]
  for length,x,y in [(10199,3,7),(10201,3,7),(0,3,7),(10200,-5,7),(10200,15,7),(10200,3,m.MAX+1),(10200,3,m.MIN-1)]:
   p=ctypes.create_string_buffer(b'\xbf'*10240,10240);assert f(ctypes.addressof(p)+8,length,x,y)==m.BAD and p.raw==b'\xbf'*10240;bad.append([length,x,y])
  needle=b'twohundred:usize = const() {"value":200}';assert src.count(needle)==1;wrong,wo,we=native(src.replace(needle,b'twohundred:usize = const() {"value":204}'),'wrong-array-offset');r=bytes(10200);want,_=model(r,3,7);p=ctypes.create_string_buffer(r,10200);assert wrong(ctypes.addressof(p),10200,3,7)==5 and p.raw!=want
  (d/'ub.c').write_text('#include <limits.h>\nextern int ref_proc8(int*,int*,int,int);\nint main(void){int a[50]={0},b[2500]={0};b[8*50+7]=INT_MAX;return ref_proc8(a,b,3,7);}\n')
  run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=all','-ffile-prefix-map='+str(d)+'=.','ub.c','original.c','-o','ub',cwd=d);ub=subprocess.run([str(d/'ub')],capture_output=True);assert ub.returncode!=0 and b'signed integer overflow' in ub.stderr
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';text=dec.read_text();anchor="        if m[3]=='cmovne':";assert text.count(anchor)==1;text=text.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);anchor="'setg','setl'";assert text.count(anchor)==1;text=text.replace(anchor,"'setg','setge','setl'");patch=d/'stack_narrow.py';patch.write_text(text);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_dhry_proc8_supplied_v1'};st=sm.analyze(d/'native.so',3)
  guard=R/'tests/fixtures/linux_dhry_values_v1/proc8_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':130,'guard_faults':2},g
  receipt={'schema':'ordinary-dhry-supplied-proc8-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'exact_original_body_sha256':sha(body),'exact_original_types_sha256':sha(decl),'source_sha256':SOURCE,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':m.COMP,'actual_native_differential_calls':len(rows),'actual_original_C_calls':origcalls,'strict_original_defined_rows':strictcalls,'distinct_legal_first_value_count':19,'changed_bytes':changed,'full_transcript_sha256':stream.hexdigest(),'benchmark_expected_feedback_calls':128,'benchmark_loop_final_cell':138,'invalid_no_write':bad,'wrong_offset_compiled_object':wo,'strict_original_overflow_control':{'exit':ub.returncode,'diagnostic':ub.stderr.decode()},'static_stack':st,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'decoder_temporary_sha256':sha(patch.read_bytes()),'scope':'Only copied synthetic Dhrystone benchmark numerical 50+50x50 signed32 elements in explicit LE 10200-byte array; explicit first value -4..14 and second signed32 value. Wrap increment corresponds original -fwrapv, strict original only defined inputs; local explicit projected Int_Glob value return 5. No actual kernel, memory allocator, real data structures or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','native_rows':len(rows),'original_C_calls':origcalls,'engineering_pass':st['engineering_pass'],'bound':st['entries']['native_linux_dhry_proc8_supplied_v1']['old_engineering_formula_bytes']}))
if __name__=='__main__':main()
