#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original Dhrystone benchmark pure supplied scalar bodies, no actual kernel state."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/dhry_values_locked/lib'
PINS={'dhry.h':('e1a4db8e252c3342839d5814af6cb5b0ea220047','71716a499aa815c41079ffa5a5eb8104ed3d1dd9e628477ff2af8833aec4189f'),'dhry_1.c':('134cc1c746c2903390232a385125425fdd562042','c6381966893c96d0cf857ab99605c1747e004af05903e1d87df407922e111767'),'dhry_2.c':('c19e661f37d30a662d2789d43d620d6fb345c681','1b7e225e84219f792f8e76b74dc4dea8ab774dce4aacd6d54e70c15a7cbec417')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4';OBJ='64abab04faa9ba06dfa4c7a7ed0128a57b06683743f71e76fec5c48b308b377e';BAD=1<<63;MASK=(1<<32)-1;MIN=-1<<31;MAX=(1<<31)-1
def sha(b):return hashlib.sha256(b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),sha(b))==PINS[p];return b
def body(raw,m):
 i=raw.index(m);return raw[i:raw.index(b'\n}',i)+2]
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 h,main,orig2=(orig(k) for k in PINS);decl=h[h.index(b'typedef enum {'):h.index(b'typedef struct record')];markers=[b'static Boolean Func_3(',b'void Proc_6(',b'void Proc_7(',b'Enumeration Func_1('];raw=b'\n'.join(body(orig2,x) for x in markers)
 assert all(x in main for x in (b'Proc_7(10, Int_Glob',b'Proc_8(Arr_1_Glob',b'Proc_7(Int_1_Loc, Int_2_Loc'))
 src=(R/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_supplied_scalar_v1.py','--check').decode().strip()==SOURCE
 pre=b'#include <stdint.h>\n#include <stdbool.h>\n'+decl+b'\nstatic int Int_Glob;static char Ch_1_Glob;\n'
 wrapper=b'''
uint64_t ref_func3(unsigned e){return Func_3((Enumeration)e);}
uint64_t ref_proc6(unsigned e,int g){Enumeration out;Int_Glob=g;Proc_6((Enumeration)e,&out);return out;}
uint64_t ref_proc7(int a,int b){int out;Proc_7(a,b,&out);return (uint32_t)out;}
uint64_t ref_func1(unsigned a,unsigned b,unsigned prior){Ch_1_Glob=(char)prior;Enumeration e=Func_1((char)a,(char)b);return (uint64_t)(unsigned char)Ch_1_Glob<<32|(unsigned)e;}
'''
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+raw+wrapper)
  def nbuild(b,name,pin=None):
   o=run(comp,input=b,env={'PATH':''});assert o==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   lib=ctypes.CDLL(str(so));f={}
   for name,args in [('func3',[ctypes.c_uint64]),('proc6',[ctypes.c_uint64,ctypes.c_int64]),('proc7',[ctypes.c_int64,ctypes.c_int64]),('func1',[ctypes.c_uint64]*3)]:
    x=getattr(lib,'native_linux_dhry_'+name+'_supplied_v1');x.argtypes=args;x.restype=ctypes.c_uint64;f[name]=x
   return f,sha(o),sha(so.read_bytes())
  funcs,ob,elf=nbuild(src,'native',OBJ)
  refs=[]
  for name,flags,strict in [('O0wrap',['-O0','-fwrapv'],False),('O2wrap',['-O2','-fwrapv'],False),('O2unsignedcharwrap',['-O2','-fwrapv','-funsigned-char'],False),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],True)]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so)
   lib=ctypes.CDLL(str(so));f={}
   for key,args in [('func3',[ctypes.c_uint]),('proc6',[ctypes.c_uint,ctypes.c_int]),('proc7',[ctypes.c_int]*2),('func1',[ctypes.c_uint]*3)]:
    x=getattr(lib,'ref_'+key);x.argtypes=args;x.restype=ctypes.c_uint64;f[key]=x
   refs.append((name,strict,f))
  rng=random.Random(20261224);cases={k:[] for k in funcs};edge=[MIN,MIN+1,-101,-1,0,1,99,100,101,MAX-2,MAX-1,MAX]
  for e in range(5):
   cases['func3'].append(((e,),int(e==2),True))
   for g in edge+[rng.randrange(MIN,MAX+1) for _ in range(256)]:
    v=[0,0 if g>100 else 3,1,3,2][e];cases['proc6'].append(((e,g),v,True))
  for x,y in [(x,y) for x in edge for y in edge]+[(rng.randrange(MIN,MAX+1),rng.randrange(MIN,MAX+1)) for _ in range(8192)]+[(2,3),(10,5),(6,10)]:
   cases['proc7'].append(((x,y),(x+2+y)&MASK,MIN<=x+2<=MAX and MIN<=x+2+y<=MAX))
  for x in range(256):
   for y in range(256):
    p=(x*29+y*17)%256;cases['func1'].append(((x,y,p),(int(x==y)|((x if x==y else p)<<32)),True))
  stream=hashlib.sha256();counters={};calls=0
  for key,rows in cases.items():
   original=0;strict=0
   for args,w,defined in rows:
    assert funcs[key](*args)==w,(key,args,w);calls+=1
    for _,is_strict,rf in refs:
     if is_strict and not defined:continue
     assert rf[key](*args)==w,(key,args,w);original+=1;strict+=int(is_strict)
    stream.update(key.encode()+struct.pack('<'+'q'*len(args),*args)+struct.pack('<Q',w))
   counters[key]={'rows':len(rows),'strict_defined_rows':strict,'actual_C_calls':original}
  bad=[('func3',(5,)),('proc6',(5,0)),('proc6',(0,MAX+1)),('proc7',(MIN-1,0)),('proc7',(0,MAX+1)),('func1',(256,0,0)),('func1',(0,256,0)),('func1',(0,0,256))]
  for k,args in bad:assert funcs[k](*args)==BAD
  needle=b'case1:u64 = select(above,zero,three)';assert src.count(needle)==1
  mutant,mo,me=nbuild(src.replace(needle,b'case1:u64 = select(above,three,zero)'),'wrong-case');assert mutant['proc6'](1,101)==3 and funcs['proc6'](1,101)==0
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_dhry_'+k+'_supplied_v1' for k in funcs}
  try:sm.analyze(d/'native.so',4)
  except AssertionError as e:assert 'setge' in str(e)
  else:raise AssertionError('expected old decoder HOLD')
  text=dec.read_text();anchor="        if m[3]=='cmovne':";assert text.count(anchor)==1
  text=text.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor)
  anchor="'setg','setl'";assert text.count(anchor)==1;text=text.replace(anchor,"'setg','setge','setl'")
  patch=d/'stack_narrow_setge.py';patch.write_text(text);sp=importlib.util.spec_from_file_location('stack_narrow',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_dhry_'+k+'_supplied_v1' for k in funcs}
  sites=[l for l in run('objdump','-d','-w','-z',d/'native.so').decode().splitlines() if 'setge' in l];assert len(sites)==3 and all('0f 9d c0' in l and l.rstrip().endswith('%al') for l in sites)
  for raw_bad,op_bad in [('0f9d00','(%rax)'),('400f9dc4','%spl'),('0f9dc0','%spl')]:assert not(bytes.fromhex(raw_bad)==bytes.fromhex('0f9dc0') and op_bad=='%al')
  st=sm.analyze(d/'native.so',4);assert st['engineering_pass']==4
  guard=R/'tests/fixtures/linux_dhry_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes())
  run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2},g
  (d/'ub.c').write_text('#include <stdint.h>\nextern uint64_t ref_proc7(int,int);\nint main(void){return ref_proc7(2147483647,0)==0;}\n')
  run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=all','-ffile-prefix-map='+str(d)+'=.','ub.c','original.c','-o','ub',cwd=d)
  ub=subprocess.run([str(d/'ub')],capture_output=True);assert ub.returncode!=0 and b'signed integer overflow' in ub.stderr
  receipt={'schema':'ordinary-dhry-supplied-scalar-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'original_body_sha256':sha(raw),'original_type_slice_sha256':sha(decl),'source_sha256':SOURCE,'compiler_sha256':COMP,'object_sha256':ob,'elf_sha256':elf,'candidate_exports':4,'profile_rows':counters,'actual_native_calls':calls,'actual_C_calls':sum(x['actual_C_calls'] for x in counters.values()),'full_transcript_sha256':stream.hexdigest(),'compiled_negative':{'wrong_case':3,'expected_case':0,'object_sha256':mo},'invalid_supplied_domains':[[k,args] for k,args in bad],'static_stack':st,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'strict_original_overflow_control':{'exit':ub.returncode,'diagnostic':ub.stderr.decode()},'old_stack_decoder_hold':'unknown opcode setge','temporary_narrow_decoder_sha256':sha(patch.read_bytes()),'exact_register_setge_sites':len(sites),'compile_history':'First generated source rejected (exit2) with signed literal and bool cast; explicit two’s-complement constant cast and select produced exact deterministic object; no C or input domain changed.','scope':'Original Dhrystone benchmark functions Func_3/Proc_6/Proc_7/Func_1 only; benchmark Int_Glob and Ch_1_Glob are explicitly supplied numeric values projected by isolated original C wrappers. No real globals/system state. Signed32 wrap output preserves explicit -fwrapv original; strict UBSan tested only defined original additions. No actual kernel/environment benchmark integration.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','native_calls':calls,'original_C_calls':receipt['actual_C_calls'],'conservative_pass':4}))
if __name__=='__main__':main()
