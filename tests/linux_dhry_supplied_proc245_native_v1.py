#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary original Dhrystone benchmark Proc_2/4/5 supplied scalar projection."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py'
SOURCE='4300f0528e5adf29782f2bb79954c8599e41a66c0ec38be48a9ea9a362322c90';OBJ='bed2f2b085b7bc24d9f7b00fcc2e0cbeac5e4eb096ef805f4a1e21c22c956c0d'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h,orig1,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'typedef struct record')];body=b'\n'.join(m.body(orig1,x) for x in (b'static void Proc_2(',b'static void Proc_4(',b'static void Proc_5('))
 src=(R/'src/linux_dhry_supplied_proc245_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_supplied_proc245_v1.py','--check').decode().strip()==SOURCE
 pre=b'#include <stdint.h>\n#include <stdbool.h>\n'+decl+b'\nstatic int Int_Glob;static char Ch_1_Glob,Ch_2_Glob;static Boolean Bool_Glob;\n'
 wrapper=b'''
uint64_t ref_proc2(int r,int g,unsigned ch){Ch_1_Glob=(char)ch;Int_Glob=g;Proc_2(&r);return (uint32_t)r;}
uint64_t ref_proc4(unsigned ch,uint32_t prior){Ch_1_Glob=(char)ch;Bool_Glob=(int)prior;Ch_2_Glob=0;Proc_4();return (uint64_t)(unsigned char)Ch_2_Glob<<32|(uint32_t)Bool_Glob;}
uint64_t ref_proc5(unsigned ch,uint32_t prior){Ch_1_Glob=(char)ch;Bool_Glob=(int)prior;Proc_5();return (uint64_t)(unsigned char)Ch_1_Glob<<32|(uint32_t)Bool_Glob;}
'''
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+body+wrapper)
  def native(b,name,pin=None):
   o=run(comp,input=b,env={'PATH':''});assert o==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);lib=ctypes.CDLL(str(so));out={}
   for k,args in [('proc2',[ctypes.c_int64,ctypes.c_int64,ctypes.c_uint64]),('proc4',[ctypes.c_uint64]*2),('proc5',[])]:
    f=getattr(lib,'native_linux_dhry_'+k+'_supplied_v1');f.argtypes=args;f.restype=ctypes.c_uint64;out[k]=f
   return out,sha(o),sha(so.read_bytes())
  fs,ob,elf=native(src,'native',OBJ);refs=[]
  for name,flags,strict in [('O0wrap',['-O0','-fwrapv'],False),('O2wrap',['-O2','-fwrapv'],False),('unsigned_char',['-O2','-fwrapv','-funsigned-char'],False),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],True)]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);lib=ctypes.CDLL(str(so));out={}
   for k,args in [('proc2',[ctypes.c_int,ctypes.c_int,ctypes.c_uint]),('proc4',[ctypes.c_uint,ctypes.c_uint32]),('proc5',[ctypes.c_uint,ctypes.c_uint32])]:
    f=getattr(lib,'ref_'+k);f.argtypes=args;f.restype=ctypes.c_uint64;out[k]=f
   refs.append((strict,out))
  rng=random.Random(20261224);edge=[m.MIN,m.MIN+1,-10,-1,0,1,5,10,m.MAX-10,m.MAX-9,m.MAX-1,m.MAX];stream=hashlib.sha256();counts={}
  rows2=[(r,g) for r in edge for g in edge]+[(rng.randrange(m.MIN,m.MAX+1),rng.randrange(m.MIN,m.MAX+1)) for _ in range(8192)]+[(1,6)]
  rows4=[(ch,p) for ch in range(256) for p in (0,1,2,3,m.MASK,m.MAX,1<<31)]+[(rng.randrange(256),rng.getrandbits(32)) for _ in range(4096)]
  rows5=[(i,rng.getrandbits(32)) for i in range(256)]
  actual=origcalls=0
  for k,rows in [('proc2',rows2),('proc4',rows4),('proc5',rows5)]:
   strictcount=originalcount=0
   for x,y in rows:
    if k=='proc2':want=(x+9-y)&m.MASK;args=(x,y,65);strict=m.MIN<=x+10<=m.MAX and m.MIN<=x+9<=m.MAX and m.MIN<=x+9-y<=m.MAX;ra=args
    elif k=='proc4':want=(66<<32)|(y|int(x==65));args=(x,y);strict=True;ra=args
    else:want=65<<32;args=();strict=True;ra=(x,y)
    assert fs[k](*args)==want;actual+=1
    for st,r in refs:
     if st and not strict:continue
     assert r[k](*ra)==want;originalcount+=1;strictcount+=int(st)
    stream.update(k.encode()+struct.pack('<qqQ',x,y,want))
   counts[k]={'native_calls':len(rows),'original_C_calls':originalcount,'strict_original_rows':strictcount};origcalls+=originalcount
  bad=[('proc2',(0,0,64)),('proc2',(m.MAX+1,0,65)),('proc2',(0,m.MIN-1,65)),('proc4',(256,0)),('proc4',(65,1<<32))]
  for k,args in bad:assert fs[k](*args)==m.BAD
  needle=b'char_b_bits:u64 = const() {"value":283467841536}';assert src.count(needle)==1;mut,mo,me=native(src.replace(needle,b'char_b_bits:u64 = const() {"value":287762808832}'),'wrong-char');assert mut['proc4'](65,0)==(67<<32|1)
  (d/'ub.c').write_text('#include <stdint.h>\nextern uint64_t ref_proc2(int,int,unsigned);\nint main(void){return ref_proc2(2147483647,0,65)==0;}\n');run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=all','-ffile-prefix-map='+str(d)+'=.','ub.c','original.c','-o','ub',cwd=d);ub=subprocess.run([str(d/'ub')],capture_output=True);assert ub.returncode!=0 and b'signed integer overflow' in ub.stderr
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text();anchor="        if m[3]=='cmovne':";assert t.count(anchor)==1;t=t.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);anchor="'setg','setl'";assert t.count(anchor)==1;t=t.replace(anchor,"'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_dhry_'+k+'_supplied_v1' for k in fs};st=sm.analyze(d/'native.so',3);assert st['engineering_pass']==3
  guard=R/'tests/fixtures/linux_dhry_values_v1/proc245_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2},g
  out={'schema':'ordinary-dhry-supplied-proc245-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'original_body_sha256':sha(body),'original_type_slice_sha256':sha(decl),'source_sha256':SOURCE,'compiler_sha256':m.COMP,'native_object_sha256':ob,'elf_sha256':elf,'profile_rows':counts,'total_native_calls':actual,'total_original_C_calls':origcalls,'transcript_sha256':stream.hexdigest(),'invalid_adapter_values':[[k,args] for k,args in bad],'compiled_wrong_char_object':mo,'strict_original_overflow_control':{'exit':ub.returncode,'diagnostic':ub.stderr.decode()},'static_stack':st,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'temporary_decoder_sha256':sha(patch.read_bytes()),'scope':'Only explicit supplied Dhrystone benchmark scalar values, original Proc_2 finite ch=A (other branch leaves uninitialized enum, never execute as original), exact signed32 wrap profile plus strict original defined domain. Proc_4 and Proc_5 write projection of local synthetic benchmark variables. No actual kernel globals, pointer structures, allocator, time or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','native_calls':actual,'original_C_calls':origcalls,'conservative_pass':3}))
if __name__=='__main__':main()
