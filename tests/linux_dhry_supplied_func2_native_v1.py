#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite original Dhrystone benchmark supplied literal strings, actual canonical typed provider."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py'
SOURCE='48a842af60683b436d6e077196fe0482d8b7a596f5492806bf3fc9da3c237f88';OBJ='1d52b5d38b24f999d23394e52d8182be74ec5ed58cf2f27bc3d87a7353e60a8a'
PROVIDERS={
'linux_string_compare_ctype_link_v2':('52b10a196e5c9d124219fd7059e5743991cc373a33f6a526adc410f0dd9f6fc7','b82012819b0e8e629e3a2eef2390163a78d3f65eb5b2e78fd14cf14d0f09d151'),
'linux_string_cstr_v1':('99085c2e777190afdfa752592bde54adb2482c3e5f37865d05f7768db6bd7e6d','ee3c45f4f6d24f4d248e09c48d66595cd3c0f5a55d64219cc6db1751bcd71415'),
'linux_string_search_ctype_link_v2':('fdd4ae7dc13b847f8bd4b70e26933ada5635eb7e784dc1903a3b2ae860b3e621','793fd48dc8713793e4d39d9bcdffbf95d092cf4e63ef5319cd8e61e988195cad'),
'linux_ctype_v1':('28ace1400a8368ceab07b4546f97afedafb250c0d5c0877a9002318d88cd6d84','76a8c632f5953ff506470e08af1b2096e4085a1118c34dd5baa9591f6186be8c')}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--providers-root',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();pr=a.providers_root.resolve()
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h,main,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'typedef struct record')];orig=m.body(orig2,b'Enumeration Func_1(')+b'\n'+m.body(orig2,b'Boolean Func_2(')
 raw=(pr/'tests/linux_reference/string_locked/lib/string.c').read_bytes();assert sha(raw)=='708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497' and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c'
 cmp=m.body(raw,b'int strcmp(');src=(R/'src/linux_dhry_supplied_func2_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_supplied_func2_v1.py','--check').decode().strip()==SOURCE
 pre=b'#include <stdint.h>\n#include <stdbool.h>\n'+decl+b'\nstatic int Int_Glob;static char Ch_1_Glob;\n'
 wrapper=b'\nuint64_t ref_func2(char*a,char*b,int prior,unsigned ch){Int_Glob=prior;Ch_1_Glob=(char)ch;int v=Func_2(a,b);return (uint64_t)(unsigned char)Ch_1_Glob<<40|(uint64_t)(uint32_t)Int_Glob<<8|v;}\n'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+cmp+b'\n'+orig+wrapper)
  def compile(raw,name,pin=None):
   o=run(comp,input=raw,env={'PATH':''});assert o==run(comp,input=raw,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);return p
  own=compile(src,'dhry',OBJ);rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_strcmp_v1' in rel
  objs=[]
  for name,(s,o) in PROVIDERS.items():
   b=(pr/'src'/(name+'.hepta')).read_bytes();assert sha(b)==s;objs.append(compile(b,name,o))
  def link(name,objects):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_func2_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return f,sha(so.read_bytes())
  refs=[];native=[link('forward',[own,*objs]),link('reverse',[*objs[::-1],own])]
  missing=subprocess.run(['ld','-shared','--no-undefined',str(own),*[str(x) for x in objs[1:]],'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0 and b'native_linux_strcmp_v1' in missing.stderr
  # Both char signedness modes and strict original C in the terminating checked domain.
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('unsigned_char',['-O2','-funsigned-char']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC','-Wl,-Bsymbolic',d/'original.c','-o',so);assert not re.search(rb'R_X86_64_JUMP_SLOT[^\n]* strcmp(?:@|$)',run('readelf','-Wr',so),re.M);lib=ctypes.CDLL(str(so));x=lib.ref_func2;x.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_uint];x.restype=ctypes.c_uint64;refs.append(x)
  def literal(s):return s+b'\0'*(31-len(s))
  def model(x,y,prior,ch):
   if len(x)!=31 or len(y)!=31 or x[2]==y[3] or 0 not in x or 0 not in y:return m.BAD
   v=int(x.split(b'\0',1)[0]>y.split(b'\0',1)[0]);return (ch<<40)|(((10 if v else prior)&m.MASK)<<8)|v
  rows=[(literal(b"DHRYSTONE PROGRAM, 1'ST STRING"),literal(b"DHRYSTONE PROGRAM, 2'ND STRING"),5,65)]
  rng=random.Random(20261224)
  for i in range(4096):
   nx=i%31;ny=(i*13)%31;x=bytearray(rng.randbytes(31));y=bytearray(rng.randbytes(31));x[nx]=0;y[ny]=0
   if x[2]==y[3]:
    if ny!=3:y[3]^=1
    elif nx!=2:x[2]^=1
    else:continue
   rows.append((bytes(x),bytes(y),rng.randrange(m.MIN,m.MAX+1),i%256))
  # equal C strings can still have unequal fixed-array bytes beyond NUL.
  rows.extend([(b'\0'+b'A'*30,b'\0'+b'B'*30,-7,0xff),(literal(b'aaz'),literal(b'aaab'),100,1),(literal(b'aaa'),literal(b'aaaz'),-100,2)])
  st=hashlib.sha256();nrows=0;true_rows=0
  def checked(f,x,y,g,ch,expected):
   bx=ctypes.create_string_buffer(b'\x73'*16+x+b'\x79'*16,len(x)+32);by=ctypes.create_string_buffer(b'\x63'*16+y+b'\x69'*16,len(y)+32);px=ctypes.addressof(bx)+16;py=ctypes.addressof(by)+16;assert f(px,len(x),py,len(y),g,ch)==expected and bx.raw==b'\x73'*16+x+b'\x79'*16 and by.raw==b'\x63'*16+y+b'\x69'*16
  for x,y,g,ch in rows:
   want=model(x,y,g,ch)
   if want==m.BAD:continue
   nrows+=1;true_rows+=want&1
   for f,_ in native:checked(f,x,y,g,ch,want)
   for f in refs:
    bx=ctypes.create_string_buffer(x,31);by=ctypes.create_string_buffer(y,31);assert f(bx,by,g,ch)==want and bx.raw==x and by.raw==y
   st.update(x+y+struct.pack('<iBQ',g,ch,want))
  bad=[(bytes(31),bytes(31),0,0),(b'A'*31,literal(b'BBBB'),0,0),(literal(b'AAAA'),b'B'*31,0,0),(b'X'*30,literal(b'YYYY'),0,0),(literal(b'AAAA'),literal(b'BBBB'),m.MAX+1,0),(literal(b'AAAA'),literal(b'BBBB'),0,256)]
  for x,y,g,ch in bad:
   for f,_ in native:checked(f,x,y,g,ch,m.BAD)
  # Actual bounded nontermination control, no original C call on malformed/native-only rows.
  (d/'hang.c').write_text('#include <stdint.h>\nextern uint64_t ref_func2(char*,char*,int,unsigned);\nint main(void){char a[31]={0},b[31]={0};return ref_func2(a,b,0,0);}\n');run('cc','-O0','-fno-builtin','hang.c','original.c','-o','hang',cwd=d)
  try:subprocess.run([str(d/'hang')],timeout=.2,capture_output=True)
  except subprocess.TimeoutExpired:hang='bounded original timeout'
  else:raise AssertionError('expected original equal-byte loop not to terminate')
  # Actual wrong provider compiled from exact existing source: constant result for strcmp only.
  ccname=next(iter(PROVIDERS));b=(pr/'src'/(ccname+'.hepta')).read_bytes();needle=b'  result:u64 = call(left,right,mode) {"function":"cstr_compare_v1"}\n  ret(result)';assert b.count(needle)==2
  wrong=compile(b.replace(needle,b'  result:u64 = const() {"value":1}\n  ret(result)',1),'wrong-provider');wf,_=link('wrong',[own,wrong,*objs[1:]])
  x,y,g,ch=rows[0];want=model(x,y,g,ch);assert want&1==0;checked(wf,x,y,g,ch,(65<<40)|(10<<8)|1)
  guard=R/'tests/fixtures/linux_dhry_values_v1/func2_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for order in ('forward','reverse'):
   name='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',name,cwd=d)
   g=json.loads(run(d/name));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':4,'guard_faults':2},g;guards.append(g)
  receipt={'schema':'ordinary-dhry-func2-finite-supplied-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'original_strcmp_file_blob':'a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c','original_strcmp_sha256':sha(raw),'original_dhry_bodies_sha256':sha(orig),'original_strcmp_body_sha256':sha(cmp),'source_sha256':SOURCE,'native_object_sha256':OBJ,'compiler_sha256':m.COMP,'fixed_provider_commit':'21347eeb7c87c078306870374671a30ed238c9cd','actual_provider_pins':PROVIDERS,'actual_PLT32_import_count':1,'missing_provider_link_exit':missing.returncode,'actual_linked_elf_sha256':[x[1] for x in native],'finite_rows':nrows,'true_rows':true_rows,'native_actual_calls':nrows*2,'original_C_calls':nrows*4,'transcript_sha256':st.hexdigest(),'malformed_candidate_no_write':len(bad)*2,'original_equal_byte_control':hang,'wrong_provider_object_sha256':sha(wrong.read_bytes()),'original_C_strcmp_binding':'Bsymbolic, no external strcmp relocation','actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'conservative_stack':'NOT_CLAIMED_FOR_CROSS_OBJECT_NEW_ENTRY','scope':'Only fixed copied 31-byte benchmark strings with NUL and a[2] != b[3], supplied prior benchmark values projected. Equal bytes make original loop stationary; candidate rejects, no real kernel state. Actual original Linux strcmp C, actual canonical HIA typed provider; no text scanning of actual files, logs, arbitrary parser, production, or stock kernel.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':nrows,'native_calls':nrows*2,'original_C_calls':nrows*4}))
if __name__=='__main__':main()
