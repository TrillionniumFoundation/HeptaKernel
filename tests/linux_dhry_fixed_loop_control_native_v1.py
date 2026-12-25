#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual HIA bounded fixed-label Dhrystone value-loop control, not kernel benchmark."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];JOINT=R/'tests/linux_dhry_supplied_original_loop_joint_v1.py';REF=R/'validation/native-linux-dhry-supplied-original-loop-joint-v1-20261224/report.json'
SOURCE='fa4d2bf04f652bdf01a58400455964e13ae87988caca7bca0f07daefb612a2fc';OBJ='9e86af67feaaae530b042b75e6fa0a4c6995d2d7f0faa0e9b5d9e7d651db2fab';BAD=1<<63;MASK=(1<<32)-1
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
class View:
 def __init__(self,b):self.b=ctypes.create_string_buffer(b'\xa5'*16+b+b'\x73'*16,len(b)+32);self.n=len(b);self.p=ctypes.addressof(self.b)+16
 def value(self):
  assert self.b.raw[:16]==b'\xa5'*16 and self.b.raw[-16:]==b'\x73'*16;return self.b.raw[16:-16]
def model(aa,rr,n):
 v=bytearray(aa);initial=struct.unpack_from('<i',v,1828)[0]
 for i,w in [(8,7),(9,7),(38,8),(50+8*50+7,initial+n),(50+8*50+8,8),(50+8*50+9,8),(50+28*50+8,7)]:struct.pack_into('<I',v,i*4,w&MASK)
 w=struct.pack('<4I',1,0,2,17)+rr[16:47]+struct.pack('<4I',1,0,1,18)+rr[16:47];return bytes(v),w,struct.pack('<9I',n,5,1,65,66,5,13,7,1)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 assert sha(JOINT.read_bytes())=='ad5d02f1611dbecf494f4ec4494ccb82d1d6567de66e074c25d9165d70374ecf' and sha(REF.read_bytes())=='c77374a8677ec046aa47d3940ea35030f333f343d18a96613203cb42064f93f1'
 spec=importlib.util.spec_from_file_location('joint',JOINT);j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j);previous=json.loads(REF.read_bytes())
 src=(R/'src/linux_dhry_fixed_loop_control_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_fixed_loop_control_v1.py','--check').decode().strip()==SOURCE
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  def compiled(b,name,pin=None):
   ob=run(comp,input=b,env={'PATH':''});assert ob==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(ob)==pin);o=d/(name+'.o');o.write_bytes(ob);return o
  own=compiled(src,'control',OBJ);rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==8,rel
  objs=[];fn_count=len(re.findall(rb'^fn ',src,re.M))
  for name,pins in j.MODULES.items():
   b=(R/'src'/(name+'.hepta')).read_bytes();assert sha(b)==pins[0];objs.append(compiled(b,name,pins[1]));fn_count+=len(re.findall(rb'^fn ',b,re.M))
  def link(name,objects):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_fixed_loop_control_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;g=lib.native_linux_dhry_func2_supplied_v1;g.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int64,ctypes.c_uint64];g.restype=ctypes.c_uint64;return f,g,sha(so.read_bytes())
  native=[link('forward',[own,*objs]),link('reverse',[*objs[::-1],own])]
  missing=subprocess.run(['ld','-shared','--no-undefined',str(own),*[str(o) for o in objs if o.stem!='linux_dhry_supplied_proc245_v1'],'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0
  a_label=b"DHRYSTONE PROGRAM, 1'ST STRING".ljust(31,b'\0');b_label=b"DHRYSTONE PROGRAM, 2'ND STRING".ljust(31,b'\0')
  for _,f2,_ in native:
   a0=View(a_label);b0=View(b_label);assert f2(a0.p,a0.n,b0.p,b0.n,0,65)==65<<40 and a0.value()==a_label and b0.value()==b_label
  def check(f,aa,rr,mm,n):
   expected=model(aa,rr,n);a0=View(aa);r0=View(rr);m0=View(mm);assert f(a0.p,a0.n,r0.p,r0.n,m0.p,m0.n)==0
   actual=(a0.value(),r0.value(),m0.value());assert actual==expected;return actual
  full=bytearray();rows=previous['runs_per_profile']
  for n in rows:
   aa=bytearray(10200);struct.pack_into('<I',aa,1828,10);aa=bytes(aa);rr=struct.pack('<4I',1,0,2,40)+b'DHRYSTONE PROGRAM, SOME STRING'.ljust(31,b'\0')+bytes(47);mm=struct.pack('<I',n)+bytes(32)
   x=check(native[0][0],aa,rr,mm,n);assert check(native[1][0],aa,rr,mm,n)==x
   arrays,records,meta=x;vals=struct.unpack('<9I',meta);A=struct.unpack_from('<4I',records);B=struct.unpack_from('<4I',records,47)
   full+=struct.pack('<17I',*vals[:5],*A,*B,*vals[5:])+arrays+records[16:47]+records[63:94]+a_label+b_label
  assert all(sha(full)==p['transcript_sha256'] and len(full)==p['transcript_bytes'] for p in previous['profiles'])
  rng=random.Random(20261224);extra=hashlib.sha256();extra_iterations=0
  for i in range(128):
   n=1+i%16;aa=bytearray(rng.randbytes(10200));struct.pack_into('<i',aa,1828,-1000+i);aa=bytes(aa);rr=struct.pack('<4I',1,0,2,rng.getrandbits(32))+rng.randbytes(31)+struct.pack('<4I',i%2,0,i%5,rng.getrandbits(32))+rng.randbytes(31);mm=struct.pack('<I',n)+rng.randbytes(32)
   x=check(native[0][0],aa,rr,mm,n);assert check(native[1][0],aa,rr,mm,n)==x;extra_iterations+=n;extra.update(b''.join(x))
  aa=bytes(10200);rr=struct.pack('<4I',1,0,2,40)+bytes(31)+bytes(47);mm=struct.pack('<I',1)+bytes(32)
  bad=[(aa[:-1],rr,mm),(aa,rr[:-1],mm),(aa,rr,mm[:-1]),(aa,rr,struct.pack('<I',0)+bytes(32)),(aa,rr,struct.pack('<I',1025)+bytes(32))]
  for at,v in [(0,0),(4,1),(8,1),(47,2),(51,1),(55,5)]:
   b=bytearray(rr);struct.pack_into('<I',b,at,v);bad.append((aa,bytes(b),mm))
  b=bytearray(aa);struct.pack_into('<I',b,1828,2147483647);bad.append((bytes(b),rr,mm))
  for x,y,z in bad:
   for f,_,_ in native:
    a0=View(x);r0=View(y);m0=View(z);assert f(a0.p,a0.n,r0.p,r0.n,m0.p,m0.n)==BAD and (a0.value(),r0.value(),m0.value())==(x,y,z)
  source=(R/'src/linux_dhry_supplied_proc245_v1.hepta').read_bytes();needle=b'char_a_false:u64 = const() {"value":279172874240}';assert source.count(needle)==1;wrong=compiled(source.replace(needle,b'char_a_false:u64 = const() {"value":283467841536}'),'wrong')
  wf,_,_=link('wrong',[own,*[wrong if p.stem=='linux_dhry_supplied_proc245_v1' else p for p in objs]]);a0=View(aa);r0=View(rr);m0=View(mm);assert wf(a0.p,a0.n,r0.p,r0.n,m0.p,m0.n)==BAD and (a0.value(),r0.value(),m0.value())==(aa,rr,mm)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text();anchor="        if m[3]=='cmovne':";assert t.count(anchor)==1;t=t.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);anchor="'setg','setl'";assert t.count(anchor)==1;t=t.replace(anchor,"'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);stack=[]
  for order in ('forward','reverse'):
   so=d/(order+'.so');sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};assert len(sm.NAMES)==12
   st=sm.analyze(so,fn_count);stack.append(st)
  guard=R/'tests/fixtures/linux_dhry_values_v1/loop_control_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for order in ('forward','reverse'):
   exe='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',exe,cwd=d)
   proc=subprocess.run([str(d/exe)],capture_output=True);g=json.loads(proc.stdout) if proc.returncode==0 else {'status':'HOLD','exit':proc.returncode,'stderr':proc.stderr.decode()}
   if proc.returncode==0:assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2},g
   guards.append(g)
  out={'schema':'ordinary-dhry-fixed-loop-control-native-v1','status':'PASS_VALUE_SEMANTICS','baseline_joint_sha256':sha(REF.read_bytes()),'source_sha256':SOURCE,'object_sha256':OBJ,'provider_pins':j.MODULES,'actual_PLT32_relocations':8,'actual_linked_elf_sha256':[x[2] for x in native],'canonical_runs':rows,'canonical_native_calls':len(rows)*2,'canonical_inner_iterations_per_order':sum(rows),'canonical_full_transcript_sha256':sha(full),'canonical_full_transcript_bytes':len(full),'fixed_func2_label_projection_actual_checks':2,'extra_independent_model_rows':128,'extra_iterations_per_order':extra_iterations,'extra_transcript_sha256':extra.hexdigest(),'malformed_no_write':len(bad)*2,'wrong_provider_object_sha256':sha(wrong.read_bytes()),'missing_provider_link_exit':missing.returncode,'static_stack_profiles':stack,'actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'conservative_stack_status':'HOLD_IF_NEW_ENTRY_BOUND_ABOVE_16384','temporary_decoder_sha256':sha(patch.read_bytes()),'scope':'HIA finite ordinary fixed-label Dhrystone loop-control specialization (n=1..1024), 3 disjoint caller-owned copied numerical views, prior original C exact 9-profile benchmark results same entire bytes. Func2 fixed-label result is invariant and separately actual tested (not called per iteration); scalar calls can precede array/record calls because they depend only on fixed labels, no benchmark instruction distribution/timing claim. Original signed cell increment defined domain required. Actual kernel main/time/alloc/log/real pointers or system integration excluded. Extra arbitrary copied benchmark data compare independent mathematical model only.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':out['status'],'canonical_calls':out['canonical_native_calls'],'extra_rows':128,'bound':stack[0]['entries']['native_linux_dhry_fixed_loop_control_v1']['old_engineering_formula_bytes']}))
if __name__=='__main__':main()
