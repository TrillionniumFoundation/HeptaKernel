#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary two-record Dhrystone benchmark projection, symbolic peer index only."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py'
SOURCE='d87aa6befae305dff3077cc271e16404d00e8a293262628ab2bc80b65503e4ab';OBJ='77c7b2a4bc6dab24c4b033234d4ad2bcd5eda1f5e764603051e8073590ac70d1'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h,orig1,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'extern int Int_Glob;')]
 body=b'\n'.join([m.body(orig2,x) for x in (b'static Boolean Func_3(',b'void Proc_6(',b'void Proc_7(')]+[m.body(orig1,x) for x in (b'static void Proc_3(',b'static void Proc_1(')])
 src=(R/'src/linux_dhry_supplied_record_projection_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_dhry_supplied_record_projection_v1.py','--check').decode().strip()==SOURCE
 scalar=(R/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes();assert sha(scalar)==m.SOURCE
 pre=b'#include <stdint.h>\n#include <stdbool.h>\n#include <string.h>\n#include <stdlib.h>\n'+decl+b'\nstatic int Int_Glob;static Rec_Pointer Ptr_Glob,Next_Ptr_Glob;\n'
 wrapper=b'''
static uint32_t load(const unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
static void save(unsigned char*p,uint32_t v){memcpy(p,&v,4);}
static void read_record(Rec_Type *r,const unsigned char*p,Rec_Type*aa,Rec_Type*bb){r->Ptr_Comp=load(p)?bb:aa;r->Discr=load(p+4);r->variant.var_1.Enum_Comp=load(p+8);r->variant.var_1.Int_Comp=(int32_t)load(p+12);memcpy(r->variant.var_1.Str_Comp,p+16,31);}
static void store_record(const Rec_Type*r,unsigned char*p,const Rec_Type*aa,const Rec_Type*bb){if(r->Ptr_Comp!=aa&&r->Ptr_Comp!=bb)abort();save(p,r->Ptr_Comp==bb);save(p+4,r->Discr);save(p+8,r->variant.var_1.Enum_Comp);save(p+12,(uint32_t)r->variant.var_1.Int_Comp);memcpy(p+16,r->variant.var_1.Str_Comp,31);}
uint64_t ref_proc3(unsigned peer,int glob){Rec_Type a={0},b={0};a.Ptr_Comp=peer?&b:&a;Ptr_Glob=&a;Next_Ptr_Glob=&b;Int_Glob=glob;Rec_Pointer p=&a;Proc_3(&p);if(p!=&b)abort();return (uint64_t)(uint32_t)a.variant.var_1.Int_Comp<<32|1;}
uint64_t ref_proc1(unsigned char*buf,int glob){Rec_Type a={0},b={0};read_record(&a,buf,&a,&b);read_record(&b,buf+47,&a,&b);Ptr_Glob=&a;Next_Ptr_Glob=&b;Int_Glob=glob;Proc_1(&a);store_record(&a,buf,&a,&b);store_record(&b,buf+47,&a,&b);return 0;}
'''
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+body+wrapper)
  def compile(b,name,pin=None):
   obj=run(comp,input=b,env={'PATH':''});assert obj==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(obj)==pin);p=d/(name+'.o');p.write_bytes(obj);return p
  own=compile(src,'records',OBJ);provider=compile(scalar,'scalar',m.OBJ)
  rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==3 and b'native_linux_dhry_proc6_supplied_v1' in rel and b'native_linux_dhry_proc7_supplied_v1' in rel
  def link(name,objs):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_proc1_supplied_two_records_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int64];f.restype=ctypes.c_uint64;g=lib.native_linux_dhry_proc3_supplied_peer_v1;g.argtypes=[ctypes.c_uint64,ctypes.c_int64];g.restype=ctypes.c_uint64;return f,g,sha(so.read_bytes())
  pairs=[link('forward',[own,provider]),link('reverse',[provider,own])]
  missing=subprocess.run(['ld','-shared','--no-undefined',str(own),'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0
  refs=[]
  for name,flags,strict in [('O0wrap',['-O0','-fwrapv'],False),('O2wrap',['-O2','-fwrapv'],False),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],True)]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC','-Wl,-Bsymbolic',d/'original.c','-o',so);lib=ctypes.CDLL(str(so));f=lib.ref_proc1;f.argtypes=[ctypes.c_void_p,ctypes.c_int];f.restype=ctypes.c_uint64;g=lib.ref_proc3;g.argtypes=[ctypes.c_uint,ctypes.c_int];g.restype=ctypes.c_uint64;refs.append((strict,f,g))
  def model(raw,glob):
   a=list(struct.unpack_from('<4I',raw,0));b=list(struct.unpack_from('<4I',raw,47));assert a[0]==1 and a[1]==0 and a[2]<=4 and b[0]<=1 and b[1]==0 and b[2]<=4
   ai=(glob+12)&m.MASK;be=[0,0 if glob>100 else 3,1,3,2][a[2]]
   return struct.pack('<4I',1,0,a[2],ai)+raw[16:47]+struct.pack('<4I',1,0,be,18)+raw[16:47]
  rng=random.Random(20261224);edge=[m.MIN,m.MIN+1,-1,0,5,100,101,m.MAX-12,m.MAX-11,m.MAX]
  rows=[]
  for e in range(5):
   for glob in edge+[rng.randrange(m.MIN,m.MAX+1) for _ in range(128)]:
    raw=struct.pack('<4I',1,0,e,rng.getrandbits(32))+rng.randbytes(31)+struct.pack('<4I',rng.randrange(2),0,rng.randrange(5),rng.getrandbits(32))+rng.randbytes(31);rows.append((raw,glob))
  stream=hashlib.sha256();c_calls=0;strictcount=0
  for raw,glob in rows:
   want=model(raw,glob);pv=((glob+12)&m.MASK)<<32|1;valid=glob<=m.MAX-12
   for f,g,_ in pairs:
    p=ctypes.create_string_buffer(b'\x97'*16+raw+b'\x83'*16,126);ptr=ctypes.addressof(p)+16;assert f(ptr,94,glob)==0 and p.raw==b'\x97'*16+want+b'\x83'*16 and g(1,glob)==pv
   for strict,f,g in refs:
    if strict and not valid:continue
    p=ctypes.create_string_buffer(b'\x97'*16+raw+b'\x83'*16,126);ptr=ctypes.addressof(p)+16;assert f(ptr,glob)==0 and p.raw==b'\x97'*16+want+b'\x83'*16 and g(1,glob)==pv;c_calls+=2;strictcount+=int(strict)
   stream.update(raw+struct.pack('<iQ',glob,pv)+want)
  raw=rows[0][0];bad=[]
  for offset,v in [(0,0),(4,1),(8,5),(47,2),(51,1),(55,5)]:
   b=bytearray(raw);struct.pack_into('<I',b,offset,v);bad.append((bytes(b),94,5))
  bad.extend([(raw,93,5),(raw,95,5),(raw,94,m.MAX+1)])
  for b,n,glob in bad:
   for f,g,_ in pairs:
    p=ctypes.create_string_buffer(b'\x97'*16+b+b'\x83'*16,126);before=p.raw;assert f(ctypes.addressof(p)+16,n,glob)==m.BAD and p.raw==before
  for f,g,_ in pairs:assert g(0,5)==m.BAD and g(1,m.MAX+1)==m.BAD
  needle=b'case1:u64 = select(above,zero,three)';assert scalar.count(needle)==1;wrong=compile(scalar.replace(needle,b'case1:u64 = select(above,three,zero)'),'wrong-scalar');wf,wg,we=link('wrong',[wrong,own])
  raw=struct.pack('<4I',1,0,1,40)+bytes(31)+struct.pack('<4I',0,0,0,0)+bytes(31);p=ctypes.create_string_buffer(raw,94);assert wf(ctypes.addressof(p),94,101)==0 and p.raw!=model(raw,101)
  assert struct.unpack_from('<I',p.raw,55)[0]==3
  # Prove ordinary original initialized benchmark state final representative.
  raw=struct.pack('<4I',1,0,2,40)+b'DHRYSTONE PROGRAM, SOME STRING\0'+struct.pack('<4I',0,0,0,0)+bytes(31);assert len(raw)==94
  want=model(raw,5);assert struct.unpack_from('<I',want,12)[0]==17 and struct.unpack_from('<I',want,59)[0]==18 and struct.unpack_from('<I',want,55)[0]==1
  (d/'ub.c').write_text('#include <stdint.h>\nextern uint64_t ref_proc3(unsigned,int);\nint main(void){return ref_proc3(1,2147483647)==0;}\n');run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=all','-ffile-prefix-map='+str(d)+'=.','ub.c','original.c','-o','ub',cwd=d);ub=subprocess.run([str(d/'ub')],capture_output=True);assert ub.returncode!=0 and b'signed integer overflow' in ub.stderr
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text();anchor="        if m[3]=='cmovne':";assert t.count(anchor)==1;t=t.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);anchor="'setg','setl'";assert t.count(anchor)==1;t=t.replace(anchor,"'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  guard=R/'tests/fixtures/linux_dhry_values_v1/records_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[];stack=[]
  for order in ('forward','reverse'):
   so=d/(order+'.so');sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};st=sm.analyze(so,8);assert st['engineering_pass']==6;stack.append(st)
   name='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',name,cwd=d)
   g=json.loads(run(d/name));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':4,'guard_faults':2},g;guards.append(g)
  out={'schema':'ordinary-dhry-symbolic-two-record-projection-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'original_exact_bodies_sha256':sha(body),'original_exact_type_slice_sha256':sha(decl),'source_sha256':SOURCE,'object_sha256':OBJ,'provider_source_sha256':m.SOURCE,'provider_object_sha256':m.OBJ,'compiler_sha256':m.COMP,'actual_linked_elf_sha256':[p[2] for p in pairs],'typed_PLT32_relocations':3,'missing_provider_link_exit':missing.returncode,'actual_rows':len(rows),'native_actual_calls':len(rows)*4,'original_C_actual_calls':c_calls,'strict_original_defined_rows':strictcount,'full_transcript_sha256':stream.hexdigest(),'malformed_projection_no_write':len(bad)*2,'wrong_provider_object_sha256':sha(wrong.read_bytes()),'benchmark_initial_projection_expected_A17_B18':True,'actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'static_stack_profiles':stack,'temporary_decoder_sha256':sha(patch.read_bytes()),'strict_original_overflow_control':{'exit':ub.returncode,'diagnostic':ub.stderr.decode()},'scope':'Only two copied synthetic Dhrystone benchmark records with var_1 discriminator0. Symbolic peer index 0/1, no actual pointer values in HIA ABI. Original C isolated local two-record fixtures use original declared type and exact functions to project symbolic peer relationships; never allocates or touches actual kernel state. Explicit signed32 wrap and strict defined domain; other discriminator/pointer shapes reject and original actual kernel timing/allocation/dhry main remain HOLD.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':len(rows),'native_calls':out['native_actual_calls'],'original_C_calls':c_calls}))
if __name__=='__main__':main()
