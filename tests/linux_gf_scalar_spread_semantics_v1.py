#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exact prior anonymous scalar corpus, mathematical proof and known local guards."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,sys,tempfile
from pathlib import Path
import linux_gf_mktables_supplied_native_v1 as base
import linux_gf_mktables_supplied_compact_native_v1 as compact
R=base.R;run=base.run;sha=base.sha
PINS=[('10d930fee3393b0360c18657325a7916c0bf39876cc4f219d8f2cdbaee44e46a','3b3c4bc17f829aa5baf6abfb8f9db141a1092345a8044ceb69311a53f6287fba',16648),('05a36d37814a5799d0936b83a5a4574957fd901f3fe18f8a41fde354edf3f5b3','fdf028054eeee051687c6abe7f178b0d50efe7e527ece674b9c1500b0e998ab3',16504),('79a58165d5d1d6ad4e6e2c962dcb712c87416c73dbc09eeee71476f9406cc776','6ee2f9c36dff90472c4cb94d4722cec3529307be652ef1628cf5519147775315',16360)]
def spread(x):
 x=(x|(x<<12))&0x000f000f;x=(x|(x<<6))&0x03030303;return (x|(x<<3))&0x11111111
def compact_bits(x):
 x=x&0x111111111111111;x=(x|(x>>3))&0x0303030303030303;x=(x|(x>>6))&0x000f000f000f000f;x=(x|(x>>12))&0x000000ff000000ff;return (x|(x>>24))&0xffff
def reduce(x):
 n=0
 while x>=256:
  h=x>>8;x=(x&255)^h^(h<<2)^(h<<3)^(h<<4);n+=1
 assert n<=2;return x,n
def longreduce(x):
 for i in range(14,7,-1):
  if x&(1<<i):x^=0x11d<<(i-8)
 return x
def square(x):
 x=(x|(x<<4))&0x0f0f;x=(x|(x<<2))&0x3333;return (x|(x<<1))&0x5555
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 prior=R/'validation/native-linux-gf-mktables-compact-v1-20261224/receipt.json';assert sha(prior.read_bytes())=='b34f7fa9d666b636c137b87a56de96f776bf9fbbe4032f33eed2082c7819ba82';pr=json.loads(prior.read_bytes());source=(R/'src/linux_gf_mktables_supplied_compact_v1.hepta').read_bytes();assert sha(source)==compact.SOURCE
 original=base.REF.read_bytes();assert (base.blob(original),sha(original))==base.PIN;code=base.body(original,b'static uint8_t gfmul(')+b'\n'+base.body(original,b'static uint8_t gfpow(');assert sha(code)==pr['exact_original_excerpts_sha256']
 hist=[];maxround=0
 for x in range(32768):
  r,k=reduce(x);assert r==longreduce(x);maxround=max(maxround,k)
 for x in range(256):
  assert reduce(square(x))[0]==base.cmul(x,x)
  for y in range(256):assert reduce(compact_bits(spread(x)*spread(y)))[0]==base.cmul(x,y)
 # Original scalar corpus; independent math model. Anonymous table values checked in memory only, never emit payload/symbols.
 mul,powers,tables=base.models();rng=random.Random(20261224);edges=[-2147483648,-2147483647,-65536,-256,-255,-254,-1,0,1,254,255,256,65536,2147483646,2147483647]
 rows=[(x,y,edges[(x+y)%len(edges)] if (x+y)%3==0 else rng.randrange(-2147483648,2147483648)) for x in range(256) for y in range(256)];rows.extend((x,rng.randrange(256),e) for x in range(256) for e in range(-255,256));records=b''.join(struct.pack('<BBiBB',x,y,e,mul[x][y],powers[x][e%255]) for x,y,e in rows);assert sha(records)==pr['input_transcript_sha256'] and len(rows)==196352
 decoder=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',decoder);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={'native_linux_gfmul_supplied_v1','native_linux_gfpow_supplied_v1','native_linux_gf_table_row_supplied_v1'}
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);(d/'tools').mkdir();(d/'src').mkdir();(d/'src/linux_gf_mktables_supplied_compact_v1.hepta').write_bytes(source)
  def build(name,s,os):
   b=run(comp,input=s,env={'PATH':''});assert b==run(comp,input=s,env={'PATH':''}) and sha(b)==os;o=d/(name+'.o');o.write_bytes(b);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);run('objcopy','--dump-section','.hia.abi='+str(d/(name+'.abi')),o,d/(name+'-copy.o'));return so,st.analyze(so,len(re.findall(rb'^fn ',s,re.M)))
  oldso,oldstack=build('compact',source,compact.OBJ);assert oldstack==pr['static_stack']
  for i,(ss,os,bound) in enumerate(PINS,1):
   author=R/'tools'/f'author_linux_gf_scalar_spread_v{i}.py';target=d/'tools'/author.name;target.write_bytes(author.read_bytes());assert run(sys.executable,target).decode().strip()==ss;s=(d/'src'/f'linux_gf_scalar_spread_v{i}.hepta').read_bytes();assert sha(s)==ss;so,r=build('candidate'+str(i),s,os);assert r['entries']['native_linux_gfpow_supplied_v1']['old_engineering_formula_bytes']==bound and r['engineering_pass']==(3 if i==3 else 2);hist.append({'variant':i,'source_sha256':ss,'object_sha256':os,'author_sha256':sha(author.read_bytes()),'stack':r})
  assert (R/'src/linux_gf_scalar_spread_v3.hepta').read_bytes()==s and (d/'candidate3.abi').read_bytes()==(d/'compact.abi').read_bytes();anchor=b'fn native_linux_gf_table_row_supplied_v1(';end=b'fn gf_spread(';assert s[s.index(anchor):s.index(end)]==source[source.index(anchor):]
  (d/'parts.inc').write_bytes(code+b'\n');(d/'reference.c').write_bytes((R/'tests/fixtures/linux_gf_scalar_original_cost_v1/reference.c').read_bytes());cs=[]
  for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   c=d/(label+'.so');run('cc','-std=gnu11','-shared','-fPIC','-fno-builtin','-Wl,-Bsymbolic','-ffile-prefix-map='+str(d)+'=.',*flags,'reference.c','-o',c.name,cwd=d);cs.append(c)
  def funcs(path):
   lib=ctypes.CDLL(str(path));u=ctypes.c_uint64;f=lib.native_linux_gfmul_supplied_v1;g=lib.native_linux_gfpow_supplied_v1;f.argtypes=[u,u];f.restype=u;g.argtypes=[u,ctypes.c_int64];g.restype=u;return lib,f,g
  arms=[funcs(x) for x in [oldso,so,*cs]];stream=hashlib.sha256()
  for i,(x,y,e) in enumerate(rows):
   want=(mul[x][y],powers[x][e%255]);assert all((f(x,y),g(x,e))==want for _,f,g in arms);stream.update(bytes(want))
  for _,f,g in arms:assert f(256,0)==base.BAD and f(0,256)==base.BAD and g(256,0)==base.BAD and g(1,-2147483649)==base.BAD and g(1,2147483648)==base.BAD
  native=arms[1][0];t=native.native_linux_gf_table_row_supplied_v1;t.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];t.restype=ctypes.c_uint64;old_t=arms[0][0].native_linux_gf_table_row_supplied_v1;old_t.argtypes=t.argtypes;old_t.restype=t.restype;anonymous=[]
  for mode,table in enumerate(tables):
   n=32 if mode==1 else 256;number=256 if mode<2 else 1;digest=hashlib.sha256()
   for j in range(number):
    v=ctypes.create_string_buffer(b'\xa5'*(n+32),n+32);w=ctypes.create_string_buffer(b'\xa5'*(n+32),n+32);assert t(ctypes.addressof(v)+16,n,j,mode)==n and old_t(ctypes.addressof(w)+16,n,j,mode)==n;expect=b'\xa5'*16+table[j*n:(j+1)*n]+b'\xa5'*16;assert v.raw==w.raw==expect;digest.update(v.raw[16:-16])
   assert digest.hexdigest()==pr['actual_HIA_table_rows'][mode]['sha256'];anonymous.append({'anonymous_mode':mode,'calls':number,'digest':digest.hexdigest()})
  needle=b'r4:u64 = const() {"value":4}';assert s.count(needle)==1;wrong=run(comp,input=s.replace(needle,b'r4:u64 = const() {"value":5}'),env={'PATH':''});o=d/'wrong.o';o.write_bytes(wrong);w=d/'wrong.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',w);_,wf,_=funcs(w);assert wf(128,2)!=29 and arms[1][1](128,2)==29
  guard=R/'tests/fixtures/linux_gf_mktables_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:candidate3.so','-o','guard',cwd=d);gr=json.loads(run(d/'guard'));assert gr==pr['actual_guard'] and gr['actual_calls']==22
  report={'schema':'ordinary-gf-scalar-spread-strict-v3','status':'PASS_LOCAL_NUMERIC_SCALAR_CANDIDATE','compiler_sha256':base.COMP,'prior_receipt_sha256':sha(prior.read_bytes()),'original_excerpts_sha256':sha(code),'compact_source_sha256':compact.SOURCE,'compact_object_sha256':compact.OBJ,'candidate_source_sha256':PINS[-1][0],'candidate_object_sha256':PINS[-1][1],'unchanged_table_source_suffix':True,'actual_abi_bytes_equal':True,'actual_abi_sha256':sha((d/'compact.abi').read_bytes()),'static_iterations':hist,'mathematical_exhaustion':{'all_degree_0_through_14_values':32768,'maximum_reduction_rounds':maxround,'all_byte_pairs':65536,'all_byte_squares':256,'coefficient_bound':8,'lane_bits':4},'old_scalar_transcript_sha256':sha(records),'checked_scalar_rows':len(rows),'actual_native_scalar_calls':len(rows)*4,'actual_original_C_scalar_calls':len(rows)*6,'scalar_value_stream_sha256':stream.hexdigest(),'actual_invalid_controls':25,'anonymous_unchanged_row_modes':anonymous,'wrong_polynomial_mutant_object_sha256':sha(wrong),'wrong_polynomial_observed':wf(128,2),'actual_guard':gr,'scope':'Only known ordinary anonymous GF(2^8) scalar arithmetic and pre-existing copied value row interfaces. Original scalar function excerpts, no original generator invocation, no original data symbol/table payload or export machinery emitted, no RAID/ECC/storage/device or actual kernel/system/security or production. Candidate source pure integer operations, no raw code patch. Cost separate.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'rows':len(rows),'native_calls':report['actual_native_scalar_calls'],'C_calls':report['actual_original_C_scalar_calls'],'static_pass':3,'actual_guard_calls':22}))
if __name__=='__main__':main()
