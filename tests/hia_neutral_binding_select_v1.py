#!/usr/bin/env python3
"""Neutral numerical binding precedence, separate from existing native callable gate."""
import argparse,ctypes,hashlib,importlib.util,itertools,json,random,struct,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BASE=1<<63
SRC='96ba56736b5649e6c1f452c71bdcd770679c39481ccb69af4d3a5b6c671cc556';OBJ='9ff6860c30b27cadfb0091429aafba15344f305f8a35e14ab5baef2aa2347d5b'
def oracle(row):
 if not row:return BASE+3
 if len(row)>16 or any(x not in (1,2) for x in row):return BASE+1
 if row.count(1)>1:return BASE+2
 return row.index(1) if 1 in row else 0
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_binding_select_v1.hepta').read_bytes();assert sha(source)==SRC
 fix=R/'tests/fixtures/hia_neutral_binding_select_v1';rng=random.Random(20261224)
 rows=[bytes(v) for n in range(10) for v in itertools.product((0,1,2),repeat=n)]
 rows += [bytes(v) for v in itertools.product((1,2),repeat=16)]
 rows += [rng.randbytes(rng.randrange(1,19)) for _ in range(4096)]
 rows += [bytes([1])*17,bytes([2])*17]
 digest=hashlib.sha256();counts={};libs=[];fs=[];cfs=[];guards=[];stacks=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_binding_select_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,1));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_binding_select_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':14,'guard_faults':5};guards.append(g)
  assert stacks[0]==stacks[1]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   so=d/(name+'.so');run('cc','-std=c11',*opts,'-fPIC','-shared','-ffile-prefix-map='+str(d)+'=.',fix/'reference.c','-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.neutral_select;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;cfs.append((name,f,sha(so.read_bytes())))
  for row in rows:
   want=oracle(row);counts[str(want)]=counts.get(str(want),0)+1;digest.update(struct.pack('<BQ',len(row),want));digest.update(row)
   for f in fs+[x[1] for x in cfs]:
    b=ctypes.create_string_buffer(row,max(1,len(row)));assert f(b,len(row))==want and b.raw[:len(row)]==row
  # Compile independent wrong selection (prefer last weak) to demonstrate meaningful value control.
  wrong=source.replace(b'branch ae advance(ai,an,aj,ag,aj,ad) advance(ai,an,aj,ag,aw,ad)',b'branch ae advance(ai,an,aj,ag,aj,ad) advance(ai,an,aj,ag,aj,ad)');assert wrong!=source
  obj=run(comp,input=wrong,env={'PATH':''});o=d/'wrong.o';o.write_bytes(obj);so=d/'wrong.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
  ll=ctypes.CDLL(str(so));f=ll.native_hia_neutral_binding_select_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;row=b'\x02\x02';b=ctypes.create_string_buffer(row,2);assert oracle(row)==0 and f(b,2)==1
 report={'schema':'hia-neutral-binding-select-v1','status':'PASS_NEUTRAL_NUMERIC_BINDING_SELECTION_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'object_sha256':OBJ,'strict_static':stacks[0],'guard_profiles':guards,'rows':len(rows),'actual_HIA_calls':len(rows)*2,'actual_C_calls':len(rows)*3,'C_profile_sha256':{x[0]:x[2] for x in cfs},'outcome_counts':counts,'corpus_sha256':digest.hexdigest(),'compiled_wrong_weak_selection_object_sha256':sha(obj),'scope':'Anonymous numerical binding tags 1 GLOBAL/2 WEAK, at most16, invalid tag before duplicate-global, first weak order observed on prior neutral GNU ld fixture. This is independent HIA value selector, not ELF parsing, native prelink, actual original Linux symbols or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','rows','actual_HIA_calls','actual_C_calls')}))
if __name__=='__main__':main()
