#!/usr/bin/env python3
"""Exhaustive exact bounded neutral layout predicate, extracted from prior verified HIA image writer."""
import argparse,ctypes,hashlib,importlib.util,itertools,json,random,struct,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
from hia_neutral_i386_layout_image_v1 import legal
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='afbc8a23bf419856f8512916cebd301334b5c41b3fcb5dd400334e201dcc9cc1';OBJ='99f3f8b18fb01a44a8524cc650bd39541d0f5b20857289641f3512de0ed65f7b'
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_i386_layout_validate_v1.hepta').read_bytes();assert sha(source)==SRC
 prior=(R/'src/hia_neutral_i386_layout_image_v1.hepta').read_bytes();assert sha(prior)=='6a9663b2b8a40cdf0a7feed98ee8da90b195cdd9641c0ed33601f8a9fd9bd889';assert source[source.index(b'fn read4('):]==prior[prior.index(b'fn read4('):prior.index(b'fn copy_layout(')]
 fix=R/'tests/fixtures/hia_neutral_i386_layout_validate_v1';rng=random.Random(20261224)
 domain=range(192,1009,16);full=list(itertools.product(domain,repeat=3));assert len(full)==52**3
 boundaries=[0,1,191,192,193,208,319,320,975,976,992,1008,1024,0xfffffffc,0xffffffff]
 extra=list(itertools.product(boundaries,repeat=3))+[tuple(rng.getrandbits(32) for _ in range(3)) for _ in range(4096)]
 libs=[];fs=[];cfs=[];guards=[];stacks=[];digest=hashlib.sha256();counts=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_layout_validate_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,3));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_layout_validate_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':14,'guard_faults':5};guards.append(g)
  assert stacks[0]==stacks[1]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   so=d/(name+'.so');run('cc','-std=c11',*opts,'-fPIC','-shared','-ffile-prefix-map='+str(d)+'=.',fix/'reference.c','-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.neutral_layout;f.argtypes=[ctypes.c_uint32]*3;f.restype=ctypes.c_uint64;cfs.append((name,f,sha(so.read_bytes())))
  for name,rows in [('all_aligned_positions',full),('additional_boundary_and_random',extra)]:
   good=bad=0
   for row in rows:
    want=(row[0]|(row[1]<<16)|(row[2]<<32)) if legal(row) else BAD;raw=struct.pack('<III',*row);i=ctypes.create_string_buffer(raw,12)
    assert all(f(i,12)==want for f in fs) and all(f(*row)==want for _,f,_ in cfs) and i.raw==raw;digest.update(raw+struct.pack('<Q',want))
    if want==BAD:bad+=1
    else:good+=1
   counts.append({'partition':name,'rows':len(rows),'accepted':good,'rejected':bad})
  for f in fs:
   for n in (0,1,11,13,2**64-1):assert f(None,n)==BAD
 report={'schema':'hia-neutral-i386-layout-validate-v1','status':'PASS_EXHAUSTIVE_FINITE_NEUTRAL_LAYOUT_PREDICATE_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'object_sha256':OBJ,'exact_prior_layout_source_sha256':sha(prior),'extracted_read4_and_validate_layout_unchanged':True,'static_stack':stacks[0],'guard_profiles':guards,'actual_HIA_calls':2*(len(full)+len(extra)),'actual_C_calls':3*(len(full)+len(extra)),'actual_C_profiles':{n:h for n,_,h in cfs},'partitions':counts,'corpus_sha256':digest.hexdigest(),'invalid_length_refusals':10,'scope':'Exact prior bounded neutral HIA layout predicate extracted unchanged, standalone 12-byte wrapper. Exhaustive all 52^3 aligned positions and extra boundary/random, independent C and Python interval oracle. No extra image execution, arbitrary linker, original Linux or actual kernel.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_calls','actual_C_calls','partitions')}))
if __name__=='__main__':main()
