#!/usr/bin/env python3
"""Actual original/compact neutral fixed-format data-only object shape check; no admission or loader."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_rodata_object_v1 as fixed
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha
PINS={
 'hia_neutral_rodata_check_v1':('5f828e6cde03d23979196fad2e803129114a1edf78a91b66e46b64f81d4ee2a6','b5e053caa0cf70ebdd4b3db0087fa9b212a53bca5996e06bfad74d7a9a197633'),
 'hia_neutral_rodata_check_compact_v1':('ebe2bebbc877da0e49325102f1e061534f745bc345b5844da8f21823235fbf25','5b8cb2d2aaaa64ed8136b4e3c65f0b7196e5242a2b70913dfbc6f52589e1606d'),
 'hia_neutral_rodata_bounded_v1':('f2a19950c28547d1b337b060348020fa65540b86a440b9b057aaf0fe6dc04dd2','ac022ce63a8d9cbff34930b6c35219370eb0de4f25e998b1765fdc32066b4ed0'),
 'hia_neutral_rodata_binding_v1':('343672f9b7a2a18e8fb85cf508e7e4a79d9bb288ccaa5841b65afaea21110665','651dc055641546ed452f0baefaba16c15ea9edbda097b278f0b7459dcd429f44')}
def oracle(raw,template):
 if len(raw)!=824:return 1
 a,b=struct.unpack_from('<Q',raw,360)[0],struct.unpack_from('<Q',raw,536)[0]
 if a!=b or a>256 or raw[348] not in (17,33) or (raw[348]==33 and a!=256):return 2
 # Independent reference from actual separate producer's valid fixed-256 data object.
 skip={348,*range(360,368),*range(536,544),*range(64,320)}
 if any(raw[i]!=template[i] for i in range(824) if i not in skip):return 2
 if any(raw[64+a:320]):return 3
 return 0
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 rng=random.Random(20261224);patterns=[bytes(256),bytes(range(256)),rng.randbytes(256)]
 counters={str(k):0 for k in range(4)};digest=__import__('hashlib').sha256();guards=[];stacks={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[];functions={}
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for name,(srcpin,objpin) in PINS.items():
   source=(R/'src'/(name+'.hepta')).read_bytes();assert sha(source)==srcpin and run(sys.executable,R/'tools'/('author_'+name+'.py'),'--check').decode().strip()==srcpin
   fs=[];obs=[]
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==objpin
    o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
    if 'check' in name:
     f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]
     sm.NAMES={'native_'+name};obs.append(sm.analyze(so,11))
     gx=d/(name+cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-DCHECK=native_'+name,'-ffile-prefix-map='+str(d)+'=.',R/'tests/fixtures/hia_neutral_rodata_check_v1/guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
     rr=subprocess.run([str(gx)],capture_output=True)
     assert rr.returncode==0,(name,rr.returncode,rr.stderr)
     g=json.loads(rr.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':14,'guard_faults':8};guards.append({'name':name,'cold':cold,**g})
    else:f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2+([ctypes.c_uint64] if 'binding' in name else [])
    fs.append(f)
   if obs:assert obs[0]==obs[1];stacks[name]=obs[0]
   functions[name]=fs
  assert stacks['hia_neutral_rodata_check_v1']['engineering_hold']==1 and stacks['hia_neutral_rodata_check_compact_v1']['engineering_pass']==1
  def emit(name,data,mode=0):
   out=[];inp=ctypes.create_string_buffer(data,max(1,len(data)))
   for f in functions[name]:
    b=ctypes.create_string_buffer(824);args=[inp,len(data),b,824]+([mode] if 'binding' in name else []);assert f(*args)==824;out.append(b.raw)
   assert out[0]==out[1];return out[0]
  template=emit('hia_neutral_rodata_bounded_v1',patterns[1])
  def check(raw):
   want=oracle(raw,template);counters[str(want)]+=1
   for name in ('hia_neutral_rodata_check_v1','hia_neutral_rodata_check_compact_v1'):
    for f in functions[name]:
     b=ctypes.create_string_buffer(raw,max(1,len(raw)));assert f(b,len(raw))==want and b.raw[:len(raw)]==raw
   digest.update(struct.pack('<II',len(raw),want));digest.update(raw)
   return want
  for p in patterns:
   for n in range(257):assert check(emit('hia_neutral_rodata_bounded_v1',p[:n]))==0
   for mode in (0,1):assert check(emit('hia_neutral_rodata_binding_v1',p,mode))==0
  # Complete one-bit mutations of fixed and empty objects. Includes legal payload bits,
  # legal binding transition (if fixed 256) and all metadata/padding refusal domains.
  for base in [template,emit('hia_neutral_rodata_bounded_v1',b'')]:
   for i in range(824):
    for bit in range(8):
     z=bytearray(base);z[i]^=1<<bit;check(bytes(z))
  # Every tail position, and actual independently changed length metadata-pair behavior.
  for n in range(256):
   base=emit('hia_neutral_rodata_bounded_v1',patterns[0][:n])
   for at in (n,255):
    z=bytearray(base);z[64+at]=1;assert check(bytes(z))==3
  for n in (0,1,255,256,257,2**64-1):
   for m in (0,1,255,256,257,2**64-1):
    z=bytearray(template);struct.pack_into('<Q',z,360,n);struct.pack_into('<Q',z,536,m);check(bytes(z))
  for n in (0,1,63,823,825,1024):assert check(bytes(n))==1
 report={'schema':'hia-neutral-rodata-check-v1','status':'PASS_COMPACT_ONLY_OLD_STRICT_HOLD','compiler_sha256':abi.COMP,'source_object_pins':PINS,'static_profiles':stacks,'actual_guard_profiles':guards,'row_outcome_counts':counters,'total_rows':sum(counters.values()),'actual_native_check_calls':4*sum(counters.values()),'corpus_ordered_sha256':digest.hexdigest(),'scope':'Independent shape-only verifier for anonymous ordinary neutral fixed-envelope read-only data object schema already emitted by separate HIA candidates. No integrity/authentication claim; payload arbitrary. No actual Linux data symbols, loader, native callable prelink or production. Original short-circuit checker strict static HOLD retained; compact aggregation has identical output and original fixed-shape rejection precedence, no production selection.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','total_rows','actual_native_check_calls','row_outcome_counts')}))
if __name__=='__main__':main()
