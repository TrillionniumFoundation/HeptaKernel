#!/usr/bin/env python3
"""Exact host-pinned neutral HIA function binding byte adapter and real ordinary host linker verification."""
import argparse,ctypes,importlib.util,json,random,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='0e9a99fcf095a410cc6b1835b30e7e7ea48a2c47b2f986ad83f4bb9f3bfe9575';OBJ='a03e6bf8e5273775d4a3831a6395ee6bb94ebb0ae489ea58032346e78382704d'
PINS={'a':('3f1e94d927981c31eb7d8358a4a95f2e615f71538ad7d79e5772ec5abfc0a62e','dcd07885b99cd01b32c00100519634742842a760d9fe1e841562b5ce23a3c9fa',17),'b':('4f0d2dbef392305e6b9153057a3718cf736ec1271c206fb229bf4ea122c23cd4','883c5fe288a63612fb4d788d0632421d772586ee978d9a28a026d941e04f4a65',29)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_weak_function_binding_v1.hepta').read_bytes();assert sha(source)==SRC
 fix=R/'tests/fixtures/hia_neutral_weak_function_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 rows=[];links=[];reject=[];guards=[];stacks=[];gateobs=[];neg=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);providers={};refs={};fs=[];libs=[]
  for n,(sp,op,val) in PINS.items():
   src=(fix/f'provider_{n}.hepta').read_bytes();assert sha(src)==sp
   first=run(comp,input=src,env={'PATH':''});second=run(comp,input=src,env={'PATH':''});assert first==second and sha(first)==op and len(first)==1256 and first[268]==18
   o=d/f'provider-{n}.o';o.write_bytes(first);providers[n,0]=o
   assert b'FUNC    GLOBAL' in run('readelf','-Ws',o) and b'There are no relocations' in run('readelf','-Wr',o)
   for mode in (0,1):
    ref=d/f'{n}-{mode}.c';ref.write_text('#include <stdint.h>\n'+('__attribute__((weak)) ' if mode else '')+f'uint64_t native_hia_neutral_weak_value_v1(uint64_t x){{return x+{val};}}\n');ro=d/f'{n}-{mode}.ref.o';run('cc','-O2','-ffile-prefix-map='+str(d)+'=.','-c',ref,'-o',ro);refs[n,mode]=ro
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_weak_function_binding_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'-adapter.o');o.write_bytes(obj);so=d/(cold+'-adapter.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,1));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_weak_function_binding_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':11};guards.append(g)
  assert stacks[0]==stacks[1]
  for n in PINS:
   raw=providers[n,0].read_bytes();outputs=[]
   for f in fs:
    inp=ctypes.create_string_buffer(raw,1256);ref=ctypes.create_string_buffer(raw,1256);o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*1256+b'\x6b'*16,1288)
    assert f(inp,1256,ref,1256,ctypes.addressof(o)+16,1256)==1256 and inp.raw==ref.raw==raw and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
    # Full single-bit mismatch for every byte, no execution of malformed object.
    for i in range(1256):
     wrong=bytearray(raw);wrong[i]^=1;buf=ctypes.create_string_buffer(bytes(wrong),1256);out=ctypes.create_string_buffer(b'\xa5'*1256,1256)
     assert f(buf,1256,ref,1256,out,1256)==BAD and out.raw==b'\xa5'*1256;neg+=1
    for il,rl,ol in [(1255,1256,1256),(1257,1256,1256),(1256,1255,1256),(1256,1256,1255)]:
     out=ctypes.create_string_buffer(b'\xa5'*1256,1256);assert f(None,il,None,rl,out,ol)==BAD and out.raw==b'\xa5'*1256;neg+=1
   assert outputs[0]==outputs[1] and [i for i,(x,y) in enumerate(zip(raw,outputs[0])) if x!=y]==[268] and outputs[0][268]==34
   o=d/f'provider-{n}-weak.o';o.write_bytes(outputs[0]);providers[n,1]=o
   assert b'FUNC    WEAK' in run('readelf','-Ws',o) and b'There are no relocations' in run('readelf','-Wr',o)
   rows.append({'fixture':n,'strong_sha256':sha(raw),'weak_sha256':sha(outputs[0]),'single_byte_diff_offset':268,'strong_byte':18,'weak_byte':34})
  # Original native gate explicitly checked without any mutation.
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve())
  for n in PINS:
   for mode in (0,1):
    x=providers[n,mode].read_bytes();code,out,ws,mem=gate_call_guarded(gf,bundle([x]),output_size=320,scratch_size=65536)
    if mode==0:assert code==0
    else:assert code!=0 and out==b'\xa5'*320
    gateobs.append({'fixture':n,'mode':mode,'native_gate_code':code,'output_unchanged':mode==1})
  cases=[('global', [('a',0)],17),('weak',[('b',1)],29),('strong-weak',[('a',0),('b',1)],17),('weak-strong',[('b',1),('a',0)],17),('weak-weak-a',[('a',1),('b',1)],17),('weak-weak-b',[('b',1),('a',1)],29)]
  for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   for label,keys,winner in cases:
    for arm,pool in [('HIA',providers),('C',refs)]:
     exe=d/'compare';run('cc','-std=c11',*opts,'-DEXPECTED='+str(winner),'-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',*[pool[k] for k in keys],'-Wl,-z,noexecstack','-o',exe)
     assert subprocess.run([str(exe)],capture_output=True).returncode==0;links.append({'profile':prof,'label':label,'arm':arm,'winner':winner,'elf_sha256':sha(exe.read_bytes())})
   for arm,pool in [('HIA',providers),('C',refs)]:
    exe=d/'duplicate';r=subprocess.run(['cc',*opts,'-DEXPECTED=17',str(fix/'consumer.c'),str(pool['a',0]),str(pool['b',0]),'-Wl,-z,noexecstack','-o',str(exe)],capture_output=True);assert r.returncode!=0 and not exe.exists() and b'multiple definition' in r.stderr;reject.append({'profile':prof,'arm':arm,'exit':r.returncode})
   exe=d/'wrong';run('cc',*opts,'-DEXPECTED=29','-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',providers['a',0],providers['b',1],'-Wl,-z,noexecstack','-o',exe)
   assert subprocess.run([str(exe)],capture_output=True).returncode==2
 report={'schema':'hia-neutral-weak-function-binding-v1','status':'PASS_HOST_PINNED_NEUTRAL_FUNCTION_ADAPTER_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'adapter_object_sha256':OBJ,'provider_pins':PINS,'provider_observations':rows,'actual_adapter_positive_calls':4,'actual_adapter_no_write_refusals':neg,'static_stack':stacks[0],'guard_profiles':guards,'old_native_gate_receipt':gr,'old_native_gate_observations':gateobs,'actual_host_comparison_runs':links,'actual_host_numeric_calls':len(links)*4102,'actual_duplicate_strong_rejections':reject,'actual_wrong_expected_rejections':3,'scope':'Two exact host-pinned anonymous ordinary pure HIA functions; separate HIA byte-copy adapter compares supplied exact reference and writes one ELF symbol binding byte. Caller owns reference identity; no HIA authentication or general object admission. Actual host linker behavior, including observed implementation-specific weak/weak order, only. Current native compiler grammar and original native prelink unchanged; no original Linux weak functions, kernel, production, arbitrary malformed object execution.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_adapter_no_write_refusals','actual_host_numeric_calls','old_native_gate_observations')}))
if __name__=='__main__':main()
