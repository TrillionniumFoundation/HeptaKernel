#!/usr/bin/env python3
"""Separate HIA emulator-produced neutral weak/global immutable data object, ordinary host linker only."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_rodata_object_v1 as old
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='343672f9b7a2a18e8fb85cf508e7e4a79d9bb288ccaa5841b65afaea21110665';OBJ='651dc055641546ed452f0baefaba16c15ea9edbda097b278f0b7459dcd429f44'
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_rodata_binding_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_rodata_binding_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
 rows=[];links=[];rejects=[];guards=[];invalid=[];wrong=[];stacks=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[];fs=[];objects={};refs={}
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_rodata_binding_v1'}
  for name in ('cold-a','cold-b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(name+'.o');o.write_bytes(obj);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,4));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_rodata_binding_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2+[ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(name+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',R/'tests/fixtures/hia_neutral_rodata_binding_v1/guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':8};guards.append(g)
  assert stacks[0]==stacks[1]
  for idx,data in enumerate(patterns):
   for mode in (0,1):
    buf=ctypes.create_string_buffer(data,256);outputs=[]
    for f in fs:
     out=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*824+b'\x6b'*16,856)
     assert f(buf,256,ctypes.addressof(out)+16,824,mode)==824 and buf.raw==data and out.raw[:16]==b'\x73'*16 and out.raw[-16:]==b'\x6b'*16;outputs.append(out.raw[16:-16])
    assert outputs[0]==outputs[1];raw=outputs[0];assert raw[348]==17+16*mode
    norm=bytearray(raw);norm[348]=17;old.inspect(bytes(norm),data)
    name=f'{idx}-{mode}';o=d/(name+'.hia.o');o.write_bytes(raw);objects[idx,mode]=o
    assert (b'OBJECT  WEAK' if mode else b'OBJECT  GLOBAL') in run('readelf','-Ws',o)
    assert not run('nm','-u',o).strip() and b'There are no relocations' in run('readelf','-Wr',o)
    ref=d/(name+'.ref.c');ref.write_text(('__attribute__((weak)) ' if mode else '')+'const unsigned char __ordinary_rodata[256]={'+','.join(map(str,data))+'};\n');ro=d/(name+'.ref.o');run('cc','-O2','-ffile-prefix-map='+str(d)+'=.','-c',ref,'-o',ro);refs[idx,mode]=ro
    assert (b'OBJECT  WEAK' if mode else b'OBJECT  GLOBAL') in run('readelf','-Ws',ro)
    rows.append({'pattern':idx,'mode':mode,'binding':'WEAK' if mode else 'GLOBAL','hia_object_sha256':sha(raw),'ref_object_sha256':sha(ro.read_bytes()),'data_sha256':sha(data)})
  consumer=R/'tests/fixtures/hia_neutral_rodata_object_v1/consumer.c';(d/'consumer.c').write_bytes(consumer.read_bytes())
  # Independently link HIA-produced data objects and original-C-produced neutral data objects.
  # Two WEAK definitions use GNU ld link-order behavior, not a portable semantic promise.
  cases=[('global-only',[(2,0)],2),('weak-only',[(3,1)],3),('strong-then-weak',[(2,0),(3,1)],2),('weak-then-strong',[(3,1),(2,0)],2),('weak-weak-forward',[(2,1),(3,1)],2),('weak-weak-reverse',[(3,1),(2,1)],3)]
  for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   for label,keys,winner in cases:
    (d/'expected.bin').write_bytes(patterns[winner])
    co=d/'consumer.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','consumer.c','-o',co,cwd=d)
    for arm,pool in [('HIA_DATA',objects),('C_DATA',refs)]:
     exe=d/'compare';run('cc',*opts,co,*[pool[k] for k in keys],'-Wl,-z,noexecstack','-o',exe)
     assert subprocess.run([str(exe)],capture_output=True).returncode==0
     links.append({'profile':prof,'label':label,'arm':arm,'winner':winner,'elf_sha256':sha(exe.read_bytes())})
   for arm,pool in [('HIA_DATA',objects),('C_DATA',refs)]:
    exe=d/'duplicate';r=subprocess.run(['cc',*opts,str(co),str(pool[2,0]),str(pool[3,0]),'-Wl,-z,noexecstack','-o',str(exe)],capture_output=True);assert r.returncode!=0 and not exe.exists() and b'multiple definition' in r.stderr
    rejects.append({'profile':prof,'arm':arm,'exit':r.returncode,'no_output':True})
   (d/'expected.bin').write_bytes(patterns[3]);run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','consumer.c','-o',co,cwd=d)
   exe=d/'wrong';run('cc',*opts,co,objects[2,0],objects[3,1],'-Wl,-z,noexecstack','-o',exe)
   assert subprocess.run([str(exe)],capture_output=True).returncode==2;wrong.append(prof)
  for f in fs:
   for il,ol,mode in [(255,824,0),(256,823,1),(256,824,2),(256,824,2**64-1)]:
    o=ctypes.create_string_buffer(b'\xa5'*824,824)
    assert f(None,il,o,ol,mode)==BAD and o.raw==b'\xa5'*824;invalid.append([il,ol,mode])
 report={'schema':'hia-neutral-rodata-binding-v1','status':'PASS_NEUTRAL_WEAK_GLOBAL_DATA_OBJECT_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'object_sha256':OBJ,'strict_static':stacks[0],'actual_hia_data_emissions':len(rows)*2,'data_object_observations':rows,'actual_C_link_run_observations':links,'actual_C_link_runs':len(links),'actual_values_compared':len(links)*256,'duplicate_strong_rejections':rejects,'actual_wrong_expected_rejections':wrong,'actual_invalid_refusals':invalid,'guard_profiles':guards,'scope':'Separate HIA executable produces anonymous ordinary immutable GLOBAL or WEAK data-only ELF64 ET_REL. Actual ordinary host linker precedence checked versus independent C data providers. GNU ld weak/weak tie is observed implementation-specific order. Not native HIA data/weak function compiler grammar, actual Linux symbols, actual kernel, prelink profile or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_hia_data_emissions','actual_C_link_runs','actual_values_compared')}))
if __name__=='__main__':main()
