#!/usr/bin/env python3
"""Actual HIA-generated neutral immutable data-only ET_REL; separate prototype, no compiler grammar change."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import hia_disjoint_ordinary_abi_envelope_v1 as abi
COMP=abi.COMP;sha=abi.sha;run=abi.run;SOURCE='f75a3a4f7cf23b954c8328c4f4dc7c811264418e4e0b66e979538e6728cb1320';OBJ='f8602bc67c958f24d6a11b21f548fb0e785f56a528d1728f5df37c899720c1b7';BAD=1<<63
def inspect(raw,data,neutral_only=True):
 assert raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 h=struct.unpack_from('<HHIQQQIHHHHHH',raw,16)
 assert (h[0],h[1],h[2],h[3],h[4],h[7],h[9],h[10])==(1,62,1,0,0,64,0,64)
 shoff,n,si=h[5],h[11],h[12];assert shoff+n*64<=len(raw)
 secs=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*64) for i in range(n)]
 def payload(idx):
  x=secs[idx];assert x[4]+x[5]<=len(raw);return raw[x[4]:x[4]+x[5]]
 def name_at(buf,off):return buf[off:buf.index(0,off)].decode()
 names=[name_at(payload(si),s[0]) for s in secs];assert len(names)==len(set(names))
 by={name:i for i,name in enumerate(names)}
 sym=secs[by['.symtab']];strings=payload(sym[6]);symbols=[]
 for i in range(0,sym[5],24):
  name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',payload(by['.symtab']),i)
  if name_at(strings,name)=='__ordinary_rodata':
   assert info==0x11 and other==0 and val==0 and size==256
   section=secs[shndx];assert names[shndx]=='.rodata' and section[2]==2 and payload(shndx)[val:val+size]==data
   symbols.append({'name':'__ordinary_rodata','type':'OBJECT','binding':'GLOBAL','section':'.rodata','size':size,'value':val,'flags':section[2],'align':section[8],'bytes_sha256':sha(data)})
 assert len(symbols)==1
 if neutral_only:
  assert len(raw)==824 and set(names)=={'','.rodata','.symtab','.strtab','.shstrtab','.note.GNU-stack'} and n==6 and shoff==440 and payload(by['.rodata'])==data and secs[by['.note.GNU-stack']][2]==0
  assert not any(s[1] in (4,9) for s in secs)
  assert sec_nonexec(names,secs)
 return {'sections':names,'object_bytes':len(raw),'object_sha256':sha(raw),'data_symbol':symbols[0]}
def sec_nonexec(names,secs):
 return all(not(s[2]&4) for s in secs)
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();core=a.core_compiler.resolve();assert sha(comp.read_bytes())==COMP
 source=(R/'src/hia_neutral_rodata_object_v1.hepta').read_bytes();assert sha(source)==SOURCE and run(sys.executable,R/'tools/author_hia_neutral_rodata_object_v1.py','--check').decode().strip()==SOURCE
 up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objects=[];libraries=[]
  for name in ('cold-a','cold-b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ
   o=d/f'{name}.o';o.write_bytes(obj);objects.append(o);so=d/f'{name}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   libraries.append(so)
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_rodata_object_v1'}
  stacks=[sm.analyze(so,4) for so in libraries];assert stacks[0]==stacks[1] and stacks[0]['engineering_pass']==1
  libs=[ctypes.CDLL(str(s)) for s in libraries];fs=[]
  for l in libs:
   f=l.native_hia_neutral_rodata_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;fs.append(f)
  fixture=R/'tests/fixtures/hia_neutral_rodata_object_v1/consumer.c';(d/'consumer.c').write_bytes(fixture.read_bytes());profiles=[]
  for idx,data in enumerate(patterns):
   outputs=[]
   for f in fs:
    inp=ctypes.create_string_buffer(b'\x73'*16+data+b'\x8c'*16,288);out=ctypes.create_string_buffer(b'\xc1'*16+b'\xa5'*824+b'\x9d'*16,856)
    assert f(ctypes.addressof(inp)+16,256,ctypes.addressof(out)+16,824)==824 and inp.raw==b'\x73'*16+data+b'\x8c'*16 and out.raw[:16]==b'\xc1'*16 and out.raw[-16:]==b'\x9d'*16
    outputs.append(out.raw[16:-16])
   assert outputs[0]==outputs[1]
   raw=outputs[0];metadata=inspect(raw,data);o=d/f'data-{idx}.o';o.write_bytes(raw)
   assert b'There are no relocations' in run('readelf','-Wr',o) and not run('nm','-u',o).strip()
   assert b'OBJECT  GLOBAL' in run('readelf','-Ws',o)
   (d/'expected.bin').write_bytes(data)
   (d/'reference.c').write_text('const unsigned char __ordinary_rodata[256] = {'+','.join(map(str,data))+'};\n')
   c_results=[]
   for cname,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
    ref=d/f'{idx}-{cname}-reference.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','reference.c','-o',ref,cwd=d)
    reference=inspect(ref.read_bytes(),data,False);assert reference['data_symbol']['bytes_sha256']==metadata['data_symbol']['bytes_sha256']
    co=d/f'{idx}-{cname}-consumer.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','consumer.c','-o',co,cwd=d)
    results=[]
    for arm,obj in [('HIA_DATA',o),('C_DATA',ref)]:
     exe=d/f'{idx}-{cname}-{arm}';run('cc',*opts,co,obj,'-Wl,-z,noexecstack','-o',exe,cwd=d)
     child=subprocess.run([str(exe)],capture_output=True);assert child.returncode==0
     results.append({'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0});exe.unlink()
    c_results.append({'profile':cname,'reference_object_metadata':reference,'consumer_object_sha256':sha(co.read_bytes()),'actual_values_compared_per_arm':256,'runs':results});ref.unlink();co.unlink()
   # Actual wrong data byte control, valid ELF still links but value comparator refuses.
   wrong=bytearray(raw);wrong[64]^=1;wo=d/'wrong.o';wo.write_bytes(wrong)
   co=d/'wrong-consumer.o';run('cc','-O2','-ffile-prefix-map='+str(d)+'=.','-c','consumer.c','-o',co,cwd=d)
   exe=d/'wrong-consumer';run('cc',co,wo,'-Wl,-z,noexecstack','-o',exe,cwd=d);child=subprocess.run([str(exe)],capture_output=True);assert child.returncode==2
   # Metadata-only wrong size control: never link or execute this object.
   bad=bytearray(raw);struct.pack_into('<Q',bad,360,255)
   try:inspect(bytes(bad),data);raise RuntimeError('wrong symbol size accepted')
   except AssertionError:pass
   profiles.append({'pattern':idx,'input_sha256':sha(data),'actual_hia_output_metadata':metadata,'cold_output_identical':True,'actual_external_C_profiles':c_results,'actual_wrong_data_exit':child.returncode,'wrong_size_metadata_rejected':True})
  for f in fs:
   inp=ctypes.create_string_buffer(256);out=ctypes.create_string_buffer(b'\xa5'*824,824)
   for il,ol in [(255,824),(257,824),(256,823),(256,825),(0,824),(256,0)]:
    assert f(inp,il,out,ol)==BAD and out.raw==b'\xa5'*824
  guard=R/'tests/fixtures/hia_neutral_rodata_object_v1/guard.c';guards=[]
  for so in libraries:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',guard,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':8};guards.append(g)
  # Existing native callable metadata gate remains unchanged and rejects data-only object;
  # no claiming it already admits this new neutral object format.
  (d/'gate').mkdir();lg,gf,gater=gate32.load_gate(d/'gate',core)
  obj=(d/'data-2.o').read_bytes();code,answer,scratch,mem=gate_call_guarded(gf,bundle([obj]),output_size=320,scratch_size=65536)
  assert code!=0 and answer==b'\xa5'*320
  report={'schema':'hia-neutral-rodata-object-v1','status':'PASS_NEUTRAL_DATA_OBJECT_EMISSION_ONLY','compiler_sha256':COMP,'emitter_source_sha256':SOURCE,'emitter_object_sha256':OBJ,'emitter_cold_objects_equal':True,'strict_static':stacks[0],'actual_hia_data_object_profiles':profiles,'actual_hia_emitter_calls':8,'actual_external_C_runs':24,'actual_external_C_numeric_values_compared':24*256,'guard_profiles':guards,'actual_guard_calls':12,'actual_guard_fault_controls':16,'malformed_shape_refusals':12,'actual_existing_native_prelink32_data_only_reject':{'code':code,'output_unchanged':True,'gate_receipt':gater},'consumer_source_sha256':sha(fixture.read_bytes()),'guard_source_sha256':sha(guard.read_bytes()),'scope':'Independent ordinary HIA executable writes fixed neutral immutable 256-byte payload into actual data-only ELF64 x86-64 ET_REL, GLOBAL OBJECT neutral symbol, .rodata A non-W/X. This is a separate HIA byte-emitter prototype, not native compiler data syntax, replacing any original Linux symbol, weak symbol production, existing prelink admission or actual kernel. Direct external C host consumers read the actual neutral HIA-produced object. General data producer/loader/linker adoption remains HOLD.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_hia_emitter_calls','actual_external_C_runs','actual_external_C_numeric_values_compared','actual_existing_native_prelink32_data_only_reject')}))
if __name__=='__main__':main()
