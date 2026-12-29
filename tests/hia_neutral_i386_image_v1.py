#!/usr/bin/env python3
"""Fixed ordinary synthetic i386 user-mode image composed by HIA, independent GNU ld reference."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
from hia_neutral_i386_chain_object_v1 import inspect as inspect_chain
from hia_neutral_i386_call_object_v1 import inspect as inspect_call
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU;MASK=(1<<32)-1
SRC='7f7e2fe4cf7285d64a25e8520c9459d669cbdb85bd033ed1d5bdff2c9dd230a8';OBJ='30bfac2ba73eadcc85b01d08b68b0c79593cf3a34db27867719821c54095bb1c'
def model(program,x):
 for tag,v in program:
  if tag==0:x=(x+v)&MASK
  elif tag==1:x^=v
  elif tag==2:x&=v
  elif tag==3:x|=v
  elif tag==4:x=(x-v)&MASK
  else:raise ValueError(tag)
 return x
def inspect_image(raw,base):
 assert len(raw)==4352 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(2,3,1,base+128,52,0,0,52,32,2,0,0,0)
 assert struct.unpack_from('<IIIIIIII',raw,52)==(1,0,base,base,512,512,5,4096)
 assert struct.unpack_from('<IIIIIIII',raw,84)==(1,4096,base+4096,base+4096,256,256,4,4096)
 assert raw[116:128]==bytes(12) and raw[187:256]==bytes(69) and raw[277:288]==bytes(11) and raw[373:384]==bytes(11) and raw[410:4096]==bytes(4096-410)
 for at,target in [(134,256),(157,384),(264,288)]:
  disp=struct.unpack_from('<i',raw,at)[0];assert at+4+disp==target
 assert struct.unpack_from('<I',raw,399)[0]==base+4096
 return {'image_sha256':sha(raw),'entry':base+128,'rx_file_bytes':512,'ro_file_bytes':256,'relocation_fields':[struct.unpack_from('<I',raw,at)[0] for at in (134,157,264,399)]}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_image_v1';source=(R/'src/hia_neutral_i386_image_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_image_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);specs=[joint.SCENARIOS[0],joint.SCENARIOS[1]]
 for n in (0,1,8,16):specs.append({'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)],'call':rng.getrandbits(32),'data':rng.randbytes(256)})
 libs=[];fs=[];guards=[];stacks=[];rows=[];negative=[];refs=[];emitters={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_image_v1'}
  sos=[]
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,10));assert stacks[-1]['engineering_pass']==1;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_image_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  for key in ('chain','call','dataref','data'):
   name,sp,op=joint.PINS[key];src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];emitters[key]=f
  drasm=d/'drasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',drasm);drbin=d/'dr.bin';run('objcopy','-O','binary','--only-section=.text',drasm,drbin)
  def emit_image(base,payload):
   out=[];inp=ctypes.create_string_buffer(payload,396)
   for f in fs:
    b=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*4352+b'\x6b'*16,4384)
    assert f(base,inp,396,ctypes.addressof(b)+16,4352)==4352 and inp.raw==payload and b.raw[:16]==b'\x73'*16 and b.raw[-16:]==b'\x6b'*16;out.append(b.raw[16:-16])
   assert out[0]==out[1];return out[0]
  for idx,spec in enumerate(specs):
   paths={}
   for key,f in emitters.items():
    n={'chain':508,'call':552,'dataref':544,'data':664}[key];o=ctypes.create_string_buffer(n)
    if key=='chain':
     data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,max(1,len(data)));args=[len(spec[key]),inp if data else None,len(data),o,n]
    elif key=='call':args=[spec[key],o,n]
    elif key=='dataref':args=[o,n]
    else:
     inp=ctypes.create_string_buffer(spec[key],256);args=[inp,256,o,n]
    assert f(*args)==n;obj=o.raw
    if key=='chain':inspect_chain(obj,spec[key])
    elif key=='call':inspect_call(obj,spec[key])
    elif key=='dataref':dataref.inspect(obj,drbin.read_bytes())
    else:assert obj[64:320]==spec[key]
    p=d/(key+'.o');p.write_bytes(obj);paths[key]=p
   expect_call=model(spec['chain'],7)^spec['call'];expect_data=spec['data'][255]
   payload=struct.pack('<II',expect_call,expect_data)+paths['call'].read_bytes()[64:85]+paths['chain'].read_bytes()[64:149]+paths['dataref'].read_bytes()[64:90]+spec['data'];assert len(payload)==396
   if idx==0:(d/'input.bin').write_bytes(payload)
   start=d/'start.o';run('cc','-m32','-DEXPECT_CALL='+hex(expect_call),'-DEXPECT_DATA='+hex(expect_data),'-c',fix/'start.S','-o',start)
   for bi,base in enumerate((0x08048000,0x10000000)):
    raw=emit_image(base,payload);meta=inspect_image(raw,base);image=d/'hla.elf';image.write_bytes(raw);image.chmod(0o755)
    r=subprocess.run([str(qemu),str(image)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    if idx==0:(d/('a.bin' if bi==0 else 'b.bin')).write_bytes(raw)
    script=d/'layout.ld';script.write_text(f'''OUTPUT_FORMAT(elf32-i386)
ENTRY(_start)
PHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}
SECTIONS {{
 . = {base+128}; .start : {{ start.o(.text) }} :text
 . = {base+256}; .call : {{ call.o(.text) }} :text
 . = {base+288}; .chain : {{ chain.o(.text) }} :text
 . = {base+384}; .dataref : {{ dataref.o(.text) }} :text
 . = {base+4096}; .rodata : {{ data.o(.rodata) }} :data
 /DISCARD/ : {{ *(.note.GNU-stack) }}
}}
''')
    ref=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o','call.o','chain.o','dataref.o','data.o',cwd=d)
    r=subprocess.run([str(qemu),str(ref)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    for off,n in [(128,59),(256,21),(288,85),(384,26),(4096,256)]:
     try:actual=extract(ref,base+off,n)
     except Exception:
      print('diagnostic',hex(base),off,n,run('readelf','-SW',ref).decode());raise
     assert raw[off:off+n]==actual
    refs.append({'scenario':idx,'base':base,'gnu_ld_reference_sha256':sha(ref.read_bytes()),'five_ranges_identical':True,'reference_exit':0});rows.append({'scenario':idx,'base':base,'chain':spec['chain'],'call_xor':spec['call'],'data_sha256':sha(spec['data']),'input_sha256':sha(payload),'image_exit':0,**meta})
    if idx==0:
     wrong=bytearray(payload);wrong[0]^=1;badraw=emit_image(base,bytes(wrong));bad=d/'wrong.elf';bad.write_bytes(badraw);bad.chmod(0o755)
     assert subprocess.run([str(qemu),str(bad)],capture_output=True).returncode==2;negative.append({'base':base,'type':'wrong_test_expected_value','exit':2})
     mutated=bytearray(raw);mutated[134]^=1
     try:inspect_image(bytes(mutated),base);raise RuntimeError('wrong relocation accepted')
     except AssertionError:pass
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':8};guards.append(g)
  for f in fs:
   for base,inlen,outlen in [(0,396,4352),(0x10001000,396,4352),(0x08048000,395,4352),(0x08048000,397,4352),(0x08048000,396,4351),(0x08048000,396,4353)]:
    o=ctypes.create_string_buffer(b'\xa5'*4352,4352);assert f(base,None,inlen,o,outlen)==BAD and o.raw==b'\xa5'*4352
 report={'schema':'hia-neutral-i386-image-v1','status':'PASS_FIXED_NEUTRAL_HIA_LINKED_USERMODE_IMAGE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'static_stack':stacks[0],'actual_guard_profiles':guards,'actual_HIA_generated_images':2*len(rows),'actual_HIA_image_qemu_runs':len(rows),'actual_GNU_ld_reference_qemu_runs':len(refs),'actual_test_assertions_per_image':2,'actual_existing_text_data_range_comparisons':len(rows)*5,'images':rows,'reference_observations':refs,'negative_observations':negative,'malformed_no_write_refusals':12,'wrong_relocation_metadata_only_refusals':2,'initial_harness_history':'GNU assembler relaxed small compare immediates to a shorter form; independent reference now explicitly emits the intended fixed cmp eax,imm32 form, unchanged HIA source/object and test semantics.','scope':'Fixed anonymous user-mode i386 synthetic ELF32 ET_EXEC image writer. Source code/data slices only from prior exact neutral HIA emitters with host identity/shape verification, two explicitly bounded base layouts, four known relocation fields and two test expected constants. Actual QEMU executes HIA-written image directly, no GNU ld for that image, with ordinary freestanding test exit only. Independently GNU ld links same fixtures and all five code/data byte ranges match. Not arbitrary executable admission/authentication, generic ELF linker/compiler/backend, original Linux, physical kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_generated_images','actual_HIA_image_qemu_runs','actual_existing_text_data_range_comparisons')}))
if __name__=='__main__':main()
