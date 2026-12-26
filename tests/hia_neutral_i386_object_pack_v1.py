#!/usr/bin/env python3
"""Actual exact-neutral-object to HIA-packed link-input to HIA layout image pipeline."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_layout_image_v1 as layout
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
from hia_neutral_i386_image_v1 import model
from hia_neutral_i386_chain_object_v1 import inspect as inspect_chain
from hia_neutral_i386_call_object_v1 import inspect as inspect_call
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU
SRC='adda7dbdbb4807d2321e2cf9caa1aac3af8dac08912be1a6b59917ff67feebe8';OBJ='401d363df073ba472de56c1399b5d72b87fc7d926623a1e846f67a5572fb1eb3'
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_object_pack_v1';source=(R/'src/hia_neutral_i386_object_pack_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_object_pack_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);specs=[joint.SCENARIOS[0],joint.SCENARIOS[1],{'chain':[],'call':0,'data':bytes(256)},{'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(16)],'call':rng.getrandbits(32),'data':rng.randbytes(256)}]
 layouts=[(192,320,448),(448,192,320),(992,832,960)]
 libs=[];fs=[];ifs=[];guards=[];stacks=[];rows=[];negative=[];refs=[];emitters={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_object_pack_v1'}
  sos=[]
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,4));assert stacks[-1]['engineering_pass']==1;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_object_pack_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;fs.append(f)
   src=(R/'src/hia_neutral_i386_layout_image_v1.hepta').read_bytes();assert sha(src)==layout.SRC;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==layout.OBJ;o=d/(cold+'-image.o');o.write_bytes(obj);so=d/(cold+'-image.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_layout_image_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;ifs.append(f)
  assert stacks[0]==stacks[1]
  for key in ('chain','call','dataref','data'):
   name,sp,op=joint.PINS[key];src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];emitters[key]=f
  drasm=d/'drasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',drasm);drbin=d/'dr.bin';run('objcopy','-O','binary','--only-section=.text',drasm,drbin)
  def emit_objects(spec):
   result={}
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
    result[key]=obj
   return result
  order=('call','chain','dataref','data')
  refobjs=emit_objects({'chain':[],'call':0,'data':bytes(256)})
  reference=bytes(20)+b''.join(refobjs[k] for k in order);assert len(reference)==2288
  reference_digest=sha(reference);rbuf=ctypes.create_string_buffer(reference,2288)
  (d/'ref.bin').write_bytes(reference)
  def pack(raw,accept=True,ref=reference):
   inp=ctypes.create_string_buffer(raw,len(raw));rb=ctypes.create_string_buffer(ref,len(ref));outs=[]
   for f in fs:
    o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*408+b'\x6b'*16,440)
    ret=f(inp,len(raw),rb,len(ref),ctypes.addressof(o)+16,408)
    assert inp.raw==raw and rb.raw==ref and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16
    if accept:assert ret==408
    else:assert ret==BAD and o.raw[16:-16]==b'\xa5'*408
    outs.append(o.raw[16:-16])
   assert outs[0]==outs[1];return outs[0]
  first_input=None
  for idx,spec in enumerate(specs):
   obj=emit_objects(spec);paths={}
   for key in order:p=d/(key+'.o');p.write_bytes(obj[key]);paths[key]=p
   expect_call=model(spec['chain'],7)^spec['call'];expect_data=spec['data'][255]
   start=d/'start.o';run('cc','-m32','-DEXPECT_CALL='+hex(expect_call),'-DEXPECT_DATA='+hex(expect_data),'-c',R/'tests/fixtures/hia_neutral_i386_layout_image_v1/start.S','-o',start)
   for j,lay in enumerate(layouts):
    header=struct.pack('<IIIII',*lay,expect_call,expect_data);raw=header+b''.join(obj[k] for k in order);assert len(raw)==2288
    actual=pack(raw);hostoracle=header+obj['call'][64:85]+obj['chain'][64:149]+obj['dataref'][64:90]+spec['data'];assert actual==hostoracle
    if idx==0 and j==0:first_input=raw;(d/'input.bin').write_bytes(raw);(d/'out.bin').write_bytes(actual)
    for base in (0x08048000,0x10000000):
     images=[];inp=ctypes.create_string_buffer(actual,408)
     for f in ifs:
      o=ctypes.create_string_buffer(4352);assert f(base,inp,408,o,4352)==4352;images.append(o.raw)
     assert images[0]==images[1];image=images[0];meta=layout.inspect_image(image,base,lay);exe=d/'hia.elf';exe.write_bytes(image);exe.chmod(0o755)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     lines=[f'OUTPUT_FORMAT(elf32-i386)\nENTRY(_start)\nPHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}\nSECTIONS {{\n . = {base+128}; .start : {{ start.o(.text) }} :text']
     for key,off in sorted(zip(('call','chain','dataref'),lay),key=lambda x:x[1]):lines.append(f' . = {base+off}; .{key} : {{ {key}.o(.text) }} :text')
     lines.append(f' . = {base+4096}; .rodata : {{ data.o(.rodata) }} :data\n /DISCARD/ : {{ *(.note.GNU-stack) }}\n}}');(d/'layout.ld').write_text('\n'.join(lines))
     refexe=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o','call.o','chain.o','dataref.o','data.o',cwd=d)
     r=subprocess.run([str(qemu),str(refexe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     for off,n in [(128,59),*zip(lay,layout.LENGTHS),(4096,256)]:assert image[off:off+n]==extract(refexe,base+off,n)
     rows.append({'scenario':idx,'base':base,'layout':lay,'object_bundle_sha256':sha(raw),'actual_HIA_packed_input_sha256':sha(actual),'image_sha256':sha(image),'gnu_ld_reference_sha256':sha(refexe.read_bytes()),'five_ranges_exact':True})
  variable=set(range(20))|set(range(100,104))|set(range(640,720))|set(range(1688,1944));fixed=0
  for i in range(2288):
   if i in variable:continue
   z=bytearray(first_input);z[i]^=1;pack(bytes(z),False);fixed+=1
  # Invalid opcode, non-NOP padding, active after NOP. Reference identity pinned by caller.
  empty=bytearray(first_input);empty[572:1080]=refobjs['chain']
  for i in range(16):
   z=bytearray(empty);z[640+5*i]=0xcc;pack(bytes(z),False);negative.append('unknown_opcode')
   z=bytearray(empty);z[641+5*i]=0;pack(bytes(z),False);negative.append('bad_nop_padding')
   if i:
    z=bytearray(empty);z[640+5*i]=5;pack(bytes(z),False);negative.append('active_after_nop')
  for i in (20,572,1080,1624):
   z=bytearray(reference);z[i]^=1;pack(first_input,False,bytes(z));negative.append('wrong_supplied_reference_fixed_byte')
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':11};guards.append(g)
  for f in fs:
   for il,rl,ol in [(2287,2288,408),(2288,2287,408),(2288,2288,407),(2288,2288,409)]:
    o=ctypes.create_string_buffer(b'\xa5'*408,408);assert f(None,il,None,rl,o,ol)==BAD and o.raw==b'\xa5'*408
 report={'schema':'hia-neutral-i386-object-pack-v1','status':'PASS_HOST_PINNED_NEUTRAL_ELF_OBJECT_TO_IMAGE_PIPELINE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'static_stack':stacks[0],'host_locked_reference_sha256':reference_digest,'host_locked_reference_object_sha256':{k:sha(v) for k,v in refobjs.items()},'provider_source_remote_commit':dataref.PREF,'actual_guard_profiles':guards,'actual_HIA_pack_success_calls':2*len(specs)*len(layouts),'actual_HIA_layout_image_emissions':2*len(rows),'actual_end_to_end_HIA_image_qemu_runs':len(rows),'actual_GNU_ld_reference_qemu_runs':len(rows),'actual_existing_text_data_range_comparisons':len(rows)*5,'actual_fixed_byte_mutation_no_write_refusals':2*fixed,'additional_invalid_tests':negative,'actual_additional_no_write_refusals':2*len(negative),'malformed_shape_no_write_refusals':8,'observations':rows,'initial_history':'First source author contained duplicate SSA at and unsupported bool.not form; replaced by distinct SSA and explicit unsigned ge, native compiler then succeeds.','scope':'Fixed host-pinned neutral four-object ELF32 bundle. Separate actual HIA packer compares all fixed bytes with trusted reference, validates ordinary chain slot opcodes/NOP tail, then copies slices into prior layout writer; actual image produced without host slicing/gnu ld for HIA images. Independent GNU ld reference matches five code/data ranges. Reference identity is host responsibility, no arbitrary ELF/executable authentication/admission, no generic linker or original Linux or physical kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_pack_success_calls','actual_end_to_end_HIA_image_qemu_runs','actual_fixed_byte_mutation_no_write_refusals')}))
if __name__=='__main__':main()
