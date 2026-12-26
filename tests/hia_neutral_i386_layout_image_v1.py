#!/usr/bin/env python3
"""Bounded ordinary layout-driven i386 user-mode image, actual QEMU and independent ld comparison."""
import argparse,ctypes,importlib.util,itertools,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
from hia_neutral_i386_image_v1 import model
from hia_neutral_i386_chain_object_v1 import inspect as inspect_chain
from hia_neutral_i386_call_object_v1 import inspect as inspect_call
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU;MASK=(1<<32)-1
SRC='6a9663b2b8a40cdf0a7feed98ee8da90b195cdd9641c0ed33601f8a9fd9bd889';OBJ='4bff5537beb08187bc2a021d3d32b0e43ccb7d720955e9ae3bb35e0649e6b9c2'
LENGTHS=(21,85,26)
def legal(layout):
 return all(p>=192 and p%16==0 and p+n<=1024 for p,n in zip(layout,LENGTHS)) and all(layout[i]+LENGTHS[i]<=layout[j] or layout[j]+LENGTHS[j]<=layout[i] for i in range(3) for j in range(i+1,3))
def inspect_image(raw,base,layout):
 assert legal(layout) and len(raw)==4352 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(2,3,1,base+128,52,0,0,52,32,2,0,0,0)
 assert struct.unpack_from('<IIIIIIII',raw,52)==(1,0,base,base,1024,1024,5,4096)
 assert struct.unpack_from('<IIIIIIII',raw,84)==(1,4096,base+4096,base+4096,256,256,4,4096)
 c,h,d=layout;used=[(0,116),(128,187),(4096,4352)]+[(p,p+n) for p,n in zip(layout,LENGTHS)]
 assert all(raw[i]==0 for i in range(4352) if not any(a<=i<b for a,b in used))
 rel=[(134,c),(157,d),(c+8,h)]
 for at,target in rel:assert at+4+struct.unpack_from('<i',raw,at)[0]==target
 assert struct.unpack_from('<I',raw,d+15)[0]==base+4096
 return {'image_sha256':sha(raw),'entry':base+128,'layout':layout,'rx_file_bytes':1024,'ro_file_bytes':256,'relocation_fields':[struct.unpack_from('<I',raw,at)[0] for at,_ in rel]+[struct.unpack_from('<I',raw,d+15)[0]]}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_layout_image_v1';source=(R/'src/hia_neutral_i386_layout_image_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_layout_image_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);specs=[joint.SCENARIOS[0],joint.SCENARIOS[1],{'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(16)],'call':rng.getrandbits(32),'data':rng.randbytes(256)}]
 layouts=list(itertools.permutations((192,320,448)))+[(992,832,960),(192,224,320)]
 assert all(legal(x) for x in layouts)
 libs=[];fs=[];guards=[];stacks=[];rows=[];negative=[];refs=[];emitters={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_layout_image_v1'}
  sos=[]
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,13));assert stacks[-1]['engineering_pass']==1;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_layout_image_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  for key in ('chain','call','dataref','data'):
   name,sp,op=joint.PINS[key];src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];emitters[key]=f
  drasm=d/'drasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',drasm);drbin=d/'dr.bin';run('objcopy','-O','binary','--only-section=.text',drasm,drbin)
  def emit_image(base,payload,accept=True):
   out=[];inp=ctypes.create_string_buffer(payload,len(payload))
   for f in fs:
    b=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*4352+b'\x6b'*16,4384)
    ret=f(base,inp,len(payload),ctypes.addressof(b)+16,4352)
    assert inp.raw==payload and b.raw[:16]==b'\x73'*16 and b.raw[-16:]==b'\x6b'*16
    if accept:assert ret==4352
    else:assert ret==BAD and b.raw[16:-16]==b'\xa5'*4352
    out.append(b.raw[16:-16])
   assert out[0]==out[1];return out[0]
  firstbody=None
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
   expect_call=model(spec['chain'],7)^spec['call'];expect_data=spec['data'][255];body=struct.pack('<II',expect_call,expect_data)+paths['call'].read_bytes()[64:85]+paths['chain'].read_bytes()[64:149]+paths['dataref'].read_bytes()[64:90]+spec['data'];assert len(body)==396
   if idx==0:firstbody=body
   start=d/'start.o';run('cc','-m32','-DEXPECT_CALL='+hex(expect_call),'-DEXPECT_DATA='+hex(expect_data),'-c',fix/'start.S','-o',start)
   for j,layout in enumerate(layouts):
    payload=struct.pack('<III',*layout)+body
    if idx==0 and j==0:(d/'input.bin').write_bytes(payload)
    for bi,base in enumerate((0x08048000,0x10000000)):
     raw=emit_image(base,payload);meta=inspect_image(raw,base,layout);image=d/'hla.elf';image.write_bytes(raw);image.chmod(0o755)
     r=subprocess.run([str(qemu),str(image)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     if idx==0 and j==0:(d/('a.bin' if bi==0 else 'b.bin')).write_bytes(raw)
     script=d/'layout.ld';lines=[f'OUTPUT_FORMAT(elf32-i386)\nENTRY(_start)\nPHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}\nSECTIONS {{\n . = {base+128}; .start : {{ start.o(.text) }} :text']
     for key,off in sorted(zip(('call','chain','dataref'),layout),key=lambda x:x[1]):lines.append(f' . = {base+off}; .{key} : {{ {key}.o(.text) }} :text')
     lines.append(f' . = {base+4096}; .rodata : {{ data.o(.rodata) }} :data\n /DISCARD/ : {{ *(.note.GNU-stack) }}\n}}');script.write_text('\n'.join(lines))
     ref=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o','call.o','chain.o','dataref.o','data.o',cwd=d)
     r=subprocess.run([str(qemu),str(ref)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     for off,n in [(128,59),*zip(layout,LENGTHS),(4096,256)]:assert raw[off:off+n]==extract(ref,base+off,n)
     refs.append({'scenario':idx,'base':base,'layout':layout,'gnu_ld_reference_sha256':sha(ref.read_bytes()),'five_ranges_identical':True,'reference_exit':0});rows.append({'scenario':idx,'base':base,'input_sha256':sha(payload),'image_exit':0,**meta})
     if idx==0 and j==0:
      wrong=bytearray(payload);wrong[12]^=1;badraw=emit_image(base,bytes(wrong));bad=d/'wrong.elf';bad.write_bytes(badraw);bad.chmod(0o755);assert subprocess.run([str(qemu),str(bad)],capture_output=True).returncode==2;negative.append({'base':base,'type':'wrong_test_expected_value','exit':2})
  # Independent randomized and boundary layout oracle. Only validated code slices supplied;
  # valid additional cases inspect image shape but not execute. Invalid cases cannot write.
  cases=[(192,192,320),(192,208,320),(192,224,224),(191,320,448),(193,320,448),(1024,320,448),(192,944,448),(192,320,1008),(992,832,960),(0xffffffff,320,448)]
  cases += [tuple(rng.randrange(11,66)*16 for _ in range(3)) for _ in range(1024)]
  accepts=rejects=0
  for layout in cases:
   payload=struct.pack('<III',*layout)+firstbody
   if legal(layout):raw=emit_image(0x08048000,payload);inspect_image(raw,0x08048000,layout);accepts+=1
   else:emit_image(0x08048000,payload,False);rejects+=1
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8};guards.append(g)
  for f in fs:
   for base,inlen,outlen in [(0,408,4352),(0x10001000,408,4352),(0x08048000,407,4352),(0x08048000,409,4352),(0x08048000,408,4351),(0x08048000,408,4353)]:
    o=ctypes.create_string_buffer(b'\xa5'*4352,4352);assert f(base,None,inlen,o,outlen)==BAD and o.raw==b'\xa5'*4352
 report={'schema':'hia-neutral-i386-layout-image-v1','status':'PASS_BOUNDED_NEUTRAL_LAYOUT_DRIVEN_IMAGE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'static_stack':stacks[0],'actual_guard_profiles':guards,'actual_HIA_generated_images':2*len(rows),'actual_HIA_image_qemu_runs':len(rows),'actual_GNU_ld_reference_qemu_runs':len(refs),'actual_existing_text_data_range_comparisons':len(rows)*5,'images':rows,'reference_observations':refs,'negative_observations':negative,'additional_layout_metadata_oracle':{'cases':len(cases),'accepted':accepts,'rejected_no_write':rejects,'actual_HIA_calls':2*len(cases),'not_executed':True},'malformed_no_write_refusals':12,'initial_history':'First source used duplicate SSA names and redundant identical cast, native compiler exit2/empty; corrected names and removed redundant cast before actual qualification.','scope':'Independent bounded neutral i386 ET_EXEC layout-driven writer: three known trusted ordinary text slices may occupy aligned non-overlapping positions in RX segment; two allowed synthetic user-mode base addresses, fixed read-only data segment. Full preflight before write. Actual QEMU executes HIA-written images without external ld for those images, independent GNU ld references same five ranges. No arbitrary image admission, authentication, generic linker/backend, actual Linux kernel/physical/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_generated_images','actual_HIA_image_qemu_runs','actual_existing_text_data_range_comparisons','additional_layout_metadata_oracle')}))
if __name__=='__main__':main()
