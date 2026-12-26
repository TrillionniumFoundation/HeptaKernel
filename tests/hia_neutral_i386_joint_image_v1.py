#!/usr/bin/env python3
"""Actual fixed anonymous eight-object i386 user-mode executable image written by HIA."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_image_v1 as simple
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
from hia_neutral_i386_image_v1 import model
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU;MASK=(1<<32)-1
SRC='229a66dc5a8dcb314d1a3882901feeb79d4978b7754986040c52f35eb3dfb1f3';OBJ='f0b9e3af9eb3fcc08cac17f98421d5387297b0debfeed37dec5a6c73039ad1c6'
RANGES={'scalar':(512,10),'binary':(544,20),'chain':(576,85),'branch':(672,97),'loop':(784,71),'call':(864,21),'dataref':(896,26),'data':(4096,256)}
REL=[(134,512),(160,544),(184,576),(208,672),(230,784),(254,864),(277,896),(299,784),(327,896),(872,576)]
def bmodel(mode,x,y):
 k=y&31
 return [(x+y)&MASK,(x-y)&MASK,x^y,x&y,x|y,(x*y)&MASK,(x<<k)&MASK,x>>k,((x<<k)|(x>>((32-k)&31)))&MASK,((x>>k)|(x<<((32-k)&31)))&MASK,int(x<y),int(x==y),int(x>y)][mode]
def expected(spec):
 x=7;y=3;mode,imm=spec['scalar'];a=(x+imm)&MASK if mode==0 else x^imm
 t,l,r=spec['branch'];lp=x
 for _ in range(3):lp=model(spec['loop'],lp)
 return [a,bmodel(spec['binary'],x,y),model(spec['chain'],x),model(l if x<t else r,x),lp,model(spec['chain'],x)^spec['call'],spec['data'][255]]
def inspect_image(raw,base):
 assert len(raw)==4352 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(2,3,1,base+128,52,0,0,52,32,2,0,0,0)
 assert struct.unpack_from('<IIIIIIII',raw,52)==(1,0,base,base,1024,1024,5,4096)
 assert struct.unpack_from('<IIIIIIII',raw,84)==(1,4096,base+4096,base+4096,256,256,4,4096)
 used=[(0,116),(128,357)]+[(off,off+n) for off,n in RANGES.values()];assert all(raw[i]==0 for i in range(4352) if not any(a<=i<b for a,b in used))
 for at,target in REL:assert at+4+struct.unpack_from('<i',raw,at)[0]==target
 assert struct.unpack_from('<I',raw,911)[0]==base+4096
 return {'image_sha256':sha(raw),'entry':base+128,'rx_file_bytes':1024,'ro_file_bytes':256,'relocation_fields':[struct.unpack_from('<I',raw,at)[0] for at,_ in REL]+[struct.unpack_from('<I',raw,911)[0]]}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_joint_image_v1';source=(R/'src/hia_neutral_i386_joint_image_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_joint_image_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);specs=list(joint.SCENARIOS)
 for k in range(4):
  specs.append({'scalar':(k%2,rng.getrandbits(32)),'binary':[1,6,10,12][k],'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k*4)],'branch':(rng.getrandbits(32),[(0,17)],[(2,0x1234)]),'loop':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k*2)],'call':rng.getrandbits(32),'data':rng.randbytes(256)})
 libs=[];fs=[];guards=[];stacks=[];rows=[];negative=[];refs=[];emitters={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_joint_image_v1'}
  sos=[]
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,14));assert stacks[-1]['engineering_pass']==1;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_joint_image_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];emitters[key]=f
  loopasm=d/'loopasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_loop_object_v1/reference.S','-o',loopasm);loopt=d/'loop.bin';run('objcopy','-O','binary','--only-section=.text',loopasm,loopt)
  drasm=d/'drasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',drasm);drbin=d/'dr.bin';run('objcopy','-O','binary','--only-section=.text',drasm,drbin)
  def emit(key,spec):
   n={'scalar':432,'binary':440,'chain':508,'branch':520,'loop':492,'call':552,'dataref':544,'data':664}[key];f=emitters[key];o=ctypes.create_string_buffer(n)
   if key=='scalar':args=[*spec[key],o,n]
   elif key in ('binary','call'):args=[spec[key],o,n]
   elif key=='dataref':args=[o,n]
   elif key=='data':
    inp=ctypes.create_string_buffer(spec[key],256);args=[inp,256,o,n]
   elif key=='branch':
    data=joint.branch.encode(*spec[key]);inp=ctypes.create_string_buffer(data,len(data));args=[inp,len(data),o,n]
   else:
    data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,max(1,len(data)));args=[len(spec[key]),inp if data else None,len(data),o,n]
   assert f(*args)==n;raw=o.raw
   if key=='scalar':joint.scalar.inspect(raw,*spec[key])
   elif key=='binary':joint.binary.inspect(raw,spec[key])
   elif key=='chain':joint.chain.inspect(raw,spec[key])
   elif key=='branch':joint.branch.inspect(raw,*spec[key])
   elif key=='loop':joint.loop.inspect(raw,spec[key],loopt.read_bytes())
   elif key=='call':joint.call.inspect(raw,spec[key])
   elif key=='dataref':dataref.inspect(raw,drbin.read_bytes())
   else:assert raw[64:320]==spec[key]
   return raw
  def emit_image(base,payload):
   out=[];inp=ctypes.create_string_buffer(payload,614)
   for f in fs:
    b=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*4352+b'\x6b'*16,4384)
    assert f(base,inp,614,ctypes.addressof(b)+16,4352)==4352 and inp.raw==payload and b.raw[:16]==b'\x73'*16 and b.raw[-16:]==b'\x6b'*16;out.append(b.raw[16:-16])
   assert out[0]==out[1];return out[0]
  for idx,spec in enumerate(specs):
   paths={};slices=[]
   for key,(off,n) in RANGES.items():
    raw=emit(key,spec);p=d/(key+'.o');p.write_bytes(raw);paths[key]=p;slices.append(raw[64:64+n])
   values=expected(spec);payload=struct.pack('<7I',*values)+b''.join(slices);assert len(payload)==614
   if idx==0:(d/'input.bin').write_bytes(payload)
   start=d/'start.o';run('cc','-m32',*['-DE'+str(i)+'='+hex(v) for i,v in enumerate(values)],'-c',fix/'start.S','-o',start)
   for bi,base in enumerate((0x08048000,0x10000000)):
    raw=emit_image(base,payload);meta=inspect_image(raw,base);image=d/'hla.elf';image.write_bytes(raw);image.chmod(0o755)
    r=subprocess.run([str(qemu),str(image)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    if idx==0:(d/('a.bin' if bi==0 else 'b.bin')).write_bytes(raw)
    script=d/'layout.ld';lines=[f'OUTPUT_FORMAT(elf32-i386)\nENTRY(_start)\nPHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}\nSECTIONS {{\n . = {base+128}; .start : {{ start.o(.text) }} :text']
    for key,(off,n) in RANGES.items():
     section='.rodata' if key=='data' else '.text';ph='data' if key=='data' else 'text';lines.append(f' . = {base+off}; .{key} : {{ {key}.o({section}) }} :{ph}')
    lines.append(' /DISCARD/ : { *(.note.GNU-stack) }\n}');script.write_text('\n'.join(lines))
    ref=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o',*[k+'.o' for k in RANGES],cwd=d)
    r=subprocess.run([str(qemu),str(ref)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    for off,n in [(128,229),*RANGES.values()]:assert raw[off:off+n]==extract(ref,base+off,n)
    refs.append({'scenario':idx,'base':base,'gnu_ld_reference_sha256':sha(ref.read_bytes()),'nine_ranges_identical':True,'reference_exit':0});rows.append({'scenario':idx,'base':base,'expected':values,'input_sha256':sha(payload),'image_exit':0,**meta})
    if idx==0:
     wrong=bytearray(payload);wrong[24]^=1;badraw=emit_image(base,bytes(wrong));bad=d/'wrong.elf';bad.write_bytes(badraw);bad.chmod(0o755);assert subprocess.run([str(qemu),str(bad)],capture_output=True).returncode==2;negative.append({'base':base,'type':'wrong_expected_data','exit':2})
     for at in (134,872,911):
      mutated=bytearray(raw);mutated[at]^=1
      try:inspect_image(bytes(mutated),base);raise RuntimeError('wrong relocation accepted')
      except AssertionError:pass
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':8};guards.append(g)
  for f in fs:
   for base,inlen,outlen in [(0,614,4352),(0x10001000,614,4352),(0x08048000,613,4352),(0x08048000,615,4352),(0x08048000,614,4351),(0x08048000,614,4353)]:
    o=ctypes.create_string_buffer(b'\xa5'*4352,4352);assert f(base,None,inlen,o,outlen)==BAD and o.raw==b'\xa5'*4352
 report={'schema':'hia-neutral-i386-joint-image-v1','status':'PASS_EIGHT_NEUTRAL_HIA_LINKED_USERMODE_IMAGE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'static_stack':stacks[0],'actual_guard_profiles':guards,'actual_HIA_generated_images':2*len(rows),'actual_HIA_image_qemu_runs':len(rows),'actual_GNU_ld_reference_qemu_runs':len(refs),'actual_test_conditionals_per_image':11,'actual_existing_text_data_range_comparisons':len(rows)*9,'images':rows,'reference_observations':refs,'negative_observations':negative,'malformed_no_write_refusals':12,'wrong_relocation_metadata_only_refusals':6,'scope':'Fixed anonymous user-mode i386 ELF32 ET_EXEC composed from eight previously qualified neutral HIA-generated code/data slices and two allowed synthetic QEMU base addresses. Eleven fixed PC32/ABS fields; actual HIA-written image execution without external ld for that image, independent GNU ld linked same fixed fixtures and nine byte ranges match. Entry only neutral tests and user-mode exit. No arbitrary image admission/security, general linker/backend/actual Linux kernel/physical/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_generated_images','actual_HIA_image_qemu_runs','actual_existing_text_data_range_comparisons')}))
if __name__=='__main__':main()
