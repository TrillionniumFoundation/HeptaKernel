#!/usr/bin/env python3
"""Independent real i386 target execution of thirteen pure anonymous machine forms emitted by HIA."""
import argparse,ctypes,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='b13ea9d47f08beb529bd2dedff59cc5b96f55c366f8e0734b3fcb784c8678eac';OBJ='4b6a20281589c15f91e88835d185258e9e0d78d377272618eedbb5e3c6a52ad7';QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
OP_NAMES=['add','sub','xor','and','or','mul','shl32mask','shr32mask','rol32mask','ror32mask','lt_unsigned','eq','gt_unsigned']
OPS=[bytes.fromhex(i) for i in ('01c8','29c8','31c8','21c8','09c8','0fafc1','d3e0','d3e8','d3c0','d3c8','39c80f92c00fb6c0','39c80f94c00fb6c0','39c80f97c00fb6c0')]
COUNT=8*8+256*256+4096
def inspect(raw,mode):
 assert len(raw)==440 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,200,0,52,0,0,40,6,4)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,200+40*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,20,0,0,16,0) and sec[2]==(7,2,0,0,84,32,3,1,4,16)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IIIBBH',raw,100)==(1,0,20,0x12,0,1)
 sym=b'\0native_hia_neutral_i386_binary_v1\0';assert raw[116:116+len(sym)]==sym
 op=OPS[mode];expected=bytes.fromhex('8b4424048b4c2408')+op+b'\x90'*(8-len(op))+bytes.fromhex('909090c3')
 assert raw[64:84]==expected
 return {'operation':OP_NAMES[mode],'object_sha256':sha(raw),'text_sha256':sha(expected),'text_bytes':expected.hex()}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 source=(R/'src/hia_neutral_i386_binary_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_binary_object_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_i386_binary_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_binary_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,6));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_binary_object_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  for mode in range(len(OPS)):
   outputs=[]
   for f in fs:
    o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*440+b'\x6b'*16,472)
    assert f(mode,ctypes.addressof(o)+16,440)==440 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1];raw=outputs[0];rows.append(inspect(raw,mode));h=d/'hia.o';h.write_bytes(raw)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h) and b'FUNC    GLOBAL' in run('readelf','-Ws',h)
   if mode==0:(d/'a.bin').write_bytes(raw)
   if mode==12:(d/'b.bin').write_bytes(raw)
   for opt in ('O0','O2'):
    co=d/'consumer.o';ro=d/'reference.o';run('cc','-m32','-'+opt,*flags,'-DMODE='+str(mode),'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,'-DMODE='+str(mode),'-c',fix/'reference.c','-o',ro)
    for arm,obj in [('HIA_EMITTED_I386',h),('C_I386',ro)]:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,obj)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     links.append({'mode':mode,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   # Actual wrong known pure operator only, not arbitrary malformed executable bytes.
   diff=2 if mode==0 else 0;wrong=bytearray(raw);op=OPS[diff];wrong[72:80]=op+b'\x90'*(8-len(op));w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w)
   assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'mode':mode,'type':'wrong_known_operator','exit':2})
   cross=d/'cross.o';r=subprocess.run(['ld','-m','elf_x86_64','-r','-o',str(cross),str(h)],capture_output=True);assert r.returncode!=0 and not cross.exists();negative.append({'mode':mode,'type':'wrong_class_link','exit':r.returncode})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':5};guards.append(g)
  for f in fs:
   for mode,extent in [(13,440),(2**64-1,440),(0,439),(0,441)]:
    out=ctypes.create_string_buffer(b'\xa5'*440,440);assert f(mode,out,extent)==BAD and out.raw==b'\xa5'*440
 report={'schema':'hia-neutral-i386-binary-object-v1','status':'PASS_HIA_EMITTED_NEUTRAL_I386_BINARY_FORMS_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_strict_static':stacks[0],'actual_host_HIA_emits':len(rows)*2,'actual_i386_target_objects':rows,'actual_i386_target_runs':links,'actual_i386_target_values_per_run':COUNT,'actual_i386_target_value_comparisons':len(links)*COUNT,'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':8,'scope':'x86-64 HIA executable emits thirteen fixed anonymous i386 cdecl u32 two-argument pure scalar forms. Actual i386 target C caller and independent C provider under pinned QEMU, 256² exhaustive low-byte pairs + edges and deterministic random. No general compiler/backend/selfhost, original Linux source or ABI, actual hardware/kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_i386_target_value_comparisons')}))
if __name__=='__main__':main()
