#!/usr/bin/env python3
"""Actual HIA-produced i386 neutral scalar machine object; target execution independent."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='6a6df3946c3db67cc2be922f7738b1976623b70adcce64b807006834d0da7293';OBJ='3a6b8d17ee73d17c2e1f6b215ceae51c1fd79300ab63da7e032aa994597f2db0';QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
def inspect(raw,mode,imm):
 assert len(raw)==432 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,192,0,52,0,0,40,6,4)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,192+40*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,10,0,0,16,0) and sec[2]==(7,2,0,0,76,32,3,1,4,16)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IIIBBH',raw,92)==(1,0,10,0x12,0,1)
 assert raw[108:108+34]==b'\0native_hia_neutral_i386_value_v1\0'
 expected=bytes([0x8b,0x44,0x24,0x04,0x05 if mode==0 else 0x35])+struct.pack('<I',imm)+bytes([0xc3])
 assert raw[64:74]==expected
 return {'object_sha256':sha(raw),'text_sha256':sha(expected),'text_bytes':expected.hex(),'mode':mode,'immediate':imm}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 source=(R/'src/hia_neutral_i386_scalar_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_scalar_object_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1';rng=random.Random(20261224);imms=[0,1,17,0xffffffff,0x80000000,0x7fffffff,0x01020304]+[rng.getrandbits(32) for _ in range(8)]
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_scalar_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,5));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_scalar_object_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  start=d/'start.o';run('cc','-m32','-c',fix/'start32.S','-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  for mode in (0,1):
   for imm in imms:
    outputs=[]
    for f in fs:
     o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*432+b'\x6b'*16,464)
     assert f(mode,imm,ctypes.addressof(o)+16,432)==432 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
    assert outputs[0]==outputs[1];raw=outputs[0];rows.append(inspect(raw,mode,imm));h=d/'hia.o';h.write_bytes(raw)
    assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
    assert b'FUNC    GLOBAL' in run('readelf','-Ws',h)
    if (mode,imm)==(0,17):(d/'a.bin').write_bytes(raw)
    if (mode,imm)==(1,0xffffffff):(d/'b.bin').write_bytes(raw)
    defines=['-DMODE='+str(mode),'-DIMM='+str(imm)+'U']
    for opt in ('O0','O2'):
     co=d/'consumer.o';ro=d/'reference.o';run('cc','-m32','-'+opt,*flags,*defines,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,*defines,'-c',fix/'reference.c','-o',ro)
     for arm,obj in [('HIA_EMITTED_I386',h),('C_I386',ro)]:
      exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,obj)
      child=subprocess.run([str(qemu),str(exe)],capture_output=True);assert child.returncode==0 and not child.stdout and not child.stderr
      links.append({'mode':mode,'imm':imm,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
    wrong=bytearray(raw);wrong[69]^=1;w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w)
    assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'mode':mode,'imm':imm,'type':'wrong_immediate','exit':2})
    if imm==17:
     wrong=bytearray(raw);wrong[68]=0x35 if mode==0 else 0x05;w.write_bytes(wrong);run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w)
     assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'mode':mode,'imm':imm,'type':'wrong_known_operator','exit':2})
    cross=d/'cross.o';r=subprocess.run(['ld','-m','elf_x86_64','-r','-o',str(cross),str(h)],capture_output=True);assert r.returncode!=0 and not cross.exists()
    negative.append({'mode':mode,'imm':imm,'type':'wrong_class_link','exit':r.returncode})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':5};guards.append(g)
  for f in fs:
   for mode,imm,extent in [(2,0,432),(0,2**32,432),(1,0,431),(0,0,433),(2**64-1,0,432)]:
    out=ctypes.create_string_buffer(b'\xa5'*432,432);assert f(mode,imm,out,extent)==BAD and out.raw==b'\xa5'*432
 report={'schema':'hia-neutral-i386-scalar-object-v1','status':'PASS_HIA_EMITTED_NEUTRAL_I386_SCALAR_MACHINE_FORMS_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_strict_static':stacks[0],'actual_host_HIA_emits':len(rows)*2,'actual_i386_target_objects':rows,'actual_i386_target_runs':links,'actual_i386_target_value_comparisons':len(links)*4104,'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':10,'initial_harness_history':'First independent parser used 33 instead of 34 name-table bytes; corrected slice only, unchanged source and machine object.','scope':'x86-64 HIA executable emits fixed anonymous i386 cdecl machine-code object for ADD or XOR supplied uint32 immediate. Actual i386 target C caller and C reference exercised under pinned QEMU. Not general HIA backend or grammar, i386 native compiler/selfhost, actual original Linux source/ABI, system/kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_i386_target_value_comparisons')}))
if __name__=='__main__':main()
