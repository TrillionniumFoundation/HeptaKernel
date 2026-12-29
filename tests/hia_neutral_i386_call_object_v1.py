#!/usr/bin/env python3
"""Actual HIA-emitted anonymous i386 external call object and typed known neutral provider."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
from hia_neutral_i386_chain_object_v1 import inspect as inspect_provider
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;COUNT=1288
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
SRC='b931b2b93aea719c7516b81bb5083538ca451cd99ed1f979c883d7068e4e850a';OBJ='74c8d0d53dfc9a5a537ce9ecdb5e4e7c4867dd45e9a25706fceabe09c3f63bd2'
PSRC='924a7e6ec3ab2b2b0f2e253288b844b34cabaaddc7bc49a5238b9c321a8c0264';POBJ='c509766b76ee2091e9547fd3635f82e426f83bf30bfe0b0a6c891bb245498c4a'
def inspect(raw,imm):
 assert len(raw)==552 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,272,0,52,0,0,40,7,5)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,272+40*i) for i in range(7)]
 assert sec[1]==(1,1,6,0,64,21,0,0,16,0) and sec[2][1:]==(9,0x40,0,88,8,3,1,4,8)
 assert sec[3][1:]==(2,0,0,96,48,4,1,4,16)
 assert struct.unpack_from('<II',raw,88)==(8,514)
 name,addr,size,info,other,shndx=struct.unpack_from('<IIIBBH',raw,112);assert (addr,size,info,other,shndx)==(0,21,0x12,0,1)
 name2,addr,size,info,other,shndx=struct.unpack_from('<IIIBBH',raw,128);assert (addr,size,info,other,shndx)==(0,0,0x10,0,0)
 def readname(at):return raw[144+at:raw.index(0,144+at)]
 assert readname(name)==b'native_hia_neutral_i386_call_v1' and readname(name2)==b'native_hia_neutral_i386_chain_v1'
 expected=bytes.fromhex('83ec08ff74240ce8fcffffff83c40c35')+struct.pack('<I',imm)+b'\xc3';assert raw[64:85]==expected
 return {'immediate':imm,'object_sha256':sha(raw),'text_sha256':sha(expected),'relocation':{'type':'R_386_PC32','offset':8,'addend':-4,'symbol':'native_hia_neutral_i386_chain_v1'}}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_call_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 source=(R/'src/hia_neutral_i386_call_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_call_object_v1.py','--check').decode().strip()==SRC
 provider=(R/'src/hia_neutral_i386_chain_object_compact_v1.hepta').read_bytes();assert sha(provider)==PSRC
 rng=random.Random(20261224);programs=[[],[(0,17)],[(1,0x12345678)],[(2,0xff00ff00)],[(3,0xf)],[(4,1)]]+[[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)] for n in (2,4,8,12,15,16)]
 imms=[0,17,0x12345678,0xffffffff]
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[];pfs=[];sos=[];provider_rows=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_call_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,6));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_call_object_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   obj=run(comp,input=provider,env={'PATH':''});assert sha(obj)==POBJ;o=d/(cold+'p.o');o.write_bytes(obj);so=d/(cold+'p.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_chain_object_compact_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;pfs.append(f)
  assert stacks[0]==stacks[1]
  asm=d/'call-reference.o';run('cc','-m32','-c',fix/'reference.S','-o',asm);asmtext=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,asmtext)
  assert b'00000202 R_386_PC32' in run('readelf','-Wr',asm)
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-I'+str(d)]
  callobjects={}
  for imm in imms:
   outputs=[]
   for f in fs:
    o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*552+b'\x6b'*16,584)
    assert f(imm,ctypes.addressof(o)+16,552)==552 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1];raw=outputs[0];rows.append(inspect(raw,imm));h=d/f'call-{imm}.o';h.write_bytes(raw);callobjects[imm]=h
   assert b'00000202 R_386_PC32' in run('readelf','-Wr',h) and b'native_hia_neutral_i386_chain_v1' in run('nm','-u',h)
   if imm==0x12345678:assert raw[64:85]==asmtext.read_bytes();(d/'a.bin').write_bytes(raw)
   for off in (72,92): # relocation implicit addend and type, tested as metadata refusal only
    bad=bytearray(raw);bad[off]^=1
    try:inspect(bytes(bad),imm);raise RuntimeError('malformed relocation accepted')
    except AssertionError:pass
  for idx,program in enumerate(programs):
   data=b''.join(struct.pack('<BI',t,v) for t,v in program);outputs=[]
   for f in pfs:
    inp=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(508);assert f(len(program),inp if data else None,len(data),o,508)==508;outputs.append(o.raw)
   assert outputs[0]==outputs[1];p=d/'provider-hia.o';p.write_bytes(outputs[0]);provider_rows.append(inspect_provider(outputs[0],program))
   records=','.join('{'+str(t)+','+str(v)+'U}' for t,v in program) or '{0,0U}';(d/'program.h').write_text('static const unsigned count='+str(len(program))+';\nstatic const struct {unsigned char tag;unsigned int value;} records[]={'+records+'};\n')
   for opt in ('O0','O2'):
    cp=d/'provider-c.o';run('cc','-m32','-'+opt,*flags,'-c',fix/'provider.c','-o',cp)
    for imm in imms:
     co=d/'consumer.o';ccall=d/'call-c.o';define='-DIMM='+str(imm)+'U';run('cc','-m32','-'+opt,*flags,define,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,define,'-c',fix/'call.c','-o',ccall)
     for arm,caller,prov in [('HIA_CALL_HIA_PROVIDER',callobjects[imm],p),('HIA_CALL_C_PROVIDER',callobjects[imm],cp),('C_CALL_HIA_PROVIDER',ccall,p),('C_CALL_C_PROVIDER',ccall,cp)]:
      exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,caller,prov)
      r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr and not run('nm','-u',exe).strip()
      links.append({'program':idx,'profile':opt,'imm':imm,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
     if idx==0 and opt=='O2' and imm==0x12345678:
      exe=d/'reverse';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,p,callobjects[imm]);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==0
      exe=d/'asm';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,asm,p);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==0
      for label,objs in [('missing_provider',[callobjects[imm]]),('duplicate_provider',[callobjects[imm],p,p])]:
       exe=d/(label+'.exe');r=subprocess.run(['ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',str(exe),str(start),str(co),*[str(o) for o in objs]],capture_output=True);assert r.returncode!=0 and not exe.exists();negative.append({'type':label,'exit':r.returncode})
      exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,callobjects[17],p);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'type':'wrong_legal_immediate','exit':2})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':5};guards.append(g)
  for f in fs:
   for imm,n in [(2**32,552),(0,551),(0,553)]:
    o=ctypes.create_string_buffer(b'\xa5'*552,552);assert f(imm,o,n)==BAD and o.raw==b'\xa5'*552
 report={'schema':'hia-neutral-i386-call-object-v1','status':'PASS_NEUTRAL_I386_EXTERNAL_CALL_RELOCATION_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'provider_emitter_source_sha256':PSRC,'provider_emitter_object_sha256':POBJ,'host_emitter_static':stacks[0],'caller_objects':rows,'provider_objects':provider_rows,'actual_HIA_emissions':2*(len(rows)+len(provider_rows)),'actual_i386_target_runs':links,'actual_target_values_compared':len(links)*COUNT,'actual_additional_reverse_and_asm_runs':2,'actual_additional_values_compared':2*COUNT,'negative_observations':negative,'malformed_relocation_metadata_refusals':8,'actual_guard_profiles':guards,'malformed_no_write_refusals':6,'scope':'Separate HIA host executable emits fixed anonymous i386 external call with exact PC32 relocation offset8/addend-4 and supplied XOR immediate; separately HIA-generated neutral provider or independent C provider. Actual target user-mode QEMU and ordinary GNU ld linking. No arbitrary relocation/linker/compiler backend, real Linux source, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_emissions','actual_target_values_compared','actual_additional_values_compared')}))
if __name__=='__main__':main()
