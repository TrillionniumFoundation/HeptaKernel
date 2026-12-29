#!/usr/bin/env python3
"""Actual neutral i386 data reference relocation and HIA-produced anonymous immutable data object."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;COUNT=256+4+1024
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
SRC='eda5e8d5912a52a5a56932e95f16639fb88569bbb49b3c06cf6c8698e3327de0';OBJ='cddb84fe76f723d6476bf3cd4cb79c547591dbbf4220e7d83a792349ea154bbd'
PSRC='1da94215f95d6755d33c2b057e82b594583e5d53464c1a2c46e67137ca5eef1a';POBJ='86b68cc742f79c5ddef48ea50330e58039dd5ac4a89e8ce23855be930f13adc2';PBLOB='bc9c4527557cdef49ce23fc429ebd933e6ffb2da';PREF='a67a289e51529127b4a032dc3190b9920a54cae9'
def inspect(raw,expected):
 assert len(raw)==544 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,264,0,52,0,0,40,7,5)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,264+40*i) for i in range(7)]
 assert sec[1]==(1,1,6,0,64,26,0,0,16,0) and sec[2][1:]==(9,0x40,0,92,8,3,1,4,8) and sec[3][1:]==(2,0,0,100,48,4,1,4,16)
 assert struct.unpack_from('<II',raw,92)==(15,513)
 name,addr,size,info,other,shndx=struct.unpack_from('<IIIBBH',raw,116);assert (addr,size,info,other,shndx)==(0,26,0x12,0,1)
 name2,addr,size,info,other,shndx=struct.unpack_from('<IIIBBH',raw,132);assert (addr,size,info,other,shndx)==(0,0,0x10,0,0)
 def readname(at):return raw[148+at:raw.index(0,148+at)]
 assert readname(name)==b'native_hia_neutral_i386_dataref_v1' and readname(name2)==b'__ordinary_rodata'
 assert raw[64:90]==expected and raw[79:83]==bytes(4)
 return {'object_sha256':sha(raw),'text_sha256':sha(expected),'relocation':{'type':'R_386_32','offset':15,'addend':0,'symbol':'__ordinary_rodata'}}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_dataref_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 source=(R/'src/hia_neutral_i386_dataref_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_dataref_object_v1.py','--check').decode().strip()==SRC
 provider=a.data_provider_source.read_bytes();assert sha(provider)==PSRC and run('git','hash-object',a.data_provider_source).decode().strip()==PBLOB
 rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]+[rng.randbytes(256) for _ in range(4)]
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[];pfs=[];sos=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_dataref_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,7));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_dataref_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   obj=run(comp,input=provider,env={'PATH':''});assert sha(obj)==POBJ;o=d/(cold+'p.o');o.write_bytes(obj);so=d/(cold+'p.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_rodata_elf32_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;pfs.append(f)
  assert stacks[0]==stacks[1]
  asm=d/'reference-asm.o';run('cc','-m32','-c',fix/'reference.S','-o',asm);text=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);expected=text.read_bytes();assert len(expected)==26
  assert b'R_386_32' in run('readelf','-Wr',asm) and b'__ordinary_rodata' in run('readelf','-Wr',asm)
  outputs=[]
  for f in fs:
   o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*544+b'\x6b'*16,576)
   assert f(ctypes.addressof(o)+16,544)==544 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
  assert outputs[0]==outputs[1];raw=outputs[0];meta=inspect(raw,expected);h=d/'hia.o';h.write_bytes(raw);(d/'a.bin').write_bytes(raw)
  assert b'00000201 R_386_32' in run('readelf','-Wr',h) and b'__ordinary_rodata' in run('nm','-u',h)
  for off in (79,96):
   bad=bytearray(raw);bad[off]^=1
   try:inspect(bytes(bad),expected);raise RuntimeError('malformed relocation accepted')
   except AssertionError:pass
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-I'+str(d)]
  for idx,data in enumerate(patterns):
   pout=[]
   for f in pfs:
    inp=ctypes.create_string_buffer(data,256);o=ctypes.create_string_buffer(664);assert f(inp,256,o,664)==664;pout.append(o.raw)
   assert pout[0]==pout[1] and pout[0][64:320]==data;p=d/'provider-hia.o';p.write_bytes(pout[0])
   assert b'OBJECT  GLOBAL' in run('readelf','-Ws',p) and not run('nm','-u',p).strip()
   rows.append({'pattern':idx,'data_sha256':sha(data),'emitted_data_object_sha256':sha(pout[0])})
   vals=','.join(map(str,data));(d/'expected.h').write_text('static const unsigned char expected[256]={'+vals+'};\n');(d/'provider.c').write_text('const unsigned char __ordinary_rodata[256]={'+vals+'};\n')
   for opt in ('O0','O2'):
    co=d/'consumer.o';cr=d/'call-c.o';cp=d/'provider-c.o';run('cc','-m32','-'+opt,*flags,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,'-c',fix/'reference.c','-o',cr);run('cc','-m32','-'+opt,*flags,'-c','provider.c','-o',cp,cwd=d)
    for arm,code,prov in [('HIA_CODE_HIA_DATA',h,p),('HIA_CODE_C_DATA',h,cp),('C_CODE_HIA_DATA',cr,p),('C_CODE_C_DATA',cr,cp),('GNU_AS_CODE_HIA_DATA',asm,p)]:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,code,prov)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr and not run('nm','-u',exe).strip()
     links.append({'pattern':idx,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   bad=bytearray(pout[0]);bad[64+255]^=1;w=d/'wrong-data.o';w.write_bytes(bad);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,h,w);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'pattern':idx,'type':'wrong_last_data_byte','exit':2})
   if idx==2:
    wrong=bytearray(pout[0]);at=wrong.index(b'__ordinary_rodata\0');wrong[at+2]=ord('z');w=d/'wrong-name.o';w.write_bytes(wrong)
    for label,objs in [('missing_data',[h]),('wrong_data_name',[h,w]),('duplicate_data',[h,p,p])]:
     exe=d/(label+'.exe');r=subprocess.run(['ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',str(exe),str(start),str(co),*[str(o) for o in objs]],capture_output=True);assert r.returncode!=0 and not exe.exists();negative.append({'type':label,'exit':r.returncode})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':5};guards.append(g)
  for f in fs:
   for n in (0,543,545):
    o=ctypes.create_string_buffer(b'\xa5'*544,544);assert f(o,n)==BAD and o.raw==b'\xa5'*544
 report={'schema':'hia-neutral-i386-dataref-object-v1','status':'PASS_NEUTRAL_I386_EXTERNAL_DATA_RELOCATION_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'emitter_object_sha256':OBJ,'provider_remote_commit':PREF,'provider_source_git_blob':PBLOB,'provider_emitter_source_sha256':PSRC,'provider_emitter_object_sha256':POBJ,'host_emitter_static':stacks[0],'actual_code_object':meta,'actual_provider_objects':rows,'actual_HIA_emissions':2*(1+len(rows)),'actual_i386_target_runs':links,'actual_target_values_compared':len(links)*COUNT,'negative_observations':negative,'malformed_relocation_metadata_refusals':2,'actual_guard_profiles':guards,'malformed_no_write_refusals':6,'scope':'Separate HIA executable emits fixed ordinary neutral i386 bounded 0..255 table index code with exact external R_386_32 relocation; values from exact previously remote neutral HIA data emitter or C provider. Actual static ordinary GNU ld and QEMU target, all bytes and out-of-range controls. No arbitrary pointer dereference, PIC/dynamic loader, compiler grammar, original Linux names/content, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_emissions','actual_target_values_compared')}))
if __name__=='__main__':main()
