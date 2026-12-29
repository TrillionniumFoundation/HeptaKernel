#!/usr/bin/env python3
"""Supplied neutral i386 bounded runtime loop over immediate chains, actual QEMU target."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443';SRC='a1796e73cf04ff9ff097fc608d0d40479673db9e84ff152e27e97a9f6a194d6a';OBJ='7f00b4c71e85aeedd19d63b7ccf8a11dcc5dc9f7ac8c442afd52ad7d48b80cd4'
OPS=[5,53,37,13,45];COUNT=19*(8+256+256)
def inspect(raw,program,template):
 assert len(raw)==492 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,252,0,52,0,0,40,6,4)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,252+40*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,71,0,0,16,0) and sec[2]==(7,2,0,0,136,32,3,1,4,16)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IIIBBH',raw,152)==(1,0,71,0x12,0,1)
 sym=b'\0native_hia_neutral_i386_loop_v1\0';assert raw[168:168+len(sym)]==sym
 assert template[19:59]==b'\x90'*40
 code=b''.join(bytes([OPS[t]])+struct.pack('<I',v) for t,v in program)+b'\x90'*(40-5*len(program))
 expected=template[:19]+code+template[59:]
 assert raw[64:135]==expected
 return {'program':program,'object_sha256':sha(raw),'text_sha256':sha(expected)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_loop_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 source=(R/'src/hia_neutral_i386_loop_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_loop_object_v1.py','--check').decode().strip()==SRC
 rng=random.Random(20261224);full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(8)]
 programs=[[],full]+[[(t,v)] for t in range(5) for v in [0,1,17,0xffffffff,0x80000000]]+[[(a,0x12345678),(b,0x87654321)] for a in range(5) for b in range(5)]
 programs += [[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)] for n in range(2,9) for _ in range(3)]
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[];sos=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_loop_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,9));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_loop_object_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  asm=d/'loop-reference.o';run('cc','-m32','-c',fix/'reference.S','-o',asm);text=d/'template.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);template=text.read_bytes();assert len(template)==71
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-I'+str(d)]
  for idx,program in enumerate(programs):
   data=b''.join(struct.pack('<BI',t,v) for t,v in program);outputs=[]
   for f in fs:
    inp=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*492+b'\x6b'*16,524)
    assert f(len(program),inp if data else None,len(data),ctypes.addressof(o)+16,492)==492 and inp.raw[:len(data)]==data and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1];raw=outputs[0];rows.append(inspect(raw,program,template));h=d/'hia.o';h.write_bytes(raw)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
   if idx==0:(d/'empty.bin').write_bytes(raw)
   if idx==1:(d/'full.bin').write_bytes(raw)
   records=','.join('{'+str(t)+','+str(v)+'U}' for t,v in program) or '{0,0U}'
   (d/'program.h').write_text('static const unsigned count='+str(len(program))+';\nstatic const struct {unsigned char tag;unsigned int value;} records[]={'+records+'};\n')
   for opt in ('O0','O2'):
    co=d/'consumer.o';ro=d/'reference.o';run('cc','-m32','-'+opt,*flags,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,'-c',fix/'reference.c','-o',ro)
    arms=[('HIA_EMITTED_I386',h),('C_INTERPRETER',ro)]+([('GNU_AS_EMPTY_REFERENCE',asm)] if idx==0 else [])
    for arm,obj in arms:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,obj)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     links.append({'program':idx,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   if idx==1:
    wrong=bytearray(raw);assert wrong[76]==16;wrong[76]=15;w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'program':idx,'type':'wrong_runtime_upper_bound','exit':2})
   if len(program)==1 and program[0]==(0,17):
    wrong=bytearray(raw);wrong[83]=53;w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'program':idx,'type':'wrong_known_operator','exit':2})
   if idx in (0,1):
    cross=d/'cross.o';r=subprocess.run(['ld','-m','elf_x86_64','-r','-o',str(cross),str(h)],capture_output=True);assert r.returncode!=0 and not cross.exists();negative.append({'program':idx,'type':'wrong_class_link','exit':r.returncode})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8};guards.append(g)
  malformed=0
  for f in fs:
   for count,extent,outsize in [(9,45,492),(2**64-1,0,492),(8,39,492),(0,1,492),(0,0,491),(0,0,493)]:
    o=ctypes.create_string_buffer(b'\xa5'*492,492);assert f(count,None,extent,o,outsize)==BAD and o.raw==b'\xa5'*492;malformed+=1
   for i in range(8):
    data=bytearray(b''.join(struct.pack('<BI',t,v) for t,v in full));data[5*i]=5;inp=ctypes.create_string_buffer(bytes(data),40);o=ctypes.create_string_buffer(b'\xa5'*492,492);assert f(8,inp,40,o,492)==BAD and o.raw==b'\xa5'*492;malformed+=1
 report={'schema':'hia-neutral-i386-loop-object-v1','status':'PASS_NEUTRAL_BOUNDED_LOOP_CODEGEN_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'static_stack':stacks[0],'actual_host_HIA_emits':len(rows)*2,'actual_i386_target_objects':rows,'actual_i386_target_runs':links,'actual_i386_target_values_per_run':COUNT,'actual_i386_target_value_comparisons':len(links)*COUNT,'actual_out_of_range_runtime_counts':len(links)*2*(8+256+256),'independent_asm_template_sha256':sha(template),'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':malformed,'scope':'Separate HIA host executable emits fixed-envelope anonymous i386 loop over 0..8 supplied immediate arithmetic records; runtime count0..16 with 17/UINT32_MAX status1 before loop. Actual i386 C interpreter and independent empty GNU assembly template. No general compiler/backend/selfhost, arbitrary loop, original Linux symbols, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_i386_target_value_comparisons','malformed_no_write_refusals')}))
if __name__=='__main__':main()
