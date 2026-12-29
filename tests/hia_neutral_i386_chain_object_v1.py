#!/usr/bin/env python3
"""Bounded supplied anonymous i386 scalar expression-chain codegen, actual target execution."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={'hia_neutral_i386_chain_object_v1':('cf14506ae05b50b7573a09231e38bbb908dbf5c542d6064336c8ec685d92fae6','d13f64ace271950417780c319858204cd896f6322e4bf6efe46455c6152d8cb5',8),'hia_neutral_i386_chain_object_compact_v1':('924a7e6ec3ab2b2b0f2e253288b844b34cabaaddc7bc49a5238b9c321a8c0264','c509766b76ee2091e9547fd3635f82e426f83bf30bfe0b0a6c891bb245498c4a',9)}
OPS=[5,53,37,13,45];COUNT=8+256+1024
def inspect(raw,program):
 assert len(raw)==508 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,268,0,52,0,0,40,6,4)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,268+40*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,85,0,0,16,0) and sec[2]==(7,2,0,0,152,32,3,1,4,16)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IIIBBH',raw,168)==(1,0,85,0x12,0,1)
 sym=b'\0native_hia_neutral_i386_chain_v1\0';assert raw[184:184+len(sym)]==sym
 expected=bytes.fromhex('8b442404')+b''.join(bytes([OPS[t]])+struct.pack('<I',v) for t,v in program)+b'\x90'*(80-5*len(program))+b'\xc3'
 assert raw[64:149]==expected
 return {'program':program,'object_sha256':sha(raw),'text_sha256':sha(expected),'operation_count':len(program)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_chain_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 rng=random.Random(20261224);imms=[0,1,17,0xffffffff,0x80000000,0x01020304]
 full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)]
 programs=[[],full]+[[(t,v)] for t in range(5) for v in imms]+[[(a,0x12345678),(b,0x87654321)] for a in range(5) for b in range(5)]
 programs += [[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)] for n in range(2,17) for _ in range(3)]
 rows=[];links=[];guards=[];stacks={};negative=[];libs=[];funcs=[];sos=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for name,(srcpin,objpin,private) in PINS.items():
   source=(R/'src'/(name+'.hepta')).read_bytes();assert sha(source)==srcpin and run(sys.executable,R/'tools'/('author_'+name+'.py'),'--check').decode().strip()==srcpin
   st=[];sm.NAMES={'native_'+name}
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==objpin;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append((name,so))
    st.append(sm.analyze(so,private));lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;funcs.append(f)
   assert st[0]==st[1];stacks[name]=st[0]
  assert stacks['hia_neutral_i386_chain_object_v1']['engineering_hold']==1 and stacks['hia_neutral_i386_chain_object_compact_v1']['engineering_pass']==1
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-I'+str(d)]
  for idx,program in enumerate(programs):
   data=b''.join(struct.pack('<BI',t,v) for t,v in program);outputs=[]
   for f in funcs:
    inp=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*508+b'\x6b'*16,540)
    assert f(len(program),inp if data else None,len(data),ctypes.addressof(o)+16,508)==508 and inp.raw[:len(data)]==data and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert len(set(outputs))==1;raw=outputs[0];rows.append(inspect(raw,program));h=d/'hia.o';h.write_bytes(raw)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
   if idx==0:(d/'empty.bin').write_bytes(raw)
   if idx==1:(d/'full.bin').write_bytes(raw)
   records=','.join('{'+str(t)+','+str(v)+'U}' for t,v in program) or '{0,0U}'
   (d/'program.h').write_text('static const unsigned count='+str(len(program))+';\nstatic const struct {unsigned char tag;unsigned int value;} records[]={'+records+'};\n')
   for opt in ('O0','O2'):
    co=d/'consumer.o';ro=d/'reference.o';run('cc','-m32','-'+opt,*flags,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,'-c',fix/'reference.c','-o',ro)
    for arm,obj in [('HIA_EMITTED_I386',h),('C_INTERPRETER',ro)]:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,obj)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     links.append({'program':idx,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   if len(program)==1 and program[0]==(0,17):
    wrong=bytearray(raw);wrong[68]=53;w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'program':idx,'type':'wrong_valid_opcode','exit':2})
   if idx in (0,1):
    cross=d/'cross.o';r=subprocess.run(['ld','-m','elf_x86_64','-r','-o',str(cross),str(h)],capture_output=True);assert r.returncode!=0 and not cross.exists();negative.append({'program':idx,'type':'wrong_class_link','exit':r.returncode})
  for name,so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-DEMIT=native_'+name,'-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8};guards.append({'name':name,**g})
  malformed=0
  for f in funcs:
   for count,extent,outsize in [(17,85,508),(2**64-1,0,508),(16,79,508),(0,1,508),(0,0,507),(0,0,509)]:
    o=ctypes.create_string_buffer(b'\xa5'*508,508);assert f(count,None,extent,o,outsize)==BAD and o.raw==b'\xa5'*508;malformed+=1
   for i in range(16):
    data=bytearray(b''.join(struct.pack('<BI',t,v) for t,v in full));data[5*i]=5;inp=ctypes.create_string_buffer(bytes(data),80);o=ctypes.create_string_buffer(b'\xa5'*508,508);assert f(16,inp,80,o,508)==BAD and o.raw==b'\xa5'*508;malformed+=1
 report={'schema':'hia-neutral-i386-chain-object-v1','status':'PASS_COMPACT_ONLY_OLD_STRICT_HOLD','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_object_pins':PINS,'host_emitter_static_profiles':stacks,'actual_host_HIA_emits':len(rows)*4,'actual_i386_target_objects':rows,'actual_i386_target_runs':links,'actual_i386_target_values_per_run':COUNT,'actual_i386_target_value_comparisons':len(links)*COUNT,'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':malformed,'initial_history':'Initial original author generated duplicate SSA next names, native compiler exit2/empty, corrected SSA names only. Original corrected strict 17128 HOLD, compact separate validation helper preserves exact emitted object; strict 16360 pass.','scope':'Independent x86-64 HIA executable lowers supplied anonymous chain 0..16 records of five uint32 immediate arithmetic operations to fixed-envelope i386 machine code. All tags validated before writing. Actual target CPU user-mode QEMU C interpreter, original/compact cold output exact. Not generic compiler/backend/selfhost, actual original Linux, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_i386_target_value_comparisons','malformed_no_write_refusals')}))
if __name__=='__main__':main()
