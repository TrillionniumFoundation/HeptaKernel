#!/usr/bin/env python3
"""Bounded anonymous i386 two-chain conditional target codegen with actual target execution."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={'hia_neutral_i386_branch_object_v1':('fea98b466d37abc604976ae1ae8beaafd203f634468140fe7275169a29929ba2','06f35034442f5d84d789b3c8c0e8ad5d70deec153581229663db5abb1d30eaba',13),
'hia_neutral_i386_branch_object_compact_v1':('a19cc8c338265656dbf55b9748bac81ffff9b72b3a2d4a505cb08d1163434239','6280b39ff8f85956f4a237969c410bbf9020539406b745caab3c87d64299c7f3',13),
'hia_neutral_i386_branch_object_direct_v1':('c221cdf5cd566a9a947c6ecddabf3fff7205f57fec1f3e34c0e2569e7a997f8c','d58f8c500c32c525b7156f454842de739d4c2bd383064fdea3e7e47900cc778d',12)}
OPS=[5,53,37,13,45];COUNT=11+256+1024
def encode(t,l,r):return struct.pack('<BBI',len(l),len(r),t)+b''.join(struct.pack('<BI',a,b) for a,b in l+r)
def inspect(raw,threshold,left,right):
 assert len(raw)==520 and raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIIIIIHHHHHH',raw,16)==(1,3,1,0,0,280,0,52,0,0,40,6,4)
 sec=[struct.unpack_from('<IIIIIIIIII',raw,280+40*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,97,0,0,16,0) and sec[2]==(7,2,0,0,164,32,3,1,4,16)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IIIBBH',raw,180)==(1,0,97,0x12,0,1)
 name=b'\0native_hia_neutral_i386_branch_v1\0';assert raw[196:196+len(name)]==name
 def code(program):return b''.join(bytes([OPS[t]])+struct.pack('<I',v) for t,v in program)+b'\x90'*(40-5*len(program))+b'\xc3'
 expected=bytes.fromhex('8b4424043d')+struct.pack('<I',threshold)+bytes.fromhex('0f8329000000')+code(left)+code(right)
 assert raw[64:161]==expected
 return {'threshold':threshold,'left':left,'right':right,'object_sha256':sha(raw),'text_sha256':sha(expected)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_branch_object_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 rng=random.Random(20261224);full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)]
 programs=[(0,[],[]),(0x12345678,full[:8],full[8:]),(42,[(0,17)],[(1,0xffffffff)])]
 for t in [0,1,0xffffffff,0x80000000,0x7fffffff]:programs.append((t,[(4,7)],[(3,0x100)]))
 for l in range(9):
  for r in range(9):
   programs.append((rng.getrandbits(32),[(rng.randrange(5),rng.getrandbits(32)) for _ in range(l)],[(rng.randrange(5),rng.getrandbits(32)) for _ in range(r)]))
 rows=[];links=[];guards=[];stacks={};negative=[];libs=[];funcs=[];sos=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for name,(srcpin,objpin,private) in PINS.items():
   source=(R/'src'/(name+'.hepta')).read_bytes();assert sha(source)==srcpin and run(sys.executable,R/'tools'/('author_'+name+'.py'),'--check').decode().strip()==srcpin
   st=[];sm.NAMES={'native_'+name}
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==objpin;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append((name,so))
    st.append(sm.analyze(so,private));lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;funcs.append(f)
   assert st[0]==st[1];stacks[name]=st[0]
  assert stacks['hia_neutral_i386_branch_object_v1']['engineering_hold']==1 and stacks['hia_neutral_i386_branch_object_compact_v1']['engineering_hold']==1 and stacks['hia_neutral_i386_branch_object_direct_v1']['engineering_pass']==1
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start)
  flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-I'+str(d)]
  for idx,(t,left,right) in enumerate(programs):
   data=encode(t,left,right);outputs=[]
   for f in funcs:
    inp=ctypes.create_string_buffer(data,len(data));o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*520+b'\x6b'*16,552)
    assert f(inp,len(data),ctypes.addressof(o)+16,520)==520 and inp.raw==data and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert len(set(outputs))==1;raw=outputs[0];rows.append(inspect(raw,t,left,right));h=d/'hia.o';h.write_bytes(raw)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
   if idx==0:(d/'empty.bin').write_bytes(raw)
   if idx==1:(d/'full.bin').write_bytes(raw)
   records=','.join('{'+str(a)+','+str(v)+'U}' for a,v in left+right) or '{0,0U}'
   (d/'program.h').write_text('static const unsigned threshold='+str(t)+'U,left_count='+str(len(left))+',right_count='+str(len(right))+';\nstatic const struct {unsigned char tag;unsigned int value;} records[]={'+records+'};\n')
   for opt in ('O0','O2'):
    co=d/'consumer.o';ro=d/'reference.o';run('cc','-m32','-'+opt,*flags,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,'-c',fix/'reference.c','-o',ro)
    for arm,obj in [('HIA_EMITTED_I386',h),('C_INTERPRETER',ro)]:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,obj)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     links.append({'program':idx,'profile':opt,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   if idx==2:
    wrong=bytearray(raw);wrong[74]=0x82;w=d/'wrong.o';w.write_bytes(wrong);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,w);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==2;negative.append({'program':idx,'type':'wrong_known_conditional','exit':2})
   if idx in (0,1):
    cross=d/'cross.o';r=subprocess.run(['ld','-m','elf_x86_64','-r','-o',str(cross),str(h)],capture_output=True);assert r.returncode!=0 and not cross.exists();negative.append({'program':idx,'type':'wrong_class_link','exit':r.returncode})
  for name,so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-DEMIT=native_'+name,'-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8};guards.append({'name':name,**g})
  malformed=0;valid=encode(0x12345678,full[:8],full[8:])
  for f in funcs:
   for extent,outsize in [(0,520),(5,520),(87,520),(86,519),(86,521)]:
    o=ctypes.create_string_buffer(b'\xa5'*520,520);assert f(None,extent,o,outsize)==BAD and o.raw==b'\xa5'*520;malformed+=1
   for i in range(18):
    data=bytearray(valid);data[6+5*i if i<16 else i-16]=5 if i<16 else 9;inp=ctypes.create_string_buffer(bytes(data),86);o=ctypes.create_string_buffer(b'\xa5'*520,520);assert f(inp,86,o,520)==BAD and o.raw==b'\xa5'*520;malformed+=1
 report={'schema':'hia-neutral-i386-branch-object-v1','status':'PASS_DIRECT_ONLY_OLD_TWO_STRICT_HOLDS','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_object_pins':PINS,'host_emitter_static_profiles':stacks,'actual_host_HIA_emits':len(rows)*6,'actual_i386_target_objects':rows,'actual_i386_target_runs':links,'actual_i386_target_values_per_run':COUNT,'actual_i386_target_value_comparisons':len(links)*COUNT,'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':malformed,'scope':'Independent x86-64 HIA executable lowers supplied anonymous unsigned compare threshold and two chains of 0..8 records each to fixed-envelope i386 machine code. Branch and arithmetic records validated before writing. Actual target user-mode QEMU C interpreter, six cold output exact; original and first flattened strict HOLD, direct header flattening passes unchanged 16KiB. Not general compiler/backend/selfhost, actual Linux, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_i386_target_value_comparisons','malformed_no_write_refusals')}))
if __name__=='__main__':main()
