#!/usr/bin/env python3
"""Actual neutral direct eight scalar/24-byte hidden return buffer ABI object emitted by HIA."""
import argparse,ctypes,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='03c556882218da662e8bd39c9473f59067bd75ed7048b6025f0e5e36f0d1d221';OBJ='cfe402618a88b1baa34652c8bb41f11fbbb3c28517fa37e19da309033b2b28e0'
COUNT=8*8+8192
def inspect(raw,code):
 assert len(raw)==696 and raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIQQQIHHHHHH',raw,16)==(1,62,1,0,0,312,0,64,0,0,64,6,4)
 sec=[struct.unpack_from('<IIQQQQIIQQ',raw,312+64*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,105,0,0,16,0) and sec[2]==(7,2,0,0,176,48,3,1,8,24)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IBBHQQ',raw,200)==(1,0x12,0,1,0,105)
 name=b'\0native_hia_neutral_sysv_sret_v1\0';assert raw[224:224+len(name)]==name and raw[64:169]==code
 return {'object_sha256':sha(raw),'actual_text_sha256':sha(code),'actual_text_hex':code.hex()}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_sysv_sret_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_sysv_sret_object_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_sysv_sret_object_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')];import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 links=[];guards=[];targetguards=[];stacks=[];libs=[];fs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_sysv_sret_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,7));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_sysv_sret_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  asm=d/'ref.o';run('cc','-c',fix/'reference.S','-o',asm);text=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);code=text.read_bytes();assert len(code)==105
  outputs=[]
  for f in fs:
   o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*696+b'\x6b'*16,728)
   assert f(ctypes.addressof(o)+16,696)==696 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
  assert outputs[0]==outputs[1];raw=outputs[0];row=inspect(raw,code);row['independent_asm_object_sha256']=sha(asm.read_bytes());h=d/'hia.o';h.write_bytes(raw);(d/'a.bin').write_bytes(raw)
  assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve());gate,out,ws,mem=gate_call_guarded(gf,bundle([raw]),output_size=320,scratch_size=65536);assert gate!=0 and out==b'\xa5'*320
  for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   co=d/'consumer.o';ro=d/'reference.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c',fix/'consumer.c','-o',co);run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c',fix/'reference.c','-o',ro)
   for arm,obj in [('HIA_EMITTED',h),('C_REFERENCE',ro),('GNU_AS_REFERENCE',asm)]:
    exe=d/'compare';run('cc',*opts,co,obj,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==0;links.append({'profile':prof,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
  exe=d/'wrong';run('cc','-O2','-DWRONG','-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',h,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==2
  ro=d/'reference-guard.o';run('cc','-O2','-c',fix/'reference.c','-o',ro)
  shim=d/'shim.o';run('cc','-c',fix/'call_sret.S','-o',shim)
  for arm,obj in [('HIA_EMITTED',h),('C_REFERENCE',ro),('GNU_AS_REFERENCE',asm)]:
   gx=d/'target-guard';run('cc','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'target_guard.c',shim,obj,'-Wl,-z,noexecstack','-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':8};targetguards.append({'arm':arm,**g})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'emitter_guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':5};guards.append(g)
  for f in fs:
   for extent in (0,695,697):
    out=ctypes.create_string_buffer(b'\xa5'*696,696);assert f(out,extent)==BAD and out.raw==b'\xa5'*696
  bad='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(probe)\nfn probe(a:u64,b:u64,c:u64) -> (u64,u64,u64) effects(trap) entry(start)\nblock start(a:u64,b:u64,c:u64)\n  ret(a,b,c)\nend\n';rr=subprocess.run([str(comp)],input=bad.encode(),env={'PATH':''},capture_output=True);assert rr.returncode==2 and not rr.stdout
 report={'schema':'hia-neutral-sysv-sret-object-v1','status':'PASS_HIA_EMITTED_NEUTRAL_HIDDEN_RESULT_ABI_OBJECT_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_strict_static':stacks[0],'actual_host_HIA_emits':2,'actual_emitted_target_object':row,'actual_host_link_runs':links,'actual_direct_C_ABI_triples':len(links)*COUNT,'actual_numeric_results':len(links)*COUNT*3,'actual_wrong_expected_exit':2,'actual_host_emitter_guard_profiles':guards,'actual_target_return_buffer_guard_profiles':targetguards,'malformed_no_write_refusals':6,'native_compiler_three_return_refusal':{'source_sha256':sha(bad.encode()),'code':2,'output_bytes':0},'native_callable_gate_receipt':gr,'native_callable_gate_refusal':{'code':gate,'output_unchanged':True},'scope':'Separate x64 HIA byte emitter generates a fixed neutral pure eight-u64-argument SysV AMD64 function returning 24-byte aggregate through caller-owned hidden result buffer. Actual C and independent GNU assembly reference execution; direct guard shim verifies result pointer and untouched surrounding bytes. Existing signature grammar and callable gate reject unchanged. No generic compiler ABI lowering, original Linux symbol/ABI, actual kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_direct_C_ABI_triples','actual_numeric_results','native_callable_gate_refusal')}))
if __name__=='__main__':main()
