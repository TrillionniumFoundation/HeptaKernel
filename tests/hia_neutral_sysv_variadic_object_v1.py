#!/usr/bin/env python3
"""Fixed ordinary integer-only variadic SysV ABI object emitted by HIA, exact counts 0..8."""
import argparse,ctypes,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='b5937d550b6d059791ceba2f44307fddf43795a82ba2de209ad902c4c92b105b';OBJ='5e03630d6d696a4680db722df3858419dcac38231e119eafd92e8004eeb12df6'
COUNT=9*(8*8+4096)+4
def inspect(raw,code):
 assert len(raw)==680 and raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIQQQIHHHHHH',raw,16)==(1,62,1,0,0,296,0,64,0,0,64,6,4)
 sec=[struct.unpack_from('<IIQQQQIIQQ',raw,296+64*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,94,0,0,16,0) and sec[2]==(7,2,0,0,160,48,3,1,8,24)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IBBHQQ',raw,184)==(1,0x12,0,1,0,94)
 name=b'\0native_hia_neutral_sysv_variadic_v1\0';assert raw[208:208+len(name)]==name and raw[64:158]==code
 return {'object_sha256':sha(raw),'actual_text_sha256':sha(code),'actual_text_hex':code.hex()}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_sysv_variadic_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_sysv_variadic_object_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_sysv_variadic_object_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')];import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 links=[];guards=[];targetguards=[];stacks=[];libs=[];fs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_sysv_variadic_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,7));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_sysv_variadic_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  asm=d/'ref.o';run('cc','-c',fix/'reference.S','-o',asm);text=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);code=text.read_bytes();assert len(code)==94
  outputs=[]
  for f in fs:
   o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*680+b'\x6b'*16,712)
   assert f(ctypes.addressof(o)+16,680)==680 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
  assert outputs[0]==outputs[1];raw=outputs[0];row=inspect(raw,code);row['independent_asm_object_sha256']=sha(asm.read_bytes());h=d/'hia.o';h.write_bytes(raw);(d/'a.bin').write_bytes(raw)
  assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve());gate,out,ws,mem=gate_call_guarded(gf,bundle([raw]),output_size=320,scratch_size=65536);assert gate!=0 and out==b'\xa5'*320
  for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   co=d/'consumer.o';ro=d/'reference.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c',fix/'consumer.c','-o',co);run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c',fix/'reference.c','-o',ro)
   for arm,obj in [('HIA_EMITTED',h),('C_VA_ARG_REFERENCE',ro),('GNU_AS_REFERENCE',asm)]:
    exe=d/'compare';run('cc',*opts,co,obj,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==0;links.append({'profile':prof,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
  exe=d/'wrong';run('cc','-O2','-DWRONG','-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',h,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==2
  ro=d/'reference-guard.o';run('cc','-O2','-c',fix/'reference.c','-o',ro)
  for arm,obj in [('HIA_EMITTED',h),('C_VA_ARG_REFERENCE',ro),('GNU_AS_REFERENCE',asm)]:
   gx=d/'target-guard';run('cc','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'target_guard.c',obj,'-Wl,-z,noexecstack','-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':11,'guard_faults':2};targetguards.append({'arm':arm,**g})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'emitter_guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':5};guards.append(g)
  for f in fs:
   for extent in (0,679,681):
    out=ctypes.create_string_buffer(b'\xa5'*680,680);assert f(out,extent)==BAD and out.raw==b'\xa5'*680
 report={'schema':'hia-neutral-sysv-variadic-object-v1','status':'PASS_HIA_EMITTED_NEUTRAL_BOUNDED_INTEGER_VARARGS_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_strict_static':stacks[0],'actual_host_HIA_emits':2,'actual_emitted_target_object':row,'actual_host_link_runs':links,'actual_direct_C_ABI_pairs':len(links)*COUNT,'actual_numeric_results':len(links)*COUNT*2,'actual_invalid_count_no_extra_arguments_calls':len(links)*4,'actual_wrong_expected_exit':2,'actual_host_emitter_guard_profiles':guards,'actual_target_guard_profiles':targetguards,'malformed_no_write_refusals':6,'native_callable_gate_receipt':gr,'native_callable_gate_refusal':{'code':gate,'output_unchanged':True},'scope':'Separate x64 HIA byte emitter generates fixed anonymous integer-only variadic SysV AMD64 function count0..8, return sum/status pair. Actual C exact-arity callers, independent C va_arg and GNU assembly reference. Count>8 no extra arguments passed; no floats, arbitrary variadic signature/formatting, compiler grammar, original Linux symbols, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_direct_C_ABI_pairs','actual_numeric_results','native_callable_gate_refusal')}))
if __name__=='__main__':main()
