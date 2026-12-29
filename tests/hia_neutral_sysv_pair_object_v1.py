#!/usr/bin/env python3
"""Actual neutral direct eight-scalar/two-register return System V AMD64 machine object emitted by HIA."""
import argparse,ctypes,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='0edcda8717c1a0c20ecbc4d53f6071a2316aa7f128f72a80784e86b154fc40ad';OBJ='cf09185e4b862d75c77dc4e01a08d4b875286acfce80855dbc1e62fb69e9b69d'
COUNT=8*8+8192
def inspect(raw,code):
 assert len(raw)==648 and raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIQQQIHHHHHH',raw,16)==(1,62,1,0,0,264,0,64,0,0,64,6,4)
 sec=[struct.unpack_from('<IIQQQQIIQQ',raw,264+64*i) for i in range(6)]
 assert sec[1]==(1,1,6,0,64,60,0,0,16,0) and sec[2]==(7,2,0,0,128,48,3,1,8,24)
 assert not any(s[1] in (4,9) for s in sec)
 assert struct.unpack_from('<IBBHQQ',raw,152)==(1,0x12,0,1,0,60)
 name=b'\0native_hia_neutral_sysv_pair_v1\0';assert raw[176:176+len(name)]==name and raw[64:124]==code
 return {'object_sha256':sha(raw),'actual_text_sha256':sha(code),'actual_text_hex':code.hex()}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_sysv_pair_object_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_sysv_pair_object_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_sysv_pair_object_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')];import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[];gateobs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_sysv_pair_object_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,6));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_sysv_pair_object_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  providers=[]
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve())
  for mode in (0,1):
   asm=d/('ref-'+str(mode)+'.o');run('cc','-DMODE='+str(mode),'-c',fix/'reference.S','-o',asm);text=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);code=text.read_bytes();assert len(code)==60
   outputs=[]
   for f in fs:
    o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*648+b'\x6b'*16,680)
    assert f(mode,ctypes.addressof(o)+16,648)==648 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1];raw=outputs[0];rows.append({'mode':mode,**inspect(raw,code),'independent_asm_object_sha256':sha(asm.read_bytes())});h=d/('hia-'+str(mode)+'.o');h.write_bytes(raw);providers.append(h)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
   (d/('a.bin' if mode==0 else 'b.bin')).write_bytes(raw)
   codegate,out,ws,mem=gate_call_guarded(gf,bundle([raw]),output_size=320,scratch_size=65536);assert codegate!=0 and out==b'\xa5'*320;gateobs.append({'mode':mode,'code':codegate,'output_unchanged':True})
   for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
    co=d/'consumer.o';ro=d/'reference.o';run('cc','-std=c11',*opts,'-DMODE='+str(mode),'-ffile-prefix-map='+str(d)+'=.','-c',fix/'consumer.c','-o',co);run('cc','-std=c11',*opts,'-DMODE='+str(mode),'-ffile-prefix-map='+str(d)+'=.','-c',fix/'reference.c','-o',ro)
    for arm,obj in [('HIA_EMITTED',h),('C_REFERENCE',ro),('GNU_AS_REFERENCE',asm)]:
     exe=d/'compare';run('cc',*opts,co,obj,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==0
     links.append({'mode':mode,'profile':prof,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0})
  for mode in (0,1):
   exe=d/'wrong';run('cc','-O2','-DMODE='+str(mode),'-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',providers[1-mode],'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==2;negative.append({'mode':mode,'type':'wrong_known_fold','exit':2})
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':5};guards.append(g)
  for f in fs:
   for mode,extent in [(2,648),(2**64-1,648),(0,647),(0,649)]:
    out=ctypes.create_string_buffer(b'\xa5'*648,648);assert f(mode,out,extent)==BAD and out.raw==b'\xa5'*648
  # Native compiler public input still refuses unsupported direct signatures.
  common='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(probe)\n'
  bads={'eight_inputs':common+'fn probe(a:u64,b:u64,c:u64,d:u64,e:u64,f:u64,g:u64,h:u64) -> (u64) effects(trap) entry(start)\nblock start(a:u64,b:u64,c:u64,d:u64,e:u64,f:u64,g:u64,h:u64)\n  ret(h)\nend\n',
        'two_outputs':common+'fn probe(a:u64,b:u64) -> (u64,u64) effects(trap) entry(start)\nblock start(a:u64,b:u64)\n  ret(a,b)\nend\n'}
  grammar=[]
  for label,src in bads.items():
   result=subprocess.run([str(comp)],input=src.encode(),env={'PATH':''},capture_output=True);assert result.returncode==2 and not result.stdout;grammar.append({'label':label,'source_sha256':sha(src.encode()),'code':2,'output_bytes':0})
 report={'schema':'hia-neutral-sysv-pair-object-v1','status':'PASS_HIA_EMITTED_NEUTRAL_DIRECT_ABI_OBJECT_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_strict_static':stacks[0],'actual_host_HIA_emits':len(rows)*2,'actual_emitted_target_objects':rows,'actual_host_link_runs':links,'actual_direct_C_ABI_pairs':len(links)*COUNT,'actual_numeric_results':len(links)*COUNT*2,'negative_observations':negative,'actual_host_guard_profiles':guards,'malformed_no_write_refusals':8,'native_compiler_signature_refusals':grammar,'native_callable_gate_receipt':gr,'native_callable_gate_refusals':gateobs,'scope':'Separate x64 HIA byte emitter generates two fixed neutral pure eight-u64-argument SysV AMD64 functions that return two u64 values in the standard aggregate ABI. Actual C and independent GNU assembly reference execution, including each arg varied alone. Existing HIA compiler signature refuses unchanged; native callable prelink refuses these standalone objects. No general ABI lowering, original Linux function/ABI, actual kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_host_HIA_emits','actual_direct_C_ABI_pairs','actual_numeric_results','native_callable_gate_refusals')}))
if __name__=='__main__':main()
