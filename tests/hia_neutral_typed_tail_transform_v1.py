#!/usr/bin/env python3
"""Exact neutral HIA pure forwarding object mechanical tail transformation; original gate refusal retained."""
import argparse,ctypes,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='b2c6df0e806a3d480b40546fd316cbf249d6aced08c83f5ec0be91a883d4f11f';OBJ='232b5709f11ff569518212ef749a1dab3ece1ea39bc67994b306f90df2279df0'
FSRC='1d61b197ccd69b782c7dd33b14ad5630f5dc418730f2026779de451d2224ddf6';FOBJ='3d686827f1cd5ef342963b0971a027f6924b23675cbabb22fee9767261e70a13'
PINS=[('ec230e11ec59628547086eceb1a397fb4058b0af20090d0d39491108bfb98325','cf411c9aa78b3d19959a9d9092470912c9d506c6c7137b30bf0dc09b8b8f2c91'),('5e127385913a5ef09a2a751f583818a7d2fcca87f66b16b2b23f0cb3c5fa6a65','bd9d01ba0f210dfe4acfebbe1c4f99fc54006081f13442fc49f4e745a382d3b1')]
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_typed_tail_transform_v1.hepta').read_bytes();assert sha(source)==SRC
 fix=R/'tests/fixtures/hia_neutral_typed_tail_transform_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 fs=[];libs=[];stacks=[];guards=[];gateobs=[];links=[];providers=[];neg=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_typed_tail_transform_v1'}
  fsrc=(fix/'forward.hepta').read_bytes();assert sha(fsrc)==FSRC;raw=run(comp,input=fsrc,env={'PATH':''});assert sha(raw)==FOBJ and len(raw)==1648
  orig=d/'forward.o';orig.write_bytes(raw);(d/'input.bin').write_bytes(raw)
  assert struct.unpack_from('<QQq',raw,440)==(0x2f,0x300000004,-4)
  asm=d/'asm.o';run('cc','-c',fix/'reference.S','-o',asm);text=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,text);assert text.read_bytes()==bytes.fromhex('e900000000')
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);stacks.append(sm.analyze(so,1));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_typed_tail_transform_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;fs.append((f,so))
  assert stacks[0]==stacks[1]
  expected=bytearray(raw);expected[64:194]=bytes([0x90])*130;expected[145:150]=bytes.fromhex('e900000000');struct.pack_into('<Q',expected,440,0x52)
  outputs=[]
  for f,so in fs:
   i=ctypes.create_string_buffer(raw,1648);r=ctypes.create_string_buffer(raw,1648);o=ctypes.create_string_buffer(1648);assert f(i,1648,r,1648,o,1648)==1648 and i.raw==r.raw==raw;outputs.append(o.raw)
   for j in range(1648):
    bad=bytearray(raw);bad[j]^=1;b=ctypes.create_string_buffer(bytes(bad),1648);out=ctypes.create_string_buffer(b'\xa5'*1648,1648);assert f(b,1648,r,1648,out,1648)==BAD and out.raw==b'\xa5'*1648;neg+=1
   for il,rl,ol in [(1647,1648,1648),(1648,1647,1648),(1648,1648,1647)]:
    out=ctypes.create_string_buffer(b'\xa5'*1648,1648);assert f(None,il,None,rl,out,ol)==BAD and out.raw==b'\xa5'*1648;neg+=1
  assert outputs[0]==outputs[1]==bytes(expected);patched=d/'patched.o';patched.write_bytes(outputs[0]);(d/'output.bin').write_bytes(outputs[0])
  assert raw[464:1136]==outputs[0][464:1136]  # exact full .hia.abi section
  assert struct.unpack_from('<QQq',outputs[0],440)==(0x52,0x300000004,-4)
  assert b'0000000000000052' in run('readelf','-Wr',patched)
  for f,so in fs:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':11};guards.append(g)
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve())
  for mode,(sp,op) in enumerate(PINS):
   src=(fix/('provider_a.hepta' if mode==0 else 'provider_b.hepta')).read_bytes();assert sha(src)==sp;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==op;p=d/f'provider-{mode}.o';p.write_bytes(obj)
   pso=d/f'provider-{mode}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',pso);sm.NAMES={'native_hia_neutral_tail_recv_v1'};pst=sm.analyze(pso,1);assert pst['engineering_pass']==1;providers.append({'mode':mode,'static':pst})
   for label,o in [('ORIGINAL',orig),('HIA_TRANSFORMED',patched)]:
    code,out,ws,mem=gate_call_guarded(gf,bundle([o.read_bytes(),obj]),output_size=320,scratch_size=65536)
    if label=='ORIGINAL':assert code==0
    else:assert code==7 and out==b'\xa5'*320
    gateobs.append({'mode':mode,'arm':label,'native_gate_code':code,'output_unchanged':label!='ORIGINAL'})
   for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
    for label,o in [('ORIGINAL',orig),('HIA_TRANSFORMED',patched),('GNU_AS',asm)]:
     exe=d/'compare';run('cc',*opts,'-DMODE='+str(mode),'-ffile-prefix-map='+str(d)+'=.',fix/'consumer.c',o,p,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==0;links.append({'mode':mode,'profile':prof,'arm':label,'elf_sha256':sha(exe.read_bytes())})
  report={'schema':'hia-neutral-typed-tail-transform-v1','status':'PASS_EXACT_NEUTRAL_FORWARDER_TRANSFORM_OLD_GATE_HOLD','compiler_sha256':abi.COMP,'source_sha256':SRC,'object_sha256':OBJ,'forward_source_sha256':FSRC,'forward_compiled_object_sha256':FOBJ,'transformed_object_sha256':sha(outputs[0]),'actual_HIA_transform_calls':2,'actual_no_write_refusals':neg,'static_stack':stacks[0],'guard_profiles':guards,'provider_static_profiles':providers,'actual_host_C_link_runs':links,'actual_numeric_values_compared':len(links)*65542,'old_native_gate_receipt':gr,'actual_old_native_gate_observations':gateobs,'scope':'Exact one anonymous ordinary HIA pure forwarder original source/object host locked. Separate HIA byte transformer replaces known exported wrapper with frame-free tail jmp, retires unreachable neutral internal bytes and shifts one existing typed relocation, preserves exact .hia.abi. Actual host GNU ld/C execution, independent GNU as reference. Original callable prelink still explicitly refuses transformed jmp code7; no native grammar/admission change, generalized tail transformation, actual Linux/kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_no_write_refusals','actual_numeric_values_compared','actual_old_native_gate_observations')}))
if __name__=='__main__':main()
