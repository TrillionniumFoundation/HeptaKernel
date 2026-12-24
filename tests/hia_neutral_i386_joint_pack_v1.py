#!/usr/bin/env python3
"""Eight exact neutral objects, staged immutable-reference HIA validation/copy and actual HIA-linked image."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_joint_image_v1 as image
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU
PINS={
'original':('hia_neutral_i386_joint_pack_v1','56effb3d10b866160f11baf63d3b8c8de7b0d18bdc1dfdfdf7a5f2e663de6062','ee114288f70e70c49bc1d518067b5f54094105402fb48c6d4e39f30bd31d0b8c',9),
'compact':('hia_neutral_i386_joint_pack_compact_v1','97fe08011a9bfb6585160c14e0af6f9fd24042352d60c2df22b53791d210a5d2','02bdfa7acb82ede82f0798847dc4bd0ba2bfe595563d366fda7b4ca7b139c8a8',7),
'range':('hia_neutral_i386_joint_pack_range_v1','d0b9352d30ab1d83baf540aba8de18364cb5e142ca50a8a2db2839787bc6e35c','226bfb736c51c540e7aa265bf243d67ca9628727410c154ccb68f96fa16cb264',7),
'direct':('hia_neutral_i386_joint_pack_direct_v1','2b3bc8616cffb1514244543855947c05ede986cb23f2a25692af1575efd12c63','15c37ed8b5c38dd658aa7152596b27e140e06e34e33d6a59d9909ca78e01a244',6),
'staged':('hia_neutral_i386_joint_pack_staged_v1','0b2905d528b6e7dcdb76cd77b8f7661ba07cdb0e76f82a6f27a5d76ad69a057d','d5fdc976b9209093f39fe69ea3f0482f2db83b74646d1ad096763f59172cb371',9)}
STAGED_NAMES={'native_hia_neutral_i386_joint_check_fixed_v1','native_hia_neutral_i386_joint_check_ops_v1','native_hia_neutral_i386_joint_copy_slices_v1'}
RANGES=[(96,101),(532,540),(968,1048),(1477,1481),(1487,1527),(1528,1568),(2011,2051),(2500,2504),(3580,3836)]
ORDER=list(joint.PINS)
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_joint_pack_v1';rng=random.Random(20261224)
 empty={'scalar':(0,0),'binary':0,'chain':[],'branch':(0,[],[]),'loop':[],'call':0,'data':bytes(256)}
 specs=[*joint.SCENARIOS,empty,{'scalar':(1,7),'binary':12,'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(16)],'branch':(7,[(0,2)],[(4,3)]),'loop':[(i%5,0x1020304*(i+1)) for i in range(8)],'call':37,'data':rng.randbytes(256)}]
 libs=[];single=[];staged=[];ifs=[];guards=[];stacks={};rows=[];negative=[];emitters={};sos=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for label,(name,sp,op,private) in PINS.items():
   source=(R/'src'/(name+'.hepta')).read_bytes();assert sha(source)==sp and run(sys.executable,R/'tools'/('author_'+name+'.py'),'--check').decode().strip()==sp
   st=[];sm.NAMES=STAGED_NAMES if label=='staged' else {'native_'+name}
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==op;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append((label,name,so))
    st.append(sm.analyze(so,private));lib=ctypes.CDLL(str(so));libs.append(lib)
    if label!='staged':
     f=getattr(lib,'native_'+name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;single.append(f)
    else:
     f=lib.native_hia_neutral_i386_joint_check_fixed_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
     g=lib.native_hia_neutral_i386_joint_check_ops_v1;g.argtypes=[ctypes.c_void_p,ctypes.c_uint64];g.restype=ctypes.c_uint64
     h=lib.native_hia_neutral_i386_joint_copy_slices_v1;h.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;h.restype=ctypes.c_uint64;staged.append((f,g,h))
   assert st[0]==st[1];stacks[label]=st[0]
  assert all(stacks[k]['engineering_hold']==1 for k in ('original','compact','range','direct')) and stacks['staged']['engineering_pass']==3
  for cold in ('a','b'):
   src=(R/'src/hia_neutral_i386_joint_image_v1.hepta').read_bytes();assert sha(src)==image.SRC;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==image.OBJ;o=d/(cold+'-image.o');o.write_bytes(obj);so=d/(cold+'-image.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_joint_image_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;ifs.append(f)
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];emitters[key]=f
  loopasm=d/'loopasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_loop_object_v1/reference.S','-o',loopasm);loopt=d/'loop.bin';run('objcopy','-O','binary','--only-section=.text',loopasm,loopt)
  drasm=d/'drasm.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',drasm);drbin=d/'dr.bin';run('objcopy','-O','binary','--only-section=.text',drasm,drbin)
  def emit_objects(spec):
   result={}
   for key,f in emitters.items():
    n={'scalar':432,'binary':440,'chain':508,'branch':520,'loop':492,'call':552,'dataref':544,'data':664}[key];o=ctypes.create_string_buffer(n)
    if key=='scalar':args=[*spec[key],o,n]
    elif key in ('binary','call'):args=[spec[key],o,n]
    elif key=='dataref':args=[o,n]
    elif key=='data':
     inp=ctypes.create_string_buffer(spec[key],256);args=[inp,256,o,n]
    elif key=='branch':
     data=joint.branch.encode(*spec[key]);inp=ctypes.create_string_buffer(data,len(data));args=[inp,len(data),o,n]
    else:
     data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,max(1,len(data)));args=[len(spec[key]),inp if data else None,len(data),o,n]
    assert f(*args)==n;raw=o.raw
    if key=='scalar':joint.scalar.inspect(raw,*spec[key])
    elif key=='binary':joint.binary.inspect(raw,spec[key])
    elif key=='chain':joint.chain.inspect(raw,spec[key])
    elif key=='branch':joint.branch.inspect(raw,*spec[key])
    elif key=='loop':joint.loop.inspect(raw,spec[key],loopt.read_bytes())
    elif key=='call':joint.call.inspect(raw,spec[key])
    elif key=='dataref':dataref.inspect(raw,drbin.read_bytes())
    else:assert raw[64:320]==spec[key]
    result[key]=raw
   return result
  refobjs=emit_objects(empty);reference=bytes(28)+b''.join(refobjs[k] for k in ORDER);assert len(reference)==4180
  (d/'ref.bin').write_bytes(reference);stage_counts={'fixed':0,'ops':0,'copy':0,'single':0}
  def pack(raw,accept=True,ref=reference):
   inp=ctypes.create_string_buffer(raw,len(raw));rb=ctypes.create_string_buffer(ref,len(ref));outs=[]
   for f in single:
    o=ctypes.create_string_buffer(b'\xa5'*614,614);ret=f(inp,len(raw),rb,len(ref),o,614);stage_counts['single']+=1
    if accept:assert ret==614
    else:assert ret==BAD and o.raw==b'\xa5'*614
    outs.append(o.raw)
   for f,g,h in staged:
    o=ctypes.create_string_buffer(b'\xa5'*614,614);fr=f(inp,len(raw),rb,len(ref));stage_counts['fixed']+=1;gr=1
    if fr==0:gr=g(inp,len(raw));stage_counts['ops']+=1
    if fr==0 and gr==0:
     ret=h(inp,len(raw),o,614);stage_counts['copy']+=1;assert accept and ret==614
    else:assert not accept and o.raw==b'\xa5'*614
    outs.append(o.raw)
   assert inp.raw==raw and rb.raw==ref and len(set(outs))==1;return outs[0]
  first_input=None
  for idx,spec in enumerate(specs):
   obj=emit_objects(spec);paths={}
   for k in ORDER:p=d/(k+'.o');p.write_bytes(obj[k]);paths[k]=p
   values=image.expected(spec);header=struct.pack('<7I',*values);raw=header+b''.join(obj[k] for k in ORDER);assert len(raw)==4180
   packed=pack(raw);host=header+b''.join(obj[k][64:64+n] for k,(off,n) in image.RANGES.items());assert packed==host
   if idx==0:first_input=raw;(d/'input.bin').write_bytes(raw);(d/'out.bin').write_bytes(packed)
   start=d/'start.o';run('cc','-m32',*['-DE'+str(i)+'='+hex(v) for i,v in enumerate(values)],'-c',R/'tests/fixtures/hia_neutral_i386_joint_image_v1/start.S','-o',start)
   for base in (0x08048000,0x10000000):
    out=[];inp=ctypes.create_string_buffer(packed,614)
    for f in ifs:
     o=ctypes.create_string_buffer(4352);assert f(base,inp,614,o,4352)==4352;out.append(o.raw)
    assert out[0]==out[1];actual=out[0];meta=image.inspect_image(actual,base);exe=d/'hia.elf';exe.write_bytes(actual);exe.chmod(0o755)
    r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    lines=[f'OUTPUT_FORMAT(elf32-i386)\nENTRY(_start)\nPHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}\nSECTIONS {{\n . = {base+128}; .start : {{ start.o(.text) }} :text']
    for key,(off,n) in image.RANGES.items():
     section='.rodata' if key=='data' else '.text';ph='data' if key=='data' else 'text';lines.append(f' . = {base+off}; .{key} : {{ {key}.o({section}) }} :{ph}')
    lines.append(' /DISCARD/ : { *(.note.GNU-stack) }\n}');(d/'layout.ld').write_text('\n'.join(lines))
    refexe=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o',*[k+'.o' for k in image.RANGES],cwd=d)
    r=subprocess.run([str(qemu),str(refexe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    for off,n in [(128,229),*image.RANGES.values()]:assert actual[off:off+n]==extract(refexe,base+off,n)
    rows.append({'scenario':idx,'base':base,'object_bundle_sha256':sha(raw),'actual_HIA_packed_input_sha256':sha(packed),'image_sha256':sha(actual),'gnu_ld_reference_sha256':sha(refexe.read_bytes()),'nine_ranges_exact':True})
  variable=set(range(28))
  for lo,hi in RANGES:variable.update(range(lo,hi))
  fixed=0
  for i in range(4180):
   if i in variable:continue
   z=bytearray(first_input);z[i]^=1;pack(bytes(z),False);fixed+=1
  emptyraw=bytearray(reference)
  for pos in (96,532):
   z=bytearray(emptyraw);z[pos]=0xcc;pack(bytes(z),False);negative.append('unknown_scalar_or_binary')
  for start,end in [(968,1048),(1487,1527),(1528,1568),(2011,2051)]:
   for pos in range(start,end,5):
    z=bytearray(emptyraw);z[pos]=0xcc;pack(bytes(z),False);negative.append('unknown_opcode')
    z=bytearray(emptyraw);z[pos+1]=0;pack(bytes(z),False);negative.append('bad_nop_padding')
    if pos>start:
     z=bytearray(emptyraw);z[pos]=5;pack(bytes(z),False);negative.append('active_after_nop')
  for i in (28,460,900,1408,1928,2420,2972,3516):
   z=bytearray(reference);z[i]^=1;pack(first_input,False,bytes(z));negative.append('wrong_supplied_reference_fixed_byte')
  for label,name,so in sos:
   gx=d/(so.stem+'-guard');define='-DSTAGED' if label=='staged' else '-DEMIT=native_'+name
   run('cc','-std=gnu11','-O2','-pthread',define,'-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d)
   r=subprocess.run([str(gx)],capture_output=True)
   if r.returncode==0:
    g=json.loads(r.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':11};guards.append({'profile':label,**g})
   else:
    assert label!='staged';guards.append({'profile':label,'status':'ACTUAL_GUARD_HOLD','exit':r.returncode})
  for f in single:
   for il,rl,ol in [(4179,4180,614),(4180,4179,614),(4180,4180,613),(4180,4180,615)]:
    o=ctypes.create_string_buffer(b'\xa5'*614,614);assert f(None,il,None,rl,o,ol)==BAD and o.raw==b'\xa5'*614
  for f,g,h in staged:
   assert f(None,4179,None,4180)!=0 and f(None,4180,None,4179)!=0 and g(None,4179)!=0
   for n in (613,615):
    o=ctypes.create_string_buffer(b'\xa5'*614,614);assert h(None,4180,o,n)==BAD and o.raw==b'\xa5'*614
 report={'schema':'hia-neutral-i386-joint-pack-v1','status':'PASS_STAGED_IMMUTABLE_ONLY_ALL_SINGLE_CALL_STRICT_HOLD','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_object_pins':PINS,'static_stack_profiles':stacks,'host_locked_reference_sha256':sha(reference),'host_locked_reference_object_sha256':{k:sha(v) for k,v in refobjs.items()},'provider_source_remote_commit':dataref.PREF,'actual_guard_profiles':guards,'actual_HIA_call_counts':stage_counts,'actual_end_to_end_HIA_image_qemu_runs':len(rows),'actual_GNU_ld_reference_qemu_runs':len(rows),'actual_existing_text_data_range_comparisons':len(rows)*9,'fixed_byte_mutation_cases':fixed,'additional_invalid_cases':negative,'observations':rows,'initial_harness_history':'First full actual run completed all tests but report variable a shadowed by range loop; corrected variable only, all HIA objects unchanged.','scope':'Eight exact host-pinned neutral ELF32 objects. Four single-call validators semantically compare/copy but all retain strict-stack HOLD. Separate three exported HIA stage protocol validates fixed ranges, validates all operand code shapes, then copies under caller-owned immutable input/reference contract; actual readonly guard confirms staged calls. Staged caller never invokes copy on failure; not atomic single-call replacement, authentication, arbitrary ELF admission, general compiler/linker, original Linux or actual kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_call_counts','actual_end_to_end_HIA_image_qemu_runs','fixed_byte_mutation_cases')}))
if __name__=='__main__':main()
