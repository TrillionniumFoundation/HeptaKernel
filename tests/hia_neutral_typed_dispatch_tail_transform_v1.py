#!/usr/bin/env python3
"""Exact compiled typed neutral dispatcher transformed to known verified frame-free tail adapter."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_dataref_object_v1 as dataref
import hia_neutral_i386_codegen_dispatch_v1 as dispatch
import hia_neutral_i386_tail_dispatch_v1 as tail
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU
SRC='4ae16b3b129cef7154bce2fc0457dc28f55ae5396dd928e73430a1f0c25b38f6';OBJ='3a97fae39cdccbe0d58746873597b1d9bbe554b5cab1d2229dcb5375b22ef49a'
KEYS=dispatch.KEYS;SIZES=dispatch.SIZES;OFFS=tail.OFFS
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 source=(R/'src/hia_neutral_typed_dispatch_tail_transform_v1.hepta').read_bytes();assert sha(source)==SRC
 fix=R/'tests/fixtures/hia_neutral_typed_dispatch_tail_transform_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 libs=[];functions={};providerst=[];fs=[];guards=[];stacks=[];gateobs=[];dispatchers=[];links=[];neg=0;negative=[];targetlinks=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths={};dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.o');o.write_bytes(obj);paths[key]=o;so=d/(key+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   sm.NAMES={'native_'+name};st=sm.analyze(so,raw.count(b'\nfn '));assert st['engineering_pass']==1;providerst.append({'key':key,'static':st})
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];functions[key]=f
  origsrc=(R/'src/hia_neutral_i386_codegen_dispatch_v1.hepta').read_bytes();assert sha(origsrc)==dispatch.SRC;origraw=run(comp,input=origsrc,env={'PATH':''});assert sha(origraw)==dispatch.OBJ and len(origraw)==9608;orig=d/'original.o';orig.write_bytes(origraw)
  tailsrc=(R/'src/hia_neutral_i386_tail_dispatch_v1.hepta').read_bytes();assert sha(tailsrc)==tail.SRC;obj=run(comp,input=tailsrc,env={'PATH':''});assert sha(obj)==tail.OBJ;o=d/'tail-host.o';o.write_bytes(obj);so=d/'tail-host.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_tail_dispatch_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;b=ctypes.create_string_buffer(1648);assert f(b,1648)==1648
  asm=d/'reference.o';run('cc','-c',R/'tests/fixtures/hia_neutral_i386_tail_dispatch_v1/reference.S','-o',asm);asmtext=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,asmtext);code=asmtext.read_bytes();tail.inspect(b.raw,code)
  combined=origraw+code;assert len(combined)==9859;(d/'input.bin').write_bytes(combined)
  reference_sha=sha(combined)
  sm.NAMES={'native_hia_neutral_typed_dispatch_tail_transform_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'-transform.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);stacks.append(sm.analyze(so,source.count(b'\nfn ')));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_typed_dispatch_tail_transform_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;fs.append((f,so))
  assert stacks[0]==stacks[1];expected=bytearray(origraw);expected[64:5271]=bytes([0x90])*5207;expected[64:315]=code;struct.pack_into('<QQ',expected,5328,0,251)
  for i,at in enumerate(OFFS):struct.pack_into('<Q',expected,5992+24*i,at)
  outputs=[]
  for f,so in fs:
   inp=ctypes.create_string_buffer(combined,9859);ref=ctypes.create_string_buffer(combined,9859);out=ctypes.create_string_buffer(9608)
   assert f(inp,9859,ref,9859,out,9608)==9608 and inp.raw==ref.raw==combined;outputs.append(out.raw)
   # Complete one-byte mutation of each input byte, all exact-reference mismatch no-write.
   for j in range(9859):
    bad=bytearray(combined);bad[j]^=1;bb=ctypes.create_string_buffer(bytes(bad),9859);o=ctypes.create_string_buffer(b'\xa5'*9608,9608);assert f(bb,9859,ref,9859,o,9608)==BAD and o.raw==b'\xa5'*9608;neg+=1
   for il,rl,ol in [(9858,9859,9608),(9859,9858,9608),(9859,9859,9607)]:
    o=ctypes.create_string_buffer(b'\xa5'*9608,9608);assert f(None,il,None,rl,o,ol)==BAD and o.raw==b'\xa5'*9608;neg+=1
  assert outputs[0]==outputs[1]==bytes(expected);assert origraw[6184:9096]==outputs[0][6184:9096];patched=d/'patched.o';patched.write_bytes(outputs[0]);(d/'output.bin').write_bytes(outputs[0])
  assert run('readelf','-Wr',patched).count(b'R_X86_64_PLT32')==8 and b'251 FUNC' in run('readelf','-Ws',patched)
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve())
  for label,o in [('ORIGINAL',orig),('HIA_TRANSFORMED',patched)]:
   gc,out,ws,mem=gate_call_guarded(gf,bundle([o.read_bytes(),*[p.read_bytes() for p in paths.values()]]),output_size=320,scratch_size=65536)
   if label=='ORIGINAL':assert gc==0
   else:assert gc==7 and out==b'\xa5'*320
   gateobs.append({'arm':label,'code':gc,'output_unchanged':label!='ORIGINAL'})
  for label,adapter,order in [('ORIGINAL_TYPED',orig,list(paths)),('HIA_TYPED_TAIL',patched,list(paths)[::-1]),('GNU_AS_TAIL',asm,list(paths))]:
   so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',adapter,*[paths[k] for k in order],'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   name='native_hia_neutral_i386_tail_dispatch_v1' if label=='GNU_AS_TAIL' else 'native_hia_neutral_i386_codegen_dispatch_v1'
   if label!='ORIGINAL_TYPED':
    syms={r.split()[2]:int(r.split()[0],16) for r in run('nm','-D','--defined-only',so).decode().splitlines() if len(r.split())==3}
    base=syms[name];ss=tail.sections64(so.read_bytes());textaddr=ss['.text'][0][3];text=ss['.text'][1][base-textaddr:base-textaddr+251];copy=bytearray(text)
    for key,off in zip(KEYS,OFFS):
     assert text[off-1]==0xe9 and base+off+4+struct.unpack_from('<i',text,off)[0]==syms['native_'+joint.PINS[key][0]];copy[off:off+4]=bytes(4)
    assert bytes(copy)==code
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,name);f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;dispatchers.append((label,f,so))
  rng=random.Random(20261224);specs=[*joint.SCENARIOS,{'chain':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)],'branch':(0,[],[]),'loop':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(8)],'scalar':(0,0),'binary':0,'call':0,'data':bytes(256)}]
  for k in range(8):specs.append({'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'branch':(rng.getrandbits(32),[(0,k)],[(1,k)]),'loop':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'scalar':(k%2,rng.getrandbits(32)),'binary':k,'call':rng.getrandbits(32),'data':rng.randbytes(256)})
  start=d/'start.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S','-o',start);flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  count=0
  for si,spec in enumerate(specs):
   generated={}
   for ki,key in enumerate(KEYS):
    data=dispatch.wire(key,spec);n=SIZES[ki];out=ctypes.create_string_buffer(n);inp=ctypes.create_string_buffer(data,max(1,len(data)));f=functions[key]
    if key in ('chain','loop'):args=[len(spec[key]),inp if data else None,len(data),out,n]
    elif key in ('branch','data'):args=[inp,len(data),out,n]
    elif key=='scalar':args=[*spec[key],out,n]
    elif key in ('binary','call'):args=[spec[key],out,n]
    else:args=[out,n]
    assert f(*args)==n;want=out.raw;os=[]
    for label,f,so in dispatchers:
     dst=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*n+b'\x6b'*16,n+32);assert f(ki,inp if data else None,len(data),ctypes.addressof(dst)+16,n)==n and dst.raw[:16]==b'\x73'*16 and dst.raw[-16:]==b'\x6b'*16;os.append(dst.raw[16:-16]);count+=1
    assert len(set(os))==1 and os[0]==want
    if si<2:o=d/(key+'.target.o');o.write_bytes(os[1]);generated[key]=o
   if si<2:
    co=d/'consumer.o';run('cc','-m32','-O2',*flags,'-DSCENARIO='+str(si),'-c',R/'tests/fixtures/hia_neutral_i386_joint_target_v1/consumer.c','-o',co);exe=d/'target';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,*generated.values());assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==0;targetlinks.append({'scenario':si,'elf_sha256':sha(exe.read_bytes()),'numeric_comparisons':joint.COUNT})
  for f,so in fs:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':11};guards.append(g)
  worst=max(x['native_SP_excursion_bound'] for p in providerst for x in p['static']['entries'].values());bound=3*(worst+8)+4096;assert bound<=16384
 report={'schema':'hia-neutral-typed-dispatch-tail-transform-v1','status':'PASS_EXACT_NEUTRAL_TYPED_DISPATCH_TAIL_TRANSFORM_OLD_GATE_HOLD','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'transform_object_sha256':OBJ,'original_typed_dispatch_object_sha256':dispatch.OBJ,'original_metadata_section_sha256':sha(origraw[6184:9096]),'host_locked_transform_input_sha256':reference_sha,'transformed_object_sha256':sha(outputs[0]),'tail_text_sha256':sha(code),'actual_HIA_transform_calls':2,'actual_transformer_no_write_refusals':neg,'static_stack':stacks[0],'actual_transformer_guard_profiles':guards,'provider_static_profiles':providerst,'fixed_tail_stack_proof':{'provider_max_raw':worst,'unchanged_old_formula_bytes':bound,'exact_prior_frame_free_tail_bytes':True,'all_8_actual_link_targets_exact':True},'actual_host_dispatch_calls':count,'actual_i386_target_link_runs':targetlinks,'old_native_gate_receipt':gr,'actual_old_gate_observations':gateobs,'initial_history':'First source had duplicate SSA name c, native compiler exit2/empty; corrected name only before actual tests.','scope':'Separate exact host-pinned transformation of one known already compiled neutral typed dispatcher object, replacing with prior validated HIA-emitted frame-free tail adapter code, preserving original entire .hia.abi and all relocation symbol/addend identities, changes export text location/size and 8 relocation offsets only where required. Known fixed neutral semantics and host GNU ld, not native compiler lowering or general object admission. Old gate code7 preserved; no kernel/production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_transformer_no_write_refusals','actual_host_dispatch_calls','actual_old_gate_observations')}))
if __name__=='__main__':main()
