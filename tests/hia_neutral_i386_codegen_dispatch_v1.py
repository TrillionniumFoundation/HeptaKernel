#!/usr/bin/env python3
"""Joint ordinary x64 HIA host codegen dispatcher linking eight existing neutral emitter objects."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_dataref_object_v1 as dataref
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU
SRC='b2af8cf7781a06a382d7431d7ee868143a5e9213dfd6a6dab218fa57d9437add';OBJ='d921acbcef7faedfe222eb2f6160ad59f6023cf9764e85a8ce7f3d2c2edc6ce1'
KEYS=['chain','branch','loop','scalar','binary','call','dataref','data'];SIZES=[508,520,492,432,440,552,544,664]
def wire(key,spec):
 if key in ('chain','loop'):return b''.join(struct.pack('<BI',t,v) for t,v in spec[key])
 if key=='branch':return joint.branch.encode(*spec[key])
 if key=='scalar':return struct.pack('<BI',*spec[key])
 if key=='binary':return bytes([spec[key]])
 if key=='call':return struct.pack('<I',spec[key])
 if key=='dataref':return b''
 return spec[key]
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 source=(R/'src/hia_neutral_i386_codegen_dispatch_v1.hepta').read_bytes();assert sha(source)==SRC
 fix=R/'tests/fixtures/hia_neutral_i386_codegen_dispatch_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 libs=[];functions={};gateobs=[];dispatchers=[];stacks=[];guards=[];links=[];negative=[];allrows=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths={};allfn=source.count(b'\nfn ');names={'native_hia_neutral_i386_codegen_dispatch_v1'}
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   allfn+=raw.count(b'\nfn ');names.add('native_'+name)
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.o');o.write_bytes(obj);paths[key]=o
   so=d/(key+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];functions[key]=f
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve())
  smfile=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(smfile.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',smfile);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=names
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);assert run('readelf','-Wr',o).count(b'R_X86_64_PLT32')==8
   keys=list(paths);order=[o,*[paths[k] for k in (keys if cold=='a' else keys[::-1])]]
   payload=bundle([p.read_bytes() for p in order]);code,out,ws,mem=gate_call_guarded(gf,payload,output_size=320,scratch_size=65536);assert code==0;assert struct.unpack_from('<QQQ',out,8)==(9,17,8)
   gateobs.append({'cold':cold,'input_sha256':sha(payload),'output_sha256':sha(out),'workspace_sha256':sha(ws)})
   seq=struct.unpack_from('<9Q',out,32);so=d/(cold+'-dispatch.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*[order[j] for j in seq],'-o',so)
   assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_codegen_dispatch_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;dispatchers.append((f,so))
   stacks.append(sm.analyze(so,allfn))
   assert stacks[-1]['entries']['native_hia_neutral_i386_codegen_dispatch_v1']['old_16KiB_engineering_bound_pass']==False
  for key in paths:
   payload=bundle([o.read_bytes(),*[p.read_bytes() for k,p in paths.items() if k!=key]]);code,out,ws,mem=gate_call_guarded(gf,payload,output_size=320,scratch_size=65536);assert code==10 and out==b'\xa5'*320;negative.append({'type':'missing_'+key,'code':code})
  payload=bundle([o.read_bytes(),*[p.read_bytes() for p in paths.values()],paths['scalar'].read_bytes()]);code,out,ws,mem=gate_call_guarded(gf,payload,output_size=320,scratch_size=65536);assert code==9 and out==b'\xa5'*320;negative.append({'type':'duplicate_provider','code':code})
  rng=random.Random(20261224);specs=[*joint.SCENARIOS,{'chain':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)],'branch':(0,[],[]),'loop':[],'scalar':(0,0),'binary':0,'call':0,'data':bytes(256)}]
  for k in range(8):
   specs.append({'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'branch':(rng.getrandbits(32),[(0,k)],[(1,k)]),'loop':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'scalar':(k%2,rng.getrandbits(32)),'binary':k,'call':rng.getrandbits(32),'data':rng.randbytes(256)})
  start=d/'start.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S','-o',start);flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  def direct(key,spec,data):
   f=functions[key];n=SIZES[KEYS.index(key)];out=ctypes.create_string_buffer(n);inp=ctypes.create_string_buffer(data,max(1,len(data)))
   if key in ('chain','loop'):args=[len(spec[key]),inp if data else None,len(data),out,n]
   elif key in ('branch','data'):args=[inp,len(data),out,n]
   elif key=='scalar':args=[*spec[key],out,n]
   elif key in ('binary','call'):args=[spec[key],out,n]
   else:args=[out,n]
   assert f(*args)==n;return out.raw
  for si,spec in enumerate(specs):
   generated={}
   for ki,key in enumerate(KEYS):
    data=wire(key,spec);n=SIZES[ki];expected=direct(key,spec,data);outs=[]
    for f,so in dispatchers:
     inp=ctypes.create_string_buffer(data,max(1,len(data)));dst=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*n+b'\x6b'*16,n+32);assert f(ki,inp if data else None,len(data),ctypes.addressof(dst)+16,n)==n and inp.raw[:len(data)]==data and dst.raw[:16]==b'\x73'*16 and dst.raw[-16:]==b'\x6b'*16;outs.append(dst.raw[16:-16])
    assert outs[0]==outs[1]==expected;allrows.append({'scenario':si,'kind':ki,'input_sha256':sha(data),'output_sha256':sha(expected)})
    if si<2:
     o=d/(key+'.target.o');o.write_bytes(outs[0]);generated[key]=o
    if si==2 and key=='chain':(d/'input.bin').write_bytes(data);(d/'expected.bin').write_bytes(expected)
   if si<2:
    co=d/'consumer.o';run('cc','-m32','-O2',*flags,'-DSCENARIO='+str(si),'-c',R/'tests/fixtures/hia_neutral_i386_joint_target_v1/consumer.c','-o',co)
    exe=d/'target';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,*generated.values());assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==0
    links.append({'scenario':si,'elf_sha256':sha(exe.read_bytes()),'numeric_comparisons':joint.COUNT})
  for f,so in dispatchers:
   for k,data,n in [(8,b'',4),(0,b'\x05'+bytes(4),508),(1,bytes(5),520),(2,bytes(6),492),(3,bytes(4),432),(3,b'\x02'+bytes(4),432),(4,b'\x0d',440),(5,bytes(3),552),(6,b'\0',544),(7,bytes(255),664),(0,b'',507)]:
    inp=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(b'\xa5'*n,n);assert f(k,inp if data else None,len(data),o,n)==BAD and o.raw==b'\xa5'*n;negative.append({'type':'dispatcher_no_write','kind':k})
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);r=subprocess.run([str(gx)],capture_output=True)
   if r.returncode==0:
    g=json.loads(r.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':8};guards.append(g)
   else:guards.append({'status':'ACTUAL_GUARD_HOLD','exit':r.returncode})
 report={'schema':'hia-neutral-i386-codegen-dispatch-v1','status':'PASS_SEMANTICS_DISPATCH_STRICT_HOLD','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'dispatcher_source_sha256':SRC,'dispatcher_object_sha256':OBJ,'provider_pins':joint.PINS,'native_prelink_receipt':gr,'actual_native_gate_observations':gateobs,'native_gate_negative_controls':negative,'combined_static_profiles':stacks,'actual_host_guard_profiles':guards,'actual_HIA_dispatch_calls':2*len(allrows),'direct_reference_calls':len(allrows),'actual_output_observations':allrows,'actual_i386_target_link_runs':links,'scope':'Actual typed HIA host call dispatcher through locked ordinary native32 prelink and eight previously verified anonymous target emitters; outputs match individually called host emitters, and neutral target joint programs run under QEMU. Combined strict call-stack envelope remains HOLD even when semantics and actual short guard pass. No general compiler, original kernel, arbitrary image admission or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_dispatch_calls','direct_reference_calls','actual_i386_target_link_runs')}))
if __name__=='__main__':main()
