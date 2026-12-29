#!/usr/bin/env python3
"""Actual ordinary i386 compound generated target objects, joint C caller/no actual kernel."""
import argparse,ctypes,json,random,struct,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_scalar_object_v1 as scalar
import hia_neutral_i386_binary_object_v1 as binary
import hia_neutral_i386_chain_object_v1 as chain
import hia_neutral_i386_branch_object_v1 as branch
import hia_neutral_i386_loop_object_v1 as loop
import hia_neutral_i386_call_object_v1 as call
import hia_neutral_i386_dataref_object_v1 as dataref
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;QEMU=scalar.QEMU
COUNT=7*(4096+12)+256
PINS={
'scalar':('hia_neutral_i386_scalar_object_v1',scalar.SRC,scalar.OBJ),
'binary':('hia_neutral_i386_binary_object_v1',binary.SRC,binary.OBJ),
'chain':('hia_neutral_i386_chain_object_compact_v1',*chain.PINS['hia_neutral_i386_chain_object_compact_v1'][:2]),
'branch':('hia_neutral_i386_branch_object_direct_v1',*branch.PINS['hia_neutral_i386_branch_object_direct_v1'][:2]),
'loop':('hia_neutral_i386_loop_object_v1',loop.SRC,loop.OBJ),
'call':('hia_neutral_i386_call_object_v1',call.SRC,call.OBJ),
'dataref':('hia_neutral_i386_dataref_object_v1',dataref.SRC,dataref.OBJ),
'data':('hia_neutral_rodata_elf32_object_v1',dataref.PSRC,dataref.POBJ)}
SCENARIOS=[
 {'scalar':(0,17),'binary':5,'chain':[(0,17),(1,0xffffffff),(4,7)],'branch':(42,[(0,17)],[(1,0xffffffff)]),'loop':[(0,17),(1,0xffffffff)],'call':0x12345678,'data':bytes(range(256))},
 {'scalar':(1,0x01020304),'binary':8,'chain':[(3,0x80000000),(2,0x7fffffff),(0,3)],'branch':(0x80000000,[(4,7)],[(3,0x100)]),'loop':[(1,0x12345678),(0,1)],'call':0xffffffff,'data':bytes((i*37+11)&255 for i in range(256))}]
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 assert run('git','hash-object',a.data_provider_source).decode().strip()==dataref.PBLOB
 fix=R/'tests/fixtures/hia_neutral_i386_joint_target_v1';start_src=R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S'
 libs=[];functions={};emitter_observations=[];objects=[];links=[];negative=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for key,(name,sp,op) in PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');source=src.read_bytes();assert sha(source)==sp
   fs=[]
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==op;o=d/(key+cold+'.o');o.write_bytes(obj);so=d/(key+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
    f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];fs.append(f)
   functions[key]=fs;emitter_observations.append({'key':key,'source_sha256':sp,'host_object_sha256':op,'source_git_blob':run('git','hash-object',src).decode().strip()})
  asm=d/'loop-ref.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_loop_object_v1/reference.S','-o',asm);out=d/'loop-template.bin';run('objcopy','-O','binary','--only-section=.text',asm,out);looptemplate=out.read_bytes()
  asm=d/'dataref-ref.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_dataref_object_v1/reference.S','-o',asm);out=d/'dataref-template.bin';run('objcopy','-O','binary','--only-section=.text',asm,out);datatemplate=out.read_bytes()
  def emit(key,spec):
   n={'scalar':432,'binary':440,'chain':508,'branch':520,'loop':492,'call':552,'dataref':544,'data':664}[key]
   outputs=[]
   for f in functions[key]:
    o=ctypes.create_string_buffer(n)
    if key=='scalar':args=[*spec[key],o,n]
    elif key in ('binary','call'):args=[spec[key],o,n]
    elif key=='dataref':args=[o,n]
    elif key=='data':
     inp=ctypes.create_string_buffer(spec[key],256);args=[inp,256,o,n]
    elif key=='branch':
     data=branch.encode(*spec[key]);inp=ctypes.create_string_buffer(data,len(data));args=[inp,len(data),o,n]
    else:
     data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,max(1,len(data)));args=[len(spec[key]),inp,len(data),o,n]
    assert f(*args)==n;outputs.append(o.raw)
   assert outputs[0]==outputs[1];raw=outputs[0]
   if key=='scalar':scalar.inspect(raw,*spec[key])
   elif key=='binary':binary.inspect(raw,spec[key])
   elif key=='chain':chain.inspect(raw,spec[key])
   elif key=='branch':branch.inspect(raw,*spec[key])
   elif key=='loop':loop.inspect(raw,spec[key],looptemplate)
   elif key=='call':call.inspect(raw,spec[key])
   elif key=='dataref':dataref.inspect(raw,datatemplate)
   else:assert raw[64:320]==spec[key]
   return raw
  start=d/'start.o';run('cc','-m32','-c',start_src,'-o',start);flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  for idx,spec in enumerate(SCENARIOS):
   paths={}
   for key in PINS:
    raw=emit(key,spec);o=d/(key+'.target.o');o.write_bytes(raw);paths[key]=o;objects.append({'scenario':idx,'key':key,'object_sha256':sha(raw),'bytes':len(raw),'undefined_names':run('nm','-u',o).decode().strip()})
    if key not in ('call','dataref'):assert not run('nm','-u',o).strip()
   assert b'native_hia_neutral_i386_chain_v1' in run('nm','-u',paths['call']) and b'__ordinary_rodata' in run('nm','-u',paths['dataref'])
   keys=list(paths);shuffle=keys.copy();random.Random(20261224+idx).shuffle(shuffle)
   for opt in ('O0','O2'):
    co=d/'consumer.o';ro=d/'reference.o';define='-DSCENARIO='+str(idx);run('cc','-m32','-'+opt,*flags,define,'-c',fix/'consumer.c','-o',co);run('cc','-m32','-'+opt,*flags,define,'-c',fix/'reference.c','-o',ro)
    for label,providers in [('HIA_FORWARD',[paths[k] for k in keys]),('HIA_REVERSE',[paths[k] for k in keys[::-1]]),('HIA_SHUFFLE',[paths[k] for k in shuffle]),('C_REFERENCE',[ro])]:
     exe=d/'compare';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,*providers)
     assert not run('nm','-u',exe).strip() and b'There are no relocations' in run('readelf','-Wr',exe)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     links.append({'scenario':idx,'profile':opt,'arm':label,'elf_sha256':sha(exe.read_bytes()),'exit':0})
   for missing in ('chain','data'):
    exe=d/'missing';r=subprocess.run(['ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',str(exe),str(start),str(co),*[str(paths[k]) for k in keys if k!=missing]],capture_output=True);assert r.returncode!=0 and not exe.exists();negative.append({'scenario':idx,'type':'missing_'+missing,'exit':r.returncode})
   # Known legal scalar immediate mutation and wrong neutral data byte; no malformed code execution.
   for key,at,want in [('scalar',69,2),('data',64+255,8)]:
    bad=bytearray(paths[key].read_bytes());bad[at]^=1;w=d/'wrong.o';w.write_bytes(bad);exe=d/'wrong';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,*[w if k==key else paths[k] for k in keys]);assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==want;negative.append({'scenario':idx,'type':'wrong_'+key,'exit':want})
 report={'schema':'hia-neutral-i386-joint-target-v1','status':'PASS_EIGHT_NEUTRAL_TARGET_OBJECTS_JOINT_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'provider_remote_commit':dataref.PREF,'emitter_observations':emitter_observations,'target_object_observations':objects,'actual_HIA_target_emissions':2*len(objects),'actual_joint_target_runs':links,'actual_joint_target_numeric_comparisons':len(links)*COUNT,'actual_negative_observations':negative,'scope':'Eight independent already qualified anonymous i386 target object emitters, two supplied fixtures, one actual ordinary static target executable with scalar, binary, loop, conditional, cross-function relocation and external read-only data relocation. Actual C caller/independent C model and QEMU. No general compiler backend, actual Linux, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_target_emissions','actual_joint_target_numeric_comparisons')}))
if __name__=='__main__':main()
