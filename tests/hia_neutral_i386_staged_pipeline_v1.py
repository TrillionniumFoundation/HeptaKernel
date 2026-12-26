#!/usr/bin/env python3
"""Exact typed neutral tail dispatch -> immutable staged HIA pack -> HIA linked joint image -> QEMU."""
import argparse,ctypes,importlib,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_codegen_dispatch_v1 as dispatch
import hia_neutral_typed_dispatch_tail_transform_v1 as trans
import hia_neutral_i386_tail_dispatch_v1 as tail
import hia_neutral_i386_joint_pack_v1 as pack
import hia_neutral_i386_joint_image_v1 as image
import hia_neutral_i386_dataref_object_v1 as dataref
from hia_neutral_i386_reloc_value_v1 import extract
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;QEMU=joint.QEMU
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 ap.add_argument('--gate-module',required=True);a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_staged_pipeline_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as oldgate
 newgate=importlib.import_module(a.gate_module)
 from hia_link_views_support import bundle,gate_call_guarded
 libs=[];rows=[];gates=[];guards=[];stages=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths={}
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.o');o.write_bytes(obj);paths[key]=o
  typed=(R/'src/hia_neutral_i386_codegen_dispatch_v1.hepta').read_bytes();assert sha(typed)==dispatch.SRC;orig=run(comp,input=typed,env={'PATH':''});assert sha(orig)==dispatch.OBJ;original=d/'original.o';original.write_bytes(orig)
  def lib_of(name,sp,op):
   raw=(R/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==sp;b=run(comp,input=raw,env={'PATH':''});assert sha(b)==op;o=d/(name+'.o');o.write_bytes(b);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);return lib,so
  l,_=lib_of('hia_neutral_i386_tail_dispatch_v1',tail.SRC,tail.OBJ);f=l.native_hia_neutral_i386_tail_dispatch_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;o=ctypes.create_string_buffer(1648);assert f(o,1648)==1648;code=o.raw[64:315]
  l,_=lib_of('hia_neutral_typed_dispatch_tail_transform_v1',trans.SRC,trans.OBJ);f=l.native_hia_neutral_typed_dispatch_tail_transform_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;combined=orig+code;inp=ctypes.create_string_buffer(combined,len(combined));ref=ctypes.create_string_buffer(combined,len(combined));out=ctypes.create_string_buffer(9608);assert f(inp,len(combined),ref,len(combined),out,9608)==9608
  assert sha(out.raw)=='6e343848f7e58c4b6e18fecf20205e30d351370ba126a5fcccfd081a53169c23';typedtail=d/'typedtail.o';typedtail.write_bytes(out.raw)
  p=list(paths.values());assert len(p)==8
  for label,gate in [('old',oldgate),('exact_neutral',newgate)]:
   gd=d/label;gd.mkdir();lg,gf,gr=gate.load_gate(gd,a.core_compiler.resolve())
   for obj,kind in [(original,'original_E8'),(typedtail,'reviewed_E9')]:
    payload=bundle([obj.read_bytes(),*[o.read_bytes() for o in p]])
    gc,go,ws,mem=gate_call_guarded(gf,payload,output_size=320,scratch_size=65536)
    if label=='old' and kind=='reviewed_E9':assert gc==7 and go==b'\xa5'*320
    else:assert gc==0 and struct.unpack_from('<QQQ',go,8)==(9,17,8)
    gates.append({'profile':label,'kind':kind,'code':gc,'gate_receipt':gr,'output_sha256':sha(go),'workspace_sha256':sha(ws)})
    if label=='exact_neutral' and kind=='reviewed_E9':seq=struct.unpack_from('<9Q',go,32)
  dsp=d/'dispatch.so';ordered=[typedtail,*p];run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*[ordered[i] for i in seq],'-o',dsp)
  assert not run('nm','-u',dsp).strip() and b'There are no relocations' in run('readelf','-Wr',dsp)
  lib=ctypes.CDLL(str(dsp));libs.append(lib);generate=lib.native_hia_neutral_i386_codegen_dispatch_v1;generate.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];generate.restype=ctypes.c_uint64
  name,sp,op,_=pack.PINS['staged'];lib,packso=lib_of(name,sp,op)
  vf=lib.native_hia_neutral_i386_joint_check_fixed_v1;vf.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;vf.restype=ctypes.c_uint64
  vo=lib.native_hia_neutral_i386_joint_check_ops_v1;vo.argtypes=[ctypes.c_void_p,ctypes.c_uint64];vo.restype=ctypes.c_uint64
  cp=lib.native_hia_neutral_i386_joint_copy_slices_v1;cp.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;cp.restype=ctypes.c_uint64
  lib,imgso=lib_of('hia_neutral_i386_joint_image_v1',image.SRC,image.OBJ);im=lib.native_hia_neutral_i386_joint_image_v1;im.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];im.restype=ctypes.c_uint64
  def objects(spec):
   objs={}
   for k in joint.PINS:
    ki=dispatch.KEYS.index(k);data=dispatch.wire(k,spec);i=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(dispatch.SIZES[ki]);assert generate(ki,i if data else None,len(data),o,dispatch.SIZES[ki])==dispatch.SIZES[ki];objs[k]=o.raw
   return objs
  empty={'scalar':(0,0),'binary':0,'chain':[],'branch':(0,[],[]),'loop':[],'call':0,'data':bytes(256)}
  refobjs=objects(empty);reference=bytes(28)+b''.join(refobjs[k] for k in joint.PINS)
  assert len(reference)==4180
  (d/'reference.bin').write_bytes(reference)
  for idx,spec in enumerate(joint.SCENARIOS):
   objs=objects(spec);values=image.expected(spec);head=struct.pack('<7I',*values);raw=head+b''.join(objs[k] for k in joint.PINS);assert len(raw)==4180
   i=ctypes.create_string_buffer(raw,4180);r=ctypes.create_string_buffer(reference,4180);o=ctypes.create_string_buffer(614);assert vf(i,4180,r,4180)==0 and vo(i,4180)==0 and cp(i,4180,o,614)==614
   packed=o.raw;expected=head+b''.join(objs[k][64:64+n] for k,(pos,n) in image.RANGES.items());assert packed==expected
   for k,obj in objs.items():(d/(k+'.o')).write_bytes(obj)
   start=d/'start.o';run('cc','-m32',*['-DE'+str(i)+'='+hex(v) for i,v in enumerate(values)],'-c',R/'tests/fixtures/hia_neutral_i386_joint_image_v1/start.S','-o',start)
   for base in (0x08048000,0x10000000):
    pi=ctypes.create_string_buffer(packed,614);out=ctypes.create_string_buffer(4352);assert im(base,pi,614,out,4352)==4352
    actual=out.raw;meta=image.inspect_image(actual,base);exe=d/'hia.elf';exe.write_bytes(actual);exe.chmod(0o755);r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    lines=[f'OUTPUT_FORMAT(elf32-i386)\nENTRY(_start)\nPHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(4); }}\nSECTIONS {{\n . = {base+128}; .start : {{ start.o(.text) }} :text']
    for key,(off,n) in image.RANGES.items():
     section='.rodata' if key=='data' else '.text';ph='data' if key=='data' else 'text';lines.append(f' . = {base+off}; .{key} : {{ {key}.o({section}) }} :{ph}')
    lines.append(' /DISCARD/ : { *(.note.GNU-stack) }\n}');(d/'layout.ld').write_text('\n'.join(lines))
    refexe=d/'reference.elf';run('ld','-m','elf_i386','-T','layout.ld','-o','reference.elf','start.o',*[k+'.o' for k in image.RANGES],cwd=d);r=subprocess.run([str(qemu),str(refexe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    for off,n in [(128,229),*image.RANGES.values()]:assert actual[off:off+n]==extract(refexe,base+off,n)
    rows.append({'scenario':idx,'base':base,'bundle_sha256':sha(raw),'packed_sha256':sha(packed),'image_sha256':sha(actual),'gnu_ld_reference_sha256':sha(refexe.read_bytes()),'nine_ranges_exact':True})
    if idx==0 and base==0x08048000:
     (d/'bundle.bin').write_bytes(raw);(d/'packed.bin').write_bytes(packed);(d/'image.bin').write_bytes(actual)
     text='struct test_case {unsigned kind,len,offset,size;const unsigned char *input;};\n';decl=[];off=28
     for j,k in enumerate(joint.PINS):
      data=dispatch.wire(k,spec);ki=dispatch.KEYS.index(k);text+=f'static const unsigned char c{j}[]={{'+(','.join(map(str,data)) or '0')+'};\n';decl.append('{'+f'{ki},{len(data)},{off},{len(objs[k])},c{j}'+'}');off+=len(objs[k])
     assert off==4180;(d/'cases.h').write_text(text+'static const struct test_case cases[]={'+','.join(decl)+'};\n')
  gx=d/'guard';run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),'-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+dsp.name,'-l:'+packso.name,'-l:'+imgso.name,'-o',gx,cwd=d)
  r=subprocess.run([str(gx)],capture_output=True);assert r.returncode==0,(r.returncode,r.stderr);g=json.loads(r.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_stage_calls':24,'rejected_fixed_mutations':2,'guard_faults':11};guards.append(g)
 report={'schema':'hia-neutral-i386-staged-pipeline-v1','status':'PASS_EXACT_NEUTRAL_TYPED_TAIL_AND_IMMUTABLE_STAGED_PIPELINE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'actual_transformed_dispatcher_sha256':sha(typedtail.read_bytes()) if typedtail.exists() else '6e343848f7e58c4b6e18fecf20205e30d351370ba126a5fcccfd081a53169c23','native_gate_observations':gates,'actual_pipeline_guard_profiles':guards,'actual_end_to_end_HIA_QEMU_runs':len(rows),'actual_independent_GNU_ld_QEMU_runs':len(rows),'actual_existing_text_data_range_comparisons':len(rows)*9,'observations':rows,'scope':'Only fixed reviewed neutral typed tail dispatcher through explicit exact opt-in metadata profile. Host HIA dispatch emits eight neutral objects; immutable staged HIA fixed/ops validation+copy, then HIA image writer and actual user-mode QEMU. Actual full staged chain under 16KiB with 4KiB caller reserve and readonly intermediate buffers. Independent GNU ld matches nine ranges. Original gate still rejects tail, all original kernel/general compiler/linker and atomic single-call HOLD preserved.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_end_to_end_HIA_QEMU_runs','actual_existing_text_data_range_comparisons','actual_pipeline_guard_profiles')}))
if __name__=='__main__':main()
