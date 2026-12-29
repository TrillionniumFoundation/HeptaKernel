#!/usr/bin/env python3
"""Seven stage immutable anonymous metadata comparison; prior trusted projections only."""
import argparse,ctypes,importlib.util,json,struct,tempfile,sys
from pathlib import Path
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_elf32_symrel_validate_v1 as sym
import hia_neutral_elf32_symrel_four_stage_v1 as four
from hia_neutral_elf32_metadata_composition_v1 import exact_metadata
R=Path(__file__).resolve().parents[1];run=joint.run;sha=joint.sha
# Exact external reviewed source / independent phase oracle identities populated when frozen.
SHAPE_SRC='9cac29a9c9a70faeb65c7a1b0369580cf82e90776f037f164d62b59ff4203800'
SHAPE_OBJ='fedcc9e6cddce1b590c1a53743824f67409be7d9adcf82074f80749f9071a963'
SHAPE_PY='3ad85f10b905202285656b263dcf76ef8bee9a8b35990eb5dfab0ada3bc9e0f4'
SHAPE_ENTRIES=('native_hia_neutral_elf32_info_link_geometry_stage_v1','native_hia_neutral_elf32_info_link_names_stage_v1','native_hia_neutral_elf32_info_link_relations_stage_v1')
def module(name,path):
 sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp);sys.modules[name]=m;sp.loader.exec_module(m);return m
def import_shape(a):
 assert sha(a.shape_python.read_bytes())=='964fe9cb3d48dcde50adf5e04438a93bac8ca8677a935537a873b40b5d9d4b43'
 assert sha(a.info_link_python.read_bytes())=='230ffbb1bf2c9cf690aad095cbde7d0db3bc0b04d7fbd0e6d74c51b296ba7611'
 old=module('hia_neutral_elf32_section_shape_native_v1',a.shape_python)
 new=module('hia_neutral_elf32_section_shape_info_link_v1',a.info_link_python)
 assert sha(a.shape_phase_python.read_bytes())==SHAPE_PY
 phases=module('hia_neutral_elf32_info_link_staged_native_v1',a.shape_phase_python)
 return old,new,phases
def emit_fixture_header(path,rs,shape_names,sym_names):
 def arr(b):return ','.join(map(str,b)) or '0'
 text=''.join(f'extern uint64_t {name}(const void *,uint64_t);\n' for name in list(shape_names)+list(sym_names))
 text+='static predicate shape[3]={'+','.join(shape_names)+'};\nstatic predicate sym[4]={'+','.join(sym_names)+'};\n'
 decl=[]
 for i,(raw,packed,h,w) in enumerate(rs):
  text+=f'static const unsigned char o{i}[]={{'+arr(raw)+f'}};\nstatic const unsigned char p{i}[]={{'+arr(packed)+'};\n'
  decl.append('{'+f'o{i},p{i},{len(raw)},{len(packed)},'+'{'+','.join('UINT64_C('+str(x)+')' for x in h)+'},{'+','.join('UINT64_C('+str(x)+')' for x in w)+'}}')
 text+=f'#define NROWS {len(rs)}\nstatic const struct fixture rows[NROWS]={{'+','.join(decl)+'};\n'
 path.write_text(text)
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','data-provider-source','shape-python','info-link-python','shape-phase-source','shape-phase-python','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==joint.abi.COMP
 assert sha(a.shape_phase_source.read_bytes())==SHAPE_SRC
 old,new,phases=import_shape(a)
 receipt=R/'validation/hia-neutral-i386-joint-target-v1-20261224/receipt.json';rb=receipt.read_bytes();assert sha(rb)=='7f428c71c072952772fab23f65e49e4e53ca4abe17654bf29b777b2c3c3ef76b'
 expected={(r['scenario'],r['key']):r['object_sha256'] for r in json.loads(rb)['target_object_observations']}
 prior=R/'validation/hia-neutral-elf32-info-link-profile-composition-v1-20261225/report.json';assert sha(prior.read_bytes())=='81a9996570e7e3f45d9c75df45bfeaa1d3bb49a9f7ec7f6787a70f821d18b9b3'
 prev=json.loads(prior.read_text());assert prev['both_predicates_accept']==16
 assert run('git','hash-object',a.data_provider_source).decode().strip()==joint.dataref.PBLOB
 libs=[];rows=[];fixtures=[];guard=[];fn_map={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);ptr=ctypes.c_void_p;u=ctypes.c_uint64
  def compile_module(label,src,ss,os):
   assert sha(src.read_bytes())==ss
   obj=run(comp,input=src.read_bytes(),env={'PATH':''});assert sha(obj)==os
   o=d/(label+'.o');o.write_bytes(obj);so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);return lib,so
  def func(lib,name,types):
   f=getattr(lib,name);f.restype=u;f.argtypes=types;return f
  fshape=[];fsym=[];sos=[]
  name,suffix,ss,os=four.V[0];symnames=tuple('native_hia_neutral_elf32_symrel_'+p+'_'+suffix for p in four.PHASES)
  for cold in ('a','b'):
   l,s1=compile_module('sh'+cold,a.shape_phase_source,SHAPE_SRC,SHAPE_OBJ);fshape.append([func(l,n,[ptr,u]) for n in SHAPE_ENTRIES])
   l,s2=compile_module('sy'+cold,R/'src'/(name+'.hepta'),ss,os);fsym.append([func(l,n,[ptr,u]) for n in symnames]);sos.append((s1,s2))
  for key,(name,ss,os) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta')
   types={'scalar':[u,u,ptr,u],'binary':[u,ptr,u],'chain':[u,ptr,u,ptr,u],'branch':[ptr,u,ptr,u],'loop':[u,ptr,u,ptr,u],'call':[u,ptr,u],'dataref':[ptr,u],'data':[ptr,u,ptr,u]}[key]
   fn_map[key]=[]
   for cold in ('a','b'):
    l,_=compile_module(key+cold,src,ss,os);fn_map[key].append(func(l,'native_'+name,types))
  def add(scenario,key,tag,raw,packed):
   h=tuple(phases.python_phases(raw));w=four.phase_oracle(packed)
   assert len(h)==3 and all(x in (0,1) for x in h)
   assert int(all(h))==new.new_oracle(raw)
   assert (w[0] if len(set(w))==1 else sym.BAD)==sym.oracle(packed)
   hi=ctypes.create_string_buffer(raw,max(1,len(raw)));si=ctypes.create_string_buffer(packed,max(1,len(packed)))
   for fs in fshape:assert tuple(f(hi,len(raw)) for f in fs)==h,(key,tag,h)
   for fs in fsym:assert tuple(f(si,len(packed)) for f in fs)==w,(key,tag,w)
   assert hi.raw[:len(raw)]==raw and si.raw[:len(packed)]==packed
   fixtures.append((raw,packed,h,w))
   rows.append({'scenario':scenario,'key':key,'kind':tag,'object_bytes_sha256':sha(raw),'packed_bytes_sha256':sha(packed),'shape_phase_results':h,'sym_phase_results':w,'shape_pass':bool(all(h)),'sym_pass':w[0]!=sym.BAD and len(set(w))==1})
  for scenario,spec in enumerate(joint.SCENARIOS):
   for key in joint.PINS:
    n={'scalar':432,'binary':440,'chain':508,'branch':520,'loop':492,'call':552,'dataref':544,'data':664}[key];outputs=[]
    for f in fn_map[key]:
     o=ctypes.create_string_buffer(n)
     if key=='scalar':args=[*spec[key],o,n]
     elif key in ('binary','call'):args=[spec[key],o,n]
     elif key=='dataref':args=[o,n]
     elif key=='data':
      data=spec[key];inp=ctypes.create_string_buffer(data,len(data));args=[inp,len(data),o,n]
     elif key=='branch':
      data=joint.branch.encode(*spec[key]);inp=ctypes.create_string_buffer(data,len(data));args=[inp,len(data),o,n]
     else:
      data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,max(1,len(data)));args=[len(spec[key]),inp,len(data),o,n]
     assert f(*args)==n;outputs.append(o.raw)
    assert outputs[0]==outputs[1] and sha(outputs[0])==expected[(scenario,key)];raw=outputs[0]
    packed,flags=exact_metadata(raw);add(scenario,key,'exact_prior',raw,packed)
    assert rows[-1]['shape_pass'] and rows[-1]['sym_pass']
    # Mutation comparisons remain distinct: no projection from a mutated header or section table.
    badp=bytearray(packed);badp[16]=1;add(scenario,key,'packed_null_record_mutation',raw,bytes(badp));assert not rows[-1]['sym_pass']
    add(scenario,key,'truncated_packed',raw,packed[:-1]);assert not rows[-1]['sym_pass']
    add(scenario,key,'truncated_header',raw[:51],packed);assert not rows[-1]['shape_pass']
    if flags==64:
     t=struct.unpack_from('<I',raw,32)[0];n=struct.unpack_from('<H',raw,48)[0];rel=next(i for i in range(1,n) if struct.unpack_from('<I',raw,t+40*i+4)[0]==9)
     mutated=bytearray(raw);struct.pack_into('<I',mutated,t+40*rel+8,65);add(scenario,key,'shape_0x41_mutation',bytes(mutated),packed);assert not rows[-1]['shape_pass']
  header=d/'fixtures.inc';emit_fixture_header(header,fixtures,SHAPE_ENTRIES,symnames)
  for cold,(s1,s2) in zip(('a','b'),sos):
   gx=d/('guard'+cold);source=R/'tests/fixtures/hia_neutral_elf32_staged_metadata_chain_v1/guard.c';run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),source,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+s1.name,'-l:'+s2.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':14*len(fixtures),'guard_faults':8};guard.append(g)
 report={'schema':'hia-neutral-elf32-staged-metadata-chain-v1','status':'PASS_FIXED_IMMUTABLE_STAGE_SEQUENCE_STRICT_SHAPE_HOLD','prior_receipt_sha256':sha(rb),'prior_joint_profile_receipt_sha256':sha(prior.read_bytes()),'compiler_sha256':joint.abi.COMP,'shape_staged_source_sha256':SHAPE_SRC,'shape_staged_object_sha256':SHAPE_OBJ,'sym_staged_source_sha256':four.V[0][2],'actual_cold_target_emissions':32,'actual_HIA_phase_calls':14*len(fixtures),'actual_complete_guard_calls':sum(x['actual_calls'] for x in guard),'guard_profiles':guard,'rows':rows,'scope':'Known exact 16 prior anonymous emitted objects and separate packed projections, independent shape and symbol phases. All seven stages run sequentially in an actual guarded thread with immutable copied inputs; shape-stage conservative HOLD remains, previous atomic HOLD remains. No general object admission, no input-object linking, loading or execution, no actual kernel.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_phase_calls','actual_complete_guard_calls','guard_profiles')}))
if __name__=='__main__':main()
