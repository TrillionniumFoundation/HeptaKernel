#!/usr/bin/env python3
"""Compare independent finite header and packed-record predicates on prior exact neutral object emissions."""
import argparse,ctypes,importlib.util,json,struct,tempfile,sys
from pathlib import Path
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_elf32_symrel_validate_v1 as sym
R=Path(__file__).resolve().parents[1];run=joint.run;sha=joint.sha
def exact_metadata(raw):
 # Called ONLY after full object hash is checked against the prior fixed receipt.
 assert raw[:16]==b'\x7fELF\x01\x01\x01'+bytes(9)
 h=struct.unpack_from('<HHIIIIIHHHHHH',raw,16);assert h[:2]==(1,3)
 section=[struct.unpack_from('<10I',raw,h[5]+40*i) for i in range(h[11])]
 s=next(x for x in section if x[1]==2);t=section[s[6]];r=next((x for x in section if x[1]==9),None)
 sb=raw[s[4]:s[4]+s[5]];st=raw[t[4]:t[4]+t[5]];rb=raw[r[4]:r[4]+r[5]] if r else b''
 assert section[1][1]==1 and s[9]==16 and (r is None or r[7]==1)
 return struct.pack('<4I',len(sb)//16,len(st),len(rb)//8,section[1][5])+sb+st+rb, None if r is None else r[2]
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','data-provider-source','shape-source','shape-oracle','shape-python','info-link-source','info-link-python','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==joint.abi.COMP
 assert sha(a.info_link_source.read_bytes())=='b3c5d047f66ae017fad98d7ad77527b52da05688d7e9b7a92dc4e42a98ced1a2'
 assert sha(a.info_link_python.read_bytes())=='230ffbb1bf2c9cf690aad095cbde7d0db3bc0b04d7fbd0e6d74c51b296ba7611'
 assert sha(a.shape_source.read_bytes())=='9ab6d9a779183f47403661ba2341c26824a0c23dbf199e6b1b7c8a03f55c8d94'
 assert sha(a.shape_oracle.read_bytes())=='4e98c136d0a22e1976e93b03aeaff591b9cc64400be54a50fa61c9108b2cba4e'
 # External exact previously reviewed Python reference, no input object code imports.
 assert sha(a.shape_python.read_bytes())=='964fe9cb3d48dcde50adf5e04438a93bac8ca8677a935537a873b40b5d9d4b43'
 sp=importlib.util.spec_from_file_location('shape_reference',a.shape_python);sh=importlib.util.module_from_spec(sp);sp.loader.exec_module(sh)
 sys.modules['hia_neutral_elf32_section_shape_native_v1']=sh
 sp=importlib.util.spec_from_file_location('shape_info_reference',a.info_link_python);newref=importlib.util.module_from_spec(sp);sp.loader.exec_module(newref)
 receipt=R/'validation/hia-neutral-i386-joint-target-v1-20261224/receipt.json';rb=receipt.read_bytes();assert sha(rb)=='7f428c71c072952772fab23f65e49e4e53ca4abe17654bf29b777b2c3c3ef76b'
 expected={(r['scenario'],r['key']):r['object_sha256'] for r in json.loads(rb)['target_object_observations']}
 assert run('git','hash-object',a.data_provider_source).decode().strip()==joint.dataref.PBLOB
 libs=[];rows=[];fn_map={}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  def compile_hia(label,src,ss,os,name,types):
   assert sha(src.read_bytes())==ss
   obj=run(comp,input=src.read_bytes(),env={'PATH':''});assert sha(obj)==os
   o=d/(label+'.o');o.write_bytes(obj);so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,name);f.restype=ctypes.c_uint64;f.argtypes=types;return f
  ptr=ctypes.c_void_p;u=ctypes.c_uint64
  shape=[];newshape=[];syms=[]
  for cold in ('a','b'):
   shape.append(compile_hia('shape'+cold,a.shape_source,'9ab6d9a779183f47403661ba2341c26824a0c23dbf199e6b1b7c8a03f55c8d94','7efcfab6604191aff4ada3b728e3d04956bc86d168ae3bb696dcc054508d22c8','native_hia_neutral_elf32_section_shape_v1',[ptr,u]))
   newshape.append(compile_hia('newshape'+cold,a.info_link_source,'b3c5d047f66ae017fad98d7ad77527b52da05688d7e9b7a92dc4e42a98ced1a2','258eb9a6def67507453d051b554599ff9a195f3b8039dca597e1e97312c3f0b2','native_hia_neutral_elf32_section_shape_info_link_v1',[ptr,u]))
   for name,ss,os in sym.V:syms.append(compile_hia(name+cold,R/'src'/(name+'.hepta'),ss,os,'native_'+name,[ptr,u]))
  shape_c=[];newshape_c=[];sym_c=[]
  newc=d/'newshape.c';needle=b'case 9: if(v.flags||';oldraw=a.shape_oracle.read_bytes();assert oldraw.count(needle)==1;newc.write_bytes(oldraw.replace(needle,b'case 9: if((v.flags!=0&&v.flags!=64)||'))
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   for tag,src,entry,fs in [('shape',a.shape_oracle,'shape_c',shape_c),('newshape',newc,'shape_c',newshape_c),('sym',R/'tests/fixtures/hia_neutral_elf32_symrel_validate_v1/reference.c','neutral_symrel',sym_c)]:
    so=d/(tag+name+'.so');run('cc','-shared','-fPIC',*opts,src,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,entry);f.argtypes=[ptr,u];f.restype=u;fs.append(f)
  for key,(name,ss,os) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta')
   types={'scalar':[u,u,ptr,u],'binary':[u,ptr,u],'chain':[u,ptr,u,ptr,u],'branch':[ptr,u,ptr,u],'loop':[u,ptr,u,ptr,u],'call':[u,ptr,u],'dataref':[ptr,u],'data':[ptr,u,ptr,u]}[key]
   fn_map[key]=[compile_hia(key+cold,src,ss,os,'native_'+name,types) for cold in ('a','b')]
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
    b,flags=exact_metadata(raw);want_h=sh.oracle(raw);want_new=newref.new_oracle(raw);want_s=sym.oracle(b)
    # The bounded header rule deliberately rejects nonzero REL section flags; independent packed predicate still tested on the fixed trusted projection.
    hi=ctypes.create_string_buffer(raw,len(raw));si=ctypes.create_string_buffer(b,len(b))
    hv=[f(hi,len(raw)) for f in shape+shape_c];sv=[f(si,len(b)) for f in syms+sym_c]
    nv=[f(hi,len(raw)) for f in newshape+newshape_c]
    assert hv==[want_h]*5 and nv==[want_new]*5 and sv==[want_s]*7 and hi.raw==raw and si.raw==b
    assert want_new==1
    if flags==64:
     t=struct.unpack_from('<I',raw,32)[0];n=struct.unpack_from('<H',raw,48)[0];rel=next(i for i in range(1,n) if struct.unpack_from('<I',raw,t+40*i+4)[0]==9)
     mutated=bytearray(raw);struct.pack_into('<I',mutated,t+40*rel+8,65);mb=ctypes.create_string_buffer(bytes(mutated),len(mutated));assert sh.oracle(mutated)==newref.new_oracle(mutated)==0
     assert all(f(mb,len(mutated))==0 for f in shape+shape_c+newshape+newshape_c) and mb.raw==mutated
    assert want_s!=sym.BAD
    rows.append({'scenario':scenario,'key':key,'prior_object_sha256':sha(raw),'packed_metadata_sha256':sha(b),'rel_section_flags':flags,'shape_result':want_h,'info_link_shape_result':want_new,'symrel_result':want_s,'joint_original_predicates_pass':bool(want_h and want_s!=sym.BAD),'joint_predicates_pass':bool(want_new and want_s!=sym.BAD)})
 report={'schema':'hia-neutral-elf32-info-link-profile-composition-v1','status':'PASS_NEW_FIXED_NEUTRAL_INFO_LINK_SHAPE_COMPATIBILITY_STRICT_HOLD','prior_receipt_sha256':sha(rb),'compiler_sha256':joint.abi.COMP,'shape_source_sha256':sha(a.shape_source.read_bytes()),'info_link_source_sha256':sha(a.info_link_source.read_bytes()),'info_link_remote_commit':'ed0ee82a3807af059152c54fa9fd13ec85c0c921','actual_cold_target_emissions':2*len(rows),'actual_shape_hia_calls':4*len(rows),'actual_shape_mutant_hia_calls':4*sum(x['rel_section_flags']==64 for x in rows),'actual_shape_mutant_C_calls':6*sum(x['rel_section_flags']==64 for x in rows),'actual_symrel_hia_calls':4*len(rows),'actual_C_calls':9*len(rows),'both_original_predicates_accept':sum(x['joint_original_predicates_pass'] for x in rows),'both_predicates_accept':sum(x['joint_predicates_pass'] for x in rows),'rows':rows,'scope':'Only 16 exact previously generated neutral objects, identified by original receipt hash before extracting packed bytes. Independent old/new shape and unchanged packed predicates separately compared. Exact 0x40 REL-only opt-in retains original flags contract; 0x41 mutation rejected. Not a loader, no object linking or execution; strict stack HOLD unchanged. Does not imply general object admission.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_cold_target_emissions','both_predicates_accept','rows')}))
if __name__=='__main__':main()
