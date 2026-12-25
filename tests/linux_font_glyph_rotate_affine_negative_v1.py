#!/usr/bin/env python3
"""Known legitimate one-pixel local numeric fixture rejects an actual compiled mask mutation."""
import argparse,ctypes,json,tempfile
from pathlib import Path
import linux_font_glyph_rotate_supplied_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();assert sha(a.compiler.read_bytes())==base.COMP
 src=(R/'src/linux_font_glyph_rotate_affine_supplied_v1.hepta').read_bytes();assert sha(src)=='0732e9d3635057636866e5c889f27ea9f989e966ae6d50f1c6ba5ac71e95bc16'
 needle=b'p128:u64 = const() {"value":128}';assert src.count(needle)==1;mut=src.replace(needle,b'p128:u64 = const() {"value":64}')
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[];fs=[];hashes=[]
  for tag,s in [('valid',src),('wrong_mask',mut)]:
   obj=run(a.compiler,input=s,env={'PATH':''});assert obj==run(a.compiler,input=s,env={'PATH':''});o=d/(tag+'.o');o.write_bytes(obj);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);l=ctypes.CDLL(str(so));libs.append(l);f=l.native_linux_font_glyph_rotate_affine_supplied_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f);hashes.append(sha(obj))
  assert hashes[0]=='6ea1a16690ca8afe816a787b57ab0a996553b8e701a77c3ec7c38331499072c1' and hashes[0]!=hashes[1]
  rows=[]
  for mode in range(3):
   for b in (128,64,0,255):
    i=ctypes.create_string_buffer(bytes([b]),1);want=base.expected(bytes([b]),1,1,mode);out=[]
    for f in fs:
     o=ctypes.create_string_buffer(b'\xa5',1);assert f(i,1,o,1,257|(mode<<16))==1 and i.raw==bytes([b]);out.append(o.raw.hex())
    assert out[0]==want.hex();rows.append({'mode':mode,'input':b,'expected':want.hex(),'valid':out[0],'compiled_wrong_mask':out[1]})
  assert sum(x['valid']!=x['compiled_wrong_mask'] for x in rows)==6
 report={'status':'PASS_ACTUAL_AFFINE_WRONG_MASK_REJECTED_ON_LEGAL_VALUES','source_sha256':sha(src),'object_sha256':hashes[0],'mutant_object_sha256':hashes[1],'actual_calls':24,'actual_wrong_valid_value_witnesses':6,'rows':rows}
 a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
