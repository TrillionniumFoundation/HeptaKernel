#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Joint ordinary synthetic glyph bit geometry, raw scalar inputs and independent rotation exports."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import linux_font_glyph_rotate_supplied_native_v1 as rot
import linux_font_glyph_scalar_supplied_native_v1 as scalar
PINS={'linux_font_glyph_rotate_supplied_v1':(rot.SOURCE,rot.OBJ,'native-linux-font-glyph-values-v1-20261224/receipt.json'),'linux_font_glyph_scalar_supplied_v1':(scalar.SOURCE,scalar.OBJ,'native-linux-font-glyph-scalar-values-v1-20261224/receipt.json')}
sha=rot.sha;run=rot.run
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args()
 comp=a.compiler.resolve();assert sha(comp.read_bytes())==rot.COMP
 rng=random.Random(20261224);shapes=[(0,0),(0,7),(7,0),(1,1),(7,9),(9,7),(8,8),(63,64),(64,63),(64,64)]+[(rng.randrange(33),rng.randrange(33)) for _ in range(118)];rows=[(w,h,m,rng.randbytes(512)) for w,h in shapes for m in range(3)]
 rawrows=[(w,h,rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32)) for w in [0,1,7,8,9,0xfffffff8,0xfffffff9,0xffffffff] for h in [0,1,64,0xffffffff]]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objects=[];symbols=set();rost=[]
  for name,(ss,oo,receipt) in PINS.items():
   src=(R/'src'/f'{name}.hepta').read_bytes();assert sha(src)==ss
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==oo and obj==run(comp,input=src,env={'PATH':''})
   o=d/f'{name}.o';o.write_bytes(obj);objects.append(o);assert not run('nm','-u',o).strip() and b'R_X86_64_PLT32' not in run('readelf','-Wr',o)
   names=re.search(rb'exports\(([^)]*)\)',src).group(1).decode().split(',');assert not symbols.intersection(names);symbols.update(names)
   r=(R/'validation'/receipt).read_bytes();j=json.loads(r);assert (j['source_sha256'],j['object_sha256'])==(ss,oo)
   rost.append({'name':name,'source_sha256':ss,'object_sha256':oo,'receipt_sha256':sha(r),'exports':names})
  assert len(symbols)==5
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=symbols
  profiles=[];digests=[];u=ctypes.c_uint64;p=ctypes.c_void_p
  for order,paths in [('forward',objects),('reverse',objects[::-1])]:
   so=d/f'{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*paths,'-o',so)
   assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
   assert {l.split()[-1] for l in run('nm','-D','--defined-only',so).decode().splitlines() if ' T ' in l}==symbols
   lib=ctypes.CDLL(str(so))
   def f(n,args):
    x=getattr(lib,'native_linux_font_glyph_'+n+'_supplied_v1');x.argtypes=args;x.restype=u;return x
   pitch=f('pitch',[u]);size=f('size',[u,u]);bitpitch=f('bit_pitch',[u]);pos=f('pos',[u,u,u]);rotate=f('rotate',[p,u,p,u,u])
   record=bytearray();calls=0;pixel_calls=0
   for w,h,mode,data in rows:
    ow,oh=rot.dims(w,h,mode);ip=pitch(w);op=pitch(ow);ib=bitpitch(w);ob=bitpitch(ow);ilen=size(w,h);olen=size(ow,oh);calls+=6
    assert (ip,op)==((w+7)//8,(ow+7)//8) and (ib,ob)==(8*ip,8*op) and (ilen,olen)==(rot.extent(w,h),rot.extent(ow,oh))
    composed=bytearray(olen)
    for y in range(h):
     for x in range(w):
      if mode==0:xx,yy=h-1-y,x
      elif mode==1:xx,yy=w-1-x,h-1-y
      else:xx,yy=y,w-1-x
      s=pos(x,y,ib);t=pos(xx,yy,ob);calls+=2;pixel_calls+=2
      si=s&0xffffffff;sb=s>>32;di=t&0xffffffff;db=t>>32
      assert (si,sb)==(y*ip+x//8,128>>(x%8)) and (di,db)==(yy*op+xx//8,128>>(xx%8))
      if data[si]&sb:composed[di]|=db
    inp=ctypes.create_string_buffer(data,512);out=ctypes.create_string_buffer(b'\xa5'*512,512);v=rotate(inp,ilen,out,olen,w|(h<<8)|(mode<<16));calls+=1
    assert v==olen and bytes(composed)==rot.expected(data,w,h,mode) and out.raw==bytes(composed)+b'\xa5'*(512-olen)
    record+=struct.pack('<6Q',ip,op,ib,ob,ilen,olen)+composed
   for w,h,x,y,bp in rawrows:
    a0,a1,a2,a3,a4=scalar.expected(w,h,x,y,bp);assert pitch(w)==a0 and size(w,h)==a1 and bitpitch(w)==a2 and pos(x,y,bp)==a3|(a4<<32)
    record+=struct.pack('<5I',a0,a1,a2,a3,a4);calls+=4
   guards=[]
   for filename,expected_calls,expected_faults in [('guard.c',22,7),('scalar_guard.c',8,2)]:
    gs=R/'tests/fixtures/linux_font_glyph_values_v1'/filename;exe=d/f'{order}-{filename}'
    run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',gs,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe)
    g=json.loads(run(exe));assert g['actual_calls']==expected_calls and g['guard_faults']==expected_faults
    guards.append({'source_sha256':sha(gs.read_bytes()),'actual':g})
   stack=sm.analyze(so,5);assert stack['engineering_pass']==5
   md=sha(record);digests.append(md);profiles.append({'order':order,'elf_sha256':sha(so.read_bytes()),'transcript_sha256':md,'actual_entry_calls':calls,'actual_pixel_position_calls':pixel_calls,'static_stack':stack,'actual_guard_profiles':guards})
  assert len(set(digests))==1
  report={'schema':'ordinary-font-glyph-geometry-joint-v1','status':'PASS_JOINT_ORDINARY_ONLY','compiler_sha256':rot.COMP,'source_roster':rost,'selected_objects':2,'unique_exports':5,'typed_imports':0,'synthetic_matrix_rows_per_order':len(rows),'raw_scalar_rows_per_order':len(rawrows),'actual_entry_calls_total':sum(x['actual_entry_calls'] for x in profiles),'actual_pixel_position_calls':sum(x['actual_pixel_position_calls'] for x in profiles),'actual_guard_calls_total':sum(g['actual']['actual_calls'] for x in profiles for g in x['actual_guard_profiles']),'actual_guard_fault_controls':sum(g['actual']['guard_faults'] for x in profiles for g in x['actual_guard_profiles']),'actual_joint_profiles':profiles,'scope':'Joint synthetic supplied packed bit matrix geometry and raw scalar arithmetic; numerical position calls used only to check a local bit matrix, raw uint32 wrapped values never used for allocation or actual pointers. No new original C qualification, no actual font display, device, console, system state or kernel.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','selected_objects','unique_exports','actual_entry_calls_total','actual_guard_calls_total','actual_guard_fault_controls')}))
if __name__=='__main__':main()
