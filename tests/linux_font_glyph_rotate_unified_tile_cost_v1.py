#!/usr/bin/env python3
"""Exact original fixed anonymous glyph rotation cost, matched local buffers and checked output."""
import argparse,ctypes,hashlib,json,random,statistics,struct,tempfile,importlib.util,subprocess
from pathlib import Path
import linux_font_glyph_rotate_supplied_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 prior=R/'validation/native-linux-font-glyph-values-v1-20261224/receipt.json';assert sha(prior.read_bytes())=='37da8ce6e22614310c831cc3b19adad22548a9a802dc33bae3aacaeed0a0d2de';old=json.loads(prior.read_text())
 c,h,m,k=(base.orig(z) for z in base.PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP')])
 start=c.index(b'static unsigned int font_glyph_bit_pitch(');end=c.index(b'EXPORT_SYMBOL_GPL(font_glyph_rotate_270);',start)+len(b'EXPORT_SYMBOL_GPL(font_glyph_rotate_270);')
 code=macros+b'\n'+base.body(h,b'static inline unsigned int font_glyph_pitch(')+b'\n'+base.body(h,b'static inline unsigned int font_glyph_size(')+b'\n'+c[start:end]
 assert sha(code)==old['exact_original_excerpts_sha256'];source=(R/'src/linux_font_glyph_rotate_supplied_v1.hepta').read_bytes();assert sha(source)==base.SOURCE
 rng=random.Random(20261224);rows=[];edge=[0,1,7,8,9,15,16,17,31,32,33,63,64];shapes={(w,h) for w in range(18) for h in range(18)}|{(w,h) for w in edge for h in edge}|{(rng.randrange(65),rng.randrange(65)) for _ in range(128)}
 for i,(w,h) in enumerate(sorted(shapes)):
  for mode in range(3):
   z=(i+mode)%4;data=bytes(512) if z==0 else bytes([255])*512 if z==1 else bytes([0x55,0xaa])*256 if z==2 else rng.randbytes(512);rows.append((w,h,mode,data))
 for w,h in [(1,1),(7,9),(8,8),(9,7),(16,16)]:
  pitch=(w+7)//8
  for y in range(h):
   for x in range(w):
    data=bytearray(512);data[y*pitch+x//8]=128>>(x%8)
    for mode in range(3):rows.append((w,h,mode,bytes(data)))
 records=bytearray()
 for w,h,mode,data in rows:
  result=base.expected(data,w,h,mode);records+=struct.pack('<I512s512s',w|(h<<8)|(mode<<16),data,result+b'\xa5'*(512-len(result)))
 assert len(rows)==2979 and sha(records)==old['input_transcript_sha256']
 fix=R/'tests/fixtures/linux_font_glyph_rotate_cost_v1'
 pins=[
 ('dispatch','linux_font_glyph_rotate_optimized_supplied_v1','bdd34e5ac27b8ef7b15e38c4c88d691ef9969095c1739e9c604dc49c62e5427a','1b8c598359ba4d2ae4ace460936746c6f08b289bfd02f22dad2abad98e177895'),
 ('byte','linux_font_glyph_rotate180_byte_supplied_v1','2fda462bd715f82fd974c15b7a3ab97480cad9208cf657f9fc95cb4c4b54f137','59fc631f4c87db090bf2b54764134094c8cc4c4060d000cef25a46d4b8555b21'),
 ('tile','linux_font_glyph_rotate90_270_tile_inline_supplied_v1','5a05baadfca2dfacf04e273d52ee4e74a8eb8ab2343232cab3d85f46bbafb58a','6091bac3d35f320d64931252119a3ca45fd6b10eec1cc948362c1f71abb478ad')]
 affine=(R/'src/linux_font_glyph_rotate_affine_supplied_v1.hepta').read_bytes();assert sha(affine)=='0732e9d3635057636866e5c889f27ea9f989e966ae6d50f1c6ba5ac71e95bc16'
 oldentry='native_linux_font_glyph_rotate_supplied_v1';affentry='native_linux_font_glyph_rotate_affine_supplied_v1';dispatchentry='native_'+pins[0][1];entries={'native_'+x[1] for x in pins}
 usrc=(R/'src/linux_font_glyph_rotate_unified_tile_supplied_v1.hepta').read_bytes();usha='ef5f23d08f0f2203afe076de49d1113845f0c6455e18b7f3b3a79dbd8a833602';uobj='3269ada0f2d187e23931872557f3014bf871d84b3f1790adb9db564da7a51d1b';assert sha(usrc)==usha
 entry='native_linux_font_glyph_rotate_unified_tile_supplied_v1'
 timing=[];profiles=[];refs=[];counts={};digest=hashlib.sha256();neg=[];compcalls=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');(d/'rows.bin').write_bytes(records);libs=[];newfs=[];coldlibs={}
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=entries
  def object_file(tag,src,os):
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(tag+'.o');o.write_bytes(obj);return o
  def openfn(so,name):
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return f
  for cold in ('a','b'):
   paths=[]
   for tag,name,ss,os in pins:
    src=(R/'src'/(name+'.hepta')).read_bytes();assert sha(src)==ss;o=object_file(tag+cold,src,os);paths.append(o)
    rel=run('readelf','-Wr',o);undefined=run('nm','-u',o).decode()
    if tag=='dispatch':assert rel.count(b'R_X86_64_PLT32')==2 and all(('native_'+x[1]) in undefined for x in pins[1:])
    else:assert not undefined.strip() and b'R_X86_64_PLT32' not in rel
   # Known previous normal typed composition used only as cost reference.
   so=d/('dispatch'+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*paths,'-o',so);assert not run('nm','-u',so).strip();coldlibs['dispatch'+cold]=so
   o=object_file('unified'+cold,usrc,uobj);so=d/('unified'+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip()
   newfs.append(openfn(so,entry));coldlibs['unified'+cold]=so;sm.NAMES={entry};stack=sm.analyze(so,2);assert stack['engineering_hold']==1
   gx=d/('guard'+cold);run('cc','-std=gnu11','-O2','-pthread','-D'+oldentry+'='+entry,R/'tests/fixtures/linux_font_glyph_values_v1/guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':22,'guard_faults':7};profiles.append({'cold':cold,'elf_sha256':sha(so.read_bytes()),'static_stack':stack,'actual_guard':g})
   for tag,src,os in [('old',source,base.OBJ),('aff',affine,'6ea1a16690ca8afe816a787b57ab0a996553b8e701a77c3ec7c38331499072c1')]:
    o=object_file(tag+cold,src,os);so=d/(tag+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);coldlibs[tag+cold]=so
  originals={};cfs=[]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11',*opts,'-shared','-fPIC','-I'+str(d),fix/'original.c','-o',so);originals[name]=so;cfs.append(openfn(so,'original_rotate'))
  def rotate_one(f,w,h,mode,data):
   il=base.extent(w,h);ow,oh=base.dims(w,h,mode);ol=base.extent(ow,oh);meta=w|(h<<8)|(mode<<16);want=base.expected(data,w,h,mode);inp=ctypes.create_string_buffer(data,max(1,len(data)))
   out=ctypes.create_string_buffer(b'\x73'+b'\xa5'*ol+b'\x8c',ol+2)
   assert f(inp,il,ctypes.addressof(out)+1,ol,meta)==ol and out.raw==b'\x73'+want+b'\x8c' and inp.raw[:len(data)]==data,(w,h,mode,data.hex())
   return want
  def compare(w,h,mode,data):
   want=base.expected(data,w,h,mode)
   for f in newfs+cfs:assert rotate_one(f,w,h,mode,data)==want
   digest.update(struct.pack('<II',w|(h<<8)|(mode<<16),len(data))+data+want)
  for x in rows:compare(*x)
  counts['original_all_modes_rows']=len(rows)
  rr=random.Random(20261224)
  for w in range(65):
   for h in range(65):
    data=rr.randbytes(base.extent(w,h))
    for mode in range(3):compare(w,h,mode,data)
  counts['all_geometry_random_mode_rows']=65*65*3
  state=rng.getstate()
  for f in newfs:
   rng.setstate(state)
   for w,h in sorted(shapes)[::4]:
    data=rng.randbytes(512);padded=bytearray(data[:base.extent(w,h)])
    if w%8:
     for y in range(h):padded[y*((w+7)//8)+(w//8)]&=(255<<(8-w%8))&255
    cur=data;cw,ch=w,h
    for _ in range(4):
     result=rotate_one(f,cw,ch,0,cur);cw,ch=ch,cw;cur=result+bytes(512-len(result));compcalls+=1
    assert cur[:len(padded)]==padded
    result=rotate_one(f,w,h,0,data);compcalls+=1;back=rotate_one(f,h,w,2,result+bytes(512-len(result)));compcalls+=1;assert back==padded
  assert compcalls==2*old['actual_composition_calls']
  exe=d/'bench';run('cc','-std=gnu11','-O2',fix/'bench.c','-ldl','-o',exe)
  for pair in ('old_HIA','typed_dispatch','C_O2'):
   for i in range(6):
    order='ABBA' if i%2==0 else 'BAAB';cold=('a','b')[(i//2)%2];linkorder=('forward','reverse')[i%2]
    left,en=(coldlibs['old'+cold],oldentry) if pair=='old_HIA' else (coldlibs['dispatch'+cold],dispatchentry) if pair=='typed_dispatch' else (originals['O2'],'original_rotate')
    r=json.loads(run(exe,d/'rows.bin',left,coldlibs['unified'+cold],order,8,en,entry));assert r['invalid_refusals']==16 and sum(x['calls'] for x in r['blocks'])==4*8*2979
    for mode in range(3):
     z=[x for x in r['blocks'] if x['mode']==mode];assert len(z)==4 and len({x['checksum'] for x in z})==1
    timing.append({'comparison':pair,'fresh_process':i,'arm_order':order,'native_cold':cold,'raw':r})
 summary=[]
 for pair in ('old_HIA','typed_dispatch','C_O2'):
  for mode in range(3):
   ratios=[];left=[];right=[]
   for p in timing:
    if p['comparison']!=pair:continue
    z=[x for x in p['raw']['blocks'] if x['mode']==mode];a0=[x['ns']/x['calls'] for x in z if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in z if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
   summary.append({'comparison':pair,'mode':mode,'reference_ns_per_call_median':statistics.median(left),'optimized_ns_per_call_median':statistics.median(right),'paired_optimized_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 total=sum(counts.values())
 report={'schema':'ordinary-font-glyph-rotate-unified-tile-supplied-v1','status':'PASS_FULL_LOCAL_UNIFIED_TILE_STRICT_HOLD','compiler_sha256':base.COMP,'prior_full_corpus_sha256':sha(records),'cost_reference_pins':pins,'unified_source_sha256':usha,'unified_object_sha256':uobj,'unified_typed_imports':0,'cold_profiles':profiles,'counts':counts,'independent_oracle_rows':total,'actual_native_differential_calls':2*total,'actual_C_differential_calls':3*total,'actual_composition_calls':compcalls,'transcript_sha256':digest.hexdigest(),'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_timing_invalid_refusals':sum(t['raw']['invalid_refusals'] for t in timing),'raw_timing':timing,'summary':summary,'scope':'Independent one-object unified all-mode bit-tile candidate, compared with the prior exact typed composition; actual two cold builds. Input is only synthetic local buffers, not unknown object input. Whole unified conservative stack HOLD, prior typed dispatcher HOLD retained even if actual guard passes. No actual font display, system state, kernel or general linker adoption; no raw kernel cost claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','independent_oracle_rows','actual_native_differential_calls','actual_C_differential_calls','actual_timed_calls','summary')}))
if __name__=='__main__':main()
