#!/usr/bin/env python3
"""Exact original fixed anonymous glyph rotation cost, matched local buffers and checked output."""
import argparse,ctypes,hashlib,json,random,statistics,struct,tempfile,importlib.util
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
 fix=R/'tests/fixtures/linux_font_glyph_rotate90_270_tile_cost_v1';common=R/'tests/fixtures/linux_font_glyph_rotate_cost_v1'
 variants=[
 ('helper','linux_font_glyph_rotate90_270_tile_supplied_v1','426411217f7e7ba7832690452d949abaf1ecdaa33c019ca77b15741e403cff2a','871f68f16692e20d59cc32cd16b1765094ff9b1f02c580eba0c5812173a58181',2,False),
 ('inline','linux_font_glyph_rotate90_270_tile_inline_supplied_v1','5a05baadfca2dfacf04e273d52ee4e74a8eb8ab2343232cab3d85f46bbafb58a','6091bac3d35f320d64931252119a3ca45fd6b10eec1cc948362c1f71abb478ad',1,True)]
 affine=(R/'src/linux_font_glyph_rotate_affine_supplied_v1.hepta').read_bytes();assert sha(affine)=='0732e9d3635057636866e5c889f27ea9f989e966ae6d50f1c6ba5ac71e95bc16'
 oldentry='native_linux_font_glyph_rotate_supplied_v1';affentry='native_linux_font_glyph_rotate_affine_supplied_v1';inlineentry='native_'+variants[1][1];helperentry='native_'+variants[0][1]
 timing=[];profiles=[];counts={};digest=hashlib.sha256();mutant=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');(d/'rows.bin').write_bytes(records);libs=[];newfs=[];coldlibs={}
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  def compilelib(tag,src,os,entry):
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(tag+'.o');o.write_bytes(obj);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,entry);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return so,f
  for tag,name,ss,os,fncount,strict in variants:
   src=(R/'src'/(name+'.hepta')).read_bytes();assert sha(src)==ss;entry='native_'+name;sm.NAMES={entry};stacks=[];guards=[]
   for cold in ('a','b'):
    so,f=compilelib(tag+cold,src,os,entry);newfs.append(f);coldlibs[tag+cold]=so;stack=sm.analyze(so,fncount);assert bool(stack['engineering_pass'])==strict;stacks.append(stack)
    gx=d/('guard'+tag+cold);run('cc','-std=gnu11','-O2','-pthread','-DENTRY='+entry,fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':32,'guard_faults':7};guards.append(g)
   assert stacks[0]==stacks[1];profiles.append({'tag':tag,'source_sha256':ss,'object_sha256':os,'static_stack':stacks[0],'guard_profiles':guards})
  for cold in ('a','b'):
   so,_=compilelib('old'+cold,source,base.OBJ,oldentry);coldlibs['old'+cold]=so
   so,_=compilelib('aff'+cold,affine,'6ea1a16690ca8afe816a787b57ab0a996553b8e701a77c3ec7c38331499072c1',affentry);coldlibs['aff'+cold]=so
  originals={};cfs=[]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11',*opts,'-shared','-fPIC','-I'+str(d),common/'original.c','-o',so);originals[name]=so;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.original_rotate;f.argtypes=newfs[0].argtypes;f.restype=ctypes.c_uint64;cfs.append(f)
  def rotate_one(f,w,h,mode,data):
   il=base.extent(w,h);ow,oh=base.dims(w,h,mode);ol=base.extent(ow,oh);meta=w|(h<<8)|(mode<<16);want=base.expected(data,w,h,mode);inp=ctypes.create_string_buffer(data,max(1,len(data)))
   out=ctypes.create_string_buffer(b'\x73'+b'\xa5'*ol+b'\x8c',ol+2)
   assert f(inp,il,ctypes.addressof(out)+1,ol,meta)==ol and out.raw==b'\x73'+want+b'\x8c' and inp.raw[:len(data)]==data,(w,h,mode,data.hex())
   return want
  def compare(w,h,mode,data):
   want=base.expected(data,w,h,mode)
   for f in newfs+cfs:assert rotate_one(f,w,h,mode,data)==want
   digest.update(struct.pack('<II',w|(h<<8)|(mode<<16),len(data))+data+want)
  subset=[(w,h,mode,data) for w,h,mode,data in rows if mode!=1];assert len(subset)==1986
  for x in subset:compare(*x)
  counts['original_modes90_270_rows']=len(subset)
  # Independent complete geometry domain, fixed random content and separate all-one-hot 8x8.
  rr=random.Random(20261224)
  for w in range(65):
   for h in range(65):
    data=rr.randbytes(base.extent(w,h))
    for mode in (0,2):compare(w,h,mode,data)
  counts['all_geometry_random_mode_rows']=65*65*2
  for y in range(8):
   for x in range(8):
    b=bytearray(8);b[y]=128>>x
    for mode in (0,2):compare(8,8,mode,bytes(b))
  counts['all_onehot_tile_rows']=128
  for w in edge:
   for h in edge:
    for val in (0,255,0x55,0xaa):
     data=bytes([val])*base.extent(w,h)
     for mode in (0,2):compare(w,h,mode,data)
  counts['boundary_pattern_rows']=len(edge)**2*4*2
  # Original composition sequence for each actual cold native candidate.
  compcalls=0;state=rng.getstate()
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
  assert compcalls==4*old['actual_composition_calls']
  for f in newfs:
   for mode in (1,3):
    out=ctypes.create_string_buffer(b'\xa5',1);inp=ctypes.create_string_buffer(b'\x80',1);assert f(inp,1,out,1,257|(mode<<16))==1<<63 and out.raw==b'\xa5'
  # Actual compiled transpose mask mutation tested against valid one-hot tile values.
  src=(R/'src'/(variants[1][1]+'.hepta')).read_bytes();needle=b'tt_m3:u64 = const() {"value":4042322160}';assert src.count(needle)==1
  broken=src.replace(needle,b'tt_m3:u64 = const() {"value":4042322144}');obj=run(comp,input=broken,env={'PATH':''});o=d/'wrong.o';o.write_bytes(obj);so=d/'wrong.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);wf=getattr(lib,inlineentry);wf.argtypes=newfs[0].argtypes;wf.restype=ctypes.c_uint64
  for i in range(64):
   b=bytearray(8);b[i//8]=128>>(i%8);inp=ctypes.create_string_buffer(bytes(b),8);out=ctypes.create_string_buffer(8);assert wf(inp,8,out,8,8|(8<<8))==8;want=base.expected(bytes(b),8,8,0)
   if want!=out.raw:mutant.append({'bit':i,'expected':want.hex(),'wrong':out.raw.hex(),'mutant_object_sha256':sha(obj)})
  assert mutant
  exe=d/'bench';run('cc','-std=gnu11','-O2',fix/'bench90_270.c','-ldl','-o',exe)
  for pair in ('old_HIA','affine_HIA','C_O2','helper_HIA'):
   for i in range(6):
    order='ABBA' if i%2==0 else 'BAAB';cold=('a','b')[(i//2)%2]
    left,entry=(coldlibs['old'+cold],oldentry) if pair=='old_HIA' else (coldlibs['aff'+cold],affentry) if pair=='affine_HIA' else (coldlibs['helper'+cold],helperentry) if pair=='helper_HIA' else (originals['O2'],'original_rotate')
    r=json.loads(run(exe,d/'rows.bin',left,coldlibs['inline'+cold],order,8,entry,inlineentry));assert r['invalid_refusals']==16 and sum(x['calls'] for x in r['blocks'])==4*8*1986
    for mode in (0,2):
     z=[x for x in r['blocks'] if x['mode']==mode];assert len(z)==4 and len({x['checksum'] for x in z})==1
    timing.append({'comparison':pair,'fresh_process':i,'arm_order':order,'native_cold':cold,'raw':r})
 summary=[]
 for pair in ('old_HIA','affine_HIA','C_O2','helper_HIA'):
  for mode in (0,2):
   ratios=[];left=[];right=[]
   for p in timing:
    if p['comparison']!=pair:continue
    z=[x for x in p['raw']['blocks'] if x['mode']==mode];a0=[x['ns']/x['calls'] for x in z if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in z if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
   summary.append({'comparison':pair,'mode':mode,'reference_ns_per_call_median':statistics.median(left),'tile_ns_per_call_median':statistics.median(right),'paired_tile_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 total=sum(counts.values())
 report={'schema':'ordinary-font-glyph-rotate90-270-tile-cost-v1','status':'PASS_NARROW_MODE_90_270_TILE_INLINE_CANDIDATE','prior_remote_commit':'de726ef0b27e4dd634e2b8a3a2db2726b4d76d90','compiler_sha256':base.COMP,'prior_full_corpus_sha256':sha(records),'profiles':profiles,'counts':counts,'independent_oracle_rows':total,'actual_native_differential_calls':4*total,'actual_C_differential_calls':3*total,'actual_composition_calls':compcalls,'actual_wrong_mode_refusals':8,'transcript_sha256':digest.hexdigest(),'compiled_mutant_observations':mutant,'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_timing_invalid_refusals':sum(t['raw']['invalid_refusals'] for t in timing),'raw_timing':timing,'summary':summary,'scope':'Independent modes90/270-only anonymous local bit-matrix tile candidate, mode180 explicitly rejected by this narrow export; old complete mode candidate preserved. Full original 90/270 subset plus all geometry random, onehot and edge patterns, unchanged full original corpus hash. Original C/old HIA/affine HIA/initial helper/inline compared on the same original caller. Helper strict HOLD, inline strict PASS. No actual font display, system state or kernel adoption; no raw kernel cost or general ABI claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','independent_oracle_rows','actual_native_differential_calls','actual_C_differential_calls','actual_timed_calls','summary')}))
if __name__=='__main__':main()
