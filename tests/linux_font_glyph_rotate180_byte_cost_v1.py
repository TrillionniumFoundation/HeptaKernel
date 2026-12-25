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
 fix=R/'tests/fixtures/linux_font_glyph_rotate180_byte_cost_v1';common=R/'tests/fixtures/linux_font_glyph_rotate_cost_v1'
 newsource=(R/'src/linux_font_glyph_rotate180_byte_supplied_v1.hepta').read_bytes();newSHA='2fda462bd715f82fd974c15b7a3ab97480cad9208cf657f9fc95cb4c4b54f137';newOBJ='59fc631f4c87db090bf2b54764134094c8cc4c4060d000cef25a46d4b8555b21';assert sha(newsource)==newSHA
 affine=(R/'src/linux_font_glyph_rotate_affine_supplied_v1.hepta').read_bytes();assert sha(affine)=='0732e9d3635057636866e5c889f27ea9f989e966ae6d50f1c6ba5ac71e95bc16'
 oldentry='native_linux_font_glyph_rotate_supplied_v1';affentry='native_linux_font_glyph_rotate_affine_supplied_v1';newentry='native_linux_font_glyph_rotate180_byte_supplied_v1'
 timing=[];guards=[];stacks=[];counts={};digest=hashlib.sha256();mutant=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');(d/'rows.bin').write_bytes(records);libs=[];newfs=[];coldlibs={}
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={newentry}
  def compilelib(tag,src,os,entry):
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(tag+'.o');o.write_bytes(obj);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,entry);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return so,f
  for cold in ('a','b'):
   newso,f=compilelib('byte'+cold,newsource,newOBJ,newentry);newfs.append(f);coldlibs['byte'+cold]=newso
   oldso,_=compilelib('old'+cold,source,base.OBJ,oldentry);coldlibs['old'+cold]=oldso
   affso,_=compilelib('aff'+cold,affine,'6ea1a16690ca8afe816a787b57ab0a996553b8e701a77c3ec7c38331499072c1',affentry);coldlibs['aff'+cold]=affso
   stack=sm.analyze(newso,2);assert stack['engineering_pass']==1;stacks.append(stack)
   gx=d/('guard'+cold);run('cc','-std=gnu11','-O2','-pthread',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+newso.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':20,'guard_faults':7};guards.append(g)
  assert stacks[0]==stacks[1]
  originals={};cfs=[]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11',*opts,'-shared','-fPIC','-I'+str(d),common/'original.c','-o',so);originals[name]=so;lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.original_rotate;f.argtypes=newfs[0].argtypes;f.restype=ctypes.c_uint64;cfs.append(f)
  def compare(w,h,data):
   n=base.extent(w,h);meta=w|(h<<8)|(1<<16);want=base.expected(data,w,h,1);inp=ctypes.create_string_buffer(data,max(1,len(data)))
   for f in newfs+cfs:
    out=ctypes.create_string_buffer(b'\x73'+b'\xa5'*n+b'\x8c',n+2)
    assert f(inp,n,ctypes.addressof(out)+1,n,meta)==n and out.raw==b'\x73'+want+b'\x8c' and inp.raw[:len(data)]==data,(w,h,data.hex())
   digest.update(struct.pack('<IB',meta,len(data)%256)+data+want)
   return want
  subset=[(w,h,data) for w,h,mode,data in rows if mode==1];assert len(subset)==993
  for w,h,data in subset:
   want=compare(w,h,data)
   for f in newfs:
    inp=ctypes.create_string_buffer(want,max(1,len(want)));out=ctypes.create_string_buffer(max(1,len(want)))
    n=len(want);assert f(inp,n,out,n,w|(h<<8)|(1<<16))==n
    original=bytearray(data[:n])
    if w%8:
     for y in range(h):original[y*((w+7)//8)+(w//8)]&=(255<<(8-w%8))&255
    assert out.raw[:n]==original
  counts['original_mode180_rows']=len(subset);counts['new_actual_double_rotation_calls']=2*len(subset)
  for w in range(1,9):
   for v in range(256):compare(w,1,bytes([v]))
  counts['all_single_byte_values_all_widths']=8*256
  for w in range(9,17):
   for v in range(65536):compare(w,1,struct.pack('<H',v))
  counts['all_two_byte_values_all_widths']=8*65536
  for f in newfs:
   for mode in (0,2,3):
    out=ctypes.create_string_buffer(b'\xa5',1);inp=ctypes.create_string_buffer(b'\x80',1);assert f(inp,1,out,1,257|(mode<<16))==1<<63 and out.raw==b'\xa5'
  # Actual compiled byte-reversal mutation, legal value only.
  needle=b'm55:u64 = const() {"value":85}';assert newsource.count(needle)==1
  broken=newsource.replace(needle,b'm55:u64 = const() {"value":84}');obj=run(comp,input=broken,env={'PATH':''});o=d/'wrong.o';o.write_bytes(obj);so=d/'wrong.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);wf=lib.native_linux_font_glyph_rotate180_byte_supplied_v1;wf.argtypes=newfs[0].argtypes;wf.restype=ctypes.c_uint64
  for v in (1,2,128,255):
   inp=ctypes.create_string_buffer(bytes([v]),1);out=ctypes.create_string_buffer(1);assert wf(inp,1,out,1,8|(1<<8)|(1<<16))==1;want=base.expected(bytes([v]),8,1,1);mutant.append({'input':v,'expected':want.hex(),'wrong':out.raw.hex(),'mutant_object_sha256':sha(obj)})
  assert any(x['expected']!=x['wrong'] for x in mutant)
  exe=d/'bench';run('cc','-std=gnu11','-O2',fix/'bench180.c','-ldl','-o',exe)
  for pair in ('old_HIA','affine_HIA','C_O2'):
   for i in range(6):
    order='ABBA' if i%2==0 else 'BAAB';cold=('a','b')[(i//2)%2]
    left,entry=(coldlibs['old'+cold],oldentry) if pair=='old_HIA' else (coldlibs['aff'+cold],affentry) if pair=='affine_HIA' else (originals['O2'],'original_rotate')
    r=json.loads(run(exe,d/'rows.bin',left,coldlibs['byte'+cold],order,16,entry,newentry));assert r['invalid_refusals']==16 and sum(x['calls'] for x in r['blocks'])==4*16*993
    assert len({x['checksum'] for x in r['blocks']})==1
    timing.append({'comparison':pair,'fresh_process':i,'arm_order':order,'native_cold':cold,'raw':r})
 summary=[]
 for pair in ('old_HIA','affine_HIA','C_O2'):
  ratios=[];left=[];right=[]
  for p in timing:
   if p['comparison']!=pair:continue
   a0=[x['ns']/x['calls'] for x in p['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in p['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
  summary.append({'comparison':pair,'reference_ns_per_call_median':statistics.median(left),'byte_ns_per_call_median':statistics.median(right),'paired_byte_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 total=counts['original_mode180_rows']+counts['all_single_byte_values_all_widths']+counts['all_two_byte_values_all_widths']
 report={'schema':'ordinary-font-glyph-rotate180-byte-cost-v1','status':'PASS_NARROW_MODE180_BYTE_LOCAL_CANDIDATE','prior_remote_commit':'06b37ceff1db63da64945b4a8cab57898d2fab86','compiler_sha256':base.COMP,'prior_full_corpus_sha256':sha(records),'source_sha256':newSHA,'object_sha256':newOBJ,'static_stack':stacks[0],'guard_profiles':guards,'counts':counts,'independent_oracle_rows':total,'actual_native_differential_calls':2*total,'actual_C_differential_calls':3*total,'actual_wrong_mode_refusals':6,'transcript_sha256':digest.hexdigest(),'compiled_mutant_observations':mutant,'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_timing_invalid_refusals':sum(t['raw']['invalid_refusals'] for t in timing),'raw_timing':timing,'summary':summary,'scope':'Independent mode180-only anonymous supplied local bit-matrix byte-reversal candidate, other modes explicitly rejected by this narrow export. All original mode180 rows plus exhaustive 1/2-byte values and widths, unchanged full original corpus hash. Original C/old HIA/affine HIA compared on the same original mode180 caller. No actual font display, system state or kernel adoption; no raw kernel cost or general ABI claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','independent_oracle_rows','actual_native_differential_calls','actual_C_differential_calls','actual_timed_calls','summary')}))
if __name__=='__main__':main()
