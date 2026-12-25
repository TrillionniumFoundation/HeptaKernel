#!/usr/bin/env python3
"""Exact original fixed anonymous glyph rotation cost, matched local buffers and checked output."""
import argparse,ctypes,hashlib,json,random,statistics,struct,tempfile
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
 fix=R/'tests/fixtures/linux_font_glyph_rotate_cost_v1';profile=[];timing=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');(d/'rows.bin').write_bytes(records)
  sos=[]
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==base.OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
  exe=d/'bench';run('cc','-std=gnu11','-O2',fix/'bench.c','-ldl','-o',exe)
  originals={}
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11',*opts,'-shared','-fPIC','-I'+str(d),fix/'original.c','-o',so);originals[name]=so
   for native in sos:
    r=json.loads(run(exe,d/'rows.bin',so,native,'AB',1));assert r['invalid_refusals']==16 and sum(x['calls'] for x in r['blocks'])==2*len(rows)
    for i in range(3):assert r['blocks'][i]['checksum']==r['blocks'][i+3]['checksum']
    profile.append({'name':name,'original_object_sha256':sha(so.read_bytes()),'native_cold':native.name,'actual_calls':2*len(rows),'invalid_refusals':16})
  for i in range(6):
   order='ABBA' if i%2==0 else 'BAAB';r=json.loads(run(exe,d/'rows.bin',originals['O2'],sos[(i//2)%2],order,8));assert r['invalid_refusals']==16 and sum(x['calls'] for x in r['blocks'])==4*8*len(rows)
   for mode in range(3):
    z=[x for x in r['blocks'] if x['mode']==mode];assert len(z)==4 and len({x['checksum'] for x in z})==1 and len({x['calls'] for x in z})==1
   timing.append({'fresh_process':i,'arm_order':order,'native_cold':sos[(i//2)%2].name,'raw':r})
 summary=[]
 for mode in range(3):
  pairs=[];a_ns=[];b_ns=[]
  for proc in timing:
   z=[x for x in proc['raw']['blocks'] if x['mode']==mode];ar=[x['ns']/x['calls'] for x in z if x['arm']=='A'];br=[x['ns']/x['calls'] for x in z if x['arm']=='B']
   a_ns+=ar;b_ns+=br;pairs.append(statistics.mean(br)/statistics.mean(ar))
  summary.append({'mode':mode,'C_ns_per_call_median':statistics.median(a_ns),'HIA_ns_per_call_median':statistics.median(b_ns),'paired_HIA_over_C_median':statistics.median(pairs),'paired_range':[min(pairs),max(pairs)],'all_pairs':pairs})
 report={'schema':'ordinary-font-glyph-rotate-cost-v1','status':'EXACT_VALUE_SCOPE_COST_OBSERVED','prior_remote_commit':'f346e42ac78eb23eef93f77ecce4301241f87bc0','prior_receipt_sha256':sha(prior.read_bytes()),'compiler_sha256':base.COMP,'source_sha256':base.SOURCE,'object_sha256':base.OBJ,'prior_corpus_sha256':sha(records),'full_rows':len(rows),'same_C_wrapper_checks_meta_and_lengths':True,'actual_correctness_calls':sum(x['actual_calls'] for x in profile),'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_invalid_refusals':sum(x['invalid_refusals'] for x in profile)+sum(x['raw']['invalid_refusals'] for x in timing),'correctness_profiles':profile,'raw_timing':timing,'summary':summary,'scope':'Only prior synthetic anonymous caller-owned bit matrices and copied buffers, exact original C rotation routines with matching metadata/length checks and fixed return; complete checked caller cost includes output poison and tail comparisons, not isolated kernel instruction cost. Fresh processes shared host, not physical cold-cache or production. No font display or kernel adoption.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','full_rows','actual_correctness_calls','actual_timed_calls','summary')}))
if __name__=='__main__':main()
