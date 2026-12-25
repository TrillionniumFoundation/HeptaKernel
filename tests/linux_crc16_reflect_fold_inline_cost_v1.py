#!/usr/bin/env python3
"""Exact prior anonymous reflected CRC16 supplied numeric cost; no network, system or security use."""
import argparse,hashlib,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_crc16_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','provider-root','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 prior=R/'validation/native-linux-crc16-supplied-values-v1-20261224/report.json';assert sha(prior.read_bytes())=='a99413e0502c2a939f43ddcfaf550315b13c3d8279f099100db2d9f84c16f19a';old=json.loads(prior.read_text())
 c16=base.orig('lib/crc/crc16.c');at=c16.index(b'static const u16 crc16_table');end=c16.index(b'};',at)+2;exact=c16[at:end]+b'\n'+base.body(c16,b'u16 crc16(')
 oldsource=(R/'src/linux_crc16_supplied_values_v1.hepta').read_bytes();assert sha(oldsource)==base.SOURCE
 newsource=(R/'src/linux_crc16_reflect_fold_inline_supplied_values_v1.hepta').read_bytes();assert sha(newsource)=='22e607f228eb7faeecaad9dd2062acc4f7355a716c827d29614fb6c971de17ae';newOBJ='56e686d22cbc7ac28892a9b3a6f2a8a6c4d7db62282674c12e5ec6a46b0e1c40'
 foldsource=(R/'src/linux_crc16_reflect_fold_supplied_values_v1.hepta').read_bytes();assert sha(foldsource)=='c93da84491fd3fe47ac3da5200e59991be98471522312ee8be4257688aac6beb';foldOBJ='b5881f1991053b8210ee7b8947c842347c0ce0488d50884cb17989309a7ad9f0'
 provider=(a.provider_root/'src/linux_crc16_byte_values_v1.hepta').read_bytes();assert sha(provider)==base.PROVIDER[0]
 rng=random.Random(20261224);rows=[(b'123456789',0)];rows.extend((rng.randbytes(n),rng.randrange(65536)) for n in range(1024));rows.extend((rng.randbytes(n),s) for n in [1024,1025,2047,2048,4095,4096,8191,8192,16383,16384] for s in (0,65535));rows.extend((rng.randbytes(rng.randrange(4097)),rng.randrange(65536)) for _ in range(256))
 st=hashlib.sha256();rec=bytearray()
 for data,seed in rows:
  for mode in range(3):
   want=base.crc(data,seed,mode);st.update(struct.pack('<IH BH',len(data),seed,mode,want)+hashlib.sha256(data).digest())
   if mode==0:rec+=struct.pack('<IHH',len(data),seed,want)+data
 assert st.hexdigest()==old['additional_transcript_sha256'] and len(rows)==old['additional_rows_per_algorithm']
 timing=[];actualbytes=sum(len(b) for b,_ in rows);entry='native_linux_crc16_supplied_values_v1';elfpins=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'rows.bin').write_bytes(rec);sos={}
  def obj(name,src,pin):
   b=run(comp,input=src,env={'PATH':''});assert sha(b)==pin;o=d/(name+'.o');o.write_bytes(b);return o
  for cold in ('a','b'):
   po=obj('provider'+cold,provider,base.PROVIDER[1])
   for tag,src,pin in [('old',oldsource,base.OBJ),('fold',foldsource,foldOBJ),('new',newsource,newOBJ)]:
    own=obj(tag+cold,src,pin)
    for order,paths in [('F',[own,po]),('R',[po,own])]:
     so=d/(tag+cold+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*paths,'-o',so);assert not run('nm','-u',so).strip();sos[tag+cold+order]=so;elfpins.append({'tag':tag,'cold':cold,'order':order,'elf_sha256':sha(so.read_bytes())})
  (d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint16_t u16;\n'+exact+b'\nuint64_t original_crc16(const void*p,uint64_t n,uint64_t seed){if(n>16384||seed>65535)return UINT64_C(1)<<63;return crc16((u16)seed,p,n);}\n')
  c=d/'C-O2.so';run('cc','-std=gnu11','-O2','-shared','-fPIC',d/'original.c','-o',c);exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_crc16_reflect_fold_cost_v1/bench.c','-ldl','-o',exe)
  for pair in ('old_HIA','fold_HIA','C_O2'):
   for i in range(4):
    cold=('a','b')[i//2];order=('F','R')[i%2];seq='ABBA' if i%2==0 else 'BAAB';left,en=(sos['old'+cold+order],entry) if pair=='old_HIA' else (sos['fold'+cold+order],entry) if pair=='fold_HIA' else (c,'original_crc16')
    r=json.loads(run(exe,d/'rows.bin',left,sos['new'+cold+order],seq,1,en,entry));assert r['invalid_refusals']==4 and len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==len(rows) and x['bytes']==actualbytes for x in r['blocks'])
    timing.append({'pair':pair,'fresh_process':i,'cold':cold,'link_order':order,'raw':r})
 summary=[]
 for pair in ('old_HIA','fold_HIA','C_O2'):
  ratios=[];left=[];right=[]
  for p0 in timing:
   if p0['pair']!=pair:continue
   a0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
  summary.append({'comparison':pair,'reference_ns_per_supplied_byte_median':statistics.median(left),'inline_ns_per_supplied_byte_median':statistics.median(right),'paired_inline_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-crc16-reflect-fold-inline-cost-v1','status':'OBSERVED_REAL_COMMON_CALLER_COST','source_sha256':sha(newsource),'object_sha256':newOBJ,'old_source_sha256':base.SOURCE,'old_object_sha256':base.OBJ,'compiler_sha256':base.COMP,'prior_full_corpus_sha256':st.hexdigest(),'actual_rows_per_sweep':len(rows),'actual_bytes_per_sweep':actualbytes,'actual_timed_calls':sum(sum(x['calls'] for x in p0['raw']['blocks']) for p0 in timing),'actual_timed_supplied_bytes':sum(sum(x['bytes'] for x in p0['raw']['blocks']) for p0 in timing),'actual_invalid_refusals':sum(p0['raw']['invalid_refusals'] for p0 in timing),'linked_profiles':elfpins,'raw_timing':timing,'summary':summary,'scope':'Previously verified ordinary anonymous copied-byte numeric reflected CRC16 only. Original C fixed seed/length checks and same common caller return and input unchanged validation; CCITT/ITU paths not timed and are unchanged. Shared host/fresh processes, no actual packets, files, security, device or kernel adoption.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','actual_timed_supplied_bytes','summary')}))
if __name__=='__main__':main()
