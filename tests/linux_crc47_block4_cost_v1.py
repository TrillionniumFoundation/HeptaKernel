#!/usr/bin/env python3
"""Real common-caller supplied anonymous CRC7 value cost; no network, system or security use."""
import argparse,hashlib,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_crc47_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 prior=R/'validation/native-linux-crc47-supplied-values-v1-20261224/report.json';old=json.loads(prior.read_text())
 c7=base.orig('lib/crc/crc7.c');table=c7[c7.index(b'static const u8 crc7_be_syndrome_table'):c7.index(b'/**\n * crc7_be -')];exact7=table+base.body(c7,b'u8 crc7_be(');assert sha(exact7)==old['exact_crc7_sha256']
 newsource=(R/'src/linux_crc47_block4_supplied_values_v1.hepta').read_bytes();assert sha(newsource)=='9025fc5810503d8ee28f2430cca3f5e3bcd1753119714c1394289b8cfb41b50b';newOBJ='b3241faf183dd53d9bd2deafc236df8523bac09f580ad857566c666182e39f2d'
 oldsource=(R/'src/linux_crc47_supplied_values_v1.hepta').read_bytes();assert sha(oldsource)==base.SOURCE
 nibble=(R/'src/linux_crc47_nibble_supplied_values_v1.hepta').read_bytes();assert sha(nibble)=='cdc1f7a93a8ae01c5af515a95628f53cf4487eb2f659babfffa1de9609c80242';nibOBJ='0ace5b3496769ab00c646d3cdbff3fcffa9c0a2fe99db2aa6d7c86cc7c01dadf'
 rng=random.Random(20261224);rows4=[(c,bits,x) for c in range(16) for bits in range(64) for x in (0,1,(1<<64)-1,0x123456789abcdef0,rng.getrandbits(64))]
 rows7=[(bytes([i]),0) for i in range(256)]+[(rng.randbytes(n),rng.randrange(256)) for n in [0,1,2,7,8,9,63,64,65,4095,4096,16383,16384]]+[(rng.randbytes(rng.randrange(4097)),rng.randrange(256)) for _ in range(512)]
 st=hashlib.sha256()
 for c,bits,x in rows4:st.update(struct.pack('<BBQB',c,bits,x,base.crc4(c,x,bits)))
 rec=bytearray()
 for b,s in rows7:
  want=base.crc7(b,s);st.update(struct.pack('<IBB',len(b),s,want)+hashlib.sha256(b).digest());rec+=struct.pack('<IBB',len(b),s,want)+b
 assert st.hexdigest()==old['additional_transcript_sha256'] and len(rows7)==781
 timing=[];expectedentry='native_linux_crc7_be_supplied_values_v1';actualbytes=sum(len(b) for b,_ in rows7)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'rows.bin').write_bytes(rec);sos={}
  for tag,src,os in [('old',oldsource,base.OBJ),('nibble',nibble,nibOBJ),('new',newsource,newOBJ)]:
   for cold in ('a','b'):
    obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(tag+cold+'.o');o.write_bytes(obj);so=d/(tag+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos[tag+cold]=so
  (d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n'+exact7+b'\nuint64_t original_crc7(const void*p,uint64_t n,uint64_t seed){if(n>16384||seed>255)return UINT64_C(1)<<63;return crc7_be((u8)seed,p,n);}\n')
  c=d/'C-O2.so';run('cc','-std=gnu11','-O2','-shared','-fPIC',d/'original.c','-o',c);exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_crc47_nibble_cost_v1/bench.c','-ldl','-o',exe)
  for pair in ('old_HIA','nibble_HIA','C_O2'):
   for i in range(4):
    cold=('a','b')[i//2];order='ABBA' if i%2==0 else 'BAAB';left,en=(sos['old'+cold],expectedentry) if pair=='old_HIA' else (sos['nibble'+cold],expectedentry) if pair=='nibble_HIA' else (c,'original_crc7')
    r=json.loads(run(exe,d/'rows.bin',left,sos['new'+cold],order,1,en,expectedentry));assert r['invalid_refusals']==4 and len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==781 and x['bytes']==actualbytes for x in r['blocks'])
    timing.append({'pair':pair,'fresh_process':i,'cold':cold,'raw':r})
 summary=[]
 for pair in ('old_HIA','nibble_HIA','C_O2'):
  ratios=[];left=[];right=[]
  for p0 in timing:
   if p0['pair']!=pair:continue
   a0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
  summary.append({'comparison':pair,'reference_ns_per_supplied_byte_median':statistics.median(left),'block4_ns_per_supplied_byte_median':statistics.median(right),'paired_block4_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-crc47-block4-cost-v1','status':'OBSERVED_REAL_COMMON_CALLER_COST','source_sha256':sha(newsource),'object_sha256':newOBJ,'old_source_sha256':base.SOURCE,'old_object_sha256':base.OBJ,'nibble_source_sha256':sha(nibble),'nibble_object_sha256':nibOBJ,'compiler_sha256':base.COMP,'prior_full_corpus_sha256':st.hexdigest(),'actual_rows_per_sweep':781,'actual_bytes_per_sweep':actualbytes,'actual_timed_calls':sum(sum(x['calls'] for x in p0['raw']['blocks']) for p0 in timing),'actual_timed_supplied_bytes':sum(sum(x['bytes'] for x in p0['raw']['blocks']) for p0 in timing),'actual_invalid_refusals':sum(p0['raw']['invalid_refusals'] for p0 in timing),'raw_timing':timing,'summary':summary,'scope':'Public numerical CRC7 values only, the exact prior copied anonymous bytes and seed domain. Common caller validates return value and complete untouched input; C wrapper enforces the same fixed length and seed ranges. Cost is checked shared-host sweeps, fresh processes not physical cold-cache or kernel performance. No packet, device, actual file processing, security or production use.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','actual_timed_supplied_bytes','summary')}))
if __name__=='__main__':main()
