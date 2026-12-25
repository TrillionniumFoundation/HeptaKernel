#!/usr/bin/env python3
"""Exact original public numeric 512-table population cost; no actual file/device/kernel use."""
import argparse,json,statistics,tempfile
from pathlib import Path
import linux_crc8_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 c,h=(base.orig(p) for p in base.PINS);define=next(l for l in h.splitlines() if l.startswith(b'#define CRC8_TABLE_SIZE'));exact=b'\n'.join(base.body(c,m) for m in (b'void crc8_populate_msb(',b'void crc8_populate_lsb(',b'u8 crc8('))
 prior=json.loads((R/'validation/native-linux-crc8-supplied-values-v1-20261224/report.json').read_text());assert sha(exact)==prior['original_exact_bodies_sha256'] and sha(define)==prior['original_table_define_sha256']
 old=(R/'src/linux_crc8_supplied_values_v1.hepta').read_bytes();assert sha(old)==base.SOURCE
 new=(R/'src/linux_crc8_gray_unroll4_supplied_values_v1.hepta').read_bytes();assert sha(new)=='802819d0725a691d098a1a7b9ac853d84c07b40b802e4b05be7ce294f96c0230';newOBJ='2ea721ad58868f31096ce340d1adb04038c02313bf3a5d5c1e306bc5ea374251'
 table=b''.join(base.table(poly,q) for q in range(2) for poly in range(256))
 timing=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'tables.bin').write_bytes(table);sos={}
  for name,src,pin in [('old',old,base.OBJ),('new',new,newOBJ)]:
   for cold in ('a','b'):
    obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==pin;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos[name+cold]=so
  (d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n'+define+b'\n'+exact+b'\nuint64_t native_linux_crc8_populate_msb_supplied_v1(void*p,uint64_t n,uint64_t poly){if(n!=256||poly>255)return UINT64_C(1)<<63;crc8_populate_msb(p,(u8)poly);return 0;}\nuint64_t native_linux_crc8_populate_lsb_supplied_v1(void*p,uint64_t n,uint64_t poly){if(n!=256||poly>255)return UINT64_C(1)<<63;crc8_populate_lsb(p,(u8)poly);return 0;}\n')
  cso=d/'C-O2.so';run('cc','-std=gnu11','-O2','-shared','-fPIC',d/'original.c','-o',cso);exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_crc8_gray_population_cost_v1/bench.c','-ldl','-o',exe)
  for pair in ('old_HIA','C_O2'):
   for i in range(4):
    cold=('a','b')[i//2];seq='ABBA' if i%2==0 else 'BAAB';left=sos['old'+cold] if pair=='old_HIA' else cso
    r=json.loads(run(exe,d/'tables.bin',left,sos['new'+cold],seq,8));assert r['invalid_refusals']==16 and all(x['calls']==2048 for x in r['blocks'])
    for q in range(2):assert len({x['checksum'] for x in r['blocks'] if x['mode']==q})==1
    timing.append({'comparison':pair,'fresh_process':i,'cold':cold,'raw':r})
 summary=[]
 for pair in ('old_HIA','C_O2'):
  for q in range(2):
   ratios=[];left=[];right=[]
   for p0 in timing:
    if p0['comparison']!=pair:continue
    z=[x for x in p0['raw']['blocks'] if x['mode']==q];a0=[x['ns']/x['calls'] for x in z if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in z if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
   summary.append({'comparison':pair,'mode':q,'reference_ns_per_table_median':statistics.median(left),'gray_ns_per_table_median':statistics.median(right),'paired_gray_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-crc8-gray-population-cost-v1','status':'OBSERVED_REAL_COMMON_CALLER_COST','source_sha256':sha(new),'object_sha256':newOBJ,'old_source_sha256':base.SOURCE,'old_object_sha256':base.OBJ,'compiler_sha256':base.COMP,'actual_table_rows':512,'independent_table_bytes_sha256':sha(table),'actual_timed_calls':sum(sum(x['calls'] for x in p0['raw']['blocks']) for p0 in timing),'actual_timing_invalid_refusals':sum(p0['raw']['invalid_refusals'] for p0 in timing),'raw_timing':timing,'summary':summary,'scope':'Two original polynomial directions, every 256 supplied poly, identical actual local checked caller with full output 256 and canaries. Original C exact bodies with original fixed shape wrapper; shared host/fresh processes only. No packet/file/security/device/kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','summary')}))
if __name__=='__main__':main()
