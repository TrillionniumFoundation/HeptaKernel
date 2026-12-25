#!/usr/bin/env python3
"""Exact original supplied anonymous CRC32 values, old typed providers and source-inline basis common caller."""
import argparse,hashlib,importlib.util,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_crc32_supplied_values_native_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','provider-le-root','provider-extra-root','basis-le-source','basis-extra-source','reference-root','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 oldsource=(R/'src/linux_crc32_supplied_values_v1.hepta').read_bytes();assert sha(oldsource)==base.SOURCE
 newsrc=(R/'src/linux_crc32_basis_inline_supplied_values_v1.hepta').read_bytes();assert sha(newsrc)=='78e734c1956f3994f90bfbf433902e80add5fa0bd72a869f71892f54435a9b34';newOBJ='887686de21ff3099eddbd98f28dea170807e899d86e34c25cc2fb4e706b158c3'
 oldproviders=[]
 for root,(name,pins) in zip((a.provider_le_root,a.provider_extra_root),base.PROVIDERS.items()):
  b=(root/'src'/(name+'.hepta')).read_bytes();assert (base.blob(b),sha(b))==pins[:2];oldproviders.append((b,pins[2]))
 ble=a.basis_le_source.read_bytes();bex=a.basis_extra_source.read_bytes();assert sha(ble)=='1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8' and sha(bex)=='bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f'
 basisproviders=[(ble,'65552f5b112d00d92aea052159b9bc88b807ebabddb25c57548ca1851cce17f8'),(bex,'64a455a9d59a0f919bf1067a34c5fadbd37536b670132146958bba79a0aa0d46')]
 prior=R/'validation/native-linux-crc32-supplied-values-v1-20261224/report.json';old=json.loads(prior.read_text())
 rng=random.Random(20261224);rows=[(b'123456789',0),(b'123456789',base.MASK)]
 rows.extend((rng.randbytes(n),rng.getrandbits(32)) for n in range(1024));rows.extend((rng.randbytes(n),s) for n in [1024,1025,4095,4096,8191,8192,16383,16384] for s in (0,base.MASK));rows.extend((rng.randbytes(rng.randrange(4097)),rng.getrandbits(32)) for _ in range(192))
 st=hashlib.sha256();records=[bytearray() for _ in range(3)]
 for data,seed in rows:
  for mode in range(3):
   want=base.crc(data,seed,mode);st.update(struct.pack('<IIBI',len(data),seed,mode,want)+hashlib.sha256(data).digest());records[mode]+=struct.pack('<III',len(data),seed,want)+data
 assert st.hexdigest()==old['additional_transcript_sha256'] and len(rows)==1234
 timing=[];elfpins=[];nb=sum(len(x) for x,_ in rows)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos={}
  for mode,rec in enumerate(records):(d/f'rows-{mode}.bin').write_bytes(rec)
  def obj(name,src,pin):
   b=run(comp,input=src,env={'PATH':''});assert sha(b)==pin;o=d/(name+'.o');o.write_bytes(b);return o
  for cold in ('a','b'):
   own=obj('outer'+cold,oldsource,base.OBJ);inline=obj('inline'+cold,newsrc,newOBJ)
   olds=[obj('oldp'+str(i)+cold,src,pin) for i,(src,pin) in enumerate(oldproviders)];news=[obj('basisp'+str(i)+cold,src,pin) for i,(src,pin) in enumerate(basisproviders)]
   for variant,paths in [('old',[own,*olds]),('basis',[own,*news]),('inline',[inline])]:
    for order,ps in [('F',paths),('R',paths[::-1])]:
     so=d/(variant+cold+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*ps,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);sos[variant+cold+order]=so;elfpins.append({'variant':variant,'cold':cold,'order':order,'elf_sha256':sha(so.read_bytes())})
  ref=a.reference_root/'crc-values-joint-stage';sp=importlib.util.spec_from_file_location('reference',ref/'tools/build_ordinary_crc_original_c_reference_v1.py');m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
  cl,cm=m.build(a.reference_root,d/'C',ref/'tests/fixtures/linux_ordinary_crc_joint_crc47_cost_v1/original_family_wrappers.c')
  exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_crc32_basis_inline_cost_v1/bench.c','-ldl','-o',exe)
  for mode,n in enumerate(base.NAMES):
   entry='native_linux_'+n+'_supplied_values_v1'
   for pair in ('old_HIA','basis_HIA','C_O2'):
    for i in range(4):
     cold=('a','b')[i//2];order=('F','R')[i%2];seq='ABBA' if i%2==0 else 'BAAB';left=sos['old'+cold+order] if pair=='old_HIA' else sos['basis'+cold+order] if pair=='basis_HIA' else cl['O2']
     r=json.loads(run(exe,d/f'rows-{mode}.bin',left,sos['inline'+cold+order],seq,1,entry,entry));assert r['invalid_refusals']==4 and len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==len(rows) and x['bytes']==nb for x in r['blocks']);timing.append({'mode':mode,'comparison':pair,'fresh_process':i,'cold':cold,'link_order':order,'raw':r})
 summary=[]
 for mode in range(3):
  for pair in ('old_HIA','basis_HIA','C_O2'):
   ratios=[];left=[];right=[]
   for p0 in timing:
    if p0['mode']!=mode or p0['comparison']!=pair:continue
    a0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['bytes'] for x in p0['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
   summary.append({'mode':mode,'comparison':pair,'reference_ns_per_supplied_byte_median':statistics.median(left),'inline_ns_per_supplied_byte_median':statistics.median(right),'paired_inline_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-crc32-basis-inline-cost-v1','status':'OBSERVED_REAL_COMMON_CALLER_COST','source_sha256':sha(newsrc),'object_sha256':newOBJ,'old_source_sha256':base.SOURCE,'old_object_sha256':base.OBJ,'compiler_sha256':base.COMP,'prior_full_corpus_sha256':st.hexdigest(),'actual_rows_per_sweep':len(rows),'actual_bytes_per_sweep':nb,'actual_timed_calls':sum(sum(x['calls'] for x in p0['raw']['blocks']) for p0 in timing),'actual_timed_supplied_bytes':sum(sum(x['bytes'] for x in p0['raw']['blocks']) for p0 in timing),'actual_invalid_refusals':sum(p0['raw']['invalid_refusals'] for p0 in timing),'linked_profiles':elfpins,'original_C_reference':cm,'raw_timing':timing,'summary':summary,'scope':'Exact prior generic anonymous copied-byte CRC32 LE/BE/C numeric examples. Old exact outer with old providers, old exact outer with reviewed basis providers, standalone exact source-inline and original C joined numeric reference. Same bounded caller return and input unchanged verification, shared host/fresh process not kernel performance. No actual packet, network, storage, device, file, security or kernel operation.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','actual_timed_supplied_bytes','summary')}))
if __name__=='__main__':main()
