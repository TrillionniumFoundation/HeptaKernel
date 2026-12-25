#!/usr/bin/env python3
"""Exact prior ordinary copied values checksum family, one CRC47 replacement, whole checked caller cost."""
import argparse,hashlib,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_ordinary_crc_joint_values_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','provider16-root','provider32le-root','provider32extra-root','crc47-source','crc16-source','provider16-candidate','provider32le-candidate','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 raw=base.LOCK.read_bytes();assert sha(raw)==base.LOCK_SHA;lock=json.loads(raw)
 prior=R/'validation/native-linux-crc-ordinary-joint-v1-20261224/report.json';assert sha(prior.read_bytes())=='c475c80a25045dc2342325d574b8f9d39a5f02e9389c16cbe1575ceca9938070';prior_report=json.loads(prior.read_text())
 inputs={}
 for r in lock['inputs'][:5]:
  b=(R/r['path']).read_bytes();assert (len(b),sha(b))==(r['bytes'],r['sha256']);inputs[Path(r['path']).stem]=(b,r['object_sha256'])
 for n,root in [('provider16',a.provider16_root),('provider32le',a.provider32le_root),('provider32extra',a.provider32extra_root)]:
  r=lock['external_provider_pins'][n];b=(root/r['file']).read_bytes();assert (base.blob(b),sha(b))==(r['blob'],r['source']);inputs[n]=(b,r['object'])
 replacements={
 'linux_crc47_supplied_values_v1':(a.crc47_source,'b6ee22ab8e47b13e79c9dcec6e4468b7d10c2af0316413ecf53166470f179f7d','d05db8f5a8be38b14c348fd13ef189f946fac0ebe3f2fbd230f1d844bb0d73ea'),
 'linux_crc16_supplied_values_v1':(a.crc16_source,'c93da84491fd3fe47ac3da5200e59991be98471522312ee8be4257688aac6beb','b5881f1991053b8210ee7b8947c842347c0ce0488d50884cb17989309a7ad9f0'),
 'provider16':(a.provider16_candidate,'267b0d80c7d70dbc7c69be50267d21bba2a4cac695d9f6e42bd1ff04c47db8cf','1a53276d20c21dfb9817a91f9d0f711ebd2089cfd6412a9db083691e57461468'),
 'provider32le':(a.provider32le_candidate,'1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8','65552f5b112d00d92aea052159b9bc88b807ebabddb25c57548ca1851cce17f8')}
 configs={'old':(), 'two':('linux_crc47_supplied_values_v1','linux_crc16_supplied_values_v1'),'four':tuple(replacements)}
 cfg=[(16,0xa001,True),(16,0x8408,True),(16,0x1021,False),(32,0xedb88320,True),(32,0x04c11db7,False),(32,0x82f63b78,True),(16,0x8bb7,False)]
 rng=random.Random(20261224);records=bytearray();digest=hashlib.sha256();actualbytes=0
 for k in range(128):
  n=[0,1,15,16,4095,4096][k] if k<6 else rng.randrange(1025);b=rng.randbytes(n);cut=rng.randrange(n+1);poly=rng.randrange(256);q=k%2
  tabs=[bytes(base.crc(bytes([i]),0,8,poly,bool(q0)) for i in range(256)) for q0 in range(2)]
  pairs=[];seed=rng.randrange(256);v=base.crc(b,seed,8,poly,bool(q));pairs.extend((seed,v));digest.update(bytes([v]))
  seed=rng.randrange(128)<<1;v=base.crc(b,seed,8,18,False);pairs.extend((seed,v));digest.update(bytes([v]))
  for w,p0,little in cfg:
   seed=rng.getrandbits(w);v=base.crc(b,seed,w,p0,little);pairs.extend((seed,v));digest.update(struct.pack('<Q',v))
  seed=rng.randrange(16);bits=rng.randrange(64);x=rng.getrandbits(64);v=base.crc4(seed,x,bits);digest.update(bytes([v]))
  records+=struct.pack('<4I18Q4Q',n,cut,poly,q,*pairs,seed,bits,x,v)+b''.join(tabs)+b;actualbytes+=18*n
 assert digest.hexdigest()==prior_report['actual_profiles'][0]['ordinary_split_composition']['transcript_sha256']
 timing=[];pins=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'rows.bin').write_bytes(records);libs={}
  for cold in ('a','b'):
   basepaths={}
   for name,(src,os) in inputs.items():
    obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(name+cold+'.o');o.write_bytes(obj);basepaths[name]=o
   for variant in configs:
    paths=dict(basepaths)
    for name in configs[variant]:
     path,ss,os=replacements[name];src=path.read_bytes();assert sha(src)==ss and src.splitlines()[1]==inputs[name][0].splitlines()[1]
     obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(variant+'-'+name+cold+'.o');o.write_bytes(obj);paths[name]=o
    for order,objs in [('F',list(paths.values())),('R',list(paths.values())[::-1])]:
     so=d/(variant+cold+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);libs[variant+cold+order]=so;pins.append({'variant':variant,'cold':cold,'order':order,'elf_sha256':sha(so.read_bytes())})
  exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_ordinary_crc_joint_crc47_cost_v1/bench.c','-ldl','-o',exe)
  for pair in ('two','four','four_over_two'):
   for i in range(4):
    cold=('a','b')[i//2];order=('F','R')[i%2];sequence='ABBA' if i%2==0 else 'BAAB'
    left,right=('two','four') if pair=='four_over_two' else ('old',pair);r=json.loads(run(exe,d/'rows.bin',libs[left+cold+order],libs[right+cold+order],sequence))
    assert len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==3840 and x['bytes']==actualbytes for x in r['blocks'])
    timing.append({'comparison':pair,'fresh_process':i,'cold':cold,'link_order':order,'raw':r})
 summary=[]
 for pair in ('two','four','four_over_two'):
  ratios=[];left=[];right=[]
  for p0 in timing:
   if p0['comparison']!=pair:continue
   a0=[x['ns']/x['calls'] for x in p0['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in p0['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
  summary.append({'comparison':pair,'reference_family_ns_per_checked_call_median':statistics.median(left),'candidate_family_ns_per_checked_call_median':statistics.median(right),'paired_candidate_over_reference_family_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-CRC-copied-value-joint-four-candidates-cost-v1','status':'REAL_WHOLE_SCOPED_ORDINARY_CALLER_COST','input_lock_sha256':base.LOCK_SHA,'configuration_replacements':configs,'candidate_pins':{k:{'source_sha256':v[1],'object_sha256':v[2]} for k,v in replacements.items()},'compiler_sha256':base.COMP,'prior_joint_receipt_sha256':sha(prior.read_bytes()),'prior_joint_transcript_sha256':digest.hexdigest(),'fixture_sha256':sha(records),'actual_rows_per_sweep':128,'actual_calls_per_sweep':3840,'actual_supplied_bytes_per_sweep':actualbytes,'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_timed_supplied_bytes':sum(sum(x['bytes'] for x in t['raw']['blocks']) for t in timing),'linked_profiles':pins,'raw_timing':timing,'summary':summary,'scope':'Real checked caller for the previous exact 8-object anonymous local numerical family. Only explicitly listed two or four previously reviewed candidates replace exact corresponding objects; other old pins unchanged. Both configurations already individually/jointly validated and all 17 stack gates pass. Uses exact prior 128 synthetic split cases; no real packet, authentication, security, device, storage, file processing or Linux kernel. Shared host, fresh processes and paired results; no production claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','actual_timed_supplied_bytes','summary')}))
if __name__=='__main__':main()
