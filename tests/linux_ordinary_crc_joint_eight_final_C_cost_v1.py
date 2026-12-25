#!/usr/bin/env python3
"""Exact prior ordinary copied values checksum family, eight reviewed numerical replacements, whole checked caller cost."""
import argparse,hashlib,json,random,statistics,struct,tempfile,importlib.util,ctypes
from pathlib import Path
import linux_ordinary_crc_joint_values_v1 as base
R=Path(__file__).resolve().parents[1];run=base.run;sha=base.sha
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','provider16-root','provider32le-root','provider32extra-root','crc47-source','crc16-source','provider16-candidate','provider32le-candidate','provider32extra-candidate','t10-source','crc8-unroll-source','crc8-gray-source','crc32-source','reference-root','report'):p.add_argument('--'+n,required=True,type=Path)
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
 replacements['provider32extra']=(a.provider32extra_candidate,'bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f','64a455a9d59a0f919bf1067a34c5fadbd37536b670132146958bba79a0aa0d46')
 replacements['linux_crc_t10dif_supplied_values_v1']=(a.t10_source,'6c87349bb0b2563c53623584b9bbef580fbce9418e05f6dcb43f6acdd5b94de2','fd576333e211052556e60a8a19e213b1b0ace48cc7e5d252ecb157537a9aabcd')
 configs['six']=tuple(replacements)
 configs['seven']=configs['six']+('crc8_unroll',)
 configs['gray']=configs['six']+('crc8_gray',)
 replacements['linux_crc32_supplied_values_v1']=(a.crc32_source,'78e734c1956f3994f90bfbf433902e80add5fa0bd72a869f71892f54435a9b34','887686de21ff3099eddbd98f28dea170807e899d86e34c25cc2fb4e706b158c3')
 configs['eight']=configs['gray']+('linux_crc32_supplied_values_v1',)
 crc8pins={'crc8_unroll':(a.crc8_unroll_source,'cc202fb6ae50b5dbb13442b4fc266316a8f066b974822c29d54914aa635f1913','06a748fb8a7ae6b4f04eee3d3fba23bee8a73dc5993d7b22869974570dcd0069'),
 'crc8_gray':(a.crc8_gray_source,'802819d0725a691d098a1a7b9ac853d84c07b40b802e4b05be7ce294f96c0230','2ea721ad58868f31096ce340d1adb04038c02313bf3a5d5c1e306bc5ea374251')}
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
 timing=[];pins=[];cchecks=[];negative=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'rows.bin').write_bytes(records);libs={}
  for cold in ('a','b'):
   basepaths={}
   for name,(src,os) in inputs.items():
    obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(name+cold+'.o');o.write_bytes(obj);basepaths[name]=o
   for variant in configs:
    paths=dict(basepaths)
    for name in configs[variant]:
     path,ss,os=(crc8pins[name] if name in crc8pins else replacements[name]);src=path.read_bytes();key='linux_crc8_supplied_values_v1' if name in crc8pins else name;assert sha(src)==ss and src.splitlines()[1]==inputs[key][0].splitlines()[1]
     obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==os;o=d/(variant+'-'+name+cold+'.o');o.write_bytes(obj);paths[key]=o
    for order,objs in [('F',list(paths.values())),('R',list(paths.values())[::-1])]:
     so=d/(variant+cold+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);libs[variant+cold+order]=so;pins.append({'variant':variant,'cold':cold,'order':order,'elf_sha256':sha(so.read_bytes())})
  exe=d/'bench';run('cc','-std=gnu11','-O2',R/'tests/fixtures/linux_ordinary_crc_joint_crc47_cost_v1/bench.c','-o',exe)
  builder=R/'tools/build_ordinary_crc_original_c_reference_v1.py';sp=importlib.util.spec_from_file_location('reference_builder',builder);rb=importlib.util.module_from_spec(sp);sp.loader.exec_module(rb)
  wrapper=R/'tests/fixtures/linux_ordinary_crc_joint_crc47_cost_v1/original_family_wrappers.c'
  ca,ma=rb.build(a.reference_root,d/'C-a',wrapper);cb,mb=rb.build(a.reference_root,d/'C-b',wrapper)
  assert ma==mb and all(ca[k].read_bytes()==cb[k].read_bytes() for k in ca)
  for profile in ('O0','O2','UBSan'):
   r=json.loads(run(exe,d/'rows.bin',ca[profile],cb['O2'],'ABBA'))
   assert len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==3840 and x['bytes']==actualbytes for x in r['blocks'])
   cchecks.append({'profile':profile,'actual_calls':sum(x['calls'] for x in r['blocks']),'actual_supplied_bytes':sum(x['bytes'] for x in r['blocks']),'checksum':r['blocks'][0]['checksum']})
  # The exact same original bounded-interface refusal/empty conditions including no write on rejected table generation.
  for label,path in [('C-'+k,v) for k,v in ca.items()]+[('old',libs['oldaF']),('six',libs['sixaF']),('seven',libs['sevenaF']),('gray',libs['grayaF']),('eight',libs['eightaF'])]:
   lib=ctypes.CDLL(str(path));ptr=ctypes.c_void_p;u=ctypes.c_uint64;bad=1<<63;calls=0
   def fn(name,types):
    f=getattr(lib,name);f.argtypes=types;f.restype=u;return f
   table=ctypes.create_string_buffer(b'\xa5'*288,288);data=ctypes.create_string_buffer(b'\x73',1);tp=ctypes.addressof(table)+16
   for mode in ('msb','lsb'):
    f=fn('native_linux_crc8_populate_'+mode+'_supplied_v1',[ptr,u,u])
    for n,poly in ((255,7),(257,7),(256,256),(0,0)):
     assert f(tp,n,poly)==bad and table.raw==b'\xa5'*288;calls+=1
   f=fn('native_linux_crc8_supplied_values_v1',[ptr,u,ptr,u,u])
   for tl,il,seed in ((255,1,0),(257,1,0),(256,4097,0),(256,1,256)):
    assert f(tp,tl,data,il,seed)==bad;calls+=1
   f=fn('native_linux_crc4_supplied_values_v1',[u,u,u])
   for seed,bits in ((16,4),(0,64),(0,(1<<64)-1)):
    assert f(seed,0,bits)==bad;calls+=1
   for name,cap in [('crc7_be',255),('crc16',65535),('crc_ccitt',65535),('crc_itu_t',65535),('crc32_le',2**32-1),('crc32_be',2**32-1),('crc32c',2**32-1),('crc_t10dif',65535)]:
    f=fn('native_linux_'+name+'_supplied_values_v1',[ptr,u,u])
    assert f(data,16385,0)==bad and f(data,1,cap+1)==bad and f(None,0,cap)==cap;calls+=3
   assert table.raw==b'\xa5'*288 and data.raw==b'\x73';negative.append({'profile':label,'actual_bad_or_empty_calls':calls})
  pairs=[('gray','eight'),('old','eight'),('C_O2','eight'),('C_O2','gray')]
  for left,right in pairs:
   pair=right+'_over_'+left
   for i in range(4):
    cold=('a','b')[i//2];order=('F','R')[i%2];sequence='ABBA' if i%2==0 else 'BAAB'
    leftso=ca['O2'] if left=='C_O2' else libs[left+cold+order];rightso=libs[right+cold+order]
    r=json.loads(run(exe,d/'rows.bin',leftso,rightso,sequence))
    assert len({x['checksum'] for x in r['blocks']})==1 and all(x['calls']==3840 and x['bytes']==actualbytes for x in r['blocks'])
    timing.append({'comparison':pair,'fresh_process':i,'cold':cold,'link_order':order,'raw':r})
 summary=[]
 for left,right in pairs:
  pair=right+'_over_'+left
  ratios=[];left=[];right=[]
  for p0 in timing:
   if p0['comparison']!=pair:continue
   a0=[x['ns']/x['calls'] for x in p0['raw']['blocks'] if x['arm']=='A'];b0=[x['ns']/x['calls'] for x in p0['raw']['blocks'] if x['arm']=='B'];left+=a0;right+=b0;ratios.append(statistics.mean(b0)/statistics.mean(a0))
  summary.append({'comparison':pair,'reference_family_ns_per_checked_call_median':statistics.median(left),'candidate_family_ns_per_checked_call_median':statistics.median(right),'paired_candidate_over_reference_family_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-CRC-copied-value-joint-eight-final-C-cost-v1','status':'REAL_WHOLE_SCOPED_ORDINARY_CALLER_WITH_ORIGINAL_C_REFERENCE','input_lock_sha256':base.LOCK_SHA,'configuration_replacements':configs,'original_C_reference_two_roots':ma,'original_C_reference_full_elf_equal':True,'actual_C_reference_correctness_profiles':cchecks,'actual_bad_or_empty_profiles':negative,'candidate_pins':{k:{'source_sha256':v[1],'object_sha256':v[2]} for k,v in {**replacements,**crc8pins}.items()},'compiler_sha256':base.COMP,'prior_joint_receipt_sha256':sha(prior.read_bytes()),'prior_joint_transcript_sha256':digest.hexdigest(),'fixture_sha256':sha(records),'actual_rows_per_sweep':128,'actual_calls_per_sweep':3840,'actual_supplied_bytes_per_sweep':actualbytes,'actual_timed_calls':sum(sum(x['calls'] for x in t['raw']['blocks']) for t in timing),'actual_timed_supplied_bytes':sum(sum(x['bytes'] for x in t['raw']['blocks']) for t in timing),'linked_profiles':pins,'raw_timing':timing,'summary':summary,'scope':'Real checked caller for the previous exact 8-object anonymous local numerical family. Only explicitly listed independently reviewed alternatives replace up to eight exact corresponding objects; CRC8 unroll and Gray+unroll are mutually exclusive, the eighth candidate replaces the original CRC32 wrapper by source-level basis inlining. All relevant joint configurations separately validated original 17 stack gates. Original C reference assembled from exact locked original numeric bodies and public generated tables; same supplied local wrapper guards and common checked caller. Different compiler implementations, not raw kernel performance. Uses exact prior 128 synthetic split cases; no real packet, authentication, security, device, storage, file processing or Linux kernel. Shared host, fresh processes and paired results; no production claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_timed_calls','actual_timed_supplied_bytes','summary')}))
if __name__=='__main__':main()
