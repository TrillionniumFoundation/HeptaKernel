#!/usr/bin/env python3
"""Only previously qualified direct two-object supplied anonymous integers. Old connected graph HOLD, not executed."""
import os,argparse,ctypes as C,hashlib as H,importlib.util,json,re,statistics,struct,subprocess as S,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
SRC='b2f78f2e4c0a33a45b46710049cc9d99e40344e4b0a3315c86d903fc2336b230';OBJ='da326bf9e0e9c2653ff06bc6c314df47cb9e1393a5ac19eda3c9b3d5d3325a87'
PINS=[('90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),('a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe')]
PINS.append(('7a6768d67512a4faf3abe91bfe4bf16f7b83bace34e62defc420688fa553e4a6','29a8e4736cfb7df8eb52faa50f823ea3aecc8920ac58f589a4cad9fe28b0aad7'))
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('prior-root','compiler','analyzer','upstream','variant','variant-receipt','v6','v6-receipt','manifest','resource-root','build'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();r=a.prior_root.resolve();d=a.build.resolve();d.mkdir(exist_ok=False);fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 for e in json.loads(a.manifest.read_bytes()):
  q=(r/e['path']).read_bytes();assert len(q)==e['bytes'] and sha(q)==e['sha256'] and H.sha1(b'blob '+str(len(q)).encode()+b'\0'+q).hexdigest()==e['blob']
 assert sha(a.v6_receipt.read_bytes())=='77e19d54d61f95d2231b3013eab425ca21ab3cd448670ad870f3b88511e6d2aa'
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 receipt=r/'docs/evidence/native-linux-copied-bitmap-pair-weight-direct-v2.json';assert sha(receipt.read_bytes())=='c08900fc40ab75338d7349b7c55301e5e933f5c221cf6bf9d0f34c732c8477fb';history=json.loads(receipt.read_text())
 held=r/'docs/evidence/native-linux-copied-bitmap-pair-weight-values-v1.json';assert sha(held.read_bytes())=='fcbdae5f36c268d833d04dc30afb8009272f6ea215413fdaf65d42971bdbe188';hold=json.loads(held.read_text());assert all(x['strict_gate']=='HOLD' for x in hold['stack'].values())
 vr=a.variant_receipt;assert sha(vr.read_bytes())=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
 lock=r/'compatibility/native-linux-copied-bitmap-pair-weight-direct-v2-source-lock.json';assert sha(lock.read_bytes())=='c1b3a3806087b220d2193b907c52c39ecc0d77f517600458d0c55f64f2c4527d';lk=json.loads(lock.read_text());up={}
 for path,row in lk['source_files'].items():
  q=a.upstream/row.get('local_name',Path(path).name);x=q.read_bytes();assert ident(x)=={k:row[k] for k in ('bytes','sha256')} and H.sha1(f'blob {len(x)}\0'.encode()+x).hexdigest()==row['git_blob'];up[q.name]=x
 fix=r/'tests/fixtures/linux_copied_bitmap_pair_weight_values_v1';oldfix=r/'tests/fixtures/linux_copied_bitmap_weight_values_v1'
 for name,row in lk['exact_excerpts'].items():
  x=((fix/name) if (fix/name).exists() else (oldfix/name)).read_bytes();assert ident(x)==row and any(x in y for y in up.values())
 # Never open/recompile/rebind old HOLD pair or prefix source. Only historical identity held.
 held_sources={lk['baseline_pair']['path'],lk['prefix_provider']['path']}
 for path,meta in history['harnesses'].items():
  if path not in held_sources:assert ident((r/path).read_bytes())==meta
 assert sha((r/'tests/linux_copied_bitmap_pair_weight_values_v1_compare.py').read_bytes())=='68ee8a46dd132708c312738f835f0f9c9ff3a1235c70cd3935fd3defd5116ade'
 src=(r/'src/linux_copied_bitmap_pair_weight_direct_v2.hepta').read_bytes();assert sha(src)==SRC
 prov=[(r/'src/linux_hweight_values_v1.hepta').read_bytes(),a.variant.read_bytes(),a.v6.read_bytes()];assert [sha(x) for x in prov]==[x[0] for x in PINS]
 comp=load('compare',r/'tests/linux_copied_bitmap_pair_weight_direct_v2_compare.py');dec=load('strict',a.analyzer);dec.NAMES=set(comp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',prov[0],re.M).group(1).decode().split(','));assert len(dec.NAMES)==6
 fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (src,prov[0]));assert all(fn==sum(len(re.findall(rb'^fn ',x,re.M)) for x in (src,pv))==7 for pv in prov)
 def records(o):
  q=d/(o.stem+'.tempabi');dup=d/(o.stem+'.copy');run('objcopy','--dump-section','.hia.abi='+str(q),o,dup);data=q.read_bytes();q.unlink();dup.unlink();assert data[:8]==b'HIALVW01';v,n,s=struct.unpack_from('<QQQ',data,8);assert (v,s)==(1,320);out=[]
  for i in range(n):
   a0=32+i*320;k,l,arity,t,e=struct.unpack_from('<5Q',data,a0);params=list(struct.unpack_from('<'+'Q'*arity,data,a0+40));sym,call,contract=struct.unpack_from('<3Q',data,a0+296);out.append(dict(kind=k,name=data[a0+168:a0+168+l].decode(),parameters=params,result=t,effects=e,register_words=sum(2 if x in (6,7) else 1 for x in params),symbol=sym,calls=call,contract=contract))
  return out
 def build(tag,caller,provider,order,ppin=None,cpin=None):
  objs=[]
  for i,x in enumerate((provider,caller)):
   o=d/(tag+str(i)+'.o');o.write_bytes(run(a.compiler.resolve(),input=x,env={'PATH':''}));objs.append(o)
  if ppin:assert sha(objs[0].read_bytes())==ppin
  if cpin:assert sha(objs[1].read_bytes())==cpin
  ab=[records(x) for x in objs];assert ab==history['typed_abi']
  rel=run('readelf','-Wr',objs[1]);assert rel.count(b'R_X86_64_PLT32')==3 and rel.count(b'native_linux_hweight64_value_v1')==3 and b'There are no relocations' in run('readelf','-Wr',objs[0])
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objs[::-1] if order else objs));assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,fn);assert st['engineering_pass']==6 and st['engineering_hold']==0,('HOLD',tag,st)
  return so,objs,dict(objects=[ident(x.read_bytes()) for x in objs],elf=ident(so.read_bytes()),typed_abi=ab,actual_relocations=3,strict=st)
 paths=[];meta={};sets={}
 for j,tag in enumerate(('canonical','v4','v6')):
  pair=[]
  for i in (0,1):
   so,objs,m=build(tag+str(i),src,prov[j],i,PINS[j][1],OBJ);paths.append((tag,i,so));pair.append((so,objs,m))
  assert pair[0][2]['objects']==pair[1][2]['objects'];sets[tag]=pair;meta[tag]=[x[2] for x in pair]
 muts=[('wrong-and-first',comp.NAMES[0],b'bit.and(ca,cc)',b'bit.or(ca,cc)'),('wrong-and-second',comp.NAMES[0],b'bit.and(cb,cd)',b'bit.xor(cb,cd)'),('wrong-andnot-first',comp.NAMES[1],b'bit.xor(cc,all)',b'bit.and(cc,all)'),('wrong-andnot-second',comp.NAMES[1],b'bit.xor(cd,all)',b'bit.and(cd,all)'),('wrong-limit',comp.NAMES[0],b'compare.le(bits,max)',b'compare.lt(bits,max)'),('wrong-short-mask','prefix2',b'int.shr.checked(all,shift)',b'int.shl.checked(all,shift)'),('wrong-tail-mask','prefix2',b'int.shr.checked(allm,mshift)',b'int.shl.checked(allm,mshift)'),('wrong-direct-sum','prefix2',b'int.add.wrap(sc,count)',b'int.sub.wrap(sc,count)')]
 staged=[]
 for j,tag in enumerate(('canonical','v4','v6')):
  for n,func,o,v in muts:
   start=src.index(b'fn '+func.encode()+b'(');end=src.index(b'\nend\n',start)+5;reg=src[start:end];assert reg.count(o)==1
   so,objs,m=build(tag+n,src[:start]+reg.replace(o,v)+src[end:],prov[j],0,PINS[j][1]);staged.append((tag,n,so,m,False))
  pb=prov[j];start=pb.index(b'fn native_linux_hweight64_value_v1(');end=pb.index(b'\nend\n',start)+5;reg=pb[start:end]
  if j==0:o=b'int.add.wrap(group16,sh32)';v=b'int.sub.wrap(group16,sh32)'
  else:
   # Equivalent wrong low32 count minus high32 count in the product-sum provider.
   o=b'  product:u64 = int.mul.wrap(counts8,byte_sum_factor)\n  sum_shifted:u64 = int.shr.checked(product,byte_shift)'
   v=b'  halfmask:u64 = const() {"value":4294967295}\n  halfshift:u64 = const() {"value":32}\n  lower_counts:u64 = bit.and(counts8,halfmask)\n  upper_counts:u64 = int.shr.checked(counts8,halfshift)\n  low_product:u64 = int.mul.wrap(lower_counts,byte_sum_factor)\n  high_product:u64 = int.mul.wrap(upper_counts,byte_sum_factor)\n  low_sum:u64 = int.shr.checked(low_product,byte_shift)\n  high_sum:u64 = int.shr.checked(high_product,byte_shift)\n  sum_shifted:u64 = int.sub.wrap(low_sum,high_sum)'
  assert reg.count(o)==1
  so,objs,m=build(tag+'wrong-provider',src,pb[:start]+reg.replace(o,v)+pb[end:],0,None,OBJ);staged.append((tag,'accepted-wrong-hweight-provider',so,m,j!=0))
 (d/'strict-preflight.json').write_text(json.dumps(dict(status='PASS',actual_invocations=0,graphs=meta,controls=[dict(variant=t,name=n,meta=m) for t,n,so,m,a in staged]),sort_keys=True,indent=2)+'\n')
 # No target invocation before all four complete six-export ordinary graphs strict PASS.
 profiles=[];cprof=[]
 for tag,extra in [('slow',[]),('fast',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
  so=d/(tag+'.so');flags=['-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*extra];run('gcc',*flags,'-I',oldfix,fix/'oracle.c','-o',so);profiles.append(so);cprof.append(ident(so.read_bytes()))
 libs=[comp.oracle(x) for x in profiles];guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_copied_bitmap_pair_weight_direct_v2_stack.c','-o',guard,'-ldl')
 cs=[];gs=[];provider_samples=[]
 expected={k:v for k,v in history['comparison'].items() if k!='actual_baseline_native_calls'}
 for tag,i,so in paths:
  f=comp.native(so);count=[0,0];orig=refusal=0;h=H.sha256();covered=set();c=d/f'{tag}{i}.bin'
  # Exactly the historical direct fixture's pure mathematical case roster and C oracle,
  # without calling the older HOLD baseline graph.
  with c.open('wb') as out:
   for mode,row in comp.cases():
    ok,want=comp.model(mode,row);assert f[mode](*row)==want
    if ok:assert all(z[mode](*row)==want for z in libs);orig+=2;covered.add(row[4])
    else:refusal+=1
    count[mode]+=1;raw=struct.pack('<7Q',mode,*row,want);out.write(raw);h.update(raw)
  z=dict(actual_native_calls=sum(count),native_by_mode=count,actual_original_calls=orig,adapter_refusal_rows=refusal,prefix_lengths=len(covered),suffix_complement_pairs=129*24*2,corpus_sha256=h.hexdigest());assert z==expected and covered==set(range(129));cs.append(dict(variant=tag,order=i,result=z))
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,c));assert g==history['actual_protected_thread'];gs.append(dict(variant=tag,order=i,result=g))
  # Direct smoke of all four retained provider exports, original copied scalar values only.
  l=C.CDLL(str(so));n=0;vals=[0,1,255,0xffff,0xffffffff,(1<<64)-1,0x5555555555555555,0xaaaaaaaaaaaaaaaa]+[1<<j for j in range(64)]
  for w in (8,16,32,64):
   z=getattr(l,f'native_linux_hweight{w}_value_v1');z.argtypes=[C.c_uint64];z.restype=C.c_uint64
   for x in vals:assert z(x)==(x&((1<<w)-1)).bit_count();n+=1
  provider_samples.append(dict(variant=tag,order=i,calls=n))
 refusals=[]
 for tag in ('canonical','v4','v6'):
  objs=sets[tag][0][1]
  for n,ii,word in [('missing',[objs[1]],b'undefined reference'),('duplicate',[objs[0],objs[0],objs[1]],b'multiple definition')]:
   q=S.run(['ld','-shared','--no-undefined','-o',str(d/(tag+n+'.so')),*map(str,ii)],capture_output=True);assert q.returncode and word in q.stderr;refusals.append(dict(variant=tag,kind=n,ld_exit=q.returncode))
 mut=[]
 for tag,n,so,m,analogue in staged:
  baseline=comp.native(sets[tag][0][0])
  def detect(n,so,m,analogue=False):
   f=comp.native(so)
   for mode,row in comp.cases():
    ok,want=comp.model(mode,row);got=f[mode](*row)
    if got!=want:
     assert baseline[mode](*row)==want and (not ok or all(z[mode](*row)==want for z in libs))
     h=history['semantic_mutants'][n]
     if not (tag=='v6' and analogue):assert (mode,list(row),want,got)==(h['mode'],h['row'],h['expected'],h['observed'])
     mut.append(dict(variant=tag,name=n,source_analogue=analogue,witness=dict(mode=mode,row=list(row),expected=want,observed=got),meta=m));return
   raise AssertionError(n)
  detect(n,so,m,analogue)
 report=dict(status='PASS_ORDINARY_DIRECT_COPIED_PAIR_PROVIDER_V6_JOINT',scope='Existing direct anonymous supplied five integers per entry. Original caller exact source/object, original all checks/read ordering unchanged. Original canonical and optional exact v4 provider, complete six exports, three typed sites. No physical bitmap/address/resource/device/state/kernel. Prior older connected three-object graph is HOLD and neither built nor executed.',caller=ident(src),canonical_provider=ident(prov[0]),v4_provider=ident(prov[1]),v6_provider=ident(prov[2]),prior_v6_receipt=ident(a.v6_receipt.read_bytes()),prior_receipt=ident(receipt.read_bytes()),prior_lock=ident(lock.read_bytes()),prior_v4_receipt=ident(vr.read_bytes()),old_connected_HOLD_receipt=ident(held.read_bytes()),old_connected_HOLD_stack=hold['stack'],old_connected_builds=0,old_connected_target_calls=0,compiler_sha256=COMP,analyzer_sha256=DEC,all_complete_graphs=meta,comparison=cs,guards=gs,provider_samples=provider_samples,original_c_profiles=cprof,ld_refusals=refusals,all_mutant_graphs_strict_before_execution=True,original_mutants_and_analogues=mut,historical_gate24_refusals_NOT_REEXECUTED=history['gate_refusals'],historical_gate24_positive_NOT_REEXECUTED=history['typed_graph'],prelink_executions_this_run=0,raw_abi_mutations_this_run=0,actual_linux_replacements=0,old_default_unchanged=True)
 prior_joint=json.loads((r/'validation/native-linux-copied-pair-weight-hweight-v4-joint-v1-20261225/receipt.json').read_bytes())
 for k in ('canonical','v4'):
  for old,new in zip(prior_joint['full_graph_both_orders'][k],meta[k]):
   assert all(old[key]==new[key] for key in old)
 for old,new in zip(prior_joint['all_original_mutants_and_v4_analogue'],[z for z in mut if z['variant']!='v6']):
  assert all(old[k]==new[k] for k in ('variant','name','witness','source_analogue'))
  assert old['elf']==new['meta']['elf'] and old['objects']==new['meta']['objects']
 print(json.dumps(report,sort_keys=True,indent=2))
 (d/'semantic.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
