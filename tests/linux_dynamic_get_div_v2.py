#!/usr/bin/env python3
"""Previously qualified ordinary anonymous numeric mask/word inputs only, qualified PREP retained plus GET divide expression."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,re,statistics,struct,subprocess as S,sys,copy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];F=ROOT/'tests/fixtures/linux_dynamic_get_div_v2'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
OLD='72f9449d8cc76f833da3ef96f592fe7e5ed32912e7ba4ffc9a712b294f4f50c6';OO='da342054c1ea1b08176848b4a90c489cb78da53139a43ba4dd2cff9a01e4a33e';PREP='c4c6882503a72ee7c98ff8abbdfd4a1fc4adc35c8c677a9d378c2bb541c331f1';PPO='efe1261149c24beaffe8250c034bbdf905635f28f0671d372acf671fb89618af';NEW='50b090d7644aae6bcaee4f68f00365a08273b86d22b472c09cbf6c9344d7d9c1';NO='361d9541be8c0d1e0b907cf031e5c8c770949bfcd83b74b965307dab48d6457b';PR='e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844';PO='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('prior-root','compiler','analyzer','upstream','prep-source','prep-receipt','build'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();r=a.prior_root.resolve();d=a.build.resolve();d.mkdir(exist_ok=False)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 receipt=r/'docs/evidence/native-linux-dynamic-bitfield-values-v1.json';assert sha(receipt.read_bytes())=='2c19148d24965eaf86b37000eef0298ebb3519444c33f1f113a0ce6c406c42f1';history=json.loads(receipt.read_text())
 lock=r/'compatibility/native-linux-dynamic-bitfield-values-v1-source-lock.json';assert sha(lock.read_bytes())=='91ddcb1a7c7c52a8555188e1e2d616da30c56228a6473864c8c52b4e4c9b1487';lk=json.loads(lock.read_text());up={}
 for path,row in lk['source_files'].items():
  q=a.upstream/Path(path).name;x=q.read_bytes();assert ident(x)=={k:row[k] for k in ('bytes','sha256')} and H.sha1(f'blob {len(x)}\0'.encode()+x).hexdigest()==row['git_blob'];up[q.name]=x
 fix=r/'tests/fixtures/linux_dynamic_bitfield_values_v1'
 for name,row in lk['exact_excerpts'].items():
  x=(fix/name).read_bytes();assert ident(x)==row and any(x in y for y in up.values())
 for path,meta in history['harnesses'].items():assert ident((r/path).read_bytes())==meta
 old=r/'src/linux_dynamic_bitfield_values_v1.hepta';new=ROOT/'src/linux_dynamic_get_div_v2.hepta';raw=old.read_bytes();prep=a.prep_source.read_bytes();nr=new.read_bytes();pb=(r/'src/linux_bit_scan_v1.hepta').read_bytes();assert (sha(raw),sha(prep),sha(nr),sha(pb))==(OLD,PREP,NEW,PR) and sha(a.prep_receipt.read_bytes())=='26154316dd5e80e588eca7b904757d9973cfd9261ad1b0fcb2b6f9ce89b6f7ca'
 at=b'fn native_linux_dynamic_field_get_value_v1(';first=b'fn native_linux_dynamic_field_prep_value_v1(';calc=b'block calc(m:u64,w:u64)'
 assert raw[raw.index(at):]==prep[prep.index(at):]
 assert prep[prep.index(first):prep.index(at)]==nr[nr.index(first):nr.index(at)]
 assert prep[prep.index(at):prep.index(calc,prep.index(at))]==nr[nr.index(at):nr.index(calc,nr.index(at))]
 run(sys.executable,ROOT/'tools/author_linux_dynamic_get_div_v2.py','--prior',a.prep_source,'--output',new,'--check')
 comp=load('compare',r/'tests/linux_dynamic_bitfield_values_v1_compare.py');dec=load('strict',a.analyzer);dec.NAMES=set(comp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',pb,re.M).group(1).decode().split(','));assert len(dec.NAMES)==7
 fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (raw,pb));assert fn==sum(len(re.findall(rb'^fn ',x,re.M)) for x in (nr,pb))
 oldab=history['typed_abi'];prepab=copy.deepcopy(oldab);assert prepab[1][-1]['calls']==2;prepab[1][-1]['calls']=1;newab=copy.deepcopy(prepab);newab[1].pop()
 def records(o):
  q=d/(o.stem+'.tempabi');dup=d/(o.stem+'.copy');run('objcopy','--dump-section','.hia.abi='+str(q),o,dup);data=q.read_bytes();q.unlink();dup.unlink();assert data[:8]==b'HIALVW01';v,n,s=struct.unpack_from('<QQQ',data,8);assert (v,s)==(1,320);out=[]
  for i in range(n):
   a0=32+i*320;k,l,arity,t,e=struct.unpack_from('<5Q',data,a0);params=list(struct.unpack_from('<'+'Q'*arity,data,a0+40));sym,call,contract=struct.unpack_from('<3Q',data,a0+296);out.append(dict(kind=k,name=data[a0+168:a0+168+l].decode(),parameters=params,result=t,effects=e,register_words=sum(2 if x in (6,7) else 1 for x in params),symbol=sym,calls=call,contract=contract))
  return out
 def build(tag,caller,provider,order,variant,cpin=None,ppin=None):
  objs=[]
  for i,x in enumerate((provider,caller)):
   o=d/(tag+str(i)+'.o');o.write_bytes(run(a.compiler.resolve(),input=x,env={'PATH':''}));objs.append(o)
  if ppin:assert sha(objs[0].read_bytes())==ppin
  if cpin:assert sha(objs[1].read_bytes())==cpin
  ab=[records(x) for x in objs];expected={'old':oldab,'prep':prepab,'both':newab}[variant];assert ab==expected
  rel=run('readelf','-Wr',objs[1]);n={'old':2,'prep':1,'both':0}[variant];assert rel.count(b'R_X86_64_PLT32')==n and rel.count(b'native_linux_ffs64_nonzero_v1')==n and b'There are no relocations' in run('readelf','-Wr',objs[0])
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objs[::-1] if order else objs));assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,fn);assert st['engineering_pass']==7 and st['engineering_hold']==0
  return so,objs,dict(objects=[ident(x.read_bytes()) for x in objs],elf=ident(so.read_bytes()),typed_abi=ab,actual_relocations=n,strict=st)
 paths=[];meta={};sets={}
 for tag,data,pin in [('old',raw,OO),('prep',prep,PPO),('both',nr,NO)]:
  pair=[]
  for i in (0,1):
   so,objs,m=build(tag+str(i),data,pb,i,tag,pin,PO);paths.append((tag,i,so));pair.append((so,objs,m))
  assert pair[0][2]['objects']==pair[1][2]['objects'];sets[tag]=pair;meta[tag]=[x[2] for x in pair]
 # All complete old/new seven-export graphs strict before target invocation.
 profiles=[];cprof=[]
 for tag,opt in [('o0','0'),('o2','2')]:
  so=d/(tag+'.so');run('gcc','-std=gnu2x','-shared','-fPIC','-O'+opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',fix/'oracle.c','-o',so);profiles.append(so);cprof.append(ident(so.read_bytes()))
 libs=[comp.oracle(x) for x in profiles];guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_dynamic_bitfield_values_v1_stack.c','-o',guard,'-ldl')
 cs=[];gs=[]
 for tag,i,so in paths:
  o=d/f'{tag}{i}.json';c=d/f'{tag}{i}.bin';run(sys.executable,'-I','-S','-B',r/'tests/linux_dynamic_bitfield_values_v1_compare.py','--native',so,'--original-o0',profiles[0],'--original-o2',profiles[1],'--output',o,'--corpus',c);z=json.loads(o.read_text());assert z==history['comparison'];cs.append(dict(variant=tag,order=i,result=z))
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,c));assert g==history['actual_protected_thread'];gs.append(dict(variant=tag,order=i,result=g));c.unlink()
 # Independent arithmetic witness for every low-bit position and arbitrary higher-bit mask bases.
 M=(1<<64)-1;math_count=0
 for k in range(64):
  b=1<<k;masks=[b,(M<<(k))&M]+[b|(1<<j) for j in range(k+1,64)]
  for m in masks:
   assert (m&-m)==b
   for w in (0,1,M,0xaaaaaaaaaaaaaaaa,0x5555555555555555,1<<63):assert ((w<<k)&m)==(((w*b)&M)&m) and (w&m)>>k==(w&m)//b;math_count+=1
 refusals=[]
 for tag in ('old','prep','both'):
  objs=sets[tag][0][1]
  for n,ii,word in [('missing',[objs[1]],b'undefined reference'),('duplicate',[objs[0],objs[0],objs[1]],b'multiple definition')]:
   out=d/(tag+n+'.so');q=S.run(['ld','-shared','--no-undefined','-o',str(out),*map(str,ii)],capture_output=True)
   if n=='missing' and tag=='both':
    assert q.returncode==0 and not run('nm','-u',out).strip() and {l.split()[-1].decode() for l in run('nm','-D','--defined-only',out).splitlines()}==set(comp.NAMES)
    refusals.append(dict(variant=tag,kind='no-provider ordinary link succeeds; NOT executed; not full graph',ld_exit=0,elf=ident(out.read_bytes()),target_calls=0))
   else:
    assert q.returncode and word in q.stderr;refusals.append(dict(variant=tag,kind=n,ld_exit=q.returncode))
 common=[('wrong-prep-mask',0,b'bit.and(placed,m)',b'bit.or(placed,m)'),('wrong-get-right',1,b'int.shr.checked(masked,shift)',b'int.shl.checked(masked,shift)'),('wrong-get-mask',1,b'bit.and(w,m)',b'bit.or(w,m)'),('wrong-prep-status',0,b'one2:u64 = const() {"value":1}',b'one2:u64 = const() {"value":0}'),('wrong-get-status',1,b'compare.eq(cs,z2)',b'compare.ne(cs,z2)')]
 mutated=[];dependency=[]
 for tag,data in [('old',raw),('prep',prep),('both',nr)]:
  baseline=comp.native(sets[tag][0][0])
  left=(b'int.shl.checked(w,shift)',b'int.shr.checked(w,shift)') if tag=='old' else (b'int.mul.wrap(w,low)',b'int.div.checked(w,low)')
  muts=[('wrong-prep-left',0,*left),*common]
  if tag=='both':muts=[(n,mode,b'int.div.checked(masked,low)',b'int.mul.wrap(masked,low)') if n=='wrong-get-right' else (n,mode,o,v) for n,mode,o,v in muts]
  def detect(n,so,m,old_witness=True,analogue=False):
   f=comp.native(so)
   for mode,mask,w in comp.cases():
    valid,want=comp.model(mode,mask,w);expected=(int(valid),want);got=(f[mode](mask,w,0),f[mode](mask,w,1))
    if got!=expected:
     assert (baseline[mode](mask,w,0),baseline[mode](mask,w,1))==expected
     if valid:assert all(z[mode](mask,w)==want for z in libs)
     h=history['semantic_mutants'][n]
     if old_witness:assert (mode,mask,w,list(expected),list(got))==(h['mode'],h['mask'],h['word'],h['expected'],h['observed'])
     else:assert n=='accepted-wrong-ffs-provider' and mode==1 and mask==h['mask'] and w==h['word'] and list(expected)==h['expected'] and list(got)==h['observed']
     mutated.append(dict(variant=tag,name=n,source_analogue=analogue,historical_witness_exact=old_witness,witness=dict(mode=mode,mask=mask,word=w,expected=expected,observed=got),meta=m));return
   raise AssertionError(n)
  for n,mode,o,v in muts:
   start=data.index(b'fn '+comp.NAMES[mode].encode()+b'(');end=data.index(b'\nend\n',start)+5;reg=data[start:end];assert reg.count(o)==1
   so,objs,m=build(tag+n,data[:start]+reg.replace(o,v)+data[end:],pb,0,tag,None,PO);detect(n,so,m,True,(tag!='old' and n=='wrong-prep-left') or (tag=='both' and n=='wrong-get-right'))
  start=pb.index(b'fn native_linux_ffs64_nonzero_v1(');end=pb.index(b'\nend\n',start)+5;reg=pb[start:end];o=b'initial_index:u64 = const() {"value":0}';v=b'initial_index:u64 = const() {"value":1}';assert reg.count(o)==1
  so,objs,m=build(tag+'wrong-provider',data,pb[:start]+reg.replace(o,v)+pb[end:],0,tag,{'old':OO,'prep':PPO,'both':NO}[tag],None)
  if tag in ('prep','both'):
   f=comp.native(so);cnt=0
   for mode,mask,w in comp.cases():
    if tag=='prep' and mode!=0:continue
    valid,want=comp.model(mode,mask,w);assert (f[mode](mask,w,0),f[mode](mask,w,1))==(int(valid),want);cnt+=2
   for mode in ((0,) if tag=='prep' else (0,1)):
    assert f[mode](1,1,2)==f[mode](1,1,M)==0;cnt+=2
   dependency.append(dict(variant=tag,full_actual_calls=cnt,scope='prep only' if tag=='prep' else 'all original prep and get rows and mode controls',original_wrong_ffs_has_no_effect_in_this_scope=True,mutant_graph=m))
  if tag!='both':detect('accepted-wrong-ffs-provider',so,m,tag=='old')
 # Both alternatives cannot share the original exported ABI.
 q=S.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate-alternatives.so'),str(sets['old'][0][1][0]),str(sets['old'][0][1][1]),str(sets['both'][0][1][1])],capture_output=True);assert q.returncode and b'multiple definition' in q.stderr
 report=dict(status='PASS_ORDINARY_ANONYMOUS_GET_LOWBIT_DIVIDE',scope='Only original supplied anonymous numeric mask, word and explicit validity/result mode. Original qualified PREP product, all checks in order, canonical five-export provider and full seven-export two-object graph retained, no real data or system.',old_source=ident(raw),prep_source=ident(prep),prior_prep_receipt=ident(a.prep_receipt.read_bytes()),new_source=ident(nr),provider=ident(pb),compiler_sha256=COMP,analyzer_sha256=DEC,prior_receipt=ident(receipt.read_bytes()),prior_lock=ident(lock.read_bytes()),all_complete_graphs=meta,comparison=cs,guards=gs,independent_math_basis_rows=math_count,original_c_profiles=cprof,ld_refusals=refusals,alternative_duplicate_refusal=q.returncode,all_mutant_graphs_strict_before_execution=True,original_mutants_and_product_analogue=mutated,removed_prep_provider_dependency_actual=dependency,historical_gate24_refusals_NOT_REEXECUTED=history['gate_refusals'],historical_gate24_positive_NOT_REEXECUTED=history['typed_graph'],prelink_executions_this_run=0,raw_abi_mutations_this_run=0,actual_linux_replacements=0,old_default_unchanged=True)
 print(json.dumps(report,sort_keys=True,indent=2))
 bench=d/'bench';run('gcc','-O2',F/'bench.c','-ldl','-o',bench);obs=[];rat=[]
 for mode in range(3):
  for order in (0,1):
   x=[]
   for line in run(bench,sets['old'][0][0],sets['prep'][0][0],sets['both'][0][0],mode,order).decode().splitlines():
    rr,p,i,k,ns,cs0=map(int,line.split());x.append(dict(mode=('prep-value','prep-validity','get-value')[mode],process=order,round=rr,permutation=p,slot=i,provider=('old','prep','both')[k],elapsed_ns=ns,checksum=cs0))
   assert len(x)==72 and len({z['checksum'] for z in x})==1;obs.extend(x);med={k:statistics.median(z['elapsed_ns'] for z in x if z['provider']==k) for k in ('old','prep','both')};rat.append(dict(mode=('prep-value','prep-validity','get-value')[mode],process=order,both_over_prep=med['both']/med['prep'],both_over_old=med['both']/med['old'],prep_over_old=med['prep']/med['old']))
 (d/'performance.json').write_text(json.dumps(dict(scope='Three ordinary supplied numeric same host caller ABI arms all six permutations. Original C fixture ABI differs, no C cost claim. No actual kernel cost.',ratios=rat,samples=obs,calls_per_sample=65536),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
