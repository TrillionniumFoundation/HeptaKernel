#!/usr/bin/env python3
"""Previously qualified ordinary anonymous scalar byte representation two-object graph."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,os,re,statistics,struct,subprocess as S,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];FIX=ROOT/'tests/fixtures/linux_scalar_byteorder_half_mask_cost_v2'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
SRC='df8cf090e1357a2ec8854142659ab5e900942667160f0e03d42dd10443fef901';OBJ='210d430ac06e19d9364517203e1faaa06853e9b58058abd783efca274096858b'
PINS=[('094717a205171bb28def01aeefe402616a781fe4dd00b96e69c2eea5b8624779','75f9384d2283ad29056ec07b41976cd7fa34f213cae29fef46492b61b4986b14'),('b0833be23d7cdc83f38b85e3963bc711a11567d509caad11f9ccc17d9348b172','d5405a8859eb7895653237850f21b0c9d56568a460eba3b2f054051ae84a3b44')]
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('prior-root','compiler','analyzer','upstream','variant','variant-receipt','build'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();r=a.prior_root.resolve();d=a.build.resolve();d.mkdir(exist_ok=False)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 receipt=r/'docs/evidence/native-linux-scalar-byteorder-values-v1.json';assert sha(receipt.read_bytes())=='8ebce86e0b090e62cf9a38670f4c17b6507a2dd0cbd2f07dccf823509f64ad15';history=json.loads(receipt.read_text())
 vr=a.variant_receipt;assert sha(vr.read_bytes())=='10e5736409f295ab2b8270c46868e1f58085f97e6c8d503c9ab512d5a9956aeb'
 lock=r/'compatibility/native-linux-scalar-byteorder-values-v1-source-lock.json';assert sha(lock.read_bytes())=='01149b2bdfefbac98a130ee38cb74104969347d1191dc73e10ebdba35850d6cc';lk=json.loads(lock.read_text())
 up={}
 for path,row in lk['source_files'].items():
  q=a.upstream/row.get('local_name',Path(path).name);raw=q.read_bytes();assert ident(raw)=={k:row[k] for k in ('bytes','sha256')} and H.sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest()==row['git_blob'];up[q.name]=raw
 fix=r/'tests/fixtures/linux_scalar_byteorder_values_v1'
 for name,row in lk['exact_excerpts'].items():
  x=(fix/name).read_bytes();assert ident(x)==row and any(x in y for y in up.values())
 for path,meta in history['harnesses'].items():assert ident((r/path).read_bytes())==meta
 src=(r/'src/linux_scalar_byteorder_values_v1.hepta').read_bytes();assert sha(src)==SRC
 prov=[(r/'src/linux_scalar_byte_swap_values_v1.hepta').read_bytes(),a.variant.read_bytes()]
 assert [sha(x) for x in prov]==[x[0] for x in PINS]
 comp=load('compare',r/'tests/linux_scalar_byteorder_values_v1_compare.py');dec=load('strict',a.analyzer)
 dec.NAMES=set(comp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',prov[0],re.M).group(1).decode().split(','));assert len(dec.NAMES)==8
 fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (src,prov[0]));assert fn==sum(len(re.findall(rb'^fn ',x,re.M)) for x in (src,prov[1]))==8
 def records(o):
  # Read-only immutable typed record interpretation; no ABI modification, no prelink execution.
  rawp=d/(o.stem+'.tempabi');cp=d/(o.stem+'.tempcopy');run('objcopy','--dump-section','.hia.abi='+str(rawp),o,cp);data=rawp.read_bytes();rawp.unlink();cp.unlink()
  assert data[:8]==b'HIALVW01';v,n,stride=struct.unpack_from('<QQQ',data,8);assert (v,stride)==(1,320)
  out=[]
  for i in range(n):
   at=32+i*320;k,l,arity,t,e=struct.unpack_from('<5Q',data,at);args=list(struct.unpack_from('<'+'Q'*arity,data,at+40));sym,call,contract=struct.unpack_from('<3Q',data,at+296);out.append(dict(kind=k,name=data[at+168:at+168+l].decode(),parameters=args,result=t,effects=e,register_words=sum(2 if x in (6,7) else 1 for x in args),symbol=sym,calls=call,contract=contract))
  return out
 def build(tag,caller,provider,order,pin=None,callerpin=None):
  objs=[]
  for i,raw in enumerate((provider,caller)):
   o=d/(tag+str(i)+'.o');o.write_bytes(run(a.compiler.resolve(),input=raw,env={'PATH':''}));objs.append(o)
  if pin:assert sha(objs[0].read_bytes())==pin
  if callerpin:assert sha(objs[1].read_bytes())==callerpin
  ab=[records(x) for x in objs];assert ab==history['typed_abi']
  rel=run('readelf','-Wr',objs[1]);assert rel.count(b'R_X86_64_PLT32')==3 and all(rel.count(n.encode())==1 for n in ('native_linux_swab16_value_v1','native_linux_swab32_value_v1','native_linux_swab64_value_v1')) and b'There are no relocations' in run('readelf','-Wr',objs[0])
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objs[::-1] if order else objs));assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,fn);assert st['engineering_pass']==8 and st['engineering_hold']==0
  return so,objs,dict(objects=[ident(x.read_bytes()) for x in objs],elf=ident(so.read_bytes()),typed_abi=ab,actual_relocations=3,strict=st)
 pos=[];allsets={};metas={}
 for j,variant in enumerate(('old','half')):
  sets=[]
  for i in (0,1):sets.append(build(variant+str(i),src,prov[j],i,PINS[j][1],OBJ))
  assert sets[0][2]['objects']==sets[1][2]['objects'];allsets[variant]=sets;metas[variant]=[x[2] for x in sets];pos.extend((variant,i,x[0]) for i,x in enumerate(sets))
 # Strict gate on all four linked, complete eight-export graph alternatives precedes any target invocation.
 profiles=[];corig=[]
 for be,tag in ((0,'le'),(1,'be')):
  out=d/(tag+'.so');flags=['-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DPROFILE_BE={be}'];run('gcc',*flags,fix/'oracle.c','-o',out);profiles.append(out);corig.append(ident(out.read_bytes()))
 libs=[comp.oracle(x) for x in profiles]
 guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_scalar_byteorder_values_v1_stack.c','-o',guard,'-ldl')
 comparison=[];guards=[];direct=[]
 for variant,i,so in pos:
  c=d/f'{variant}{i}.bin';o=d/f'{variant}{i}.json';run(sys.executable,'-I','-S','-B',r/'tests/linux_scalar_byteorder_values_v1_compare.py','--native',so,'--original-le',profiles[0],'--original-be',profiles[1],'--output',o,'--corpus',c)
  obs=json.loads(o.read_text());assert obs==history['comparison'];comparison.append(dict(variant=variant,order=i,result=obs))
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,c));assert g==history['actual_protected_thread'];guards.append(dict(variant=variant,order=i,result=g));c.unlink()
  # Same full graph exposes all eight exports; five direct provider samples, identical original numerical model.
  lib=C.CDLL(str(so));vals=[0,1,255,256,0xffff,0xffffffff,0xffffffffffffffff,0x0102030405060708,0xaa55aa55aa55aa55]+[1<<j for j in range(64)];n=0
  for name,w in [('swab16',16),('swab32',32),('swab64',64),('swahw32',32),('swahb32',32)]:
   f=getattr(lib,'native_linux_'+name+'_value_v1');f.argtypes=[C.c_uint64];f.restype=C.c_uint64
   for x in vals:
    t=(x&((1<<w)-1)).to_bytes(w//8,'little');z=t[::-1] if name.startswith('swab') else t[2:]+t[:2] if name=='swahw32' else bytes((t[1],t[0],t[3],t[2]));assert f(x)==int.from_bytes(z,'little');n+=1
  direct.append(dict(variant=variant,order=i,calls=n))
 # Actual ordinary no-undefined + same ABI duplicate negative, no gate24 or raw mutation.
 refusals=[]
 for variant in ('old','half'):
  objs=allsets[variant][0][1]
  for tag,inputs,word in [('missing',[objs[1]],b'undefined reference'),('duplicate',[objs[0],objs[0],objs[1]],b'multiple definition')]:
   q=S.run(['ld','-shared','--no-undefined','-o',str(d/(variant+tag+'.so')),*map(str,inputs)],capture_output=True);assert q.returncode and word in q.stderr;refusals.append(dict(variant=variant,kind=tag,ld_exit=q.returncode))
 muts=[('wrong-16-profile',0,b'compare.le(profile,one)',b'compare.lt(profile,one)'),('wrong-16-target',0,b'compare.le(target,one)',b'compare.lt(target,one)'),('wrong-16-identity',0,b'{"value":65535}',b'{"value":255}'),('wrong-32-profile-match',1,b'compare.eq(p,t)',b'compare.ne(p,t)'),('wrong-32-status',1,b'one2:u64 = const() {"value":1}',b'one2:u64 = const() {"value":0}'),('wrong-64-width',2,b'{"value":18446744073709551615}',b'{"value":4294967295}')]
 mutated=[]
 for j,variant in enumerate(('old','half')):
  baseline=comp.native(allsets[variant][0][0])
  def detect(name,so,meta):
   f=comp.native(so)
   for mode,x,p,t in comp.cases():
    valid,want=comp.model((16,32,64)[mode],x,p,t);expected=(int(valid),want);got=(f[mode](x,p,t,0),f[mode](x,p,t,1))
    if got!=expected:
     assert (baseline[mode](x,p,t,0),baseline[mode](x,p,t,1))==expected
     if valid:assert libs[p]((16,32,64)[mode],t,0,x)==want
     oldw=history['semantic_mutants'][name];assert (mode,x,p,t,list(expected),list(got))==(oldw['mode'],oldw['value'],oldw['profile'],oldw['target'],oldw['expected'],oldw['observed'])
     mutated.append(dict(name=name,variant=variant,witness=dict(mode=mode,value=x,profile=p,target=t,expected=expected,observed=got),meta=meta));return
   raise AssertionError(name)
  for name,mode,old,new in muts:
   offset=src.index(b'fn '+comp.NAMES[mode].encode()+b'(');end=src.index(b'\nend\n',offset)+5;reg=src[offset:end];assert reg.count(old)==1
   so,objs,meta=build(variant+name,src[:offset]+reg.replace(old,new)+src[end:],prov[j],0,PINS[j][1]);detect(name,so,meta)
  raw=prov[j];offset=raw.index(b'fn native_linux_swab16_value_v1(');end=raw.index(b'\nend\n',offset)+5;reg=raw[offset:end];old=b'{"value":65535}';new=b'{"value":255}';assert reg.count(old)==1
  so,objs,meta=build(variant+'wrong-provider',src,raw[:offset]+reg.replace(old,new)+raw[end:],0,None,OBJ);detect('accepted-wrong-swap-provider',so,meta)
 report=dict(status='PASS_ORDINARY_ANONYMOUS_SCALAR_BYTEORDER_FULL_TWO_OBJECT_JOINT',scope='Original caller byte-identical, mutually exclusive already qualified old and half-mask ordinary scalar provider; complete eight exports preserved, no actual byte buffer, networking, device, data, state or system use.',old_provider=ident(prov[0]),half_provider=ident(prov[1]),caller=ident(src),prior_receipt=ident(receipt.read_bytes()),prior_lock=ident(lock.read_bytes()),prior_provider_qualification=ident(vr.read_bytes()),compiler_sha256=COMP,analyzer_sha256=DEC,objects=metas,comparisons=comparison,guards=guards,direct_provider_small_samples=direct,original_c_profiles=corig,ld_refusals=refusals,strict_before_all_mutants=True,original_seven_compiled_mutants_both=mutated,historical_gate24_refusals_preserved_NOT_reexecuted=history['gate_refusals'],historical_gate24_positive_NOT_reexecuted=history['typed_graph'],prelink_executions_this_run=0,raw_abi_mutations_this_run=0,actual_linux_replacements=0,old_default_unchanged=True)
 print(json.dumps(report,indent=2,sort_keys=True))
 bench=d/'bench';run('gcc','-O2',FIX/'bench.c','-ldl','-o',bench);samples=[];med=[]
 for mode in range(3):
  for same in (0,1):
   for order in (0,1):
    x=[]
    for line in run(bench,allsets['old'][0][0],allsets['half'][0][0],mode,same,order).decode().splitlines():
     rr,slot,k,ns,check=map(int,line.split());x.append(dict(width=(16,32,64)[mode],same_profile=bool(same),process=order,round=rr,slot=slot,provider=('old','half')[k],elapsed_ns=ns,checksum=check))
    assert len(x)==24 and len({z['checksum'] for z in x})==1
    samples.extend(x);med.append(dict(width=(16,32,64)[mode],same_profile=bool(same),process=order,half_over_old=statistics.median(z['elapsed_ns'] for z in x if z['provider']=='half')/statistics.median(z['elapsed_ns'] for z in x if z['provider']=='old')))
 (d/'performance.json').write_text(json.dumps(dict(scope='same caller/ABI user-mode ordinary host value-only costs, ABBA/BAAB, separate same/opposite profile, no original C cost inference',ratios=med,raw_samples=samples,calls_per_sample=65536),indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
