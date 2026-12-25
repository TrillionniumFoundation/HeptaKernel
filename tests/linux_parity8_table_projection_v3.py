#!/usr/bin/env python3
"""Only original ordinary scalar supplied low-byte parity; unchanged copied-word FNS and provider."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,re,statistics,struct,subprocess as S,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];F=ROOT/'tests/fixtures/linux_parity8_table_projection_v3'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
OLD='dfe0ae79ae77f9e17fc1814b6457eaa1580096bbf9563e4b287c230ea1b01f96';OO='0d8c24b94c883eb938eb8b406d20a8236b0d822800566e3f1d21b1f7ad138434';NEW='f281b97fb1a9a7476fc2c66a4ad36b947e849acd73bc487d4a53f4d7dc33139e';NO='c68baca65c46be04bf150e6c734df6203fd6bb97c1f7bfd3c42609277f3eabc2';PR='e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844';PO='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('prior-root','compiler','analyzer','upstream','build'):p.add_argument('--'+x,type=Path,required=True)
 p.add_argument('--skip-cost',action='store_true');a=p.parse_args();r=a.prior_root.resolve();d=a.build.resolve();d.mkdir(exist_ok=False)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 receipt=r/'docs/evidence/native-linux-scalar-parity-fns-values-v1.json';assert sha(receipt.read_bytes())=='c1e01e5e49af706333d5f166970da7c351a9e17bc2af0162d43789b88d740ab8';history=json.loads(receipt.read_text())
 lock=r/'compatibility/native-linux-scalar-parity-fns-values-v1-source-lock.json';assert sha(lock.read_bytes())=='dcb076d949f9230ed899d460634d4eb05caab536ad60bda1b26fdd2d5322f4b8';lk=json.loads(lock.read_text());up={}
 for path,row in lk['source_files'].items():
  q=a.upstream/Path(path).name;x=q.read_bytes();assert ident(x)=={k:row[k] for k in ('bytes','sha256')} and H.sha1(f'blob {len(x)}\0'.encode()+x).hexdigest()==row['git_blob'];up[q.name]=x
 fix=r/'tests/fixtures/linux_scalar_parity_fns_values_v1'
 for name,row in lk['exact_excerpts'].items():
  x=(fix/name).read_bytes();assert ident(x)==row and any(x in y for y in up.values())
 for path,meta in history['harnesses'].items():
  if path.endswith('_run.py'):continue
  assert ident((r/path).read_bytes())==meta
 old=r/'src/linux_scalar_parity_fns_values_v1.hepta';new=ROOT/'src/linux_parity8_table_projection_v3.hepta';raw=old.read_bytes();nr=new.read_bytes();pb=(r/'src/linux_bit_scan_v1.hepta').read_bytes();assert (sha(raw),sha(nr),sha(pb))==(OLD,NEW,PR)
 at=b'fn native_linux_fns64_value_v1(';assert raw[raw.index(at):]==nr[nr.index(at):]
 i=raw.index(b'fn native_linux_parity8_value_v1(');j=raw.index(b'\nend\n',i)+5
 s=raw[i:j];assert s.count(b'  mask:u64 = const() {"value":255}\n')==1 and s.count(b'  byte:u64 = bit.and(value,mask)\n')==1 and s.count(b'byte,')==2
 assert nr==raw[:i]+s.replace(b'  mask:u64 = const() {"value":255}\n',b'').replace(b'  byte:u64 = bit.and(value,mask)\n',b'').replace(b'byte,',b'value,')+raw[j:]
 # The nibble index is a linear XOR projection of bits 0..7, so every high-bit basis is zero.
 for x in [0]+[1<<i for i in range(64)]:
  b=x&255;assert ((b^(b>>4))&15)==((x^(x>>4))&15)
 comp=load('compare',r/'tests/linux_scalar_parity_fns_values_v1_compare.py');dec=load('strict',a.analyzer);dec.NAMES=set(comp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',pb,re.M).group(1).decode().split(','));assert len(dec.NAMES)==7
 fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (raw,pb));assert fn==sum(len(re.findall(rb'^fn ',x,re.M)) for x in (nr,pb))
 def records(o):
  q=d/(o.stem+'.tempabi');dup=d/(o.stem+'.copy');run('objcopy','--dump-section','.hia.abi='+str(q),o,dup);data=q.read_bytes();q.unlink();dup.unlink();assert data[:8]==b'HIALVW01';v,n,s=struct.unpack_from('<QQQ',data,8);assert (v,s)==(1,320);out=[]
  for i in range(n):
   a=32+i*320;k,l,arity,t,e=struct.unpack_from('<5Q',data,a);params=list(struct.unpack_from('<'+'Q'*arity,data,a+40));sym,call,contract=struct.unpack_from('<3Q',data,a+296);out.append(dict(kind=k,name=data[a+168:a+168+l].decode(),parameters=params,result=t,effects=e,register_words=sum(2 if x in (6,7) else 1 for x in params),symbol=sym,calls=call,contract=contract))
  return out
 def build(tag,caller,provider,order,cpin=None,ppin=None):
  objs=[]
  for i,x in enumerate((provider,caller)):
   o=d/(tag+str(i)+'.o');o.write_bytes(run(a.compiler.resolve(),input=x,env={'PATH':''}));objs.append(o)
  if ppin:assert sha(objs[0].read_bytes())==ppin
  if cpin:assert sha(objs[1].read_bytes())==cpin
  ab=[records(x) for x in objs];assert ab==history['typed_abi']
  rel=run('readelf','-Wr',objs[1]);assert rel.count(b'R_X86_64_PLT32')==1 and rel.count(b'native_linux_ffs64_nonzero_v1')==1 and b'There are no relocations' in run('readelf','-Wr',objs[0])
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objs[::-1] if order else objs));assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,fn);assert st['engineering_pass']==7 and st['engineering_hold']==0
  return so,objs,dict(objects=[ident(x.read_bytes()) for x in objs],elf=ident(so.read_bytes()),typed_abi=ab,actual_relocations=1,strict=st)
 paths=[];meta={};sets={}
 for tag,data,pin in [('old',raw,OO),('projection',nr,NO)]:
  pair=[]
  for i in (0,1):
   so,objs,m=build(tag+str(i),data,pb,i,pin,PO);paths.append((tag,i,so));pair.append((so,objs,m))
  assert pair[0][2]['objects']==pair[1][2]['objects'];sets[tag]=pair;meta[tag]=[x[2] for x in pair]
 # Complete old/new 7-export full strict grass above, before target invocation.
 profiles=[];cprof=[]
 for tag,opt in [('o0','0'),('o2','2')]:
  so=d/(tag+'.so');run('gcc','-shared','-fPIC','-O'+opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',fix/'oracle.c','-o',so);profiles.append(so);cprof.append(ident(so.read_bytes()))
 libs=[comp.oracle(x) for x in profiles];guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_scalar_parity_fns_values_v1_stack.c','-o',guard,'-ldl')
 cs=[];gs=[];extra=[]
 for tag,i,so in paths:
  o=d/f'{tag}{i}.json';c=d/f'{tag}{i}.bin';run(sys.executable,'-I','-S','-B',r/'tests/linux_scalar_parity_fns_values_v1_compare.py','--native',so,'--original-o0',profiles[0],'--original-o2',profiles[1],'--output',o,'--corpus',c);z=json.loads(o.read_text());assert z==history['comparison'];cs.append(dict(variant=tag,order=i,result=z))
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,c));assert g==history['actual_protected_thread'];gs.append(dict(variant=tag,order=i,result=g));c.unlink()
  # The parity result bit0 after shifts 4,2,1 is XOR of input bits 0..7;
  # all high-bit basis and complementary witnesses leave low-byte parity unchanged.
  masks=[0,0xffffffffffffff00]+[1<<b for b in range(8,64)]+[0xffffffffffffff00^(1<<b) for b in range(8,64)]
  f=comp.native(so)[0];h=H.sha256();n=0
  for lo in range(256):
   want=comp.model(0,lo,0)
   for high in masks:
    x=high|lo;fold=x^(x>>4);fold^=fold>>2;fold^=fold>>1;assert (fold&1)==want and f(x)==want and all(c[0](x)==want for c in libs)
    h.update(struct.pack('<2Q',x,want));n+=1
  extra.append(dict(variant=tag,order=i,rows=n,transcript_sha256=h.hexdigest()))
 assert len({e['transcript_sha256'] for e in extra})==1
 # Ordinary ld controls only. Historical gate24 no-write remains prior evidence.
 refusals=[]
 for tag in ('old','projection'):
  objs=sets[tag][0][1]
  for n,ii,word in [('missing',[objs[1]],b'undefined reference'),('duplicate',[objs[0],objs[0],objs[1]],b'multiple definition')]:
   q=S.run(['ld','-shared','--no-undefined','-o',str(d/(tag+n+'.so')),*map(str,ii)],capture_output=True);assert q.returncode and word in q.stderr;refusals.append(dict(variant=tag,kind=n,ld_exit=q.returncode))
 old_parity=[('wrong-parity-fold',b'bit.xor(byte,upper)',b'bit.or(byte,upper)'),('wrong-parity-table',b'{"value":27030}',b'{"value":27031}'),('wrong-parity-mask',b'{"value":255}',b'{"value":127}')]
 new_parity=[('wrong-parity-fold',b'bit.xor(value,upper)',b'bit.or(value,upper)'),('wrong-parity-table',b'{"value":27030}',b'{"value":27031}'),('wrong-parity-mask',b'  upper:u64 = int.shr.checked(value,four)\n  folded:u64 = bit.xor(value,upper)',b'  mask:u64 = const() {"value":127}\n  byte:u64 = bit.and(value,mask)\n  upper:u64 = int.shr.checked(byte,four)\n  folded:u64 = bit.xor(byte,upper)')]
 both=[('wrong-fns-narrow',b'{"value":4294967295}',b'{"value":65535}'),('wrong-fns-absent',b'{"value":64}',b'{"value":63}'),('wrong-fns-clear',b'bit.and(sw,prev)',b'bit.and(sw,one)'),('wrong-fns-n',b'nextn:u64 = int.sub.wrap(sn,one)',b'nextn:u64 = int.sub.wrap(sn,sn)')]
 mutated=[]
 for tag,data,par in [('old',raw,old_parity),('projection',nr,new_parity)]:
  baseline=comp.native(sets[tag][0][0])
  def detect(n,so,m,analogue=False):
   f=comp.native(so)
   for mode,w,k in comp.cases():
    want=comp.model(mode,w,k);got=comp.invoke(f,mode,w,k)
    if got!=want:
     assert comp.invoke(baseline,mode,w,k)==want and all(comp.invoke(z,mode,w,k)==want for z in libs)
     h=history['semantic_mutants'][n];assert (mode,w,k,want,got)==(h['mode'],h['word'],h['n'],h['expected'],h['observed'])
     mutated.append(dict(variant=tag,name=n,source_analogue=analogue,witness=dict(mode=mode,word=w,n=k,expected=want,observed=got),meta=m));return
   raise AssertionError(n)
  for mode,muts in [(0,par),(1,both)]:
   for n,o,v in muts:
    start=data.index(b'fn '+comp.NAMES[mode].encode()+b'(');end=data.index(b'\nend\n',start)+5;reg=data[start:end];assert reg.count(o)==1
    so,objs,m=build(tag+n,data[:start]+reg.replace(o,v)+data[end:],pb,0,None,PO);detect(n,so,m,tag=='projection' and mode==0)
  start=pb.index(b'fn native_linux_ffs64_nonzero_v1(');end=pb.index(b'\nend\n',start)+5;reg=pb[start:end];o=b'initial_index:u64 = const() {"value":0}';v=b'initial_index:u64 = const() {"value":1}';assert reg.count(o)==1
  so,objs,m=build(tag+'wrong-provider',data,pb[:start]+reg.replace(o,v)+pb[end:],0,OO if tag=='old' else NO,None);detect('accepted-wrong-ffs-provider',so,m)
 report=dict(status='PASS_ORDINARY_LOW_BYTE_PARITY_TABLE_PROJECTION',scope='Only caller-supplied anonymous integer parity8; copied FNS64 source and original fixed five-export provider unchanged. All seven original ordinary exports and one typed relocation. No actual bitmap, memory, device, network, state, security, kernel.',old_source=ident(raw),new_source=ident(nr),provider=ident(pb),compiler_sha256=COMP,analyzer_sha256=DEC,prior_receipt=ident(receipt.read_bytes()),prior_lock=ident(lock.read_bytes()),all_complete_graphs=meta,comparison=cs,guards=gs,high_bit_basis_and_complement_rows=extra,mathematical_high_bit_invariance=True,table_index_basis_checks=65,original_c_profiles=cprof,ld_refusals=refusals,all_mutant_graphs_strict_before_execution=True,original_mutants_and_new_parity_analogues=mutated,historical_gate24_refusals_NOT_REEXECUTED=history['gate_refusals'],historical_gate24_positive_NOT_REEXECUTED=history['typed_graph'],prelink_executions_this_run=0,raw_abi_mutations_this_run=0,actual_linux_replacements=0,old_default_unchanged=True)
 print(json.dumps(report,sort_keys=True,indent=2))
 if a.skip_cost:return
 bench=d/'bench';run('gcc','-O2',F/'bench.c','-ldl','-o',bench);obs=[];rat=[]
 for order in (0,1):
  x=[]
  for line in run(bench,sets['old'][0][0],sets['projection'][0][0],profiles[1],order).decode().splitlines():
   r,p,i,k,ns,s=map(int,line.split());x.append(dict(process=order,round=r,permutation=p,slot=i,provider=('old','projection','original_c')[k],elapsed_ns=ns,checksum=s))
  assert len(x)==72 and len({z['checksum'] for z in x})==1;obs.extend(x);rat.append(dict(process=order,**{k:statistics.median(z['elapsed_ns'] for z in x if z['provider']=='projection')/statistics.median(z['elapsed_ns'] for z in x if z['provider']==k) for k in ('old','original_c')}))
 (d/'performance.json').write_text(json.dumps(dict(scope='ordinary supplied scalar low-byte parity only, same host caller, no actual kernel cost',ratios=rat,samples=obs,calls_per_sample=65536),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
