#!/usr/bin/env python3
"""Pure supplied golden-ratio integer products; exact original corpus and static-first guards."""
import argparse,hashlib,importlib.util,json,struct,subprocess,sys
from pathlib import Path
import linux_integer_hash_copied_values_v1_compare as compare
ROOT=Path(__file__).resolve().parents[1];F=ROOT/'tests/fixtures/linux_integer_hash_copied_values_v1'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
OLD='f9a35564b64a1833a767f4e1d2a1ba3e90e785146b0740d59ecebad5c70647ef';OLD_O='35d5bc2a376d24b482115477e4f4b529bf31a7a9596f3ae7a3d57d453c77516e'
MID='027602a0ef13f721d3caef26659ef571142bc02a49a16703491c7c743904fd09';MID_O='4c819145c31370abfaf1989275277f16441cecbe45c576ccb9bef5e9e61a21a5';NEW='68a4f401ef04114f1314d0a3894afd606619d9e7832f76a351b15c67b7d54f87';NEW_O='9595218e4436ef2023537ca1ef5b76a68ec632b631e085f33adc44c7bc36f662'
WIDE='23e6c2e3f903dbc13ec96cc46bcd099c662a3a3048c64e28ebd2e00130b04452';WIDE_O=None
HIST='0565f4460556b66a8d755de1a3e9510f5326647470e7782cc0d1fa3f646ed111'
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def run(*a,**kw):
 r=subprocess.run([str(x) for x in a],capture_output=True,**kw);assert r.returncode==0,(r.returncode,r.stderr);return r.stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','analyzer','original-header','original-report','original-fixtures','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir();assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 old=ROOT/'src/linux_integer_hash_copied_values_v1.hepta';mid=ROOT/'src/linux_integer_hash_slice_direct_v3.hepta';new=ROOT/'src/linux_integer_product_inline_v4.hepta';raw=old.read_bytes();mr=mid.read_bytes();nr=new.read_bytes();wr=(ROOT/'src/linux_integer_product_inline_wide_v5.hepta').read_bytes();assert sha(raw)==OLD and sha(mr)==MID and sha(nr)==NEW and sha(wr)==WIDE
 run(sys.executable,ROOT/'tools/author_linux_integer_product_inline_v4.py','--prior',mid,'--output',new,'--check')
 exact=nr
 for prefix,arg,result,existing in [('slice','v','raw',False),('high','high','highhash',True),('last','combined','raw',True)]:
  x=(f'  {prefix}_cast:u32 = int.cast({arg}) {{"mode":"wrap"}}\n  {prefix}_k:u32 = const() {{"value":1640531527}}\n  {prefix}_product:u32 = int.mul.wrap({prefix}_cast,{prefix}_k)\n  {result}:u64 = int.cast({prefix}_product) {{"mode":"wrap"}}\n').encode()
  mask='mask' if existing else prefix+'_mask'
  y=(f'  {prefix}_k:u64 = const() {{"value":1640531527}}\n'+('' if existing else f'  {mask}:u64 = const() {{"value":4294967295}}\n')+f'  {prefix}_product:u64 = int.mul.wrap({arg},{prefix}_k)\n  {result}:u64 = bit.and({prefix}_product,{mask})\n').encode()
  assert exact.count(x)==1;exact=exact.replace(x,y)
 assert exact==wr
 basis=[0,(1<<64)-1]+[1<<i for i in range(64)]+[((1<<64)-1)^(1<<i) for i in range(64)]+list(range(65536))
 for v in basis:assert ((v&0xffffffff)*1640531527)&0xffffffff==(v*1640531527)&0xffffffff

 assert sha(a.original_report.read_bytes())==HIST;history=json.loads(a.original_report.read_bytes())
 lock=ROOT/'compatibility/native-linux-integer-hash-copied-values-v1-source-lock.json';assert ident(lock.read_bytes())==history['source_lock'];lk=json.loads(lock.read_bytes());h=a.original_header.read_bytes();row=lk['source_files']['include/linux/hash.h'];assert lk['upstream_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d' and ident(h)=={k:row[k] for k in ('bytes','sha256')} and hashlib.sha1(f'blob {len(h)}\0'.encode()+h).hexdigest()==row['git_blob']
 origF=a.original_fixtures.resolve();assert all((origF/n).read_bytes()==(F/n).read_bytes() for n in ('oracle.c','constants.inc','integer.inc'))
 for n,ref in lk['exact_excerpts'].items():
  b=(F/n).read_bytes();assert ident(b)==ref and b in h
 for p in (F/'oracle.c',ROOT/'tests/linux_integer_hash_copied_values_v1_compare.py',ROOT/'tests/linux_integer_hash_copied_values_v1_stack.c'):
  assert ident(p.read_bytes())==history['harnesses'][p.relative_to(ROOT).as_posix()]
 spec=importlib.util.spec_from_file_location('strict',a.analyzer);st=importlib.util.module_from_spec(spec);spec.loader.exec_module(st);st.NAMES=set(compare.NAMES)
 def build(tag,s,pin=None):
  data=run(a.compiler,input=s,env={'PATH':''});assert data==run(a.compiler,input=s,env={'PATH':''}) and (pin is None or sha(data)==pin)
  o=d/(tag+'.o');o.write_bytes(data);so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',o) and b'There are no relocations' in run('readelf','-Wr',so)
  stack=st.analyze(so,4);assert stack['engineering_pass']==4 and stack['engineering_hold']==0
  ab=d/(tag+'.abi');cp=d/(tag+'.copy');run('objcopy','--dump-section','.hia.abi='+str(ab),o,cp);abi=ab.read_bytes();assert abi[:8]==b'HIALVW01';v,n,z=struct.unpack_from('<3Q',abi,8);assert (v,n,z)==(1,4,320);ab.unlink();cp.unlink()
  return so,dict(object=ident(data),elf=ident(so.read_bytes()),stack=stack,abi_sha256=sha(abi))
 paths=[];meta={}
 for tag,s,pin in (('old',raw,OLD_O),('direct',mr,MID_O),('inline',nr,NEW_O),('wide-inline',wr,WIDE_O)):
  vv=[]
  for i in (0,1):
   so,m=build(tag+str(i),s,pin);paths.append(so);vv.append(m)
  assert vv[0]==vv[1];meta[tag]=vv
 assert meta['old'][0]['abi_sha256']==meta['direct'][0]['abi_sha256']==meta['inline'][0]['abi_sha256']==meta['wide-inline'][0]['abi_sha256']
 def mutate(s,mode,old,new):
  i=s.index(b'fn '+compare.NAMES[mode].encode()+b'(');e=s.index(b'\nend\n',i)+5;reg=s[i:e];assert reg.count(old)==1
  return s[:i]+reg.replace(old,new)+s[e:]
 muts=[('wrong-golden32',0,b'{"value":1640531527}',b'{"value":1640531526}'),('wrong-hash32-bound',1,b'compare.le(bits,max)',b'compare.lt(bits,max)'),('wrong-hash32-shift',1,b'int.shr.checked(raw,shift)',b'int.shl.checked(raw,shift)'),('wrong-golden64',2,b'{"value":7046029254386353131}',b'{"value":7046029254386353130}'),('wrong-hash64-bound',2,b'compare.le(bits,max)',b'compare.lt(bits,max)'),('wrong-hash64-truncation',2,b'bit.and(raw,mask)',b'bit.or(raw,mask)'),('wrong-32math-xor',3,b'bit.xor(low,highhash)',b'bit.or(low,highhash)'),('wrong-32math-bound',3,b'compare.le(bits,max)',b'compare.lt(bits,max)')]
 mutfiles=[]
 for label,mode,x,y in muts:
  for tag,s in (('old',raw),('direct',mr),('inline',nr),('wide-inline',wr)):
   so,m=build(tag+'-'+label,mutate(s,mode,x,y));mutfiles.append((tag,label,so,m))
 for tag,t in (('direct',mr),('inline',nr),('wide-inline',wr)):
  so,m=build(tag+'-wrong-final-shift',mutate(t,3,b'int.shr.checked(raw,shift)',b'int.shl.checked(raw,shift)'));mutfiles.append((tag,'wrong-final-shift',so,m))
 for prefix,mode in (('slice',1),('high',3),('last',3)):
  seek=(prefix+'_k:u32 = const() {"value":1640531527}').encode();bad=seek.replace(b'1640531527',b'1640531526');so,m=build('inline-wrong-'+prefix,mutate(nr,mode,seek,bad));mutfiles.append(('inline','wrong-inline-'+prefix,so,m))
 for prefix,mode in (('slice',1),('high',3),('last',3)):
  seek=(prefix+'_k:u64 = const() {"value":1640531527}').encode();bad=seek.replace(b'1640531527',b'1640531526');so,m=build('wide-inline-wrong-'+prefix,mutate(wr,mode,seek,bad));mutfiles.append(('wide-inline','wrong-inline-'+prefix,so,m))
 # Every complete original/candidate and mutant graph above passed strict, before any native invocation.
 fs=[compare.native(x) for x in paths];cs=[];original={}
 for bits in (32,64):
  so=d/(str(bits)+'.so');flags=['-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}'];run('gcc',*flags,origF/'oracle.c','-o',so);cs.append(compare.oracle(so));original[str(bits)]=dict(flags=flags,library=ident(so.read_bytes()))
  assert original[str(bits)]==history['original_c'][str(bits)]
 counts=[0]*4;orig=refusal=wide=0;corpus=d/'corpus.bin';rows=list(compare.cases())
 with corpus.open('wb') as out:
  for mode,v,bits in rows:
   valid,want=compare.model(mode,v,bits);assert all(compare.invoke(f,mode,v,bits)==want for f in fs)
   if valid:
    if mode==0:assert all(c[0](v)==want for c in cs);orig+=2
    elif mode==1:assert all(c[1](v,bits)==want for c in cs);orig+=2
    else:assert cs[1 if mode==2 else 0][2](v,bits)==want;orig+=1;wide+=mode==2 and bits>32
   else:refusal+=1
   counts[mode]+=1;out.write(struct.pack('<4Q',mode,v,bits,want))
 comparison=dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=orig,adapter_refusal_rows=refusal,lp64_defined_bits_above_32_truncated_to_u32_rows=wide,corpus_sha256=sha(corpus.read_bytes()));assert comparison==history['comparison']
 ub=[]
 for bits in (32,64):
  exe=d/f'ub-{bits}';run('gcc','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}','-DUB_CONTROL',origF/'oracle.c','-o',exe)
  for w,b in ((32,0),(32,33),(64,0),(64,bits+1)):
   z=subprocess.run([str(exe),str(w),str(b)],capture_output=True);assert z.returncode!=0 and b'shift exponent' in z.stderr;ub.append(dict(profile=bits,width=w,bits=b,exit=z.returncode,diagnostic='shift exponent out of range',stderr=ident(z.stderr)))
 assert ub==history['original_ub_controls']
 controls=[]
 for tag,label,so,m in mutfiles:
  f=compare.native(so)
  for mode,v,bits in rows:
   valid,want=compare.model(mode,v,bits);got=compare.invoke(f,mode,v,bits)
   if got!=want:
    assert compare.invoke(fs[0],mode,v,bits)==compare.invoke(fs[2],mode,v,bits)==compare.invoke(fs[4],mode,v,bits)==compare.invoke(fs[6],mode,v,bits)==want
    if valid:
     if mode==0:assert cs[1][0](v)==want
     elif mode==1:assert cs[1][1](v,bits)==want
     else:assert cs[1 if mode==2 else 0][2](v,bits)==want
    if label in history['semantic_mutants']:
     h0=history['semantic_mutants'][label];assert (mode,v,bits,want,got)==tuple(h0[k] for k in ('mode','value','bits','expected','observed'))
    controls.append(dict(variant=tag,name=label,mode=mode,value=v,bits=bits,expected=want,observed=got,graph=m));break
  else:raise AssertionError(label)
 guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',ROOT/'tests/linux_integer_hash_copied_values_v1_stack.c','-o',guard,'-ldl');gg=[]
 for so in paths:
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==history['actual_protected_thread'];gg.append(dict(variant=so.stem,result=g))
 duplicate=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate.so'),str(d/'old0.o'),str(d/'inline0.o')],capture_output=True);assert duplicate.returncode and b'multiple definition' in duplicate.stderr
 report=dict(status='PASS_ORDINARY_SUPPLIED_INTEGER_PRODUCT_INLINE_WIDE_RING',scope='Only anonymous supplied integer multiplier and slice values; no pointer, table, security data, device, process state or actual kernel.',source_old=ident(raw),source_direct=ident(mr),source_new=ident(nr),source_wide=ident(wr),proof_ring_basis=len(basis),compiler_sha256=COMP,analyzer_sha256=DEC,original_report_sha256=HIST,original_source_lock=ident(lock.read_bytes()),original_header=row,original_c=original,comparison=comparison,actual_HIA_calls=8*sum(counts),actual_original_C_calls=orig,actual_complete_graphs=meta,original_UB_controls=ub,source_controls=controls,real_guard_profiles=gg,duplicate_link_refusal=duplicate.returncode,historical_raw_admission_controls_NOT_REEXECUTED=history['gate_refusals'],mathematical_proof='Each prior canonical raw call has exact pure body: cast to u32 wrapping, multiply w fixed 1640531527 mod 2^32, zero extend to u64. Prior inline keeps the canonical raw operations; new wide inline uses the identical low32 modular product at each of the three sites (mod 2^32 commutes with multiplication). Public raw and LP64 full-width slice bodies remain identical; both original validity gates, XOR, high/low ordering, shift and invalid sentinel remain unchanged. No raw provider or default selection externally changed.',full_linux='HOLD')
 print(json.dumps(report,sort_keys=True,indent=2))
if __name__=='__main__':main()
