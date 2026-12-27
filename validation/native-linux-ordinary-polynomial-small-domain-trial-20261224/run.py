#!/usr/bin/env python3
"""Full historical ordinary supplied polynomial corpus; original and both alternatives."""
import argparse,ctypes as C,hashlib,json, pathlib,struct,subprocess as S,sys,tempfile
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
sys.path.insert(0,str(root/'tests'))
import test_linux_polynomial_calc_v1_native as old
import test_linux_polynomial_linked_v1_native as linked
from test_linux_int_pow_v1_native import sha,run,PIN,ERR
D=linked.D
def bind(path,name):
 f=getattr(C.CDLL(str(path)),name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 return f
def build(cc,raw,path):
 linked.object_file(cc,raw,path)
 return sha(path.read_bytes())
def link(path,objs,name):
 run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
 assert not run(['nm','-u',path]).strip() and '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
 return bind(path,name)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=P);ap.add_argument('--build',required=True,type=P)
 a=ap.parse_args();cc=a.compiler.resolve();assert sha(cc.read_bytes())==PIN
 lock=linked.verify_lock();a.build.mkdir(parents=True,exist_ok=True)
 historical=json.loads((root/'validation/native-linux-polynomial-calc-v1-20261224/receipt.json').read_text())
 with tempfile.TemporaryDirectory(dir=a.build.resolve()) as name:
  t=P(name);sn='native_linux_polynomial_calc_v1';ln='native_linux_polynomial_calc_linked_v1'
  s=(here/'candidate.hepta').read_bytes();l=(here/'linked.hepta').read_bytes()
  old_s=(root/lock['prior_candidate']['path']).read_bytes();old_l=(root/'src/linux_polynomial_calc_linked_v1.hepta').read_bytes()
  d,f=[(root/i['path']).read_bytes() for i in lock['dependencies']]
  obj={};ids={}
  for key,raw in [('standalone',s),('linked',l),('old_standalone',old_s),('old_linked',old_l),('div',d),('old_frac',f)]:
   op=t/(key+'.o');cold=t/(key+'-cold.o');ids[key]=build(cc,raw,op);assert build(cc,raw,cold)==ids[key];obj[key]=op
  assert ids['old_standalone']==lock['prior_candidate']['object_sha256'] and ids['div']==lock['dependencies'][0]['object_sha256'] and ids['old_frac']==lock['dependencies'][1]['object_sha256']
  assert not run(['nm','-u',obj['standalone']]).strip()
  assert set(run(['nm','-u',obj['linked']]).decode().split()[1::2])=={D}
  sites=run(['readelf','-Wr',obj['linked']]).decode()
  assert sites.count('R_X86_64_PLT32')==sites.count(D)==2
  routes=[]
  old_sfn=link(t/'old_s.so',[obj['old_standalone']],sn)
  old_lfn=link(t/'old_l.so',[obj['div'],obj['old_frac'],obj['old_linked']],ln)
  routes.extend([old_sfn,old_lfn])
  previous=root/'validation/native-linux-polynomial-buffer-stack-candidate-20261224'
  oldalt_s=(previous/'candidate.hepta').read_bytes();oldalt_l=(previous/'linked.hepta').read_bytes()
  for key,raw,symbol,dep in [('v22_standalone',oldalt_s,sn,[]),('v22_linked',oldalt_l,ln,[obj['div']])]:
   prior_obj=t/(key+'.o');ids[key]=build(cc,raw,prior_obj)
   assert ids[key]==(('162c8961ef66eadaef002ccf8334038d1f7f7fde435b216b0cef0a61d2b39447') if key.endswith('standalone') else '35a39ec25bb1d35a2ed6e5db320504d73b3ba75b665aa85c11e585ab69445ab2')
   routes.append(link(t/(key+'.so'),[*dep,prior_obj],symbol))
  for key,symbol,items in [('standalone',sn,[obj['standalone']]),('linked',ln,[obj['div'],obj['linked']])]:
   p=t/(key+'.so');q=t/(key+'-cold.so');rev=t/(key+'-reverse.so')
   routes.extend([link(p,items,symbol),link(q,[t/(x.stem+'-cold.o') for x in items],symbol),link(rev,list(reversed(items)),symbol)])
   assert p.read_bytes()==q.read_bytes()
  miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(t/'missing.so'),str(obj['linked'])],capture_output=True)
  assert miss.returncode!=0 and D.encode() in miss.stderr
  wrong=l.replace(D.encode()+b'(i64,i64)',D.encode()+b'(i64,u64)')
  assert wrong!=l and S.run([str(cc)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
  refs=old.c_refs(t);digest=hashlib.sha256();guard=bytearray();good=bad=malformed=0
  def record(row,want,il=None,ol=8):
   p=old.payload(row);guard.extend(struct.pack('<4Qq',len(p),len(p) if il is None else il,ol,want[0],want[1] or 0));guard.extend(p)
  for j,row in enumerate(linked.corpus()):
   want=old.model(*row)
   for i,fn in enumerate(routes):
    assert old.call(fn,row,skew=j%8)==want,(i,row,want)
   if want[0]==0:
    assert all(old.original(c,row)==want[1] for c in refs),row;good+=1
   else:assert want==(old.ERANGE,None);bad+=1
   digest.update(old.payload(row)+struct.pack('<Qq',want[0],want[1] or 0));record(row,want)
  assert digest.hexdigest()==historical['transcript_sha256']
  assert good==historical['valid_c_defined_rows'] and bad==historical['undefined_arithmetic_rows']
  ub=old.original_undefined_controls(t)
  malformed_rows=[(1,1,[]),(1,1,[(65,1,1,1),old.ZERO]),(1,1,[(1,1,1,1)]),(1,1,[old.ZERO,old.ZERO]),(1,1,[(1,1,1,1)]*64+[old.ZERO]),(1,1,[(1<<32,1,1,1),old.ZERO])]
  for row in malformed_rows:
   for fn in routes:assert old.call(fn,row)==(ERR,None)
   malformed+=1;record(row,(ERR,None))
  fixed=(5,1,[(1,1,1,1),old.ZERO])
  for il in (0,15,16,31,47,48,49,63,79,80,81,96,112):
   for ol in (0,1,7,8,9,16):
    if(il,ol)==(80,8):continue
    for fn in routes:assert old.call(fn,fixed,il,ol)==(ERR,None)
    malformed+=1;record(fixed,(ERR,None),il,ol)
  # Signed32 common-domain proof boundaries; exact original mathematical
  # oracle and actual old/new machine code on both sides, including d=0.
  edge=[-(1<<31)-1,-(1<<31),-(1<<31)+1,-1,0,1,(1<<31)-2,(1<<31)-1,1<<31,old.MIN,old.MAX]
  divisors=[old.MIN,-(1<<31),-2,-1,0,1,2,(1<<31)-1,old.MAX]
  extra=extra_defined=extra_undefined=0
  for x in edge:
   for a0 in edge:
    for d0 in divisors:
     for degree in (1,2):
      row=(x,1,[(degree,a0,d0,1),old.ZERO]);want=old.model(*row)
      for fn in routes:assert old.call(fn,row)==want
      if want[0]==0:
       assert all(old.original(c,row)==want[1] for c in refs);extra_defined+=1
      else:assert want==(old.ERANGE,None);extra_undefined+=1
      record(row,want);extra+=1
  assert extra==extra_defined+extra_undefined
  # Two simultaneous invalidity cases verify shape precedence and no writes.
  for row in [(1,1,[(1,1,0,1),(65,5,0,1),old.ZERO]),(1,1,[(0,old.MIN,1,-1),old.ZERO])]:
   assert old.model(*row)==(ERR,None)
   for fn in routes:assert old.call(fn,row)==(ERR,None)
   malformed+=1;record(row,(ERR,None))
  mutations=[
   (b'max:u64 = const() {"value":4294967295}',b'max:u64 = const() {"value":18446744073709551615}',(old.MAX,1,[(1,3,2,1),old.ZERO])),
   (b'branch dcheck smallcheck(a,x,d) no()',b'branch dcheck no() smallcheck(a,x,d)',(1,1,[(1,3,2,1),old.ZERO])),
   (b'frac:i64 = int.div.checked(rprod,d)',b'frac:i64 = int.div.checked(qprod,d)',(3,1,[(2,1,2,1),old.ZERO])),
   (b'limit:u64 = const() {"value":64}',b'limit:u64 = const() {"value":65}',(1,1,[(65,1,1,1),old.ZERO])),
   (b'up:bool = compare.le(a,sum)',b'up:bool = compare.le(sum,a)',(1,1,[(0,1,1,1)])),
   (b'notmin:bool = compare.ne(a,minval)',b'notmin:bool = compare.eq(a,minval)',(-1,1,[(1,7,1,1),old.ZERO])),
   (b'shift:u64 = const() {"value":8}',b'shift:u64 = const() {"value":7}',(1,1,[(0,256,1,1)])),
  ]
  okmut=0
  for key,raw,symbol,dep in [('standalone',s,sn,[]),('linked',l,ln,[obj['div']])]:
   for j,(before,after,row) in enumerate(mutations):
    assert raw.count(before)==1,(key,j)
    o=t/(key+'-mut-'+str(j)+'.o');build(cc,raw.replace(before,after),o)
    fn=link(o.with_suffix('.so'),[*dep,o],symbol)
    assert old.call(fn,row)!=old.model(*row),(key,j,row)
    okmut+=1
  olddiv=b'fn native_linux_div64_s64_scalar_v1(n:i64,d:i64) -> (i64) effects(trap) entry(start)\nblock start(n:i64,d:i64)\n  q:i64 = int.div.checked(n,d)'
  assert d.count(olddiv)==1
  mut=t/'mut-div.o';build(cc,d.replace(olddiv,olddiv.replace(b'int.div.checked',b'int.add.wrap')),mut)
  fn=link(mut.with_suffix('.so'),[mut,obj['linked']],ln);row=(0,2,[(0,7,0,1)])
  assert old.call(fn,row)!=old.model(*row)
  (a.build/'guard-rows.bin').write_bytes(guard)
  rec={'status':'PASS','compiler_sha256':PIN,'source_hashes':{sn:sha(s),ln:sha(l)},'object_sha256':ids,'guard_rows':good+bad+malformed+extra,'extra_signed32_edge_rows':extra,'extra_defined':extra_defined,'extra_undefined':extra_undefined,'guard_rows_sha256':sha(guard),'valid_c_defined_rows':good,'undefined_arithmetic_rows':bad,'undefined_no_write_calls':bad*len(routes),'malformed_no_write_rows':malformed,'actual_native_arms':len(routes),'original_ubsan_controls':ub,'new_compiled_mutants_detected':okmut+1,'actual_typed_relocations':{D:2},'missing_and_wrong_type_provider_refused':True,'old_c_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'original_rounding_counterexample':historical['original_rounding_counterexample'],'transcript_sha256':digest.hexdigest(),'historical_original_transcript_exact':True,'production_integration':False}
 (a.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
