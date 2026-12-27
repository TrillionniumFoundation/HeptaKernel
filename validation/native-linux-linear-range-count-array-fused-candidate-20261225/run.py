"""Actual cold three-object graphs using a single constant-presence specialization."""
import pathlib,sys,subprocess,tempfile,hashlib,re,struct,json,statistics,ctypes
P=pathlib.Path(__file__).resolve().parent
B=P.parent/'native-linux-linear-range-smallgraph-paired-cost-20261225'
s={'__file__':str(B/'run.py')}
exec(compile((B/'run.py').read_text().split('with tempfile.TemporaryDirectory(dir=')[0],str(B/'run.py'),'exec'),s)
R,root,other,C,k,historical,meta,sc,ar,sha,run=(s[x] for x in ('R','root','other','C','k','historical','meta','sc','ar','sha','run'))
rawnew=(P/'candidate.hepta').read_bytes();assert sha(rawnew)=='c19ec8933e31b60ad7fbbdfdebb99340d63cb015ba3ec87b0d3c50b5bb75bb0d'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);graphs={};abi=[];stack=[];guards=[]
 def link(obs,p):
  run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*obs,'-o',p)
  assert not run('nm','-u',p).strip()
 def obj(src,p):p.write_bytes(run(C,input=src,env={'PATH':''}));return p
 def records(p):
  x=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(x),p,d/'copy.o');b=x.read_bytes();v,n,st=struct.unpack_from('<QQQ',b,8);assert b[:8]==b'HIALVW01' and v==1 and st==320
  return [b[32+i*st:32+(i+1)*st] for i in range(n)]
 def exports(rs):return sorted(r for r in rs if struct.unpack_from('<Q',r)[0]==2)
 dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
 assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 st=dec.read_text().replace("ins.append((int(m[1],16),len(raw),m[3],operand))","if m[3] in ('setge','setle'):\n            assert (raw.hex(),operand)==({'setge':'0f9dc0','setle':'0f9ec0'}[m[3]],'%al')\n        ins.append((int(m[1],16),len(raw),m[3],operand))").replace("'setg','setl','setle'","'setg','setl','setle','setge'")
 scope={'__file__':str(dec)};exec(compile(st,str(dec),'exec'),scope)
 scope['NAMES']={a['name'] for m in historical['native']['objects'] for a in m['abi'] if a['kind']==2}
 allfn=sum(len(re.findall(rb'^fn ',(root/'src'/ (name+'.hepta')).read_bytes(),re.M)) for name,_,_ in k.SOURCES)
 for i,order in ((1,'forward'),(2,'reverse')):
  t=d/str(i);t.mkdir();b=k.native_build(C,t);assert b==historical['native'];graphs['old',i]=t/f'linear-{order}.so'
  o=[t/(n+'.o') for n,_,_ in k.SOURCES];a=obj(rawnew,t/'fused.o')
  assert sha(a.read_bytes())=='201c95e9f941f9f700972dc87ba3604c8fa3135b30c40373e9519c1115a287be'
  oldrec=records(o[2]);newrec=records(a);assert len(oldrec)==2 and len(newrec)==1 and exports(oldrec)==newrec
  rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',p))) for p in o[:2]+[a]];assert rel==[0,3,0],rel
  lib=t/'fused.so';oo=o[:2]+[a];link(oo if i==1 else oo[::-1],lib);graphs['new',i]=lib
  abi.append({'order':order,'old_object':sha(o[2].read_bytes()),'new_object':sha(a.read_bytes()),'export_exact_sha':sha(newrec[0]),'PLT32':rel,'elf':sha(lib.read_bytes())})
  for knd in ('old','new'):
   z=scope['analyze'](graphs[knd,i],allfn);assert z['engineering_pass']==9;stack.append({'kind':knd,'order':order,'proof':z})
  if i==1:
   broken=rawnew.replace(b'onea:u32 = const() {"value":1}',b'onea:u32 = const() {"value":2}');assert broken!=rawnew
   wrong=obj(broken,t/'wrong.o');badlib=t/'wrong.so';link(o[:2]+[wrong],badlib);f=ar.native(badlib);assert f(0,0,0,0,1)==2;mutant=sha(wrong.read_bytes())
   # Retain scalar division dependency; the specialized count-array itself needs no missing callee.
   fail=subprocess.run(['ld','-shared','--no-undefined',str(o[1]),str(a),'-o',str(t/'missing-div.so')],capture_output=True);assert fail.returncode!=0
 refs={}
 for idx,name in enumerate(('copied','count_array')):
  t=other/f'tests/fixtures/linux_linear_range_{name}_values_v1'
  src=d/(name+'.c')
  extra=b'\nuint64_t paired_array(uint32_t l,uint32_t h,uint32_t j,uint32_t k,uint64_t n){if(n>2)__builtin_trap();return original_value(l,h,j,k,n);}\n' if idx else b''
  src.write_bytes((t/'oracle.c').read_bytes()+extra)
  for prof,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   lib=d/(name+prof+'.so');run('cc','-shared','-fPIC','-I'+str(t),*flags,src,'-o',lib);refs[idx,prof]=lib
 nfs=[sc.native(x) for x in graphs.values()];afs=[ar.native(x) for x in graphs.values()]
 cs=[sc.oracle(refs[0,p]) for p in ('O0','O2','UBSan')];ca=[ar.oracle(refs[1,p]) for p in ('O0','O2','UBSan')]
 raw=bytearray();arr=bytearray();defined=[];counts={'defined':0,'adapter':0,'signed_ub':0}
 for op,row in sc.cases():
  ok,want=sc.model(op,row);assert all(sc.invoke(fn,op,row)==want for fn in nfs)
  if ok:assert all(f(op,*row)==want for f in cs)
  raw.extend(struct.pack('<7Q',op,*row,want))
 for row in ar.cases():
  kind,want=ar.model(row);assert all(f(*row)==want for f in afs)
  if kind=='defined':assert all(f(*row)==want for f in ca);defined.append((*row,want))
  counts[kind]+=1;arr.extend(struct.pack('<6Q',*row,want))
 assert sha(raw)==meta[0]['comparison']['corpus_sha256'] and sha(arr)==meta[1]['comparison']['corpus_sha256']
 assert counts=={'defined':21636,'adapter':12,'signed_ub':1891}
 for idx,name,data in [(0,'copied',raw),(1,'count_array',arr)]:
  f=d/(name+'.bin');f.write_bytes(data);exe=d/(name+'guard');guard=other/f'tests/linux_linear_range_{name}_values_v1_stack.c';run('cc','-O2','-pthread',guard,'-ldl','-o',exe)
  for (kind,i),lib in graphs.items():
   out=json.loads(run(exe,lib,f));assert out==meta[idx]['actual_protected_thread'];guards.append({'kind':kind,'cold':i,'guard':out})
 run('cc','-O2',B/'bench.c','-ldl','-o',d/'bench')
 data=b''.join(struct.pack('<6Q',*row) for row in defined);blocks=[]
 for pair in [('old','new'),('C','new')]:
  for order in [pair+pair[::-1],pair[::-1]+pair]:
   obs=[]
   for arm in order:
    lib=refs[1,'O2'] if arm=='C' else graphs[arm,1];n='paired_array' if arm=='C' else 'native_linux_linear_range_count_array2_value_v1'
    z=list(map(int,run(d/'bench',lib,n,6,input=data).split()));assert z[0]==128*sum(r[5] for r in defined)%2**64;obs.append([arm,*z])
   blocks.append({'pair':pair,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'sources':historical['native']['objects'],'new_source':sha(rawnew),'abi':abi,'stack':stack,'guards':guards,'scalar_corpus':sha(raw),'array_corpus':sha(arr),'counts':counts,'compiled_mutant':mutant,'actual_wrong_count':2,'missing_div_rejection':fail.returncode,'cost':blocks,'timed_calls':len(blocks)*4*128*len(defined)},indent=2))
