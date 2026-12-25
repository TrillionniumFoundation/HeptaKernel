import pathlib,sys,json,tempfile,re
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,srcs,pins,idx,sha,run,st,total,cc=[g[n] for n in ('R','H','repo','srcs','pins','idx','sha','run','st','total','cc')]
base=json.loads((P/'baseline.json').read_text());assert min(r['old_over_C'] for r in base['costs'])>1
source=srcs[-1]
old=b'''block signedhalf(sy:u64)
  aa:i64 = int.cast(sy) {"mode":"wrap"}
  two:i64 = const() {"value":2}
  q:i64 = call(aa,two) {"function":"native_linux_div64_s64_scalar_v1"}
  bits:u64 = int.cast(q) {"mode":"wrap"}
  ret(bits)
'''
new=b'''block signedhalf(sy:u64)
  aa:i64 = int.cast(sy) {"mode":"wrap"}
  sone:i64 = const() {"value":1}
  szero:i64 = const() {"value":0}
  negative:bool = compare.lt(aa,szero)
  branch negative bias(aa,sone) shift_half(aa,sone)
block bias(bv:i64,bo:i64)
  corrected:i64 = int.add.wrap(bv,bo)
  jump shift_half(corrected,bo)
block shift_half(hv:i64,ho:i64)
  q:i64 = int.shr.checked(hv,ho)
  bits:u64 = int.cast(q) {"mode":"wrap"}
  ret(bits)
'''
imp=b'import native_linux_div64_s64_scalar_v1(i64,i64) -> (i64) effects(trap)\n';assert source.count(old)==1 and source.count(imp)==1
candidate=source.replace(old,new).replace(imp,b'');assert candidate.replace(new,old).replace(b'import native_linux_div_u64_scalar_v1',imp+b'import native_linux_div_u64_scalar_v1')==source;(P/'candidate.hepta').write_bytes(candidate)
for n in [-2**63,-2**63+1,-7,-5,-3,-2,-1,0,1,2,3,5,7,2**63-1]:assert ((n+(n<0))>>1)==((-((-n)//2)) if n<0 else n//2)
out=[];objs=[]
with tempfile.TemporaryDirectory(dir='/tmp') as td:
 d=pathlib.Path(td)
 for i in (1,2):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins]
  o=d/f'new{i}.o';o.write_bytes(run(cc,input=candidate,env={'PATH':''}));objs.append(sha(o.read_bytes()))
  def abi(o):
   p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),o,d/'copy.o');return p.read_bytes()
  ob,nb=abi(oo[-1]),abi(o);assert len(ob)==len(nb)+320
  # All existing fixed records (including exports) are exactly preserved.
  obrs=[ob[j:j+320] for j in range(32,len(ob),320)];nbrs=[nb[j:j+320] for j in range(32,len(nb),320)]
  badidx=next(j for j,x in enumerate(obrs) if b'native_linux_div64_s64_scalar_v1\0' in x);assert badidx==6 and obrs[:6]==nbrs[:6]
  assert [(i,a,b) for i,(a,b) in enumerate(zip(ob[:32],nb[:32])) if a!=b]==[(16,8,7)]
  assert [(i,a,b) for i,(a,b) in enumerate(zip(obrs[7],nbrs[6])) if a!=b]==[(296,9,8)]
  oldrel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x))) for x in oo];newobs=oo[:-1]+[o];newrel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x))) for x in newobs];assert oldrel[:-1]==newrel[:-1] and oldrel[-1]==newrel[-1]+1 and b'native_linux_div64_s64_scalar_v1' not in run('nm','-u',o)
  lib=P/f'new{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(newobs if i==1 else newobs[::-1]),'-o',lib);proof=st.analyze(lib,total)
  out.append({'cold':i,'sha256':sha(lib.read_bytes()),'abi_sha256':sha(nb),'removed_import_record':badidx,'original_plt32':oldrel,'candidate_plt32':newrel,'static':proof})
 assert objs[0]==objs[1]
 print(json.dumps({'source_sha256':sha(candidate),'object_sha256':objs[0],'strict_all':all(x['static']['engineering_pass']==len(st.NAMES) for x in out),'results':out},indent=2))
