import pathlib,sys,json,tempfile,ctypes
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
H,srcs,pins,idx,sha,run,st,total,cc,rows,orig,U64=[g[n] for n in ('H','srcs','pins','idx','sha','run','st','total','cc','rows','orig','U64')]
assert json.loads((P/'static.json').read_text())['strict_all'];new=(P/'candidate.hepta').read_bytes()
mutations=[(0,b'carry:bool = compare.lt(added,low)',b'carry:bool = compare.lt(low,added)',(4,U64,1,1,64)),(1,b'combined:u64 = bit.or(from_low,from_hi)',b'combined:u64 = bit.and(from_low,from_hi)',(0,U64,U64,0,31)),(2,b'masked:u64 = bit.and(fs,mask63)',b'masked:u64 = const() {"value":0}',(1,U64,U64,0,65)),(2,b'high_shift:bool = compare.le(es,bit32)',b'high_shift:bool = compare.le(bit32,es)',(3,1<<32,3,0,33)),(2,b'valid_native:bool = compare.le(ns,maxshift)',b'valid_native:bool = compare.lt(ns,maxshift)',(0,U64,U64,0,127))]
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as d:
 d=pathlib.Path(d);staged=[];oldobjs=[H/'ordinary_math_v23_independent_cold1/objects'/f'{i:02d}.o' for i in idx];newobj=d/'new.o';newobj.write_bytes(run(cc,input=new,env={'PATH':''}))
 for arm,ss,oo in [('old',srcs,oldobjs),('new',[new]+srcs[1:],[newobj]+oldobjs[1:])]:
  for j,(which,a,b,row) in enumerate(mutations+([(0,b'tlo:u64 = bit.and(t,mask)',b'tlo:u64 = bit.or(t,mask)',None)] if arm=='new' else [])):
   raw=ss[which];assert raw.count(a)==1;mut=raw.replace(a,b);o=d/f'{arm}{j}.o';o.write_bytes(run(cc,input=mut,env={'PATH':''}));l=d/f'{arm}{j}.so';graph=oo[:];graph[which]=o;run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*graph,'-o',l);proof=st.analyze(l,total);assert proof['engineering_pass']==len(st.NAMES);staged.append((arm,j,l,sha(o.read_bytes()),row))
 for arm,j,l,obj,row in staged:
  lib=ctypes.CDLL(str(l));f=lib.native_linux_wide_mul_shift_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];f.restype=ctypes.c_uint64
  if row is None:
   hi=getattr(lib,orig.HIGH);hi.argtypes=[ctypes.c_uint64]*3;hi.restype=ctypes.c_uint64
   r=next((a,b,c,(a*b+c)>>64,hi(a,b,c)) for k,a,b,c,s,v in rows if hi(a,b,c)!=(a*b+c)>>64)
   out.append({'arm':arm,'control':j,'high_witness':r,'object_sha256':obj,'strict_pass':len(st.NAMES)})
  else:
   actual=orig.checked(f,*row);want=orig.model(*row);assert actual!=want;out.append({'arm':arm,'control':j,'row':row,'expected':want,'observed':actual,'object_sha256':obj,'strict_pass':len(st.NAMES)})
print(json.dumps(out,indent=2))
