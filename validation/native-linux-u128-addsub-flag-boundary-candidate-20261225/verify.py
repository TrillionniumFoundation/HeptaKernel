import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
new=(P/'candidate.hepta').read_bytes()
# Independent finite-width exhaustive identity and 64-bit original rows below.
proof_cases=0
for w in range(1,6):
 mask=(1<<w)-1
 for add,ah,bh,carry in itertools.product((False,True),range(mask+1),range(mask+1),(False,True)):
  wide=ah+bh if add else ah-bh;h=wide&mask
  second=not 0<=h+(int(carry) if add else -int(carry))<=mask
  assert second==(carry and h==(mask if add else 0));assert (not 0<=wide+(int(carry) if add else -int(carry))<=mask)==((not 0<=wide<=mask) or second)
  proof_cases+=1
# Preserve exact original C source generator; headers exact original compiler and overflow macro locks.
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(repo),str(cc)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M=orig['M'];U=orig['U'];base=orig['base'];refs=[]
def f(l,n,k,rt=C.c_uint64,hasmode=True):
 z=getattr(l,n);z.argtypes=([C.c_bool]+[C.c_uint64]*(k-1)) if hasmode else [C.c_uint64]*k;z.restype=rt;return z
def load(lib):
 l=C.CDLL(str(lib));return [f(l,'native_linux_u128_addsub_low_v1',3),f(l,'native_linux_u128_addsub_high_v1',5),f(l,'native_linux_u128_addsub_flag_v1',5,C.c_bool)]
declarations=[]
mutants=[(b'branch add plus(a,b) minus(a,b)',b'branch add minus(a,b) plus(a,b)',1,(True,1,M,2,1),4),(b'r:u64 = call(high,c,add)',b'r:u64 = call(high,high,add)',1,(True,1,M,2,1),4),(b'overflow:bool = bool.or(first,second)',b'overflow:bool = bool.and(first,second)',2,(True,M,M,0,1),True)]
neg=[];mutsets=[]
for cold in (1,2):
 d=P/f'cold{cold}';oldobjs=[d/f'{i}.o' for i in range(4)]
 for arm,s,oo in [('old',srcs[-1],oldobjs),('new',new,oldobjs[:-1]+[d/'new.o'])]:
  for j,(a,b,idx,args,want) in enumerate(mutants+([(b'second:bool = bool.and(carry,boundary)',b'second:bool = bool.or(carry,boundary)',2,(True,0,0,M,0),False)] if arm=='new' else [])):
   assert s.count(a)==1;raw=s.replace(a,b);o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=oo[:-1]+[o];lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in srcs[:-1]+[raw]));assert proof['engineering_pass']==21,(arm,cold,j)
   mutsets.append((lib,idx,args,want,proof,arm,cold,j))
  for idx in range(3):
   t=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing{idx}.so'),*map(str,oo[:idx]+oo[idx+1:])],capture_output=True);assert t.returncode!=0
   neg.append({'cold':cold,'arm':arm,'omitted_index':idx,'exit':t.returncode})
# All 14 mutant full graphs passed original strict before any call.
mutres=[]
for lib,idx,args,want,proof,arm,cold,j in mutsets:
 got=load(lib)[idx](*args);assert got!=want
 mutres.append({'arm':arm,'cold':cold,'idx':j,'got':got,'want':want,'strict':proof['engineering_pass']})
refs=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 cp=P/f'c{i}.c';cp.write_text(base);so=P/f'c{i}.so';S.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
 l=C.CDLL(str(so));refs.append([f(l,'low',5),f(l,'high',5),f(l,'flag',5,C.c_bool)])
 assert [f(l,n,0,hasmode=False)() for n in ['maxlow','maxhigh','minlow','minhigh']]==[M,M,0,0]
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rng=random.Random(2901);edges=[0,1,2,2**31,2**32,2**63-1,2**63,M-1,M]
pairs=list(itertools.product(edges,repeat=4))+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]
digest=hashlib.sha256();rows=0;carry=[0,0];over=[0,0];firstonly=[0,0];secondonly=[0,0];raw=bytearray()
for ah,al,bh,bl in pairs:
 a=(ah<<64)|al;b=(bh<<64)|bl
 for add in (False,True):
  v=a+b if add else a-b;q=v&U;flag=not 0<=v<=U
  c=al+bl>M if add else al<bl
  hi=ah+bh if add else ah-bh;f1=not 0<=hi<=M;rawhi=hi&M
  hf=rawhi+int(c) if add else rawhi-int(c);f2=not 0<=hf<=M
  assert flag==(f1 or f2) and f2==(c and rawhi==(M if add else 0))
  idx=int(add);carry[idx]+=c;over[idx]+=flag;firstonly[idx]+=f1 and not f2;secondonly[idx]+=f2 and not f1
  expected=(q&M,q>>64,flag);args=(add,ah,al,bh,bl)
  assert all((f[0](add,al,bl),f[1](*args),f[2](*args))==expected for f in fs)
  assert all(tuple(f(*args) for f in ref)==expected for ref in refs);rows+=1
  raw.extend(struct.pack('<8Q',int(add),ah,al,bh,bl,*expected));digest.update(f'{idx},{ah},{al},{bh},{bl},{q},{int(flag)}\n'.encode())
assert rows==history['rows'] and digest.hexdigest()==history['transcript_sha256'] and carry==history['low_carry_borrow_rows_by_sub_add'] and over==history['overall_overflow_rows_by_sub_add'] and firstonly==history['high_primary_only_rows_by_sub_add'] and secondonly==history['high_carry_only_rows_by_sub_add']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':rows,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'new_independent_toy_proof_cases':proof_cases,'original_profiles':['O0','O2','O2 UBSan'],'original_C_source_sha256':sha(base.encode()),'count_by_sub_add':{'carry':carry,'over':over,'first_only':firstonly,'second_only':secondonly},'original_type_bounds_each_profile':4,'native_graphs':4,'mutants':mutres,'missing_providers':neg},indent=2))
