import pathlib,sys,json,hashlib,subprocess as S,tempfile,re,importlib.util,os
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert json.loads((P/'static.json').read_text())['strict_all']
# Original exact fixture definitions, only its previously qualified source lock and original C extraction.
g={'__file__':str(repo/'validation/native-linux-integer-overflow-buffer-stack-candidate-20261224/run.py'),'__name__':'fixture'};exec(compile((P/'original-run.py').read_text().split('\ndef main():')[0],str(P/'original-run.py'),'exec'),g)
for n in ('C','itertools','random','struct','U64','MIN','MAX','ERR','NAMES','checked','model','signed','refs','link','sha','run','HIGH','LOW'):
 globals()[n]=g[n]
old,caller,ad,new=[(P/p).read_bytes() for p in ('old0.hepta','caller.hepta','adapter.hepta','candidate.hepta')]
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in (old,caller,ad) for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==12
hist=json.loads((P/'original-receipt.json').read_text())
mut=[
 (1,b'overflow:bool = compare.lt(sum,a)',b'overflow:bool = compare.lt(a,sum)',(0,U64,1),False),
 (1,b'max_pos:u64 = const() {"value":9223372036854775807}',b'max_pos:u64 = const() {"value":9223372036854775808}',(6,1<<62,2),False),
 (1,b'nonnegative:bool = compare.le(zero,s)',b'nonnegative:bool = compare.lt(zero,s)',(3,7,0),False),
 (2,b'maxany:bool = bool.or(maxa,maxb)',b'maxany:bool = bool.and(maxa,maxb)',(9,U64,1),True),
 (0,b'block done(dh:u64)\n  ret(dh)',b'block done(dh:u64)\n  zero_bad:u64 = const() {"value":0}\n  ret(zero_bad)',(2,U64,2),False),
 (2,b'over:bool = compare.lt(q,da)',b'over:bool = compare.le(q,da)',(2,U64,1),True),
 (2,b'over:bool = compare.lt(limit,ca)',b'over:bool = compare.le(limit,ca)',(3,U64,0),True),
 (2,b'branch good shift(ha,hb) stored(ha)',b'branch good stored(ha) shift(ha,hb)',(3,7,2),True),
 (2,b'branch saturated max() compute(k,a,b)',b'branch saturated compute(k,a,b) max()',(8,U64,2),True)]
def ld(path,oo):run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*oo])
allmut=[];negative=[]
for cold in (1,2):
 for arm,p in [('old',old),('new',new)]:
  d=P/f'cold{cold}';oo=[d/('0.o' if arm=='old' else '3.o'),d/'1.o',d/'2.o'];sources=[p,caller,ad]
  mset=mut+([(0,b'tlo:u64 = bit.and(t,mask)',b'tlo:u64 = bit.or(t,mask)',None,False)] if arm=='new' else [])
  for j,(idx,a,b,row,buf) in enumerate(mset):
   s=sources[idx];assert s.count(a)==1;m=s.replace(a,b);o=d/f'{arm}-mut{j}.o';o.write_bytes(run([cc],input=m,env={'PATH':''}));objs=oo[:];objs[idx]=o;lib=d/f'{arm}-mut{j}.so';ld(lib,objs if cold==1 else objs[::-1]);sc=sources[:];sc[idx]=m
   proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in sc));allmut.append((lib,row,buf,proof,arm,cold,j));assert proof['engineering_pass']==12,(arm,cold,j)
  missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing.so'),str(oo[1]),str(oo[2])],capture_output=True);assert missing.returncode!=0 and HIGH.encode() in missing.stderr and LOW.encode() in missing.stderr
  wrong=caller.replace(HIGH.encode()+b'(u64,u64,u64)',HIGH.encode()+b'(u64,u64,u32)');assert wrong!=caller and S.run([str(cc)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
  negative.append({'arm':arm,'cold':cold,'missing_exit':missing.returncode,'wrong_type_rejected':True})
# Original mutants plus new carry mutant from prior independent high proof, only after full strict.
mutres=[]
for lib,row,buf,proof,arm,cold,j in allmut:
 l=C.CDLL(str(lib))
 if row is None:
  f=l.native_linux_wide_product_high_v1;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;got=f(1,1<<32,0);want=0
 else:
  k,a,b=row;want=model(k,a,b)
  if buf:
   f=l.native_linux_integer_overflow_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;got=checked(f,k,a,b);want=(0,want)
  else:
   f=getattr(l,NAMES[k]);f.argtypes=[C.c_int64 if 4<=k<=7 else C.c_uint64,C.c_int64 if 3<=k<=7 else C.c_uint64];f.restype=C.c_bool;got=f(signed(a) if 4<=k<=7 else a,signed(b) if 3<=k<=7 else b);want=bool(want[1])
 assert got!=want,(arm,cold,j,got,want)
 mutres.append({'arm':arm,'cold':cold,'index':j,'got':got,'expected':want,'strict':proof['engineering_pass'],'max_bound':max(v['old_engineering_formula_bytes'] for v in proof['entries'].values())})
# Full exact old row generator and all native C fixture checks. Both new cold and old cold actual.
def load(lib):
 l=C.CDLL(str(lib));fs=[]
 for k,n in enumerate(NAMES):
  f=getattr(l,n);f.argtypes=[C.c_int64 if 4<=k<=7 else C.c_uint64,C.c_int64 if 3<=k<=7 else C.c_uint64];f.restype=C.c_bool;fs.append(f)
 r=l.native_linux_check_shl_result_u64_v1;r.argtypes=[C.c_uint64,C.c_int64];r.restype=C.c_uint64
 a=l.native_linux_integer_overflow_values_v1;a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
 return fs,r,a
pairs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
refdir=P/'refs';refdir.mkdir(exist_ok=True);originals=refs(refdir)
rng=random.Random(0x0F10);edges={0,1,2,3,U64,U64-1,1<<63,(1<<63)-1}
for i in range(64):edges.update(v for v in ((1<<i)-1,1<<i,(1<<i)+1) if 0<=v<=U64)
edges=sorted(edges);shift_edges=sorted(set((s&U64) for s in [*range(-3,68),MIN,MAX,-(1<<32),1<<32]))
rows_by_mode=[0]*11;flags=[0]*11;digest=hashlib.sha256();guard=bytearray();cost=bytearray()
for k in range(11):
 rows=list(itertools.product(edges,shift_edges if k in (3,7) else edges))
 rows.extend((rng.getrandbits(64),rng.choice(shift_edges) if k in (3,7) and rng.randrange(2) else rng.getrandbits(64)) for _ in range(8000))
 for j,(a,b) in enumerate(rows):
  want=model(k,a,b);ca=signed(a) if 4<=k<=7 else a;cb=signed(b) if 3<=k<=7 else b
  for fs,wrap in originals:
   out=C.c_uint64(0);flag=fs[k](ca,cb,C.byref(out));assert(out.value,int(flag))==want
   if k in wrap:assert wrap[k](ca,cb)==want[0]
  for fs,shift,f in pairs:
   if k<8:
    assert fs[k](ca,cb)==bool(want[1])
    if k in (3,7):assert shift(a,cb)==want[0]
   assert checked(f,k,a,b,skew=j%8)==(0,want)
  rows_by_mode[k]+=1;flags[k]+=want[1]
  guard.extend(struct.pack('<8Q',k,a,b,24,16,0,*want));digest.update(struct.pack('<5Q',k,a,b,*want))
  if k in (2,6):cost.extend(struct.pack('<4Q',k,a,b,want[1]))
reject=[(11,1,2,24,16),(U64,1,2,24,16)]+[(0,1,2,il,ol) for il in (0,1,8,16,23,24,25,32) for ol in (0,1,8,15,16,17,24,32) if (il,ol)!=(24,16)]
for k,a,b,il,ol in reject:
 for _,_,f in pairs:assert checked(f,k,a,b,il,ol)==(ERR,None)
 guard.extend(struct.pack('<8Q',k,a,b,il,ol,ERR,0,0))
assert rows_by_mode==hist['valid_rows_by_mode'] and flags==hist['overflow_or_bad_shift_or_size_saturation_rows_by_mode'] and digest.hexdigest()==hist['transcript_sha256'] and sha(guard)==hist['guard_rows_sha256']
(P/'guard-rows.bin').write_bytes(guard);(P/'cost-rows.bin').write_bytes(cost)
print(json.dumps({'original_rows':sum(rows_by_mode),'rows_by_mode':rows_by_mode,'flags':flags,'transcript_sha256':digest.hexdigest(),'guard_sha256':sha(guard),'guard_rows':len(guard)//64,'refusals_each':len(reject),'original_C_profiles':['O0','O2','UBSan'],'original_C_source_sha256':sha(g['source_c']().encode()),'regular_native_graphs':len(pairs),'cost_rows':len(cost)//32,'mutants':mutres,'negative':negative},indent=2))
