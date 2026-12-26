import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','old','history','blob'):globals()[n]=g[n]
new=(P/'candidate.hepta').read_bytes()
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(P/'old.hepta'),str(cc)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,base,lim=orig['M'],orig['base'],orig['lim']
# Independent source sign canonical regions disjoint for allowed kinds; exhaust full 16-bit low words plus sign boundaries.
proof=0
for i in range(9):
 lo,hi=lim(i);bitslo=lo&M
 assert lo==0 or hi<bitslo
 for bits in itertools.chain(range(65536),[max(0,hi-1),hi,min(M,hi+1),max(0,bitslo-1),bitslo,min(M,bitslo+1),M]):
  pos=bits<=hi;neg=lo!=0 and bits>=bitslo;assert not(pos and neg)
  for j in range(9):
   dlo,dhi=lim(j);oldfit=2 if not(pos or neg) else int((dlo==0 or bits<(dlo&M)) if neg else (bits>dhi))
   newfit=int(bits>dhi) if pos else (int(dlo==0 or bits<(dlo&M)) if neg else 2)
   assert oldfit==newfit;proof+=1
def f(lib,n,argtypes,restype=C.c_uint64):
 z=getattr(lib,n);z.argtypes=argtypes;z.restype=restype;return z
def load(lib):
 l=C.CDLL(str(lib));return [f(l,'native_linux_type_max_bits_v1',[C.c_uint64]),f(l,'native_linux_type_min_bits_v1',[C.c_uint64]),f(l,'native_linux_type_overflows_value_v1',[C.c_uint64]*3)]
mutants=[(b'compare.lt(nv,nlo)',b'compare.gt(nv,nlo)',(M,7,4),0),(b'compare.gt(pv,phi)',b'compare.ge(pv,phi)',(255,0,0),0),(b'bone:u64 = const() {"value":1}\n  ret(bone)\nblock ordinary',b'bone:u64 = const() {"value":2}\n  ret(bone)\nblock ordinary',(2,0,8),1)]
staged=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}'
 for arm,s in [('old',old),('new',new)]:
  for j,(a,b,args,want) in enumerate(mutants+([(b'branch positive positive_bound(cb,cd) check_negative(cb,cs,cd)',b'branch positive check_negative(cb,cs,cd) positive_bound(cb,cd)',(5,0,0),0),(b'lo:u64 = call(dn) {"function":"native_linux_type_min_bits_v1"}',b'lo:u64 = call(dn) {"function":"native_linux_type_max_bits_v1"}',(M,7,0),1)] if arm=='new' else [])):
   assert a in s;raw=s.replace(a,b,1);o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib)
   pr=st.analyze(lib,len(re.findall(rb'^fn ',raw,re.M)));assert pr['engineering_pass']==3,(arm,cold,j)
   staged.append((lib,args,want,pr,arm,cold,j))
for lib,args,want,pr,arm,cold,j in staged:
 got=load(lib)[2](*args);assert got!=want,(arm,cold,j)
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':pr['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);c=d/'test.c';c.write_text(base);profiles=[];strict=None;orig_ub=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fwrapv','-fsanitize=undefined','-fno-sanitize-recover=all'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 o=d/f'c{i}.so';r=S.run(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(o)],capture_output=True);assert r.returncode==0,r.stderr.decode()[-2000:]
 if i==3:strict=C.CDLL(str(o));strict_path=o
 else:profiles.append(C.CDLL(str(o)))
for sym in ('min_6','min_7'):
 r=S.run([sys.executable,'-c','import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.restype=ctypes.c_uint64;print(f())',str(strict_path),sym],capture_output=True,text=True);assert r.returncode==0
 orig_ub.append({'symbol':sym,'strict_ubsan_exit':r.returncode,'actual':int(r.stdout)})
fs=[load(P/f'{arm}{cold}.so') for cold in (1,2) for arm in ('old','new')]
for i in range(9):
 lo,hi=lim(i);assert all((g[1](i),g[0](i))==(lo&M,hi) for g in fs)
 for l in profiles+[strict]:assert (f(l,f'min_{i}',[])(),f(l,f'max_{i}',[])())==(lo&M,hi)
count=0;variable=0;constexpr=0;rows=hashlib.sha256();randomizer=random.Random(795);raw=bytearray()
for i,j in itertools.product(range(9),repeat=2):
 lo,hi=lim(i);a,b=lim(j);vals={lo,hi,*range(max(lo,-5),min(hi,5)+1)}
 for n in (a,b,lo,hi):vals.update(x for x in range(n-2,n+3) if lo<=x<=hi)
 vals.update(randomizer.randint(lo,hi) for _ in range(1024))
 cf=[f(l,f'c_{i}_{j}',[C.c_uint64],C.c_bool) for l in profiles+[strict]]
 vf=[f(l,f'v_{i}_{j}',[C.c_uint64],C.c_bool) for l in profiles+[strict]] if j!=8 else []
 for v in sorted(vals):
  exp=int(v<a or v>b);bits=v&M
  assert all(g[2](bits,i,j)==exp for g in fs)
  assert all(c(bits)==exp for c in cf);constexpr+=1
  assert all(c(bits)==exp for c in vf);variable+=bool(vf)
  rows.update(f'{i},{j},{v},{exp}\n'.encode());count+=1;raw.extend(struct.pack('<4Q',bits,i,j,exp))
bad=[]
for i in range(9):
 for v in [0,1,2,127,128,255,256,65535,65536,2**32-1,2**32,2**63-1,2**63,M]:
  lo,hi=lim(i)
  if not (v<=hi or (lo<0 and v>=lo&M)):bad.append((v,i,0))
bad.extend((v,i,j) for v,i,j in [(0,9,0),(0,0,9),(M,M,0),(M,0,M)])
for x in bad:
 assert all(g[2](*x)==2 for g in fs);raw.extend(struct.pack('<4Q',*x,2))
assert count==history['rows'] and constexpr==history['constexpr_branch_numeric_rows'] and variable==history['variable_branch_rows'] and len(bad)==history['invalid_encoding_refusals'] and orig_ub==history['actual_original_strict_ubsan_signed_min_controls'] and rows.hexdigest()==history['transcript_sha256']
(P/'rows.bin').write_bytes(raw);(P/'bounds.bin').write_bytes(b''.join(struct.pack('<3Q',k,lim(k)[0]&M,lim(k)[1]) for k in range(9)))
print(json.dumps({'original_rows':count,'constexpr_rows':constexpr,'variable_rows':variable,'original_C_profiles':history['actual_c_profiles'],'original_signed_min_strict_controls':orig_ub,'original_macro_correction':history['correction'],'original_transcript':rows.hexdigest(),'rows_sha256':sha(raw),'bounds_sha256':sha((P/'bounds.bin').read_bytes()),'original_C_source_sha256':sha(base.encode()),'original_bounds_checks':18,'invalid_encoding_refusals':len(bad),'independent_partition_proof_cases':proof,'native_graphs':4,'mutants':mutres},indent=2))
