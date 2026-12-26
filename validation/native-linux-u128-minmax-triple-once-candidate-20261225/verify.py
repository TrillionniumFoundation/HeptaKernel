import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
new=(P/'candidate.hepta').read_bytes();old=srcs[-1]
# Exhaustive independent small two-limb representation, incl ties and complete selection.
proof_cases=0
for w in range(1,3):
 mask=(1<<w)-1
 for a,b,c,m in itertools.product(range((mask+1)**2),range((mask+1)**2),range((mask+1)**2),(0,1)):
  bh,bl=b>>w,b&mask;ch,cl=c>>w,c&mask
  pickb=(bh<ch or (bh==ch and bl<cl)) if m==0 else (ch<bh or (ch==bh and cl<bl))
  mid=b if pickb else c
  ref=min(a,b,c) if m==0 else max(a,b,c)
  assert (min(a,mid) if m==0 else max(a,mid))==ref;proof_cases+=1
sys.argv=[str(P/'original-run.py'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/minmax.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(repo),str(cc)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,U,base,inv,macro,h=[orig[x] for x in ('M','U','base','inv','macro','h')]
syms=[('native_linux_u128_'+n+'_low_v1','native_linux_u128_'+n+'_high_v1') for n in ('min3','max3','clamp')]
def f(l,n,k):
 z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
def load(lib):
 l=C.CDLL(str(lib));return [[f(l,s,6) for s in pair] for pair in syms]
mutants=[(b'mode:u64 = const() {"value":0}',b'mode:u64 = const() {"value":1}',0,0,(0,1,0,2,0,3),1),(b'branch belowhi lower(ah,al,bh,bl) upper()',b'branch belowhi upper() lower(ah,al,bh,bl)',2,0,(0,2,0,1,0,3),2),(b'branch isvalue done(ah) other(pick,bh,ch)',b'branch isvalue done(al) other(pick,bh,ch)',2,1,(2,7,1,0,3,0),2)]
mutres=[];neg=[];staged=[]
for cold in (1,2):
 d=P/f'cold{cold}';oo=[d/'0.o',d/'1.o']
 for arm,s,objects in [('old',old,oo),('new',new,[oo[0],d/'new.o'])]:
  for j,(a,b,m,w,args,want) in enumerate(mutants+([(b'branch pickb choose(mode,ah,al,bh,bl) choose(mode,ah,al,ch,cl)',b'branch pickb choose(mode,ah,al,ch,cl) choose(mode,ah,al,bh,bl)',0,0,(0,3,0,1,0,2),1)] if arm=='new' else [])):
   assert a in s;raw=s.replace(a,b,1);o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=[objects[0],o];lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in (srcs[0],raw)));assert proof['engineering_pass']==9,(arm,cold,j)
   staged.append((lib,m,w,args,want,proof,arm,cold,j))
  missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing.so'),str(objects[1])],capture_output=True);assert missing.returncode!=0
  wrong=s.replace(b'native_linux_u128_minmax_low_v1(u64,u64,u64,u64,u64)',b'native_linux_u128_minmax_low_v1(u64,u64,u64,u64,u32)');assert wrong!=s
  mismatch=S.run([str(cc)],input=wrong,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
  neg.append({'cold':cold,'arm':arm,'missing_exit':missing.returncode,'typed_mismatch_exit':mismatch.returncode})
for lib,m,w,args,want,proof,arm,cold,j in staged:
 got=load(lib)[m][w](*args);assert got!=want,(arm,cold,j)
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);(d/'linux').mkdir(exist_ok=True);(d/'minmax.h').write_bytes(h.read_bytes())
(d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
(d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
(d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
def cso(n,code,flags):
 cp=d/(n+'.c');cp.write_text(code);so=d/(n+'.so');S.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(cp),'-o',str(so)]);return C.CDLL(str(so))
refs=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 l=cso('c'+str(i),base,flags);refs.append([f(l,'low',7),f(l,'high',7)])
il=cso('inverse_O0',inv,['-O0']);invf=[f(il,'low',2),f(il,'high',2)]
cp=d/'inverse_O2.c';cp.write_text(inv);r=S.run(['gcc','-std=gnu2x','-O2','-I',str(d),'-c',str(cp),'-o',str(d/'inverse.o')],capture_output=True,text=True);assert r.returncode!=0 and 'greater than high limit' in r.stderr
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rng=random.Random(571);edges=[0,1,2,3,M-1,M,2**64,2**64+1,2**100,2**127-1,2**127,U-1,U]
triples=list(itertools.product(edges,repeat=3))+[(rng.getrandbits(128),rng.getrandbits(128),rng.getrandbits(128)) for _ in range(2048)]
digest=hashlib.sha256();rows=0;inverse=0;raw=bytearray()
for a,b,c in triples:
 words=(a>>64,a&M,b>>64,b&M,c>>64,c&M)
 for m in (0,1,2):
  q=min(a,b,c) if m==0 else max(a,b,c) if m==1 else c if a>=c else b if a<=b else a
  e=(q&M,q>>64);assert all(tuple(z(*words) for z in f[m])==e for f in fs) and all(tuple(z(m,*words) for z in fr)==e for fr in refs)
  rows+=1;inverse+=m==2 and b>c;digest.update(f'{m},{a},{b},{c},{q}\n'.encode());raw.extend(struct.pack('<9Q',m,*words,*e))
for a in edges:
 b=2**100+1;c=2**100;words=(a>>64,a&M,b>>64,b&M,c>>64,c&M);q=c if a>=c else b
 e=(q&M,q>>64);assert tuple(z(a>>64,a&M) for z in invf)==e
 assert all(tuple(z(*words) for z in f[2])==e for f in fs)
 raw.extend(struct.pack('<9Q',2,*words,*e))
assert rows==history['rows'] and inverse==history['dynamic_reverse_clamp_rows'] and digest.hexdigest()==history['transcript_sha256'] and len(edges)==history['original_inverse_constant_O0_rows']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':rows,'dynamic_reverse_clamp_rows':inverse,'original_inverse_constant_O0_rows':len(edges),'original_inverse_constant_O2_exit':r.returncode,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'new_independent_toy_proof_cases':proof_cases,'original_C_profiles':['O0','O2','O2 UBSan'],'original_C_source_sha256':sha(base.encode()),'original_inverse_source_sha256':sha(inv.encode()),'native_graphs':4,'mutants':mutres,'negatives':neg},indent=2))
