import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
old=srcs[-1];new=(P/'candidate.hepta').read_bytes()
histc=json.loads((P/'original-c-receipt.json').read_text());assert histc['transcript_sha256']==history['old_transcript_sha256']
sys.argv=[str(P/'original-c-run.py'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/minmax.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(P/'linux_minmax_values_scalar_v1.hepta'),str(cc)]
orig={};exec(compile((P/'original-c-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-c-run.py'),'exec'),orig)
M,base,norm,model,macro,header=[orig[x] for x in ('M','base','norm','model','macro','header')]
# Independent exact normalization idempotence, each low width's entire 16-bit raw range and boundary 64 words.
proof_cases=0
for k in range(9):
 for x in itertools.chain(range(65536),[1<<31,(1<<32)-1,1<<32,1<<63,M,1<<63|1]):
  assert norm(k,norm(k,x)&M)==norm(k,x);proof_cases+=1
oldnames=['native_linux_min_t_value_v1','native_linux_max_t_value_v1','native_linux_min3_value_v1','native_linux_max3_value_v1','native_linux_min_not_zero_value_v1','native_linux_clamp_t_value_v1']
newnames=[n.replace('_v1','_linked_v1') for n in oldnames]
def f(l,n,k):
 z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
def funcs(l,ns):return [f(l,n,4 if i in (2,3,5) else 3) for i,n in enumerate(ns)]
def ev(fs,k,a,b,c):return [z(k,a,b,c) if i in (2,3,5) else z(k,a,b) for i,z in enumerate(fs)]
standalone=[(b'branch less finish(aa) finish(bb)',b'branch less finish(bb) finish(aa)',0,[0,2,9],2),(b'branch belowhi further(kind,v,l) done(h)',b'branch belowhi further(kind,v,l) done(v)',5,[0,20,3,10],10),(b'branch leftzero finish(bb) nonzero(kind,aa,bb)',b'branch leftzero finish(aa) nonzero(kind,aa,bb)',4,[7,0,19],19)]
staged=[];neg=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}';oo=[d/f'{i}.o' for i in range(5)]
 for arm,s,objects in [('old',old,oo),('new',new,oo[:-1]+[d/'new.o'])]:
  # Original standalone mutations preserved on complete graph and separate canonical provider mutation.
  specs=[(3,srcs[3].replace(a,b,1),i,args,want,'standalone') for a,b,i,args,want in standalone]
  assert all(a in srcs[3] for a,b,i,args,want in standalone)
  a=b'compare.le(signbit,sl)';b=b'compare.lt(signbit,sl)';assert a in srcs[2]
  specs.append((2,srcs[2].replace(a,b,1),0,[4,128,0],M-127,'provider'))
  if arm=='new':
   for name,idx,args,want in [('min3',2,[0,1,2,3],1),('max3',3,[0,3,1,2],3)]:
    m=re.search(rb'^fn native_linux_'+name.encode()+rb'_value_linked_v1\(.*?^end$',s,re.M|re.S);assert m
    a=b'branch picka done(aa) done(iv)';b=b'branch picka done(iv) done(aa)';assert a in m.group(0)
    raw=s[:m.start()]+m.group(0).replace(a,b,1)+s[m.end():];specs.append((4,raw,idx,args,want,'candidate'))
   a=b'branch less finish(cx) finish(cy)';b=b'branch less finish(cy) finish(cx)';assert a in s
   specs.append((4,s.replace(a,b,1),4,[0,1,9],1,'candidate'))
  for j,(which,raw,idx,args,want,case) in enumerate(specs):
   o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=objects[:];objs[which]=o;lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   sc=srcs[:-1]+[s];sc[which]=raw;proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in sc));assert proof['engineering_pass']==30,(arm,cold,j)
   staged.append((lib,idx,args,want,proof,arm,cold,j,case))
  missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing.so'),*map(str,objects[:2]+objects[3:])],capture_output=True);assert missing.returncode!=0
  neg.append({'cold':cold,'arm':arm,'missing_promotion_exit':missing.returncode})
for lib,idx,args,want,proof,arm,cold,j,case in staged:
 l=C.CDLL(str(lib));oo=funcs(l,oldnames);nn=funcs(l,newnames)
 if case=='provider':
  assert oo[0](*args)==want and nn[0](*args)==0 and oo[0](8,1,2)==nn[0](8,1,2)==1
  got=nn[0](*args)
 else:
  got=(oo if case=='standalone' else nn)[idx](*args);assert got!=want
 mutres.append({'cold':cold,'arm':arm,'index':j,'case':case,'got':got,'want':want,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);(d/'linux').mkdir(exist_ok=True);(d/'minmax.h').write_bytes(header.read_bytes())
(d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
(d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32; typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
(d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
c=d/'ref.c';c.write_text(base);refs=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=d/f'c{i}.so';r=S.run(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(c),'-o',str(out)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:];refs.append(C.CDLL(str(out)))
groups=[]
for cold in (1,2):
 for arm in ('old','new'):
  l=C.CDLL(str(P/f'{arm}{cold}.so'));groups.append((funcs(l,oldnames),funcs(l,newnames)))
rng=random.Random(7612);rows=0;inverted=0;digest=hashlib.sha256();raw=bytearray()
for k in range(9):
 width=8<<(k&3);mask=(1<<width)-1
 edge=[0,1,2,127,128,255,256,mask,mask-1,1<<(width-1),(1<<(width-1))-1,2**63,M]
 items=list(itertools.product(edge,repeat=3))+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(12000)]
 labels=['min_t','max_t','min','max','min3','max3','min_not_zero','clamp_t','clamp','clamp_val']
 original=[[f(l,'c_'+n+'_'+str(k),3) for n in labels] for l in refs]
 for a,b,c in items:
  m=model(k,a,b,c);e=[m[0],m[1],m[0],m[1],m[2],m[3],m[4],m[5],m[5],m[5]]
  assert all([z(a,b,c) for z in fs]==e for fs in original)
  assert all(ev(oo,k,a,b,c)==ev(nn,k,a,b,c)==m for oo,nn in groups)
  inverted+=norm(k,b)>norm(k,c);rows+=1;digest.update(f'{k},{a},{b},{c},{m}\n'.encode());raw.extend(struct.pack('<10Q',k,a,b,c,*m))
compneg=[]
for snippet in ['long bad(int x,unsigned int y){return min(x,y);}','long bad(unsigned int x){return clamp_t(unsigned int,x,9,2);}']:
 q=d/'bad.c';q.write_text('#include "minmax.h"\n'+snippet)
 r=S.run(['gcc','-std=gnu2x','-O2','-I',str(d),'-c',str(q),'-o',str(d/'bad.o')],capture_output=True,text=True);assert r.returncode!=0 and ('signedness error' in r.stderr or 'greater than high limit' in r.stderr)
 compneg.append({'snippet':snippet,'compile_rejected':True})
assert compneg==histc['compiletime_type_gate_shim_controls'] and rows==histc['rows']==history['rows'] and inverted==histc['inverted_dynamic_clamp_rows'] and digest.hexdigest()==histc['transcript_sha256']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':rows,'inverted_dynamic_clamp_rows':inverted,'original_C_macros_per_row':10,'original_C_profiles':histc['profiles'],'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'original_C_source_sha256':sha(base.encode()),'normalization_idempotence_proof_cases':proof_cases,'original_compiler_refusals':compneg,'native_graphs':4,'mutants':mutres,'missing_provider':neg},indent=2))
