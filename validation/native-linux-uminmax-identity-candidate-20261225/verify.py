import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
old=srcs[-1];new=(P/'candidate.hepta').read_bytes()
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sys.argv=[str(P/'original-run.py'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/minmax.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(repo),str(cc),str(qemu)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,base,cnames,normalize,converted,model,macro,h=[orig[x] for x in ('M','base','names','normalize','converted','model','macro','h')]
# Conversions produce full u64 words; the original final kind=3 normalization is identity.
proof_cases=0
for k in range(9):
 for x in itertools.chain(range(65536),[1<<31,(1<<32)-1,1<<32,(1<<63)-1,1<<63,M]):
  a=converted(k,x);assert 0<=a<=M and normalize(3,a)==a;proof_cases+=1
def fn(l,n,k):
 z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
def load(lib):return fn(C.CDLL(str(lib)),'native_linux_uminmax_value_v1',5)
mutants=[(b'4294967295',b'18446744073709551615',(1,4,0,255,1),model(1,4,0,255,1)),(b'branch ismin minimum(aa,bb) maximum(aa,bb)',b'branch ismin maximum(aa,bb) minimum(aa,bb)',(0,0,0,1,2),1)]
staged=[];neg=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}';oo=[d/f'{i}.o' for i in range(5)]
 for arm,s,objects in [('old',old,oo),('new',new,oo[:-1]+[d/'new.o'])]:
  for j,(a,b,args,want) in enumerate(mutants+([(b'compare.lt(ma,mb)',b'compare.lt(mb,ma)',(0,0,0,1,2),1),(b'compare.lt(xb,xa)',b'compare.lt(xa,xb)',(1,0,0,1,2),2)] if arm=='new' else [])):
   assert a in s;raw=s.replace(a,b,1);o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=objects[:-1]+[o];lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in srcs[:-1]+[raw]));assert proof['engineering_pass']==25,(arm,cold,j)
   staged.append((lib,args,want,proof,arm,cold,j))
  for idx in range(4):
   out=d/f'{arm}-missing{idx}.so';r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(out),*map(str,objects[:idx]+objects[idx+1:])],capture_output=True)
   optional=(arm=='new' and idx==3);assert (r.returncode==0)==optional
   neg.append({'cold':cold,'arm':arm,'omitted_index':idx,'exit':r.returncode,'link_only':True,'native_calls':0,'optional_provider_no_longer_called':optional})
for lib,args,want,proof,arm,cold,j in staged:
 got=load(lib)(*args);assert got!=want
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);(d/'linux').mkdir(exist_ok=True);(d/'minmax.h').write_bytes(h.read_bytes())
(d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
(d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
(d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
c=d/'ref.c';c.write_text(base);libs=[]
for i,f in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=d/f'c{i}.so';S.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*f,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rng=random.Random(992);digest=hashlib.sha256();rows=0;outside=0;target=[];raw=bytearray()
edges=[0,1,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M]
for i,(a,b) in enumerate(itertools.product(range(9),repeat=2)):
 cs=[fn(l,cnames[i],3) for l in libs]
 for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]):
  for m in range(2):
   e=model(m,a,b,x,y);assert all(f(m,x,y)==e for f in cs);assert all(f(m,a,b,x,y)==e for f in fs)
   rows+=1;outside+=normalize(a,x)<0 or normalize(b,y)<0
   digest.update(f'{m},{a},{b},{x},{y},{e}\n'.encode());raw.extend(struct.pack('<6Q',m,a,b,x,y,e))
   if j%40==0:target.append((i,m,x,y,e))
for m,a,b in [(2,0,0),(0,9,0),(0,0,9),(M,0,0)]:
 for f in fs:assert f(m,a,b,M,M)==0
 raw.extend(struct.pack('<6Q',m,a,b,M,M,0))
tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(cnames)+'};\n'
tar+='struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(r))+'},\n' for r in target)+'};\n'
tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
profile=[]
for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
 cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
 S.check_call(['gcc','-std=gnu2x','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
 hd=S.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
 rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');profile.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
assert rows==history['rows'] and outside==history['outside_documented_nonnegative_but_defined_rows'] and rows-outside==history['doc_nonnegative_rows'] and digest.hexdigest()==history['transcript_sha256'] and len(target)==history['true_i386_c_same_hia_rows'] and profile==history['i386_profiles']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':rows,'doc_nonnegative_rows':rows-outside,'outside_documented_nonnegative_but_defined_rows':outside,'invalid_kind_mode_rows':4,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'identity_conversion_proof_cases':proof_cases,'original_C_profiles':['O0','O2','O2 UBSan'],'original_C_source_sha256':sha(base.encode()),'true_i386_rows':len(target),'i386_profiles':profile,'native_graphs':4,'mutants':mutres,'missing_provider_link_only':neg},indent=2))
