import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
old=srcs[-1];new=(P/'candidate.hepta').read_bytes()
# Preserve original full C and true i386 fixture construction exactly.
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';libgcc=R/'hk_times_values_20261224/deps/usr/lib/gcc/x86_64-linux-gnu/14/32/libgcc.a'
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/polynomial_locked/include/linux/math.h'),str(repo),str(cc),str(qemu),str(libgcc)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,base,cnames,norm,common,model,macro=[orig[x] for x in ('M','base','names','norm','common','model','macro')]
# Independent repeated-work identity over 64 kind pairs, fixed typed promotion and arbitrary representative bits.
proof_cases=0
for a,b,x,y in itertools.product(range(8),range(8),range(32),range(32)):
 ck=common(a,b);xx=norm(ck,norm(a,x));yy=norm(ck,norm(b,y))
 flag,e=model(a,b,x,y)
 if flag==0:
  xx2=norm(ck,norm(a,x));yy2=norm(ck,norm(b,y));assert (xx,yy)==(xx2,yy2)
  rem=(abs(xx)%abs(yy))*(-1 if xx<0 else 1);assert ((xx-rem)&M)==e
 proof_cases+=1
def f(l,n,k):
 z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
def load(lib):
 l=C.CDLL(str(lib));return [f(l,'native_linux_rounddown_mixed_flags_v1',4),f(l,'native_linux_rounddown_mixed_value_v1',4)]
mutations=[(b'int.sub.wrap(rv,rem)',b'int.add.wrap(rv,rem)',(0,0,5,3),1,3),(b'branch badmin minbad() good()',b'branch badmin good() minbad()',(6,6,2**31,M),0,4)]
staged=[];mutres=[];neg=[]
for cold in (1,2):
 d=P/f'cold{cold}';oo=[d/f'{i}.o' for i in range(5)]
 for arm,s,objects in [('old',old,oo),('new',new,oo[:-1]+[d/'new.o'])]:
  for j,(a,b,args,idx,want) in enumerate(mutations+([(b'branch signed smod(kk,kxv,kyv) umod(kk,kxv,kyv)',b'branch signed smod(kk,kxv,kxv) umod(kk,kxv,kyv)', (0,0,5,3),1,3)] if arm=='new' else [])):
   assert a in s;raw=s.replace(a,b,1);o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=objects[:-1]+[o];lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in srcs[:-1]+[raw]));assert proof['engineering_pass']==26,(arm,cold,j)
   staged.append((lib,idx,args,want,proof,arm,cold,j))
  for idx in range(4):
   res=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing{idx}.so'),*map(str,objects[:idx]+objects[idx+1:])],capture_output=True);assert res.returncode!=0
   neg.append({'cold':cold,'arm':arm,'omitted':idx,'exit':res.returncode})
for lib,idx,args,want,proof,arm,cold,j in staged:
 got=load(lib)[idx](*args);assert got!=want
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);c=d/'ref.c';c.write_text(base);libs=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=d/f'c{i}.so';S.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rng=random.Random(1281);digest=hashlib.sha256();counts={0:0,2:0,4:0};target=[];negative=0;raw=bytearray()
edges=[0,1,2,3,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M-1,M]
for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
 cs=[f(l,cnames[i],2) for l in libs]
 for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(128)]):
  flag,e=model(a,b,x,y);counts[flag]+=1
  assert all(F(a,b,x,y)==flag and V(a,b,x,y)==e for F,V in fs)
  if flag==0:
   assert all(z(x,y)==e for z in cs)
   if norm(a,x)<0 or norm(b,y)<0:negative+=1
   if j%34==0:target.append((i,x,y,e))
  digest.update(f'{a},{b},{x},{y},{flag},{e}\n'.encode());raw.extend(struct.pack('<6Q',a,b,x,y,flag,e))
for a,b in [(8,0),(0,8),(M,0),(8,M)]:
 for F,V in fs:assert F(a,b,M,M)==1 and V(a,b,M,M)==0
 raw.extend(struct.pack('<6Q',a,b,M,M,1,0))
ctr=[]
for name,expr in [('zero','p0_0(9,0)'),('min32','p6_6(2147483648ULL,4294967295ULL)'),('min64','p7_7(9223372036854775808ULL,18446744073709551615ULL)')]:
 cp=d/(name+'.c');cp.write_text(base+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
 S.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
 r=S.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
 ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
tar+='typedef uint64_t(*F)(uint64_t,uint64_t);static F fn[]={'+','.join(cnames)+'};\n'
tar+='struct row {uint32_t i; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
prof=[]
for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
 cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
 S.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
 hd=S.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
 rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
assert counts[0]==history['defined_rows'] and counts[2]==history['zero_divisor_undefined'] and counts[4]==history['signed_min_remainder_undefined'] and negative==history['defined_negative_operand_rows'] and digest.hexdigest()==history['transcript_sha256'] and ctr==history['strict_original_ubsan'] and len(target)==history['true_i386_c_same_hia_rows'] and prof==history['i386_profiles']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'counts':counts,'defined_negative_operand_rows':negative,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'total_rows_including_invalid_kinds':len(raw)//48,'invalid_kind_rows':4,'independent_reuse_proof_cases':proof_cases,'original_C_profiles':['O0','O2','O2 UBSan'],'original_C_source_sha256':sha(base.encode()),'original_macro_sha256':sha(macro.encode()),'original_UBSan_controls':ctr,'true_i386_rows':len(target),'i386_profiles':prof,'native_graphs':4,'mutants':mutres,'missing_providers':neg},indent=2))
