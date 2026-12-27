import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','srcs','names','history','blob'):globals()[n]=g[n]
old=srcs[-1];new=(P/'candidate.hepta').read_bytes()
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/polynomial_locked/include/linux/math.h'),str(repo),str(P/'linux_mult_frac32_scalar_v1.hepta'),str(cc),str(qemu)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,MIN,MAX,base,signed,norm,trunc,model,rows=[orig[x] for x in ('M','MIN','MAX','base','signed','norm','trunc','model','rows')]
# Exact quotient/remainder identity independently exhaust all 8-bit unsigned and signed pairs, excluding zero and MIN/-1 for signed.
proof={'unsigned':0,'signed':0}
for x,d in itertools.product(range(256),range(1,256)):
 q=x//d;r=x-q*d;assert 0<=r<d and q*d+r==x;proof['unsigned']+=1
for x,d in itertools.product(range(-128,128),range(-128,128)):
 if d==0 or (x==-128 and d==-1):continue
 q=trunc(x,d);r=x-q*d;assert abs(r)<abs(d) and (r==0 or (r<0)==(x<0)) and q*d+r==x;proof['signed']+=1
ns=['native_linux_mult_frac_u32_scalar_v1','native_linux_mult_frac_i32_wrap_scalar_v1','native_linux_mult_frac_i32_domain_ok_v1','native_linux_mult_frac_i32_strict_ok_v1']
def f(l,n,t,ret):
 a=getattr(l,n);a.argtypes=[t]*3;a.restype=ret;return a
def load(lib):
 l=C.CDLL(str(lib));return [f(l,ns[0],C.c_uint32,C.c_uint32),f(l,ns[1],C.c_int32,C.c_int32),f(l,ns[2],C.c_int32,C.c_bool),f(l,ns[3],C.c_int32,C.c_bool)]
mutsets=[];neg=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}';oo=[d/f'{i}.o' for i in range(3)]
 for arm,s,objects in [('old',old,oo),('new',new,oo[:-1]+[d/'new.o'])]:
  a=b'int.mul.wrap(q,n)';b=b'int.add.wrap(q,n)';assert a in s;specs=[(s.replace(a,b,1),0,(6,7,2),21)]
  if arm=='new':
   for fn,anchor,idx,args,want in [('u32_scalar',b'int.sub.wrap(wide,product)',0,(5,1,3),1),('i32_wrap_scalar',b'int.sub.wrap(wide,product)',1,(5,1,3),1),('i32_strict_ok',b'int.sub.wrap(xx,product)',3,(MAX,MAX,MAX),True)]:
    m=re.search(rb'^fn native_linux_mult_frac_'+fn.encode()+rb'_v1\(.*?^end$',s,re.M|re.S);assert m and anchor in m.group(0)
    raw=s[:m.start()]+m.group(0).replace(anchor,anchor.replace(b'int.sub.wrap',b'int.add.wrap'),1)+s[m.end():];specs.append((raw,idx,args,want))
  for j,(raw,idx,args,want) in enumerate(specs):
   o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));objs=objects[:-1]+[o];lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
   pr=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in srcs[:-1]+[raw]));assert pr['engineering_pass']==12,(arm,cold,j)
   mutsets.append((lib,idx,args,want,pr,arm,cold,j))
  for idx in range(2):
   t=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing{idx}.so'),*map(str,objects[:idx]+objects[idx+1:])],capture_output=True);assert t.returncode!=0
   neg.append({'cold':cold,'arm':arm,'omitted':idx,'exit':t.returncode})
for lib,idx,args,want,pr,arm,cold,j in mutsets:
 got=load(lib)[idx](*args);assert got!=want,(arm,cold,j)
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':pr['engineering_pass']})
# Isolated actual native zero-divisor trap at the identical first quotient call, only after full strict.
traps=[]
for cold in (1,2):
 for arm in ('old','new'):
  for idx,typ in [(0,'c_uint32'),(1,'c_int32')]:
   lib=P/f'{arm}{cold}.so';r=S.run([sys.executable,'-c',f'import ctypes,sys,resource;resource.setrlimit(resource.RLIMIT_CORE,(0,0));f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.{typ}]*3;f.restype=ctypes.{typ};f(7,2,0)',str(lib),ns[idx]],capture_output=True)
   assert r.returncode==-4,(arm,cold,idx,r.returncode);traps.append({'cold':cold,'arm':arm,'entry':ns[idx],'exit':r.returncode})
d=P/'refs';d.mkdir(exist_ok=True);c=d/'ref.c';c.write_text(base);refs=[]
for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fwrapv','-fsanitize=undefined','-fno-sanitize-recover=all'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=d/f'c{i}.so';S.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)]);refs.append(C.CDLL(str(so)))
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rs=[[f(l,'uf',C.c_uint32,C.c_uint32),f(l,'sf',C.c_int32,C.c_int32)] for l in refs]
vrows=0;strictrows=0;zero=0;sdivbad=0;uwrap=0;swrap=0;digest=hashlib.sha256();target_rows=[];raw=bytearray()
for i,row in enumerate(rows):
 x,n,dv=row;u,v,valid,strict=model(*row);srow=tuple(map(signed,row))
 if dv:
  q=x//dv;r=x-q*dv;assert q*dv<=x and r==x%dv
  if valid:
   sx,sn,sd=srow;q=trunc(sx,sd);r=sx-q*sd;assert abs(q*sd)<=abs(sx) and abs(r)<abs(sd) and (not r or (r<0)==(sx<0))
 for gg in fs:
  assert gg[2](*srow)==valid and gg[3](*srow)==strict
  if u is not None:assert gg[0](*row)==u
  if valid:assert gg[1](*srow)==v
 raw.extend(struct.pack('<7I',*row,0 if u is None else u,0 if v is None else v&M,int(valid),int(strict)))
 if u is None:zero+=1;continue
 assert all(gg[0](*row)==u for gg in rs);uwrap+=u!=(x*n//dv)&M
 if valid:
  assert all(gg[1](*srow)==v for gg in rs[:3]);vrows+=1
  if strict:assert rs[3][1](*srow)==v;strictrows+=1
  swrap+=not strict
 else:sdivbad+=1
 digest.update(struct.pack('<6I',*row,u,0 if v is None else v&M,int(valid)+2*int(strict)))
 if i%7==0 or row in [(2**31,M,M),(2**31-1,2,1),(2**31-1,2,2)]:target_rows.append((*row,u,0 if v is None else v&M,int(valid),int(strict)))
controls=[]
for name,args in [('sf',(MIN,1,-1)),('sf',(MAX,2,1)),('sf',(MAX,MAX,MAX-1)),('uf',(7,2,0))]:
 types='c_int32' if name=='sf' else 'c_uint32'
 rr=S.run([sys.executable,'-c',f'import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.{types}]*3;f.restype=ctypes.{types};print(f(*(int(x) for x in sys.argv[3:])))',str(d/'c3.so'),name,*map(str,args)],capture_output=True,text=True)
 assert rr.returncode!=0 and 'runtime error' in rr.stderr
 controls.append({'symbol':name,'diagnostic':rr.stderr.split('runtime error:',1)[1].strip()})
table='\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"real i386");\nstruct row {uint32_t x,n,d,u,s,valid,strict;};\nstatic const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'U' for v in r)+'},\n' for r in target_rows)+'};\n'
runner='''
static int all(void){for(uint32_t i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];
 if(uf(p->x,p->n,p->d)!=p->u)return 1;
 if(p->valid && (!STRICT || p->strict) && (uint32_t)sf(p->x,p->n,p->d)!=p->s)return 2;
 }return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
target=[]
for name,flags,st in [('O0_wrap',['-O0','-fwrapv'],0),('O2_wrap',['-O2','-fwrapv'],0),('O2_defined',['-O2'],1),('bad',['-O2','-fwrapv'],0)]:
 p=d/(name+'.c');p.write_text('#define STRICT '+str(st)+'\n'+base+table+(runner if name!='bad' else runner.replace('!=p->u','!=p->u+1U',1)));exe=d/name
 rr=S.run(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(p),'-o',str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
 hdr=S.check_output(['readelf','-Wh',str(exe)],text=True);assert 'ELF32' in hdr and 'Intel 80386' in hdr
 res=S.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert res.returncode==(1 if name=='bad' else 0)
 target.append({'profile':name,'actual_elf_sha256':sha(exe.read_bytes()),'qemu_exit':res.returncode,'unsigned_rows':len(target_rows),'signed_rows':sum(r[6] if st else r[5] for r in target_rows)})
assert len(rows)==history['rows'] and zero==history['zero_divisor_guard_rows'] and sdivbad==history['signed_domain_refused_rows'] and vrows==history['signed_wrap_defined_rows'] and strictrows==history['signed_strict_defined_rows'] and swrap==history['signed_wrap_only_rows'] and uwrap==history['unsigned_actual_vs_ideal_split_round_divergences'] and digest.hexdigest()==history['transcript_sha256'] and controls==history['strict_ubsan_failures'] and target==history['true_i386_c']['profiles']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':len(rows),'zero_rows':zero,'signed_domain_extra_refused':sdivbad,'signed_wrap_rows':vrows,'signed_strict_rows':strictrows,'signed_wrap_only_rows':swrap,'unsigned_vs_ideal_divergences':uwrap,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'independent_small_width_proof_cases':proof,'original_C_source_sha256':sha(base.encode()),'original_C_profiles':['O0 wrap','O2 wrap','O2 wrap UBSan','O2 strict UBSan'],'original_UBSan_controls':controls,'true_i386_profiles':target,'native_graphs':4,'mutants':mutres,'missing_providers':neg,'native_zero_divisor_traps':traps},indent=2))
