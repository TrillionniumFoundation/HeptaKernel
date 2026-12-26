import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','old','new','caller','history','blob'):globals()[n]=g[n]
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(R/'hk_math_values_20261224/type_fit_ref/compiler_types.h'),str(repo),str(P/'caller.hepta'),str(cc),str(qemu)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,base,lim,literals,names=[orig[x] for x in ('M','base','lim','literals','names')]
ns=['native_linux_overflows_type_projection_v1','native_linux_castable_type_projection_v1']
def f(l,n,k,ret=C.c_uint64):
 z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=ret;return z
def load(lib):return [f(C.CDLL(str(lib)),n,4) for n in ns]
staged=[];neg=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}';co=d/'caller.o'
 for arm,s in [('old',old),('new',new)]:
  p=d/f'{arm}.o';missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'{arm}-missing.so'),str(co)],capture_output=True);assert missing.returncode!=0
  neg.append({'cold':cold,'arm':arm,'missing_provider_exit':missing.returncode,'no_invocation':True})
  a=b'compare.gt(pv,phi)';b=b'compare.ge(pv,phi)';assert a in s
  raw=s.replace(a,b,1);o=d/f'{arm}-mut.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));lib=d/f'{arm}-mut.so';objs=[co,o];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
  proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in (caller,raw)));assert proof['engineering_pass']==5
  staged.append((lib,proof,arm,cold))
for lib,proof,arm,cold in staged:
 of,cast=load(lib);got=cast(1,0,0,255);bypass=cast(0,0,0,255);assert got==0 and bypass==1
 mutres.append({'cold':cold,'arm':arm,'literal_expected':1,'literal_actual_wrong':got,'variable_identity_bypass':bypass,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);c=d/'ref.c';c.write_text(base);refs=[]
for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=d/f'c{i}.so';r=S.run(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:];refs.append(C.CDLL(str(so)))
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
assert all(f(l,'collision_probe',1,C.c_bool)(255)==False for l in refs)
assert all(OF(0,0,4,255)==1 for OF,CAST in fs)
rows=0;digest=hashlib.sha256();rng=random.Random(901);target_rows=[];raw=bytearray()
for a,b in itertools.product(range(9),repeat=2):
 lo,hi=lim(a);dl,dh=lim(b)
 vals=[lo,hi,max(lo,min(hi,0)),max(lo,min(hi,1))]+[rng.randint(lo,hi) for _ in range(1200)]
 cf=[f(l,f'cast_{a}_{b}',1,C.c_bool) for l in refs];ov=[f(l,f'ov_{a}_{b}',1,C.c_bool) for l in refs] if b!=8 else []
 for i,v in enumerate(vals):
  bits=v&M;overflow=int(v<dl or v>dh);identity=int(a==b)
  assert all(z(bits)==identity for z in cf)
  if ov:assert all(z(bits)==overflow for z in ov)
  for OF,CAST in fs:
   assert CAST(0,a,b,bits)==identity and CAST(1,a,b,bits)==1-overflow and OF(0,a,b,bits)==OF(1,a,b,bits)==(3 if b==8 else overflow)
  raw.extend(struct.pack('<6Q',0,a,b,bits,3 if b==8 else overflow,identity));raw.extend(struct.pack('<6Q',1,a,b,bits,3 if b==8 else overflow,1-overflow))
  rows+=1;digest.update(f'{a},{b},{v},{overflow},{identity}\n'.encode())
  if i%100==0:target_rows.append((a*9+b,bits,identity,overflow))
for a,b,bits,overflow in literals:
 for OF,CAST in fs:assert CAST(1,a,b,bits)==1-overflow and OF(1,a,b,bits)==(3 if b==8 else overflow)
 raw.extend(struct.pack('<6Q',1,a,b,bits,3 if b==8 else overflow,1-overflow))
compneg=[]
for literal in (False,True):
 p=d/'bad.c';p.write_text(base+('int bad(void){return overflows_type(1,_Bool);}' if literal else 'int bad(int x){return overflows_type(x,_Bool);}'))
 r=S.run(['gcc','-std=gnu11','-O2','-c',str(p),'-o',str(d/'bad.o')],capture_output=True,text=True);assert r.returncode!=0 and 'boolean' in r.stderr.lower()
 compneg.append({'literal':literal,'compile_rejected':True})
for OF,CAST in fs:
 assert CAST(2,0,0,0)==2 and OF(0,9,0,0)==2
 assert CAST(1,0,0,256)==2 and OF(1,0,0,256)==2
 assert CAST(0,0,0,M)==1
extras=[(2,0,0,0,2,2),(0,9,0,0,2,2),(1,0,0,256,2,2),(0,0,0,M,2,1),(0,0,4,255,1,0)]
for m,a,b,bits,e1,e2 in extras:
 assert all((OF(m,a,b,bits),CAST(m,a,b,bits))==(e1,e2) for OF,CAST in fs)
 raw.extend(struct.pack('<6Q',m,a,b,bits,e1,e2))
# Use the exact original target C construction (including loop spelling) rather than transcription.
origtext=(P/'original-run.py').read_text();ta=origtext.index(' target=base+');tb=origtext.index(' profiles=[]',ta)
target_source='\n'.join(line[1:] if line.startswith(' ') else line for line in origtext[ta:tb].splitlines())
target_globals={'base':base,'names':names,'target_rows':target_rows,'itertools':itertools}
exec(compile(target_source,'original-C-target-only','exec'),target_globals);target=target_globals['target']
assert sha(target.encode())=='547e5c58de34c9734b5020bbc49ed785912b54ac284a48339514946844a18b59'
profiles=[]
for name,flags in [('O2',['-O2','-fwrapv']),('bad',['-O2','-fwrapv'])]:
 p=d/(name+'.c');p.write_text(target if name!='bad' else target.replace('!=p->c','!=p->c+1U',1));exe=d/name
 rr=S.run(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(p),'-o',str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
 hdr=S.check_output(['readelf','-Wh',str(exe)],text=True);assert 'ELF32' in hdr and 'Intel 80386' in hdr
 rr=S.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert rr.returncode==(1 if name=='bad' else 0)
 profiles.append({'name':name,'actual_elf_sha256':sha(exe.read_bytes()),'qemu_exit':rr.returncode,'rows':len(target_rows)})
assert rows==history['rows'] and digest.hexdigest()==history['transcript_sha256'] and len(literals)==history['constant_literal_profiles'] and compneg==history['outer_bool_compile_rejections'] and profiles==history['actual_i386_profiles']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':rows,'literal_compiler_assertion_profiles':len(literals),'extra_guard_controls':len(extras),'guard_rows':len(raw)//48,'rows_sha256':sha(raw),'original_transcript':digest.hexdigest(),'original_C_profiles':['O0 wrap','O2 wrap','O2 strict UBSan'],'original_C_source_sha256':sha(base.encode()),'original_BOOL_compile_rejections':compneg,'original_lexical_capture':history['original_identifier_capture_observation'],'original_collision_probe_C_false_all':True,'explicit_candidate_projection_lexical_case_value_true_all':True,'original_i386_profiles':profiles,'native_graphs':4,'mutants':mutres,'missing_provider':neg},indent=2))
