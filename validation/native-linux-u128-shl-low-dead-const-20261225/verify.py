import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,ctypes as C,random,itertools,struct
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('run','sha','st','old','history','blob'):globals()[n]=g[n]
new=(P/'candidate.hepta').read_bytes()
# Partition proof across all meaningful boundary classes, including all 256 small low words.
M=(1<<64)-1
def model(k,s,ah,al):
 if k>1:return 1,0
 if s>127:return 12,al
 if s>=64:return 2,0
 q=al<<s;return (8 if ah or q>M else 0),q&M
def low_without_flag(k,s,al):
 if k>1:return 0
 if (k==1 and s>=1<<63) or s>127:return al
 if s>=64:return 0
 return (al<<s)&M
proof_cases=0
for k,s,ah,al in itertools.product((0,1,2,M),list(range(150))+[2**63-1,2**63,M],(0,1,M),list(range(256))+[1<<63,M]):
 flags,r=model(k,s,ah,al);assert r==low_without_flag(k,s,al);proof_cases+=1
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h'),str(repo),str(cc)]
orig={};exec(compile((P/'original-run.py').read_text().split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
base=orig['base'];assert M==orig['M']
def fn(l,n,rt=C.c_uint64):
 f=getattr(l,n);f.argtypes=[C.c_uint64]*4;f.restype=rt;return f
def load(lib):
 l=C.CDLL(str(lib));return [fn(l,'native_linux_u128_shl_check_flags_v1'),fn(l,'native_linux_u128_shl_check_low_v1')]
mutations=[(b'{"value":64}',b'{"value":63}',0,(0,63,0,1),0),(b'{"value":127}',b'{"value":126}',0,(0,127,0,1),2),(b'lost:bool = bool.or(lostlow,losthigh)',b'lost:bool = bool.and(lostlow,losthigh)',0,(0,1,1,3),8),(b'branch outside done(cl) shift(cs,cl)',b'branch outside done(zero) shift(cs,cl)',1,(0,128,0,3),3)]
staged=[];mutres=[]
for cold in (1,2):
 d=P/f'cold{cold}'
 for arm,s in [('old',old),('new',new)]:
  for j,(a,b,idx,args,want) in enumerate(mutations+([(b'result:u64 = int.shl.checked(sl,ss)',b'result:u64 = int.shr.checked(sl,ss)',1,(0,1,0,3),6)] if arm=='new' else [])):
   assert a in s;raw=s.replace(a,b,1);
   if arm=="new" and j==3:raw=raw.replace(b"  branch outside done(zero) shift(cs,cl)",b'  zero:u64 = const() {"value":0}\n  branch outside done(zero) shift(cs,cl)',1)
   o=d/f'{arm}-mut{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));lib=d/f'{arm}-mut{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib)
   proof=st.analyze(lib,len(re.findall(rb'^fn ',raw,re.M)));assert proof['engineering_pass']==2,(arm,cold,j)
   staged.append((lib,idx,args,want,proof,arm,cold,j))
for lib,idx,args,want,proof,arm,cold,j in staged:
 got=load(lib)[idx](*args);assert got!=want
 mutres.append({'cold':cold,'arm':arm,'index':j,'got':got,'want':want,'strict':proof['engineering_pass']})
d=P/'refs';d.mkdir(exist_ok=True);refs=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 cp=d/f'c{i}.c';cp.write_text(base);so=d/f'c{i}.so';S.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
 l=C.CDLL(str(so));refs.append([fn(l,'low'),fn(l,'high'),fn(l,'flag',C.c_bool)])
ub=[]
for i,args in enumerate([(0,64,0,0),(0,127,1,2),(1,65,0,1),(1,127,M,M)]):
 cp=d/f'ub{i}.c';cp.write_text(base+'\nint main(void){return flag('+','.join(str(v)+'ULL' for v in args)+');}\n')
 exe=d/f'ub{i}';S.check_call(['gcc','-std=gnu11','-O2','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
 r=S.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'shift exponent' in r.stderr
 ub.append({'args':args,'exit':r.returncode,'diagnostic':r.stderr.split('runtime error: ')[-1].strip()})
fs=[load(P/f'{arm}{i}.so') for i in (1,2) for arm in ('old','new')]
rng=random.Random(730);edges=[0,1,2,2**31,2**32,2**63-1,2**63,M-1,M];counts=[0,1,31,32,63,64,65,127,128,129,2**63-1,2**63,M]
rows=list(itertools.product(range(2),counts,edges,edges))+[(rng.randrange(2),rng.choice([rng.randrange(150),rng.getrandbits(64)]),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(8192)];rows+=list(itertools.product([2,3,M],counts,[0,M],[0,M]))
ct={k:0 for k in ['invalid_kind','ub_refusal','defined_invalid_count','defined_shift','lost_high','lost_low','defined_original']}
digest=hashlib.sha256();raw=bytearray()
for k,s,ah,al in rows:
 flags,r=model(k,s,ah,al);assert r==low_without_flag(k,s,al)
 if k>1:ct['invalid_kind']+=1
 elif s>127:ct['defined_invalid_count']+=1
 elif s>=64:ct['ub_refusal']+=1
 else:
  q=al<<s;ct['defined_shift']+=1;ct['lost_high']+=bool(ah);ct['lost_low']+=q>M
 assert all((f[0](k,s,ah,al),f[1](k,s,ah,al))==(flags,r) for f in fs)
 if not flags&3:
  assert all(tuple(f(k,s,ah,al) for f in ref)==(r,0,bool(flags&8)) for ref in refs);ct['defined_original']+=1
 digest.update(f'{k},{s},{ah},{al},{flags},{r}\n'.encode());raw.extend(struct.pack('<6Q',k,s,ah,al,flags,r))
assert len(rows)==history['rows'] and ct==history['counts'] and digest.hexdigest()==history['transcript_sha256']
assert json.loads(json.dumps(ub))==history['actual_ubsan_undefined_controls']
(P/'rows.bin').write_bytes(raw)
print(json.dumps({'original_rows':len(rows),'counts':ct,'original_transcript':digest.hexdigest(),'rows_sha256':sha(raw),'new_independent_partition_proof_cases':proof_cases,'original_C_profiles':['O0','O2','O2 UBSan'],'original_C_source_sha256':sha(base.encode()),'original_UBSan_controls':ub,'native_graphs':4,'mutants':mutres},indent=2))
