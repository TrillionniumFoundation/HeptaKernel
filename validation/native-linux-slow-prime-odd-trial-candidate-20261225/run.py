"""Original anonymous slow numeric predicate data; unchanged next and adapters."""
import pathlib,sys,hashlib,subprocess,tempfile,json,random,struct,statistics,math,importlib.util,ctypes,re
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
s={'__file__':str(P/'baseline.py')}
exec(compile((P/'baseline.py').read_text().split('with tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),s)
H,repo,C,old,predicate,nextrows,raw,sha,run,spec=(s[x] for x in ('H','repo','C','old','predicate','nextrows','raw','sha','run','spec'))
Q=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
assert sha(Q.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
indices=(18,68,69,70);pins=[spec[i] for i in indices];new=(P/'candidate.hepta').read_bytes()
assert sha(new)=='a6b3710e3aec093b1427b99cbcc00769dfc974e0485ea76a338cef26deafce02'
sources=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins]
assert all(sha(a)==p['source_sha256'] for a,p in zip(sources,pins))
assert new.split(b'fn native_linux_slow_next_prime_number_v1')[1]==sources[2].split(b'fn native_linux_slow_next_prime_number_v1')[1]
# Existing exact 32-bit corpus, no new search data.
sieve=[True]*65536;sieve[:2]=[False,False]
for p in range(2,256):
 if sieve[p]:sieve[p*p::p]=[False]*len(sieve[p*p::p])
ps=[i for i in range(2,65536) if sieve[i]]
def pred32(x):
 if x<=1:return x==1
 for p in ps:
  if p*p>x:break
  if x%p==0:return False
 return True
M=(1<<32)-1
def next32(x):
 while x<M:
  x+=1
  if pred32(x):break
 return x
rng=random.Random(7595);rows32=list(range(4096))+[rng.randrange(1<<18) for _ in range(2000)]+[M-i for i in range(32)]+[rng.getrandbits(32) for _ in range(64)]
t32=[(x,int(pred32(x)),next32(x)) for x in rows32]
assert sha(b''.join(struct.pack('<3I',*r) for r in t32))=='4a88494b6ea76d3854ae36ed1d2a6fc124c145b859f8ccbc43fd5b50fe6cef0a'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);refs=old.refs(d);c=d/'O2.so';libs={};proof=[];guards=[];abi=[]
 dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES={n for p in pins for n in p['exports']}
 fn=sum(len(re.findall(rb'^fn ',s,re.M)) for s in sources)
 def link(obs,p):run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*obs,'-o',p)
 for i in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices];assert [sha(o.read_bytes()) for o in obs]==[p['object_sha256'] for p in pins]
  np=d/f'new{i}.o';np.write_bytes(run(C,input=new,env={'PATH':''}));assert sha(np.read_bytes())=='ec90aa959ff617c0c5415e01d3768659eb2effdc03c3b58ac2f3d03a4aab8de8'
  def record(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert record(np)==record(obs[2]);abi.append(sha(record(np)))
  for j,o in enumerate(obs):assert len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o)))==sum(pins[j]['actual_plt32'].values())
  assert len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',np)))==2
  for arm,oo in [('old',obs),('new',[obs[0],obs[1],np,obs[3]])]:
   lib=d/f'{arm}{i}.so';link(oo if i==1 else oo[::-1],lib);libs[arm,i]=lib
   st=stack.analyze(lib,fn);assert st['engineering_pass']==7;proof.append({'arm':arm,'cold':i,'elf':sha(lib.read_bytes()),'static':st})
  if i==1:
   miss=subprocess.run(['ld','-shared','--no-undefined',str(obs[1]),str(np),str(obs[3]),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode!=0
   bad=new.replace(b'd_one:u64 = const() {"value":2}',b'd_one:u64 = const() {"value":4}');assert bad!=new
   bo=d/'wrong.o';bo.write_bytes(run(C,input=bad,env={'PATH':''}));lib=d/'wrong.so';link([obs[0],obs[1],bo,obs[3]],lib)
   f=ctypes.CDLL(str(lib)).native_linux_slow_is_prime_number_v1;f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_bool
   # xx=77, floor sqrt8 ->7 divides and still detects; choose 143 root11, 13*11 divides; find fixed small witness with skipped factor.
   witness=27 # sqrt5, factor3 missed by step4; wrong returns true.
   assert f(witness) and not old.is_slow(witness);mutant=sha(bo.read_bytes())
 run('cc','-O2',P/'bench.c','-pthread','-ldl','-o',d/'bench')
 for key,lib in libs.items():
  out=run(d/'bench',lib,'native_linux_slow_is_prime_number_v1','guard',input=raw(predicate+nextrows)).decode().strip();assert out==f'{2*(len(predicate)+len(nextrows))} 0';guards.append([*key,out])
 # Exact old C profiles and actual 4 graph arms, including unchanged typed32 callers.
 no_write=0
 for k,v,e in predicate+nextrows:
  assert all((n(v) if k else int(f(v)))==e for f,n in refs)
 for key,lib in libs.items():
  fs=ctypes.CDLL(str(lib))
  p=fs.native_linux_slow_is_prime_number32_v1;p.argtypes=[ctypes.c_uint32];p.restype=ctypes.c_bool
  q=fs.native_linux_slow_next_prime_number32_v1;q.argtypes=[ctypes.c_uint32];q.restype=ctypes.c_uint32
  assert all((p(x),q(x))==(v,n) for x,v,n in t32)
  a=fs.native_linux_slow_prime_values_v1;a.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];a.restype=ctypes.c_uint64
  for k in (2,(1<<64)-1):assert old.checked(a,k,17)==(old.ERR,None);no_write+=1
  for il in (0,1,8,15,16,17,24,32):
   for ol in (0,1,7,8,9,16,24,32):
    if (il,ol)!=(16,8):assert old.checked(a,0,17,il,ol)==(old.ERR,None);no_write+=1
 # Native copied true-i386 original C reference (same exact two original helper excerpts).
 lock=old.verify_sources();p=(repo/lock['files'][0]['path']).read_text();b=(repo/lock['files'][1]['path']).read_text()
 pbody=p[p.index('bool slow_is_prime_number(unsigned long x)'):p.index('static unsigned long clear_multiples(')]
 sbody=b[b.index('unsigned long int_sqrt(unsigned long x)'):b.index('\nEXPORT_SYMBOL(int_sqrt);')]
 base='#include <stdint.h>\n#include <stdbool.h>\n#define ULONG_MAX UINT32_MAX\nstatic inline int __fls(unsigned long x){return 31-__builtin_clzl(x);}\n'+sbody+'\n'+pbody
 target=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\nstruct row{unsigned long x,p,next;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'UL' for v in r)+'},\n' for r in t32)+'};\nstatic int all(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*p=rows+i;if(slow_is_prime_number(p->x)!=p->p)return 1;if(slow_next_prime_number(p->x)!=p->next)return 2;}return 0;}\n__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n'
 profiles=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  a=d/'i.c';a.write_text(target if n!='bad' else target.replace('!=p->next','!=p->next+1UL',1));exe=d/n
  run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,a,'-o',exe)
  assert b'ELF32' in run('readelf','-Wh',exe);z=subprocess.run([str(Q),str(exe)],timeout=60);assert z.returncode==(2 if n=='bad' else 0);profiles.append([n,sha(exe.read_bytes()),z.returncode])
 blocks=[]
 for pair in [('old','new'),('C','new')]:
  for order in [pair+pair[::-1],pair[::-1]+pair]:
   obs=[]
   for arm in order:
    z=list(map(int,run(d/'bench',c if arm=='C' else libs[arm,1],'slow_is_prime_number' if arm=='C' else 'native_linux_slow_is_prime_number_v1','cost',input=raw(predicate)).split()));assert z[0]==8*sum(r[2] for r in predicate);obs.append([arm,*z])
   blocks.append({'pair':pair,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'pins':pins,'proof':proof,'abi':abi,'guard':guards,'original_digest':sha(raw(predicate+nextrows)),'predicate_rows':len(predicate),'next_rows':len(nextrows),'actual_i386':profiles,'typed_rows':len(t32),'actual_no_write_refusals':no_write,'mutant':mutant,'mutant_witness':witness,'missing_sqrt_rejected':miss.returncode,'cost':blocks,'timed_calls':len(predicate)*8*4*len(blocks)},indent=2))
