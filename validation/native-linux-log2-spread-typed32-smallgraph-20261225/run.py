import pathlib,sys,hashlib,subprocess,tempfile,json,random,struct,statistics,re,math,itertools,importlib.util,ctypes
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo';other=R/'hk_bit_scan_20261224/repo'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';Q=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';G=R/'hk_times_values_20261224/deps/usr/lib/gcc/x86_64-linux-gnu/14/32/libgcc.a'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert sha(Q.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
assert sha(G.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text());assert lock['remote_commit']=='b2f26a22441890923e747e3dda14582a45f85f61'
indices=(25,28,91);spec=[lock['source_objects'][i] for i in indices]
srcs=[(H/'ordinary_math_v23_remote_sources'/e['source']).read_bytes() for e in spec];assert [sha(s) for s in srcs]==[e['source_sha256'] for e in spec]
new=(repo/'validation/native-linux-log2-round-power-spread-candidate-20261225/candidate.hepta').read_bytes();assert blob(new)=='90ecbfb17374a30432323957622ff52a371ed0bf'
header=(repo/'tests/linux_reference/log2_values_locked/include/linux/log2.h').read_bytes();assert blob(header)=='e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6'
MAX=2**64-1;U=2**32-1
def model(n,w=64):
 floor=n.bit_length()-1;ceil=(n-1).bit_length() if n>1 else 0
 return [floor,max(0,floor),int(n!=0 and n&(n-1)==0),1<<ceil if 1<=n<=1<<(w-1) else 0,1<<floor if n else 0,ceil,max(1,floor+1)]
edge=sorted({0,1,2,MAX}|{x for i in range(64) for x in range((1<<i)-2,(1<<i)+3) if 0<=x<=MAX});rng=random.Random(20261224)
v64=edge+[rng.getrandbits(64) for _ in range(66000)]+[rng.randrange(1<<63) for _ in range(16000)]
digest=hashlib.sha256()
for n in v64:
 v=n&U;digest.update(f'{n},{model(n)},{[v.bit_length()-1,v&-v]}\n'.encode())
assert digest.hexdigest()=='65f3e16985b11369377db236223e86048c5d8a1541d494c9d88c50898d50ad7a'
edge32=sorted({0,1,2,3,U,U-1,2**16-1,2**16,2**16+1,2**31,2**31-1,2**31+1});rng=random.Random(341)
r32=[(a,b,((a<<32)|b)) for a,b in itertools.product(edge32,repeat=2)]
r32 += [(n,U-n,((n<<32)|n)) for i in range(32) for n in range(max(0,(1<<i)-2),min(U,(1<<i)+2)+1)]
r32 += [(n,n,(2**32-1)**2+i) for i,n in enumerate(edge32)]
r32 += [(rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(64)) for _ in range(12000)]
digest32=hashlib.sha256()
for n,b,x in r32:
 g=math.gcd(n,b);l=math.lcm(n,b)&U
 vals=[g,l,l or b or n,math.isqrt(n),math.isqrt(x)]+model(n,32)+[n&-n]
 digest32.update(struct.pack('<IIQ',n,b,x)+struct.pack('<13I',*(v&U for v in vals)))
assert digest32.hexdigest()=='446dff89d92a4ad954ca345a17bcfe8527bc251ca4ec658ac1c6f00325bef733'
sys.path.insert(0,str(other/'tests'))
import linux_bit_scan_v1_cases as bc,linux_bit_scan_v1_reference as br
cases={}
def add(n,kind,rows):cases[n]=(kind,[(v,e&MAX) for v,e in rows])
for i,n in enumerate(['native_linux_ilog2_u64_fallback_v1','native_linux_ilog2_literal_value_v1','native_linux_is_power_of_2_v1','native_linux_roundup_pow2_value_v1','native_linux_rounddown_pow2_value_v1','native_linux_order_base_2_v1','native_linux_bits_per_v1']):
 add(n,[2,2,4,0,0,2,2][i],[(v,model(v)[i]) for v in v64])
add('native_linux_ilog2_u32_fallback_v1',3,[(v&U,(v&U).bit_length()-1) for v in v64])
add('native_linux_max_pow2_factor_u32_v1',1,[(v&U,(v&U)&-(v&U)) for v in v64])
for i,n,kind in [(2,'is_power_of_2',5),(3,'roundup_pow2',1),(4,'rounddown_pow2',1),(5,'order_base_2',3),(6,'bits_per',3)]:
 add('native_linux_'+n+'_32_v1' if i not in (3,4) else 'native_linux_'+n+'_32_value_v1',kind,[(v,model(v,32)[i]) for v,_,_ in r32])
for n in br.EXPORTS:add(n,0,[(c['args'][0],br.evaluate(n,c['args'][0])) for c in bc.selected_cases() if c['entry']==n])
assert len(cases)==19 and set(cases)=={x for e in spec for x in e['exports']}
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES=set(cases)
def raw(rs):return b''.join(struct.pack('<QQ',*r) for r in rs)
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);libs={};proof=[];guards=[];neg=[]
 for i in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices]
  assert [sha(o.read_bytes()) for o in obs]==[e['object_sha256'] for e in spec]
  np=d/f'new{i}.o';np.write_bytes(run(C,input=new,env={'PATH':''}));assert sha(np.read_bytes())=='19566e18c3ff9f74c3e9cf1c96961d25cf987b53467ae09bbc9bdbb491efd695'
  def abi(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert abi(np)==abi(obs[1])
  for j,o in enumerate(obs):
   rel=run('readelf','-Wr',o);assert len(re.findall(rb'R_X86_64_PLT32',rel))==sum(spec[j]['actual_plt32'].values())
  assert len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',np)))==2
  for arm,objs in [('old',obs),('new',[obs[0],np,obs[2]])]:
   lib=d/f'{arm}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if i==1 else objs[::-1]),'-o',lib);libs[arm,i]=lib
   nfn=sum(len(re.findall(rb'^fn ',s,re.M)) for s in srcs)
   a=stack.analyze(lib,nfn);assert a['engineering_pass']==19;proof.append({'arm':arm,'cold':i,'elf':sha(lib.read_bytes()),'proof':a})
  if i==1:
   for j in (1,2):
    o=[obs[0],np,obs[2]];z=subprocess.run(['ld','-shared','--no-undefined',*map(str,o[:j]+o[j+1:]),'-o',str(d/'missing.so')],capture_output=True);assert z.returncode!=0;neg.append(j)
 run('cc','-O2',P/'consumer.c','-pthread','-ldl','-o',d/'bench')
 for n,(t,rs) in cases.items():
  data=raw(rs)
  for key,lib in libs.items():
   out=run(d/'bench',lib,n,t,'guard',input=data).decode().strip();assert out==f'{len(rs)} 0';guards.append([n,*key,len(rs)])
 # True i386 standalone original log2 numerical subset; exact header and historical rows/literals.
 (d/'linux').mkdir();(d/'log2.h').write_bytes(header)
 (d/'linux/types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#define BITS_PER_LONG 32\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n')
 (d/'linux/bitops.h').write_text('#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n#define fls_long fls\nstatic inline int __fls(unsigned long x){return 31-__builtin_clzl(x);}\n')
 target='#include "log2.h"\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");\nstruct sample{u32 n,floor,lit,pow,up,down,order,bits,factor;};static const struct sample rows[]={\n'
 for v,_,_ in r32:target+='{'+','.join(str(x&U)+'U' for x in [v]+model(v,32)+[v&-v])+'},\n'
 target+='};\n';lit=0
 for n in sorted({0,1,U}|{v for k in range(32) for v in range(max(0,(1<<k)-1),min(U,(1<<k)+1)+1)}):
  e=model(n,32)
  for sym,x in [('ilog2',e[1]),('const_ilog2',e[1]),('order_base_2',e[5]),('bits_per',e[6])]+([('roundup_pow_of_two',e[3])] if e[3] else [])+([('rounddown_pow_of_two',e[4])] if e[4] else []):
   target+=f'_Static_assert({sym}({n}UL)=={x}UL,"constant");\n';lit+=1
 assert lit==560
 target+='''static int test_all(void){for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct sample*p=&rows[i];volatile unsigned long n=p->n;
 if(__ilog2_u32(n)!=(int)p->floor||ilog2(n)!=(int)p->floor||const_ilog2(n)!=-1)return 1;
 if(is_power_of_2(n)!=p->pow||max_pow_of_two_factor(n)!=p->factor)return 2;
 if(p->up&&roundup_pow_of_two(n)!=p->up)return 3;
 if(p->down&&rounddown_pow_of_two(n)!=p->down)return 4;
 if(order_base_2(n)!=(int)p->order||bits_per(n)!=(int)p->bits)return 5;}return 0;}
 __attribute__((noreturn)) void _start(void){int r=test_all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}'''
 profiles=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  c=d/'i.c';c.write_text(target if name!='bad' else target.replace('rounddown_pow_of_two(n)!=p->down','rounddown_pow_of_two(n)!=p->down+1U',1));exe=d/name
  run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',d,*flags,c,G,'-o',exe)
  assert b'ELF32' in run('readelf','-Wh',exe);r=subprocess.run([str(Q),str(exe)]);assert r.returncode==(4 if name=='bad' else 0);profiles.append([name,sha(exe.read_bytes()),r.returncode])
 costs=[]
 for n in ('native_linux_rounddown_pow2_32_value_v1','native_linux_roundup_pow2_32_value_v1'):
  t,rs=cases[n];data=raw(rs)
  for order in ['ONNO','NOON']:
   obs=[]
   for arm in order:
    z=list(map(int,run(d/'bench',libs['old' if arm=='O' else 'new',1],n,t,'cost',input=data).split()))
    assert z[0]==sum(e for _,e in rs)*128%(1<<64);obs.append([arm,*z])
   costs.append({'name':n,'rows':len(rs),'observations':obs,'new_old':statistics.mean(z[2] for z in obs if z[0]=='N')/statistics.mean(z[2] for z in obs if z[0]=='O')})
 print(json.dumps({'source_lock':spec,'new_source':sha(new),'proof':proof,'guard':guards,'missing':neg,'i386':profiles,'i386_rows':len(r32),'literal_asserts':lit,'full64_digest':digest.hexdigest(),'full32_digest':digest32.hexdigest(),'cost':costs,'timed_calls':sum(r['rows']*4*128 for r in costs)},indent=2))
