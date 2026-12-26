import pathlib,sys,subprocess,tempfile,hashlib,re,random,struct,math,itertools,json,statistics
P=pathlib.Path(__file__).resolve().parent
R=pathlib.Path(sys.argv[1]).resolve()
H=R/'hk_math_values_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
original=run('git','-C',H/'linux-ref','cat-file','-p','62efca6787aef244b769b82a28b36aa304db2104')
assert blob(original)=='62efca6787aef244b769b82a28b36aa304db2104'
body=re.search(rb'static unsigned long binary_gcd\([^\n]+\)\n\{.*?\n\}',original,re.S).group()
# Original fallback numeric body isolated without the dispatch conditional.
fallback=original[original.index(b'unsigned long gcd('):original.index(b'EXPORT_SYMBOL_GPL(gcd)') if b'EXPORT_SYMBOL_GPL(gcd)' in original else original.index(b'EXPORT_SYMBOL(gcd)')]
fallback=re.sub(rb'#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\).*?#endif\n',b'',fallback,flags=re.S)
assert b'static_branch' not in fallback
base=b'#include <stdint.h>\n#define __ffs(x) __builtin_ctzl(x)\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\n'+body+b'\n'+fallback+b'\n'
for w in (32,64):
 mask=(1<<w)-1
 base+=f'uint64_t binary{w}(uint64_t a,uint64_t b){{a&={mask}ULL;b&={mask}ULL;return !a||!b?a|b:binary_gcd(a,b);}}\nuint64_t fallback{w}(uint64_t a,uint64_t b){{return gcd(a&{mask}ULL,b&{mask}ULL);}}\n'.encode()
U=2**32-1;M=2**64-1
edge=[0,1,2,3,4,7,15,255,256,U,U+1,2**63-1,2**63,2**63+1,M-1,M]
rng=random.Random(0xb1a9cd)
rows=list(itertools.product(edge,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(32000)]+[(1<<i,1<<j) for i in range(64) for j in range(64)]
corpus=b''.join(struct.pack('<4Q',a,b,math.gcd(a&U,b&U),math.gcd(a,b)) for a,b in rows)
assert sha(corpus)=='3825afb6db8e5078ce9f03884442dc69da1388cb52df3cd61be40bde8fac99b8'
packs=[H/f'ordinary_math_v23_independent_cold{i}'/'ordinary_math_v15.so' for i in (1,2)]
assert all(sha(p.read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861' for p in packs)
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);(d/'ref.c').write_bytes(base)
 run('cc','-O2',P/'bench.c','-pthread','-ldl','-o',d/'bench')
 libs={}
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  lib=d/(profile+'.so');run('gcc','-shared','-fPIC',*flags,d/'ref.c','-o',lib);libs[profile]=lib
 guards=[];blocks=[]
 def invoke(lib,n,w,mode):return run(d/'bench',lib,n,w,mode,input=corpus).decode().strip()
 for w in (32,64):
  for kind in ('binary','fallback'):
   c=kind+str(w)
   n=f'native_linux_binary_gcd{w}_value_v1' if kind=='binary' else f'native_linux_gcd{w}_v1'
   for profile,lib in libs.items():assert invoke(lib,c,w,'guard')=='0';guards.append([w,kind,profile])
   for j,lib in enumerate(packs):assert invoke(lib,n,w,'guard')=='0';guards.append([w,kind,'native-cold'+str(j)])
   for order in ['CHHC','HCCH']:
    obs=[]
    for arm in order:
     z=list(map(int,invoke(libs['O2'] if arm=='C' else packs[0],c if arm=='C' else n,w,'cost').split()))
     assert z[0]==sum(math.gcd(a&U,b&U) if w==32 else math.gcd(a,b) for a,b in rows)*16%2**64
     obs.append([arm,*z])
    blocks.append({'width':w,'kind':kind,'observations':obs,'HIA_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'rows':len(rows),'digest':sha(corpus),'original':blob(original),'binary_body':sha(body),'fallback_body':sha(fallback),'packs':[sha(p.read_bytes()) for p in packs],'guards':guards,'cost':blocks,'timed_calls':len(blocks)*4*16*len(rows)},indent=2))
