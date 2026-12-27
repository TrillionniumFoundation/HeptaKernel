import pathlib,sys,hashlib,subprocess,tempfile,json,random,struct,statistics,importlib.util,ctypes
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
H=R/'hk_math_values_20261224';repo=H/'repo';C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
sp=importlib.util.spec_from_file_location('oldtest',repo/'tests/test_linux_int_pow_v1_native.py');old=importlib.util.module_from_spec(sp);sp.loader.exec_module(old);old.verify_locks()
M=1<<64;rng=random.Random(0x1A91C)
bs={0,1,2,3,7,10,255,256,65535,65536,M-1,M-2,M-3}
for k in range(64):bs.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<M)
es={0,1,2,3,4,5,7,8,9,31,32,33,63,64,65,255,256,257,(1<<32)-1}
for k in range(32):es.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<1<<32)
rows=[(b,e) for b in sorted(bs) for e in sorted(es)]+[(rng.getrandbits(64),rng.getrandbits(32)) for _ in range(20000)]
rows += [(rng.getrandbits(64)|1,rng.getrandbits(32)) for _ in range(10000)]
assert len(rows)==48142
full=[(b,e,pow(b,e,M)) for b,e in rows]
assert sha(b''.join(struct.pack('<QIQ',*r) for r in full))=='0080c9d8a0e1ddacdc93ef9390858ec708182f7514c7df940f789db7fffd51c4'
# Reproduce original representative benchmark RNG consumption, including independent
# interleaved fixture draws for its other three scalar profiles (not executed).
rng=random.Random(442231);prior=[];MAX=M-1
for i in range(16384):
 a=rng.getrandbits(64);e=[rng.randrange(64),rng.getrandbits(32),[0,1,2,3,63,64,0xffffffff][i%7],rng.randrange(256)][i%4]
 if i%7==0:a=[0,1,2,MAX,1<<63][i%5]
 prior.append((a,e,pow(a,e,M)))
 n=rng.getrandbits(i%65) if i%3==0 else rng.getrandbits(64)
 if i%3==1:v=rng.getrandbits(32)
 v=(rng.getrandbits(i%32+1) or 1) if i%2 else rng.getrandbits(32) or 1
 n=rng.getrandbits(64);den=[rng.getrandbits(64) or 1,rng.getrandbits(32) or 1,1<<(i%64),[1,2,3,MAX,1<<63][i%5]][i%4]
 oldbench=json.loads((repo/'validation/native-linux-ordinary-math-v23-scalar-paired-cost-20261224/receipt.json').read_text()) if i==0 else oldbench
def pack(rs):return b''.join(struct.pack('<QQQ',*r) for r in rs)
# Find exactly the historical representative corpus hash in the old receipt.
assert sha(pack(prior)) in json.dumps(oldbench)
decoder=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',decoder);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES={'native_linux_int_pow_v1','native_linux_int_pow_scalar_v1'}
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp)
 old.reference_build(d);c=d/'O2.so'
 orig=(repo/'src/linux_int_pow_v1.hepta').read_bytes();new=(P/'candidate.hepta').read_bytes()
 libs={};stat=[];abi=[]
 for k,src in [('old',orig),('new',new)]:
  for i in (1,2):
   p=d/f'{k}{i}.so';f,g,o,e=old.compile_hia(C,src,p);libs[k,i]=p;st=stack.analyze(p,4);assert st['engineering_pass']==2;stat.append({'kind':k,'cold':i,'object':o,'elf':e,'static':st})
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p.with_suffix('.o'),d/'copy.o');abi.append(a.read_bytes())
 assert all(x==abi[0] for x in abi)
 # Additional valid-input mutation detects too early shortcut.
 bad=new.replace(b'sixtyfour:u64 = const() {"value":64}',b'sixtyfour:u64 = const() {"value":63}');assert bad!=new
 f,g,mut,_=old.compile_hia(C,bad,d/'wrong.so');assert g(2,63)==0 and pow(2,63,M)!=0
 run('cc','-O2',P/'guard_cost.c','-pthread','-ldl','-o',d/'bench')
 guards=[]
 for key,lib in libs.items():
  out=run(d/'bench',lib,'native_linux_int_pow_scalar_v1','guard',input=pack(full)).decode().strip();assert out==f'{2*len(full)} 0';guards.append([*key,out])
 blocks=[]
 for label,rs in [('full',full),('prior',prior)]:
  data=pack(rs)
  for pair in [('old','new'),('C','new')]:
   for order in [pair+pair[::-1],pair[::-1]+pair]:
    obs=[]
    for arm in order:
     z=list(map(int,run(d/'bench',c if arm=='C' else libs[arm,1],'int_pow' if arm=='C' else 'native_linux_int_pow_scalar_v1','cost',input=data).split()));assert z[0]==32*sum(r[2] for r in rs)%M;obs.append([arm,*z])
    blocks.append({'corpus':label,'rows':len(rs),'even_high':sum(b%2==0 and e>=64 for b,e,_ in rs),'pair':pair,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'full_digest':sha(pack(full)),'prior_digest':sha(pack(prior)),'abi_identical':True,'static':stat,'guards':guards,'mutation':mut,'cost':blocks,'timed_calls':sum(x['rows']*4*32 for x in blocks)},indent=2))
