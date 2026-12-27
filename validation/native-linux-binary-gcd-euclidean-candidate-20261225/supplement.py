import pathlib,sys,subprocess,tempfile,hashlib,random,itertools,math,ctypes,json,struct
P=pathlib.Path(__file__).resolve().parent
B=P.parent/'native-linux-binary-gcd-paired-cost-20261225'
scope={'__file__':str(B/'run.py')}
exec(compile((B/'run.py').read_text().split('with tempfile.TemporaryDirectory(dir=')[0],str(B/'run.py'),'exec'),scope)
R,H,base,rows,sha,run=(scope[k] for k in ('R','H','base','rows','sha','run'))
Q=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';assert sha(Q.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
U=2**32-1
tr=[(a&U,b&U,math.gcd(a&U,b&U)) for a,b in rows[::5]]+[(a,b,math.gcd(a,b)) for a,b in itertools.product([0,1,2,7,U,U-1,2**31],repeat=2)]
assert len(tr)==7320
# Reconstruct original proof witness rows.
rng=random.Random(496);pr=[]
for w in (32,64):
 m=(1<<w)-1;v=[0,1,2,3,5,m,m-1,m-2,1<<(w-1)]
 pairs=list(itertools.product(v,repeat=2))+[(rng.getrandbits(w),rng.getrandbits(w)) for _ in range(512)]
 pairs.extend(((1<<k)-1,(1<<k)-3) for k in range(2,w+1));pairs.append(((1<<w)-3,3))
 pr.extend((w,a,b,math.gcd(a,b)) for a,b in pairs)
assert len(pr)==1282
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp)
 target=base+b'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\nstruct row{unsigned long a,b,g;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'UL' for v in r)+'},\n' for r in tr).encode()+b'};\nstatic int all(void){for(unsigned long i=0;i<sizeof(rows)/sizeof(rows[0]);++i)if(binary32(rows[i].a,rows[i].b)!=rows[i].g||fallback32(rows[i].a,rows[i].b)!=rows[i].g)return 1;return 0;}\n__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  p=d/'i386.c';p.write_bytes(target if n!='bad' else target.replace(b'!=rows[i].g',b'!=rows[i].g+1UL',1));exe=d/n
  run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,p,'-o',exe)
  hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
  r=subprocess.run([str(Q),str(exe)],capture_output=True);assert r.returncode==(1 if n=='bad' else 0);prof.append([n,sha(exe.read_bytes()),r.returncode])
 for i in range(2):
  obj=run(C,input=(P/'candidate.hepta').read_bytes(),env={'PATH':''});assert sha(obj)=='a4bafbe13f1bc74ede95ab4ba3316621ac97ef693433734ab61cc1a063834dd4'
  (d/'a.o').write_bytes(obj);lib=d/f'a{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',d/'a.o','-o',lib)
  l=ctypes.CDLL(str(lib))
  fs={w:getattr(l,f'native_linux_binary_gcd{w}_value_v1') for w in (32,64)}
  for f in fs.values():f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
  assert all(fs[32](a,b)==e for a,b,e in tr) and all(fs[w](a,b)==e for w,a,b,e in pr)
 print(json.dumps({'i386_original_rows':len(tr),'i386_profiles':prof,'proof_rows':len(pr),'proof_digest':sha(json.dumps(pr).encode()),'native_cold_calls':2*(len(tr)+len(pr))},indent=2))
