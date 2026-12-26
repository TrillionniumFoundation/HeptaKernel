import pathlib,sys,hashlib,subprocess,tempfile,json,random,struct,statistics,re
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();repo=R/'hk_math_values_20261224/repo';H=repo.parent
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
h=repo/'tests/linux_reference/log2_values_locked/include/linux/log2.h'
provider=H/'ordinary_math_v23_remote_sources/external/pr434/src/linux_bit_scan_v1.hepta';src=repo/'src/linux_log2_values_scalar_v1.hepta'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
test=repo/'validation/native-linux-log2-values-20261224/run.py'
# Execute only exact fixture construction up to the original temporary compilation.
scope={'__file__':str(test)}
oldargv=sys.argv;sys.argv=[str(test),str(h),str(provider),str(src),str(C)]
exec(compile(test.read_text().split('with tempfile.TemporaryDirectory() as td:')[0],str(test),'exec'),scope);sys.argv=oldargv
base,values,model=(scope[x] for x in ('base','values','model'))
M=2**64-1;rng=random.Random(20261224);rows=values+[rng.getrandbits(64) for _ in range(66000)]+[rng.randrange(1<<63) for _ in range(16000)]
assert len(rows)==82312
digest=hashlib.sha256()
for n in rows:
 v=n&0xffffffff;digest.update(f'{n},{model(n)},{[v.bit_length()-1,v&-v]}\n'.encode())
assert digest.hexdigest()=='65f3e16985b11369377db236223e86048c5d8a1541d494c9d88c50898d50ad7a'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);(d/'linux').mkdir();(d/'log2.h').write_bytes(h.read_bytes())
 (d/'linux/types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#define __attribute_const__ __attribute__((const))\n_Static_assert(sizeof(unsigned long)==8,"LP64");\n')
 (d/'linux/bitops.h').write_text('static inline int fls(u32 n){return n?32-__builtin_clz(n):0;}\nstatic inline int fls64(u64 n){return n?64-__builtin_clzll(n):0;}\n#define fls_long fls64\n')
 (d/'ref.c').write_text(base);refs={}
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  out=d/(profile+'.so');run('gcc','-shared','-fPIC','-I',d,*flags,d/'ref.c','-o',out);refs[profile]=out
 objs=[]
 for i,p in enumerate((src,provider)):
  o=d/f'{i}.o';o.write_bytes(run(C,input=p.read_bytes(),env={'PATH':''}));objs.append(o)
 assert [sha(o.read_bytes()) for o in objs]==['505a0123eaf1cfa4bb7b9b9b0d30147314af853ccae3cc8d4cac4ef97a16c003','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a']
 libs={}
 for i in (1,2):
  lib=d/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if i==1 else objs[::-1]),'-o',lib);libs['old',i]=lib
 if len(sys.argv)>2:
  new=pathlib.Path(sys.argv[2]).read_bytes()
  for i in (1,2):
   o=d/f'new{i}.o';o.write_bytes(run(C,input=new,env={'PATH':''}));lib=d/f'new{i}.so';names=[o,objs[1]];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(names if i==1 else names[::-1]),'-o',lib);libs['new',i]=lib
  assert (d/'new1.o').read_bytes()==(d/'new2.o').read_bytes()
  def abi(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert abi(objs[0])==abi(d/'new1.o')
  assert len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',d/'new1.o')))==2
 run('cc','-O2',P/'bench.c','-pthread','-ldl','-o',d/'bench')
 records=[];guards=[];stack=[]
 for name,idx,native in [('up',3,'native_linux_roundup_pow2_value_v1'),('down',4,'native_linux_rounddown_pow2_value_v1')]:
  raw=b''.join(struct.pack('<QQ',n,model(n)[idx]) for n in rows)
  defined=[(n,model(n)[idx]) for n in rows if model(n)[idx]]
  data=b''.join(struct.pack('<QQ',*r) for r in defined)
  for key,lib in libs.items():
   out=run(d/'bench',lib,native,'guard',input=raw).decode().strip();assert out==f'{len(rows)} 0';guards.append([name,*key,out])
  for profile,p in refs.items():assert run(d/'bench',p,name,'guard',input=data).decode().strip()==f'{len(defined)} 0'
  pairs=[('C','old')] if len(sys.argv)==2 else [('old','new'),('C','new')]
  for pair in pairs:
   for order in [pair+pair[::-1],pair[::-1]+pair]:
    obs=[]
    for arm in order:
     z=list(map(int,run(d/'bench',refs['O2'] if arm=='C' else libs[arm,1],name if arm=='C' else native,'cost',input=data).split()))
     assert z[0]==64*sum(r[1] for r in defined)%(1<<64)
     obs.append([arm,*z])
    records.append({'name':name,'rows':len(defined),'refused':len(rows)-len(defined),'pair':pair,'observations':obs,'ratio_second_over_first':statistics.mean(z[2] for z in obs if z[0]==pair[1])/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 # Whole two-object numeric graph strict stack; exact pre-existing decoder.
 import importlib.util
 dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
 assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
 for key,lib in libs.items():
  sm.NAMES={l.split()[2] for l in run('nm','-n',lib).decode().splitlines() if len(l.split())==3 and l.split()[1]=='T'}
  count=len(re.findall(rb'^fn ',provider.read_bytes(),re.M))+len(re.findall(rb'^fn ',src.read_bytes() if key[0]=='old' else new,re.M))
  st=sm.analyze(lib,count);assert st['engineering_pass']==len(sm.NAMES);stack.append({'kind':key[0],'cold':key[1],'elf':sha(lib.read_bytes()),'proof':st})
 print(json.dumps({'rows':len(rows),'digest':digest.hexdigest(),'guards':guards,'cost':records,'stack':stack,'timed_calls':sum(x['rows']*64*4 for x in records),'new_source_sha':sha(new) if len(sys.argv)>2 else None,'new_object_sha':sha((d/'new1.o').read_bytes()) if len(sys.argv)>2 else None},indent=2))
