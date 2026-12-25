import pathlib,sys,tempfile,subprocess as S,json,hashlib,statistics,ctypes as C
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
root,base,repo,here,orig,sha,run,rows,data,idx,pins,hist=[g[x] for x in ('root','base','repo','here','orig','sha','run','rows','data','idx','pins','hist')]
st=json.loads((P/'static.json').read_text());assert st['strict_all']
replay=json.loads((P/'replay/receipt.json').read_text());changed={'provider_source_sha256','provider_object_sha256','linked_sha256','reverse_link_sha256','typed_external_relocations'};assert {k:v for k,v in replay.items() if k not in changed}=={k:v for k,v in hist.items() if k not in changed}
corpus=P/'replay/guard-rows.bin';assert sha(corpus.read_bytes())==hist['guard_rows_sha256']
compiler=root/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'; guard=repo/'validation/native-linux-narrow-math-buffer-stack-candidate-20261224/guard.c'
guards=[];cost=[];bad=[];zeros=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t)
 c=t/'fit.c';c.write_text('#include <stdint.h>\n#include <stdbool.h>\nbool fit(uint64_t a,uint32_t b,uint32_t d){return d!=0 && (__uint128_t)a*b < ((__uint128_t)d<<64);}\n')
 run('gcc','-O2','-fPIC','-shared',c,'-o',t/'ref.so');run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 for r in st['results']:
  arm=r['arm'];i=r['cold'];lib=P/f'{arm}{i}.so';assert sha(lib.read_bytes())==r['sha256']
  f=getattr(C.CDLL(str(lib)),orig.F);f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_bool
  for a,b in [(0,0),(2**64-1,2**32-1),(123,3)]:assert f(a,b,0)==False;zeros.append([arm,i,a,b,0,False])
  exe=t/f'guard{arm}{i}';run('gcc','-O2','-pthread',guard,lib,'-Wl,-rpath,'+str(P),'-o',exe)
  z=json.loads(run(exe,corpus));assert z=={'calls':153987,'mismatches':0,'no_write_refusals':18119,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2};guards.append({'arm':arm,'cold':i,'result':z})
 # Wrong comparison at exact product=2^64*d. Same numeric ABI, actual compiled mutant.
 raw=(P/'candidate.hepta').read_bytes();mut=raw.replace(b'fits:bool = compare.lt(eh,limit)',b'fits:bool = compare.le(eh,limit)');assert mut!=raw
 o=t/'mut.o';o.write_bytes(run(compiler,input=mut,env={'PATH':''}));old=base/'ordinary_math_v23_independent_cold1/objects';lib=t/'mut.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',old/f'{idx[0]:02d}.o',o,old/f'{idx[2]:02d}.o','-o',lib)
 f=getattr(C.CDLL(str(lib)),orig.F);f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_bool
 a=1<<63;b=2;d=1;assert (a*b//d>orig.U64) and f(a,b,d)==True;bad={'input':[a,b,d],'expected':False,'actual':True,'object_sha256':sha(o.read_bytes())}
 for pair in [('old','new'),('C','new')]:
  for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
   obs=[]
   for arm in order:
    lib=t/'ref.so' if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(t/'bench',lib,'fit' if arm=='C' else orig.F,input=data).split()));assert z[0]==128*sum(r[3] for r in rows);obs.append([arm,*z])
   cost.append({'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
print(json.dumps({'original_replay_sha256':sha((P/'replay/receipt.json').read_bytes()),'static_sha256':sha((P/'static.json').read_bytes()),'all_original_nonidentity_fields_exact':True,'real_guard':guards,'zero_fit_direct_cases':zeros,'boundary_mutant':bad,'cost':cost,'timed_calls':len(rows)*128*16},indent=2))
