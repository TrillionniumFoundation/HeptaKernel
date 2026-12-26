import pathlib,sys,json,hashlib,subprocess,statistics,struct,tempfile,ctypes,signal,resource
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,srcs,pins,idx,sha,run,st,total,table,gen,orig,rows,data,digest,hist=[g[n] for n in ('R','H','repo','srcs','pins','idx','sha','run','st','total','table','gen','orig','rows','data','digest','hist')]
s=json.loads((P/'static.json').read_text());base=json.loads((P/'baseline.json').read_text());assert s['strict_all'];resource.setrlimit(resource.RLIMIT_CORE,(0,0))
guard0=R/'hk_bit_scan_20261224/repo/validation/native-linux-cordic-buffer-compact-20261224/guard.c'
guard=guard0.read_text();assert guard.count('        calls++;')==2
# Original guard fixture is retained; independent variant invokes packed scalar on each same positive row in the identical protected thread.
guard=guard.replace('#define STACK 16384','extern uint64_t native_linux_cordic_iq_packed_v1(int32_t);\n#define STACK 16384')
guard=guard.replace('        calls++;','''        int64_t v,i,q;memcpy(&v,data+n,8);memcpy(&i,data+n+8,8);memcpy(&q,data+n+16,8);
        uint64_t packed=(uint32_t)i|((uint64_t)(uint32_t)q<<32);
        mismatch+=native_linux_cordic_iq_packed_v1((int32_t)v)!=packed;
        calls++;''',1)
(P/'scalar_guard.c').write_text(guard)
guards=[];actual=[];cost=[];controls=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);refs=orig.refs(t);strict=0
 corpus=t/'guard.bin';corpus.write_bytes(b''.join(struct.pack('<3q',v,*p) for v,p in rows))
 for v,p in rows:
  expected=orig.pack(*p);assert all(refs[k](v)==expected for k in ('kernel_O0','kernel_O2','kernel_ubsan'))
  if 0<=v<=32587:assert all(refs[k](v)==expected for k in ('strict_O0','strict_O2','strict_ubsan'));strict+=1
 assert strict==hist['strict_c_defined_rows']
 for arm in ('old','new'):
  for i in (1,2):
   lib=P/f'{arm}{i}.so';wanted=(base['static'][i-1]['elf_sha256'] if arm=='old' else s['results'][i-1]['sha256']);assert sha(lib.read_bytes())==wanted
   fs=orig.link if False else None
   l=ctypes.CDLL(str(lib));f=getattr(l,orig.P);a=l.native_linux_cordic_values_v1;f.argtypes=[ctypes.c_int32];f.restype=ctypes.c_uint64;a.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];a.restype=ctypes.c_uint64
   for j,(v,p) in enumerate(rows):assert f(v)==orig.pack(*p) and orig.checked(a,v,skew=j%8)==(0,p)
   refusal=0
   for x in (orig.MAX32+1,orig.MIN32-1,1<<40,-(1<<40),0xffffffff,0x80000000):assert orig.checked(a,x)==(orig.ERR,None);refusal+=1
   for il in (0,1,4,7,8,9,16,24):
    for ol in (0,1,8,15,16,17,24,32):
     if (il,ol)==(8,16):continue
     assert orig.checked(a,45,il,ol)==(orig.ERR,None);refusal+=1
   assert refusal==69;actual.append({'arm':arm,'cold':i,'rows':len(rows),'no_write':refusal})
   exe=t/f'{arm}{i}-guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',P/'scalar_guard.c',lib,'-Wl,-z,now','-Wl,-rpath,'+str(P),'-o',exe)
   z=json.loads(run(exe,corpus));assert z=={'calls':len(rows)+63,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True};guards.append({'arm':arm,'cold':i,'result':z,'actual_scalar_calls':len(rows),'actual_buffer_calls':len(rows)+63})
   if arm=='new' and i==1:
    bad=t/'wrong.bin';b=bytearray(corpus.read_bytes()[:24]);b[8]^=1;bad.write_bytes(b);rr=subprocess.run([str(exe),str(bad)],capture_output=True);assert rr.returncode==1 and json.loads(rr.stdout)['mismatches']==2;controls.append({'wrong_guard_expected':json.loads(rr.stdout),'exit':rr.returncode})
 # New tail-only wrong constant negative; complete strict graph before call.
 compiler=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';raw=(P/'candidate.hepta').read_bytes();wrong=raw.replace(b'constant:i64 = const() {"value":3754936}',b'constant:i64 = const() {"value":0}');assert wrong!=raw
 o=t/'mut.o';o.write_bytes(run(compiler,input=wrong,env={'PATH':''}));assert sha(o.read_bytes())!=s['object_sha256'];mut=t/'mut.so';oo=H/'ordinary_math_v23_independent_cold1/objects/03.o';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,oo,'-o',mut);assert st.analyze(mut,total)['engineering_pass']==2
 m=getattr(ctypes.CDLL(str(mut)),orig.P);m.argtypes=[ctypes.c_int32];m.restype=ctypes.c_uint64
 witness=next((v,orig.pack(*p),m(v)) for v,p in rows if m(v)!=orig.pack(*p));controls.append({'compiled_tail_wrong':True,'witness':witness,'object_sha256':sha(o.read_bytes())})
 run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 for pair in [('old','new'),('C','new')]:
  for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
   obs=[]
   for arm in order:
    lib=t/'kernel_O2.so' if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(t/'bench',lib,'rec' if arm=='C' else orig.P,input=data).split()));assert z[0]==8*sum(orig.pack(*p) for _,p in rows)%2**64;obs.append([arm,*z])
   cost.append({'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
print(json.dumps({'original_transcript_sha256':digest,'original_wrap_rows':len(rows),'strict_defined_rows':strict,'original_strict_UB_processes':4,'original_table_entries_verified':18,'guard_source_original_sha256':sha(guard0.read_bytes()),'guard_source_new_sha256':sha(guard.encode()),'guard_corpus_sha256':sha(corpus.read_bytes()) if corpus.exists() else sha(b''.join(struct.pack('<3q',v,*p) for v,p in rows)),'static_sha256':sha((P/'static.json').read_bytes()),'actual':actual,'guards':guards,'controls':controls,'cost':cost,'timed_calls':len(rows)*8*16},indent=2))
