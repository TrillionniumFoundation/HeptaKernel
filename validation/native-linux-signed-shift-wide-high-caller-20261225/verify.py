import pathlib,sys,json,tempfile,struct,statistics,subprocess,resource,hashlib
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);remote=pathlib.Path(sys.argv[2]);repo=R/'hk_math_values_20261224/repo';histpath=repo/'validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
s=json.loads((P/'static.json').read_text());assert s['strict_all'];h=json.loads((histpath/'receipt.json').read_text());replays=[json.loads((P/f'replay{i}/receipt.json').read_text()) for i in (1,2)];assert replays[0]==replays[1]
change={'product_object_sha256','linked_sha256','reverse_link_sha256'};assert {k:v for k,v in replays[0].items() if k not in change}=={k:v for k,v in h.items() if k not in change}
corpus=P/'replay1/guard-rows.bin';assert sha(corpus.read_bytes())==h['guard_rows_sha256'] and corpus.read_bytes()==(P/'replay2/guard-rows.bin').read_bytes()
resource.setrlimit(resource.RLIMIT_CORE,(0,0));guards=[];cost=[]
# Original signed C expression with already fetched approved C header text, no excluded wide-div artifact.
sys.path.insert(0,str(P));import helper
original=histpath/'run.py';raw=original.read_text().replace('from test_linux_wide_mul_shift_v1_native import source_c','from helper import source_c');g={'__file__':str(original),'__name__':'signed_helpers'};exec(compile(raw,str(original),'exec'),g)
csrc=g['original_source']()
rows=[(a,b,shift,v) for k,a,b,shift,il,ol,status,v in struct.iter_unpack('<8Q',corpus.read_bytes()) if k==2 and il==32 and ol==8 and status==0];assert len(rows)==h['valid_rows_by_mode'][2];data=b''.join(struct.pack('<4Q',*r) for r in rows)
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t)
 for i in (1,2):
  for arm in ('old','new'):
   lib=P/f'{arm}{i}.so';a=next(a for a in s['results'] if a['arm']==arm and a['cold']==i);assert sha(lib.read_bytes())==a['elf_sha256']
   exe=t/f'{arm}{i}-guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',histpath/'guard.c',lib,'-Wl,-rpath,'+str(P),'-o',exe)
   z=json.loads(run(exe,corpus));assert z=={'calls':154388,'mismatches':0,'no_write_refusals':3236,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2};guards.append({'arm':arm,'cold':i,'result':z})
   if arm=='new' and i==1:
    # Use first positive row, since originally strict-undefined rows must leave output alone.
    raw=corpus.read_bytes();b=next(bytearray(raw[j:j+64]) for j in range(0,len(raw),64) if struct.unpack_from('<Q',raw,j+48)[0]==0);struct.pack_into('<Q',b,56,struct.unpack_from('<Q',b,56)[0]^1);bad=t/'wrong.bin';bad.write_bytes(b);r=subprocess.run([str(exe),str(bad)],capture_output=True);assert r.returncode==1 and json.loads(r.stdout)['mismatches']==1
 c=t/'ref.c';c.write_text(csrc);run('gcc','-std=gnu11','-O2','-fno-strict-overflow','-DCONFIG_ARCH_SUPPORTS_INT128=1','-shared','-fPIC',c,'-o',t/'ref.so');bench=t/'bench';run('gcc','-O2',P/'bench.c','-ldl','-o',bench)
 for pair in [('old','new'),('C','new')]:
  for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
   obs=[]
   for arm in order:
    lib=t/'ref.so' if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(bench,lib,'signed_ref' if arm=='C' else 'native_linux_mul_s64_u64_shr_scalar_v1',input=data).split()));assert z[0]==64*sum(r[3] for r in rows)%2**64;obs.append([arm,*z])
   cost.append({'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'original_nonidentity_fields_exact':True,'replay_sha256':[sha((P/f'replay{i}/receipt.json').read_bytes()) for i in (1,2)],'guard_corpus_sha256':sha(corpus.read_bytes()),'guards':guards,'wrong_expected_guard_exit':1,'controls_sha256':sha((P/'controls.json').read_bytes()),'cost':cost,'timed_rows':len(rows),'timed_calls':len(rows)*64*16,'source_reconstruction_scope':'Exact ordinary signed and unsigned original C body using fixed two C header texts; no excluded wide-division reference source opened.'},indent=2))
