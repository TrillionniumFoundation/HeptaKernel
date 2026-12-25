import pathlib,sys,subprocess,tempfile,json,hashlib,struct
P=pathlib.Path(__file__).resolve().parent
# Reuse exact historical typed32 table construction from already validated runner.
s={'__file__':str(P/'run.py')}
exec(compile((P/'run.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'run.py'),'exec'),s)
H,C,new,t32,pins,indices,sha,run=(s[k] for k in ('H','C','new','t32','pins','indices','sha','run'))
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);run('cc','-O2',P/'guard32.c','-pthread','-ldl','-o',d/'guard');rows=[]
 for i in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices];assert [sha(o.read_bytes()) for o in obs]==[p['object_sha256'] for p in pins]
  np=d/f'new{i}.o';np.write_bytes(run(C,input=new,env={'PATH':''}));assert sha(np.read_bytes())=='ec90aa959ff617c0c5415e01d3768659eb2effdc03c3b58ac2f3d03a4aab8de8'
  for arm,oo in [('old',obs),('new',[obs[0],obs[1],np,obs[3]])]:
   lib=d/f'{arm}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib)
   res=run(d/'guard',lib,input=b''.join(struct.pack('<3I',*r) for r in t32)).decode().strip();assert res=='12384 0';rows.append([arm,i,sha(lib.read_bytes()),res])
 print(json.dumps({'actual_guards':rows,'calls':4*12384,'stack':16384,'reserve':4096,'actual_guard_faults_per_process':2},indent=2))
