"""Strict ordinary copied numeric unit conversion replay; no actual clock or timer."""
import argparse,hashlib,importlib.util,json,pathlib,re,resource,subprocess as S,sys,tempfile,os
P=pathlib.Path;p=argparse.ArgumentParser()
for n in ('repo','compiler','decoder','upstream','qemu'):p.add_argument('--'+n,type=P,required=True)
a=p.parse_args();R=a.repo
sha=lambda b:hashlib.sha256(b).hexdigest()
ident=lambda b:dict(bytes=len(b),sha256=sha(b))
git=lambda b:hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def pin(path,h):assert sha(path.read_bytes())==h
def run(*x,**kw):
 z=S.run(list(map(str,x)),capture_output=True,timeout=180,**kw);assert z.returncode==0,(x[0],z.stderr[-1000:]);return z.stdout
def floor():
 v=os.statvfs(R);b=v.f_bavail*v.f_frsize;i=v.f_favail;assert b>=5.3*2**30 and i>=70000;return dict(free_bytes=b,free_inodes=i)
resource.setrlimit(resource.RLIMIT_CORE,(0,0));before=floor()
histp=R/'docs/evidence/native-linux-jiffies-forward-units-values-v1-20261224.json';pin(histp,'0efa4813d3a511e808bccd6bd9648969007a138e2535544a80f1c119dffd82c2');hist=json.loads(histp.read_bytes())
lockp=R/'compatibility/native-linux-jiffies-forward-units-values-v1-source-lock.json';pin(lockp,'5e7be21907b0bd2e4b14360384054ac2ad7f4a2738413589f7bf8671857e2cde');lock=json.loads(lockp.read_bytes())
origins=[]
for row in lock['source_files'].values():
 b=(a.upstream/row['local_name']).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob'];origins.append(b)
fix=R/'tests/fixtures/linux_jiffies_forward_units_values_v1'
for n,row in lock['exact_excerpts'].items():
 b=(fix/n).read_bytes();assert ident(b)==row and any(b in o for o in origins)
for path,row in hist['harnesses'].items():assert ident((R/path).read_bytes())==row
pin(a.compiler,'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07');pin(a.decoder,'5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf');pin(a.qemu,lock['i386_qemu_sha256'])
sys.path.insert(0,str(R/'tests'));import linux_jiffies_forward_units_values_v1_compare as cmp
c=(R/'src/linux_jiffies_forward_units_values_v1.hepta').read_bytes();pb=(R/'src/linux_math64_div_scalar_v1.hepta').read_bytes();pbind=lock['existing_provider'];assert ident(pb)=={k:pbind[k] for k in ('bytes','sha256')} and git(pb)==pbind['git_blob']
sp=importlib.util.spec_from_file_location('strict',a.decoder);d=importlib.util.module_from_spec(sp);sp.loader.exec_module(d);d.NAMES={x.decode() for b in (pb,c) for x in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(d.NAMES)==10
muts={'wrong-factor':(b'factor0:u64 = const() {"value":10}',b'factor0:u64 = const() {"value":11}'),'wrong-reciprocal-bias':(b'adj2:u64 = const() {"value":1073741823}',b'adj2:u64 = const() {"value":0}'),'wrong-hz':(b'hz_const2:u64 = const() {"value":300}',b'hz_const2:u64 = const() {"value":301}')}
old=b'  q:u64 = int.div.checked(n,d)\n  ret(q)';new=b'  q:u64 = int.add.wrap(n,d)\n  ret(q)';assert pb.count(old)==1
stages=[]
for cold in (1,2):
 floor()
 with tempfile.TemporaryDirectory(dir='/tmp') as tt:
  t=P(tt);g={};libs={};objs={}
  def build_obj(n,b,expected):
   o=t/(n+'.o');o.write_bytes(run(a.compiler,input=b,env={'PATH':''}));assert sha(o.read_bytes())==expected;objs[n]=o;return o
  provider=build_obj('provider',pb,pbind['object_sha256']);caller=build_obj('caller',c,hist['source_objects']['caller']['object']['sha256'])
  def abi(o,n):
   path=t/(n+'.abi');run('objcopy','--dump-section','.hia.abi='+str(path),o,t/'copy.o');return path.read_bytes()
  ab1=abi(provider,'provider');ab2=abi(caller,'caller');assert ab1[:8]==ab2[:8]==b'HIALVW01' and len(ab1)==32+6*320 and len(ab2)==32+5*320
  def graph(n,pr,cr,ps,cs):
   rel=[run('readelf','-Wr',x).count(b'R_X86_64_PLT32') for x in (pr,cr)];assert rel==[0,4];lib=t/(n+'.so');order=(pr,cr) if cold==1 else (cr,pr);run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*order,'-o',lib);assert not run('nm','-u',lib).strip() and b'There are no relocations' in run('readelf','-Wr',lib)
   proof=d.analyze(lib,sum(len(re.findall(rb'^fn ',b,re.M)) for b in (ps,cs)));assert proof['engineering_pass']==10 and proof['engineering_hold']==0
   g[n]=dict(library=ident(lib.read_bytes()),strict=proof,provider=ident(pr.read_bytes()),caller=ident(cr.read_bytes()),relocations=rel);libs[n]=lib
  graph('original',provider,caller,pb,c)
  for n,(x,y) in muts.items():
   assert x in c;b=c.replace(x,y,1);o=build_obj(n,b,hist['semantic_mutants'][n]['mutant_object']['sha256']);assert abi(o,n)==ab2;graph(n,provider,o,pb,b)
  b=pb.replace(old,new);n='accepted-wrong-div-provider';o=build_obj(n,b,hist['semantic_mutants'][n]['mutant_object']['sha256']);assert abi(o,n)==ab1;graph(n,o,caller,b,c)
  assert len(g)==5
  # Strict preflight for all complete original/source-negative graphs precedes any target call.
  profiles=t/'profiles';profiles.mkdir();lp={};ilp={};controls=[]
  for hz in cmp.HZ:
   x=profiles/f'hz-{hz}';x.mkdir();lines=[f'#define HZ {hz}']
   for unit,lim in (('msec',1000),('usec',1000000)):
    constants=cmp.constants(hz,lim);assert constants==lock['translated_timeconst_profiles'][str(hz)][unit]
    for k,v in constants.items():lines.append(f'#define HZ_TO_{unit.upper()}_{k.upper()} {v}'+('ULL' if k=='mul32' else ''))
   (x/'profile.inc').write_text('\n'.join(lines)+'\n');assert ident((x/'profile.inc').read_bytes())==hist['lp64_original'][str(hz)]['profile']
   so=x/'original.so';run('gcc','-O2','-fPIC','-shared','-fsanitize=undefined','-fno-sanitize-recover=all','-Wall','-Wextra','-I',x,fix/'oracle.c','-o',so);lp[str(hz)]=dict(elf=ident(so.read_bytes()),profile=ident((x/'profile.inc').read_bytes()))
  run(sys.executable,'-I','-S','-B',R/'tests/linux_jiffies_forward_units_values_v1_compare.py','--native',libs['original'],'--profiles',profiles,'--output',t/'comparison.json','--corpus',t/'corpus.bin')
  result=json.loads((t/'comparison.json').read_bytes());assert result==hist['comparison']
  for hz in cmp.HZ:
   x=profiles/f'hz-{hz}';ilp[str(hz)]={}
   for n,opt,bad in (('o0','-O0',False),('o2','-O2',False))+((('wrong','-O2',True),) if hz==100 else ()):
    exe=x/(n+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-DTARGET32',*(['-DWRONG_EXPECT'] if bad else [])]
    run('gcc',*flags,'-I',x,fix/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
    z=S.run([str(a.qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
    ilp[str(hz)][n]=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,calls=0 if bad else 2*result['rows_by_i386_profile'][str(hz)],rows_source=ident((x/'rows.inc').read_bytes()))
  fs=cmp.native(libs['original'])
  for n in (*muts,'accepted-wrong-div-provider'):
   fn=cmp.native(libs[n]);ref=hist['semantic_mutants'][n]
   for row in cmp.cases():
    want=cmp.model(*row);got=fn(*row)
    if got!=want:
     assert fs(*row)==want and (list(row),want,got)==(ref['row'],ref['expected'],ref['observed']);controls.append(dict(name=n,row=row,expected=want,observed=got));break
   else:raise AssertionError(n)
  for name,parts in [('missing',[caller]),('duplicate',[provider,provider,caller])]:
   z=S.run(['ld','-shared','--no-undefined',*map(str,parts),'-o',str(t/'refused.so')],capture_output=True);assert z.returncode!=0;controls.append(dict(name=name,exit=z.returncode))
  exe=t/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_jiffies_forward_units_values_v1_stack.c','-o',exe,'-ldl');gd=json.loads(run(exe,libs['original'],t/'corpus.bin'));assert gd==hist['actual_protected_thread']
  stages.append(dict(cold=cold,graphs=g,comparison=result,lp64_C=lp,i386_C=ilp,controls=controls,guard=gd,abi_sha256=[sha(ab1),sha(ab2)]))
  floor()
print(json.dumps(dict(status='PASS_BOUNDED_FULL_ORDINARY_UNIT_CROSS_WIDTH_REPLAY',scope='Exact pre-existing anonymous numeric constant conversion profiles; no actual clock/timer/system/device or native i386 HIA. Historical raw/prelink checks not repeated; only ordinary linker negatives.',stages=stages,original_receipt=ident(histp.read_bytes()),original_lock=ident(lockp.read_bytes()),historical_raw_gate={n:x['code'] for n,x in hist['gate_refusals'].items()},compiler_sha256=sha(a.compiler.read_bytes()),decoder_sha256=sha(a.decoder.read_bytes()),qemu_sha256=sha(a.qemu.read_bytes()),before=before,after=floor(),actual_kernel_replacements=0,default_changed=False),sort_keys=True,indent=2))
