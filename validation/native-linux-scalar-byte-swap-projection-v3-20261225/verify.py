"""Full anonymous scalar swap LP64 and true i386 original C scope, strict-first on every full graph."""
import argparse,pathlib,hashlib,json,importlib.util,re,subprocess as S,sys,tempfile,resource,os,statistics,struct
P=pathlib.Path;p=argparse.ArgumentParser()
for n in ('repo','half','new','compiler','decoder','upstream','qemu','bench'):p.add_argument('--'+n,type=P,required=True)
a=p.parse_args();R=a.repo
sha=lambda b:hashlib.sha256(b).hexdigest();ident=lambda b:dict(bytes=len(b),sha256=sha(b));git=lambda b:hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def pin(path,h):assert sha(path.read_bytes())==h
def run(*x,**kw):
 z=S.run(list(map(str,x)),capture_output=True,timeout=180,**kw);assert z.returncode==0,(x[0],z.stderr[-1000:]);return z.stdout
def floor():
 v=os.statvfs(R);b=v.f_bavail*v.f_frsize;i=v.f_favail;assert b>=5.3*2**30 and i>=70000;return dict(free_bytes=b,free_inodes=i)
resource.setrlimit(resource.RLIMIT_CORE,(0,0));before=floor()
hpaths=[R/'docs/evidence/native-linux-scalar-byte-swap-values-v1.json',R/'docs/evidence/native-linux-scalar-byte-swap-ilp32-values-v1.json'];hpins=['1f8b0b207db64ec56e5ec5b5f1a3d856dcf9cefe977a1af5aec1e7c4256e5d42','61e903a9eb8a1bd187b4f380092ef0061ef2282977bf6a1287c86286fb633939']
for h,hh in zip(hpaths,hpins):pin(h,hh)
hl,hi=map(lambda x:json.loads(x.read_bytes()),hpaths)
lockp=R/'compatibility/native-linux-scalar-byte-swap-ilp32-values-v1-source-lock.json';pin(lockp,'866a34f93013cca01052834c279468668c2140e5b69cf1d210103cef357a7272');lock=json.loads(lockp.read_bytes())
origp=R/lock['prior_source_lock']['path'];assert ident(origp.read_bytes())=={k:lock['prior_source_lock'][k] for k in ('bytes','sha256')};orig=json.loads(origp.read_bytes())
up=a.upstream.read_bytes();u=orig['source_files']['include/uapi/linux/swab.h'];assert ident(up)=={k:u[k] for k in ('bytes','sha256')} and git(up)==u['git_blob']
for path,row in lock['original_excerpts'].items():
 b=(R/path).read_bytes();assert ident(b)==row==orig['exact_excerpts'][P(path).name] and b in up
for h in (hl,hi):
 for path,row in h['harnesses'].items():assert ident((R/path).read_bytes())==row
pin(a.compiler,'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07');pin(a.decoder,'5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf');pin(a.qemu,lock['i386_qemu_sha256']);pin(a.bench,'36113158caa5c381860a0f3d330b4e169a44239b0a1ca66b41a194f35e801d32')
sys.path.insert(0,str(R/'tests'));import linux_scalar_byte_swap_values_v1_compare as lp;import linux_scalar_byte_swap_ilp32_values_v1_compare as ilp
sp=importlib.util.spec_from_file_location('strict',a.decoder);d=importlib.util.module_from_spec(sp);sp.loader.exec_module(d);d.NAMES=set(lp.NAMES)
old=(R/lock['existing_provider']['path']).read_bytes();half=a.half.read_bytes();new=a.new.read_bytes()
assert ident(old)==lock['existing_provider']['source'] and git(old)==lock['existing_provider']['git_blob']
assert sha(half)=='b0833be23d7cdc83f38b85e3963bc711a11567d509caad11f9ccc17d9348b172' and sha(new)=='a211584e54c768d15bada93a527be9723ee4bb5aae43a7424201b307758c3eb1'
assert new==run(sys.executable,P(__file__).with_name('author.py'),a.half)
arms={'canonical':(old,lock['existing_provider']['object']['sha256']),'half_v2':(half,'d5405a8859eb7895653237850f21b0c9d56568a460eba3b2f054051ae84a3b44'),'projection_v3':(new,None)}
muts=[('wrong-16-mask',0,b'{"value":65535}',b'{"value":255}'),('wrong-16-shift',0,b'int.shl.checked(low0,sh0)',b'int.shr.checked(low0,sh0)'),('wrong-32-byte',1,b'{"value":16711935}',b'{"value":16711934}'),('wrong-32-half',1,b'bit.or(left1,right1)',b'bit.xor(left1,left1)'),('wrong-64-width',2,b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-final',2,b'int.shl.checked(low2,sh2)',b'int.shr.checked(low2,sh2)'),('wrong-swahw-half',3,b'{"value":16}',b'{"value":8}'),('wrong-swahb-byte',4,b'{"value":8}',b'{"value":16}')]
def mutate(src,arm,n,mode,x,y):
 i=src.index(b'fn '+lp.NAMES[mode].encode()+b'(');j=src.index(b'\nend\n',i)+5;seg=src[i:j]
 if arm=='projection_v3' and n=='wrong-64-width':
  # Analogous explicit wrong truncation before the two first-stage operations, after removal of the redundant all-ones projection.
  anchor=b'block start(value:u64)\n';assert seg.count(anchor)==1 and seg.count(b'bit.and(value,lo0)')==seg.count(b'int.shr.checked(value,sh0)')==1
  seg=seg.replace(b'bit.and(value,lo0)',b'bit.and(initial,lo0)').replace(b'int.shr.checked(value,sh0)',b'int.shr.checked(initial,sh0)').replace(anchor,anchor+b'  mask:u64 = const() {"value":4294967295}\n  initial:u64 = bit.and(value,mask)\n')
 else:assert seg.count(x)==1;seg=seg.replace(x,y)
 return src[:i]+seg+src[j:]
basis=[0,(1<<64)-1]+[1<<i for i in range(64)]+[((1<<64)-1)^(1<<i) for i in range(64)]
math=[]
for m in (1,2,4):
 mask=(1<<(64 if m==2 else 32))-1;lo=71777214294589695 if m==2 else 16711935
 assert (lo|(lo<<8))==mask and not (lo&(lo<<8))
 for v in basis:
  x=v&mask;assert ((x&lo)<<8)|((x>>8)&lo)==((v&lo)<<8)|((v>>8)&lo)
 math.append(dict(mode=m,first_stage_basis=len(basis),mask_hex=hex(mask),lo_hex=hex(lo),support_union_equals_original_mask=True))
# AND with a mask and fixed shifts preserve each selected bit independently; the two bit supports lie entirely in the original width. Subsequent stages receive identical bits; excluded two functions literal-identical by deterministic author.
fix=R/'tests/fixtures/linux_scalar_byte_swap_values_v1';fix32=R/'tests/fixtures/linux_scalar_byte_swap_ilp32_values_v1';stages=[]
aff=sorted(os.sched_getaffinity(0))
for cold in (1,2):
 floor()
 with tempfile.TemporaryDirectory(dir='/tmp') as tt:
  t=P(tt);graphs={};abis={};objs={};libs={}
  def build(n,src,pin=None):
   obj=t/(n+'.o');obj.write_bytes(run(a.compiler,input=src,env={'PATH':''}))
   if pin:assert sha(obj.read_bytes())==pin
   assert not run('nm','-u',obj).strip() and b'There are no relocations' in run('readelf','-Wr',obj)
   ab=t/(n+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,t/'copy.o');b=ab.read_bytes();assert len(b)==32+5*320 and b[:8]==b'HIALVW01'
   lib=t/(n+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',obj,'-o',lib);proof=d.analyze(lib,len(re.findall(rb'^fn ',src,re.M)));assert proof['engineering_pass']==5 and proof['engineering_hold']==0
   graphs[n]=dict(object=ident(obj.read_bytes()),library=ident(lib.read_bytes()),abi_sha256=sha(b),strict=proof);abis[n]=b;objs[n]=obj;libs[n]=lib
  for arm,(src,pin) in arms.items():
   build(arm,src,pin)
   for n,m,x,y in muts:
    expected=hl['semantic_mutants'][n]['mutant_object']['sha256'] if arm=='canonical' else None
    build(arm+'-'+n,mutate(src,arm,n,m,x,y),expected)
  assert len(graphs)==27 and len(set(abis.values()))==1
  ref={};results={};controls=[];ci={}
  profiles=[('generic',[]),('builtin',['-D__HAVE_BUILTIN_BSWAP16__','-D__HAVE_BUILTIN_BSWAP32__','-D__HAVE_BUILTIN_BSWAP64__']),('split',['-D__SWAB_64_THRU_32__'])]
  for n,opts in profiles:
   so=t/('C-'+n+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*opts,fix/'oracle.c','-o',so);ref[n]=so
  guard=t/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_scalar_byte_swap_values_v1_stack.c','-o',guard,'-ldl')
  rows=t/'rows.inc';lpco=t/'lp.bin';ilpco=t/'ilp.bin'
  args=[x for n,so in ref.items() for x in ('--original-'+n,so)]
  for arm in arms:
   res=t/'lp.json';run(sys.executable,'-I','-S','-B',R/'tests/linux_scalar_byte_swap_values_v1_compare.py','--native',libs[arm],*args,'--output',res,'--corpus',lpco);l=json.loads(res.read_bytes());assert l==hl['comparison']
   g1=json.loads(run(guard,libs[arm],lpco));assert g1==hl['actual_protected_thread']
   res=t/'ilp.json';run(sys.executable,'-I','-S','-B',R/'tests/linux_scalar_byte_swap_ilp32_values_v1_compare.py','--native',libs[arm],'--rows',rows,'--output',res,'--corpus',ilpco);i=json.loads(res.read_bytes());assert i==hi['comparison'] and ident(rows.read_bytes())==hi['i386_rows_source']
   g2=json.loads(run(guard,libs[arm],ilpco));assert g2==hi['actual_protected_thread'];results[arm]=dict(lp=l,ilp=i,lp_guard=g1,ilp_guard=g2)
  for n,opt,extra,bad in [('generic-o2','-O2',[],False),('builtin-o2','-O2',profiles[1][1],False),('split-o2','-O2',profiles[2][1],False),('split-o0','-O0',profiles[2][1],False),('wrong-split','-O2',profiles[2][1],True)]:
   exe=t/(n+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*extra,*(['-DWRONG_EXPECT'] if bad else [])];run('gcc',*flags,'-I',t,fix32/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
   z=S.run([str(a.qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
   ci[n]=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,actual_original_calls=0 if bad else hi['comparison']['actual_original_calls_per_successful_i386_build']);assert ci[n]['elf']==hi['real_i386_c'][n]['elf'] and ci[n]['header']==hi['real_i386_c'][n]['header']
  c_refs=[lp.oracle(so) for so in ref.values()]
  for arm in arms:
   good=lp.native(libs[arm])
   for n,m,*_ in muts:
    fn=lp.native(libs[arm+'-'+n]);h=hl['semantic_mutants'][n]
    for mode,v in lp.cases():
     want=lp.model(mode,v);got=fn[mode](v)
     if got!=want:
      assert good[mode](v)==want and all(f[k][mode](v)==want for f in c_refs for k in ('constant','fallback','public'))
      assert (mode,v,want,got)==tuple(h[k] for k in ('mode','value','expected','observed'))
      controls.append(dict(arm=arm,name=n,mode=mode,value=v,expected=want,observed=got,strict_pass=5));break
    else:raise AssertionError(n)
   z=S.run(['ld','-shared','--no-undefined',str(objs[arm]),str(objs[arm]),'-o',str(t/'refused.so')],capture_output=True);assert z.returncode!=0;controls.append(dict(arm=arm,duplicate_exit=z.returncode))
  # Explicit actual independent position/high-bit basis for every changed export.
  for arm in arms:
   f=lp.native(libs[arm])
   for m in (1,2,4):
    for v in basis:assert f[m](v)==lp.model(m,v)
  # Common unchanged host caller; timing only conventional ordinary host numeric inputs.
  ex=t/'bench';run('cc','-O2','-std=gnu11',a.bench,'-ldl','-o',ex);group=[[] for _ in range(5)]
  for m,v in lp.cases():group[m].append(struct.pack('<3Q',m,v,lp.model(m,v)))
  counts=list(map(len,group));payload=b''.join(b''.join(g) for g in group);assert counts==hl['comparison']['native_by_mode'];cost_objs={}
  for n,opts in profiles:
   so=t/('cost-C-'+n+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',*opts,fix/'oracle.c','-o',so);cost_objs['C-'+n]=(so,'public' if n=='builtin' else 'fallback')
  cost_objs.update({n:(libs[n],'native') for n in arms})
  os.sched_setaffinity(0,{aff[0]});cost=[]
  try:
   for pair in [('half_v2','projection_v3'),('canonical','projection_v3'),('C-generic','projection_v3'),('C-builtin','projection_v3')]:
    order=pair+pair[::-1] if cold==1 else pair[::-1]+pair;obs=[]
    for tag in order:
     path,kind=cost_objs[tag];z=json.loads(run(ex,path,str(sum(counts)),'5',kind,input=payload));assert z['rows']==counts and z['checked_calls']==6*sum(counts);obs.append(dict(arm=tag,**z))
    assert len({tuple(z['checksums']) for z in obs})==1
    ratios=[statistics.mean(z['hot_ns'][j] for z in obs if z['arm']==pair[1])/statistics.mean(z['hot_ns'][j] for z in obs if z['arm']==pair[0]) for j in range(5)]
    cost.append(dict(pair=pair,observations=obs,hot_ratio=ratios))
  finally:os.sched_setaffinity(0,aff)
  stages.append(dict(cold=cold,graphs=graphs,results=results,original_i386_C=ci,controls=controls,actual_basis_calls=3*3*len(basis),cost=cost,cost_input_sha256=sha(payload),cost_caller_sha256=sha(ex.read_bytes()),CPU=aff[0]))
  floor()
assert stages[0]['graphs']==stages[1]['graphs'] and stages[0]['results']==stages[1]['results'] and stages[0]['controls']==stages[1]['controls'] and stages[0]['original_i386_C']==stages[1]['original_i386_C']
print(json.dumps(dict(status='PASS_BOUNDED_ORDINARY_BYTE_SWAP_PROJECTION',scope='Only previously qualified anonymous integer byte permutations on ordinary x64 HIA and true i386 original C. No actual kernel, data/address/bitmap/device/state/real system; original raw/prelink controls historical only.',math=math,stages=stages,compiler_sha256=sha(a.compiler.read_bytes()),decoder_sha256=sha(a.decoder.read_bytes()),qemu_sha256=sha(a.qemu.read_bytes()),bench_sha256=sha(a.bench.read_bytes()),old_receipts=[ident(p.read_bytes()) for p in hpaths],original_lock=ident(lockp.read_bytes()),prior_source_lock=ident(origp.read_bytes()),old_raw_gate_codes=[{k:v['code'] for k,v in x['gate_refusals'].items()} for x in (hl,hi)],old_sources={n:ident(s) for n,(s,_) in arms.items()},before=before,after=floor(),default_changed=False,actual_kernel_replacements=0),sort_keys=True,indent=2))
