"""Original ILP32 scalar swap corpus; ordinary x64 HIA provider arms, real i386 original C only."""
import argparse,hashlib,importlib.util,json,pathlib,re,resource,subprocess as S,sys,tempfile
P=pathlib.Path
p=argparse.ArgumentParser()
for n in ('repo','half','compiler','decoder','upstream','qemu'):p.add_argument('--'+n,type=P,required=True)
a=p.parse_args(); R=a.repo
sha=lambda b:hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def git(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def run(*x,**kw):
 z=S.run(list(map(str,x)),capture_output=True,timeout=180,**kw);assert z.returncode==0,(x[0],z.stderr[-1000:]);return z.stdout
def floor():
 import os
 v=os.statvfs(R);b=v.f_bavail*v.f_frsize;i=v.f_favail;assert b>=5.3*2**30 and i>=70000;return dict(free_bytes=b,free_inodes=i)
def pin(path,hash):assert sha(path.read_bytes())==hash
resource.setrlimit(resource.RLIMIT_CORE,(0,0)); before=floor()
histp=R/'docs/evidence/native-linux-scalar-byte-swap-ilp32-values-v1.json';pin(histp,'61e903a9eb8a1bd187b4f380092ef0061ef2282977bf6a1287c86286fb633939');hist=json.loads(histp.read_bytes())
lockp=R/'compatibility/native-linux-scalar-byte-swap-ilp32-values-v1-source-lock.json';pin(lockp,'866a34f93013cca01052834c279468668c2140e5b69cf1d210103cef357a7272');lock=json.loads(lockp.read_bytes())
origp=R/lock['prior_source_lock']['path'];assert ident(origp.read_bytes())=={k:lock['prior_source_lock'][k] for k in ('bytes','sha256')};orig=json.loads(origp.read_bytes())
up=a.upstream.read_bytes();u=orig['source_files']['include/uapi/linux/swab.h'];assert ident(up)=={k:u[k] for k in ('bytes','sha256')} and git(up)==u['git_blob']
for path,row in lock['original_excerpts'].items():
 b=(R/path).read_bytes();assert ident(b)==row==orig['exact_excerpts'][P(path).name] and b in up
for path,row in hist['harnesses'].items():assert ident((R/path).read_bytes())==row
pin(a.compiler,'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07');pin(a.decoder,'5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf');pin(a.qemu,lock['i386_qemu_sha256'])
sys.path.insert(0,str(R/'tests'));import linux_scalar_byte_swap_ilp32_values_v1_compare as cmp
s=importlib.util.spec_from_file_location('strict',a.decoder);d=importlib.util.module_from_spec(s);s.loader.exec_module(d);d.NAMES=set(cmp.NAMES)
olds=(R/lock['existing_provider']['path']).read_bytes();new=a.half.read_bytes()
assert ident(olds)==lock['existing_provider']['source'] and git(olds)==lock['existing_provider']['git_blob']
assert sha(new)=='b0833be23d7cdc83f38b85e3963bc711a11567d509caad11f9ccc17d9348b172' and git(new)=='ddae792196a7aa6f66d4514596363ecafb840f79'
arms={'canonical':(olds,lock['existing_provider']['object']['sha256']),'half_mask':(new,'d5405a8859eb7895653237850f21b0c9d56568a460eba3b2f054051ae84a3b44')}
fix=R/'tests/fixtures/linux_scalar_byte_swap_ilp32_values_v1';stages=[];mutants=[('wrong-64-width',b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-final',b'int.shl.checked(low2,sh2)',b'int.shr.checked(low2,sh2)')]
for cold in (1,2):
 floor()
 with tempfile.TemporaryDirectory(dir='/tmp') as tt:
  t=P(tt);allgraphs={}; abis={};inputs={}
  def build(label,src,expected=None):
   obj=t/(label+'.o');obj.write_bytes(run(a.compiler,input=src,env={'PATH':''}))
   if expected:assert sha(obj.read_bytes())==expected
   assert not run('nm','-u',obj).strip() and b'There are no relocations' in run('readelf','-Wr',obj)
   abi=t/(label+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),obj,t/'copy.o');ab=abi.read_bytes();assert len(ab)==32+5*320 and ab[:8]==b'HIALVW01'
   lib=t/(label+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',obj,'-o',lib);proof=d.analyze(lib,len(re.findall(rb'^fn ',src,re.M)));assert proof['engineering_pass']==5 and proof['engineering_hold']==0
   allgraphs[label]=dict(object=ident(obj.read_bytes()),library=ident(lib.read_bytes()),abi_sha256=sha(ab),strict=proof);abis[label]=ab;inputs[label]=(obj,lib)
  for arm,(src,expected) in arms.items():
   build(arm,src,expected)
   for name,b1,b2 in mutants:
    i=src.index(b'fn '+cmp.NAMES[2].encode()+b'(');j=src.index(b'\nend\n',i)+5;seg=src[i:j];assert seg.count(b1)==1;build(arm+'-'+name,src[:i]+seg.replace(b1,b2)+src[j:])
  assert len(allgraphs)==6 and len(set(abis.values()))==1
  # All complete positive and negative graphs strictly accepted before any target call.
  result={};controls=[];cresults={};rows=t/'rows.inc';corpus=t/'corpus.bin'
  for arm in arms:
   out=t/(arm+'.json');run(sys.executable,'-I','-S','-B',R/'tests/linux_scalar_byte_swap_ilp32_values_v1_compare.py','--native',inputs[arm][1],'--rows',rows,'--output',out,'--corpus',corpus);z=json.loads(out.read_bytes());assert z==hist['comparison'] and ident(rows.read_bytes())==hist['i386_rows_source'];result[arm]={'comparison':z}
  profiles=(('generic-o2','-O2',[],False),('builtin-o2','-O2',['-D__HAVE_BUILTIN_BSWAP16__','-D__HAVE_BUILTIN_BSWAP32__','-D__HAVE_BUILTIN_BSWAP64__'],False),('split-o2','-O2',['-D__SWAB_64_THRU_32__'],False),('split-o0','-O0',['-D__SWAB_64_THRU_32__'],False),('wrong-split','-O2',['-D__SWAB_64_THRU_32__'],True))
  for n,opt,extra,bad in profiles:
   exe=t/(n+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*extra,*(['-DWRONG_EXPECT'] if bad else [])];run('gcc',*flags,'-I',t,fix/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
   z=S.run([str(a.qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;cresults[n]={'elf':ident(exe.read_bytes()),'header':ident(hdr),'flags':flags,'exit':z.returncode,'actual_original_calls':0 if bad else hist['comparison']['actual_original_calls_per_successful_i386_build']}
  guard=t/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_scalar_byte_swap_values_v1_stack.c','-o',guard,'-ldl')
  for arm in arms:
   obj,lib=inputs[arm];g=json.loads(run(guard,lib,corpus));assert g==hist['actual_protected_thread'];result[arm]['guard']=g
   good=cmp.native(lib)
   for name,_,_ in mutants:
    label=arm+'-'+name;fn=cmp.native(inputs[label][1]);old=hist['semantic_mutants'][name]
    for m,v in cmp.cases():
     want=cmp.model(m,v);got=fn[m](v)
     if got!=want:
      assert good[m](v)==want and (m,v,want,got)==tuple(old[x] for x in ('mode','value','expected','observed'))
      controls.append(dict(arm=arm,name=name,mode=m,value=v,expected=want,observed=got,object_sha256=allgraphs[label]['object']['sha256']));break
    else:raise AssertionError(name)
   z=S.run(['ld','-shared','--no-undefined',str(obj),str(obj),'-o',str(t/'refused.so')],capture_output=True);assert z.returncode!=0;controls.append(dict(arm=arm,duplicate_object_link_exit=z.returncode))
  stages.append(dict(cold=cold,graphs=allgraphs,results=result,original_i386_C=cresults,controls=controls))
  floor()
assert stages[0]['graphs']==stages[1]['graphs'] and stages[0]['results']==stages[1]['results'] and stages[0]['controls']==stages[1]['controls']
print(json.dumps(dict(status='PASS_BOUNDED_ILP32_ORACLE_COMPOSITION',stages=stages,original_receipt=ident(histp.read_bytes()),original_lock=ident(lockp.read_bytes()),original_gate_history={n:x['code'] for n,x in hist['gate_refusals'].items()},historical_raw_gate_reexecuted=False,upstream=ident(up),compiler_sha256=sha(a.compiler.read_bytes()),decoder_sha256=sha(a.decoder.read_bytes()),qemu_sha256=sha(a.qemu.read_bytes()),scope='Original scalar numerical byte permutation ILP32 C only; x64 HIA ordinary callable. No native HIA32, actual kernel/device/bitmap/address/resource/system or raw ABI mutation.',default_changed=False,actual_kernel_replacements=0,cost_replayed=False,resource_before=before,resource_after=floor()),sort_keys=True,indent=2))
