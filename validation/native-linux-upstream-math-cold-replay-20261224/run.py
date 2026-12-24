#!/usr/bin/env python3
"""Fresh exact selected-file reconstruction of public ordinary math vector evidence."""
import hashlib,json,pathlib,subprocess,sys,tempfile
P=pathlib.Path
hepta,linux,hia,cc,qemu,libgcc=map(P,sys.argv[1:7])
hepta,linux,hia,cc,qemu,libgcc=[p.resolve() for p in (hepta,linux,hia,cc,qemu,libgcc)]
HEAD="b5ee324e30fc0c2c5ed5bfaff54e50d7baab1dfe"
SOURCE="7b61f5be10a8c6c5cab8e229743212aeaca1b597"
UP="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
def git(g,*a):
 return subprocess.check_output(['git','-C',str(g),*a])
assert git(hepta,'cat-file','-t',HEAD).strip()==b'commit'
assert git(hia,'cat-file','-t',SOURCE).strip()==b'commit'
assert git(linux,'cat-file','-t',UP).strip()==b'commit'
materialized={}
def put(g,commit,path,dest,label):
 got=git(g,'rev-parse',commit+':'+path).decode().strip()
 local=g/path
 raw=local.read_bytes() if local.is_file() else b''
 if blob(raw)!=got:raw=git(g,'show',commit+':'+path)
 assert blob(raw)==got,(path,got)
 dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 materialized[label+':'+path]={'blob':got,'sha256':sha(raw),'size':len(raw)}
 return raw
suites=[
 'native-linux-upstream-kunit-math-vectors-20261224',
 'native-linux-upstream-div-math-vectors-20261224',
 'native-linux-generic32-do-div-const-values-20261224']
with tempfile.TemporaryDirectory() as td:
 d=P(td);r=d/'evidence';up=d/'upstream';ch=d/'source';ch.mkdir();up.mkdir();r.mkdir()
 def rp(path):return put(hepta,HEAD,path,r/path,'hepta')
 for suite in suites:
  for n in ('run.py','receipt.json'):rp('validation/'+suite+'/'+n)
 gr='validation/native-linux-math-closure-v14-20261224/receipt.json';rp(gr)
 for test in ('int_pow_v1','int_log_v1','rational_best_approximation_v1','polynomial_calc_v1','wide_mul_div_v1'):
  rp('tests/test_linux_'+test+'_native.py')
  lock='compatibility/native-linux-'+test.replace('_','-')+'-linux-source-lock.json';lr=json.loads(rp(lock))
  if test=='wide_mul_div_v1':prefix=''
  else:prefix='tests/linux_reference/'+({'int_pow_v1':'int_pow','int_log_v1':'int_log','rational_best_approximation_v1':'rational','polynomial_calc_v1':'polynomial'}[test])+'_locked/'
  for row in lr['files']:
   path=prefix+row['path'];raw=rp(path);assert sha(raw)==row['sha256'] and blob(raw)==row['git_blob']
 for path in ('tools/author_linux_int_log_v1.py','src/linux_int_log_v1.hepta','src/linux_int_pow_v1.hepta','tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c','tests/linux_reference/reciprocal_div_locked/include/asm-generic/div64.h'):
  rp(path)
 for name in ('gcd','int_log','int_pow','int_sqrt','polynomial','rational'):
  p='lib/math/tests/'+name+'_kunit.c';put(linux,UP,p,up/(name+'_kunit.c'),'linux')
 for name in ('test_div64.c','test_mul_u64_u64_div_u64.c','gcd.c'):
  put(linux,UP,'lib/math/'+name,up/name,'linux')
 put(linux,UP,'include/linux/log2.h',up/'log2.h','linux')
 # The test runner source HEAD has a small exact-file projection rather than
 # a full checkout. A read-only object alternate proves the actual commit
 # identity; all used source blobs are independently copied and hash-checked.
 subprocess.check_call(['git','init','-q',str(ch)])
 common=git(hia,'rev-parse','--git-common-dir').decode().strip()
 common=P(common) if P(common).is_absolute() else hia/common
 alternates=ch/'.git/objects/info/alternates';alternates.write_text(str((common/'objects').resolve())+'\n')
 subprocess.check_call(['git','-C',str(ch),'update-ref','HEAD',SOURCE])
 assert git(ch,'rev-parse','HEAD').decode().strip()==SOURCE
 paths=set(json.loads((r/'validation'/suites[0]/'receipt.json').read_text())['sources'])
 paths.update(json.loads((r/'validation'/suites[1]/'receipt.json').read_text())['sources'])
 for path in sorted(paths):
  put(hia,SOURCE,path,ch/path,'hia')
 g=r/'tests/linux_reference/reciprocal_div_locked/include/asm-generic/div64.h'
 a=r/'tests/linux_reference/reciprocal_div_locked/arch/x86/include/asm/div64.h'
 div=r/'tests/linux_reference/wide_mul_div_locked/lib/math/div64.c'
 args=[
 [up,r,ch,up/'gcd.c',cc],
 [up,r,ch,g,a,up/'log2.h',cc,qemu,libgcc],
 [up/'test_div64.c',g,up/'log2.h',div,ch,cc,qemu,libgcc]]
 out=[]
 for suite,arg in zip(suites,args):
  folder=r/'validation'/suite;old=(folder/'receipt.json').read_bytes()
  result=subprocess.check_output([sys.executable,str(folder/'run.py'),*map(str,arg)],cwd=d)
  assert json.loads(old)==json.loads(result),suite
  out.append({'suite':suite,'historical_blob':blob(old),'replayed_sha256':sha(result),'exact_bytes':old==result,'exact_json':True})
 # Small deliberate blob corruption must fail before candidate execution.
 path=ch/'src/linux_div_u64_scalar_v1.hepta';old=path.read_bytes();path.write_bytes(old+b'\n')
 neg=subprocess.run([sys.executable,str(r/'validation'/suites[1]/'run.py'),*map(str,args[1])],cwd=d,capture_output=True);assert neg.returncode!=0
 path.write_bytes(old)
 print(json.dumps({'historical_evidence_head':HEAD,'candidate_source_head':SOURCE,'original_linux_commit':UP,'materialized':materialized,'materialized_paths':len(materialized),'actual_replayed_suites':out,'bad_source_blob_rejected':True,'scope':'Fresh temporary selected-file reconstruction strictly from exact recorded Git objects; original code and fixture hashes checked, source commit identity by read-only Git object alternate and explicit file materialization. Public ordinary value tests only, no complete checkout, no kernel test/runtime, no new production claim.'},indent=2,sort_keys=True))
