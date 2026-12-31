#!/usr/bin/env python3
"""Exercise assertion guards only; this script does not execute a HIA library."""
import hashlib,json,pathlib,subprocess,sys,time
root=pathlib.Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1/source')
out=root.parent/'pre-native-checks-r1'
out.mkdir(exist_ok=False)
def identity(p):
 raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
commands=[]
def run(label,argv):
 start=time.monotonic_ns()
 done=subprocess.run(list(map(str,argv)),stdin=subprocess.DEVNULL,capture_output=True,cwd=root,timeout=30)
 row=dict(label=label,argv=list(map(str,argv)),exit_code=done.returncode,duration_monotonic_ns=time.monotonic_ns()-start)
 for key,raw in [('stdout',done.stdout),('stderr',done.stderr)]:
  p=out/(label+'.'+key);p.write_bytes(raw);row[key]=identity(p)
 commands.append(row);return done
for label,target in [('source','check-linux-atomic64-derived-source-v1')]:
 done=run(label,['make','-f','tools/linux_atomic64_derived_v1.mk',target,'HIA_ATOMIC64_DERIVED_PYTHON=/usr/bin/python3'])
 assert done.returncode==0,(label,done.stdout,done.stderr)
done=run('native-dry-run',['make','-n','-f','tools/linux_atomic64_derived_v1.mk','native-linux-atomic64-derived-v1'])
assert done.returncode==0 and b'build_linux_atomic64' not in done.stdout
components=[
 ('author',root/'tools/author_linux_atomic64_derived_v1.py',['--check'],'Linux atomic64 derived author requires assertions'),
 ('builder',root/'tools/build_linux_atomic64_derived_v1.py',['--compiler-dir',str(out/'absent-compiler'),'--output',str(out/'forbidden-build')],'Atomic64 derived qualification requires assertions'),
 ('native',root/'tests/test_linux_atomic64_derived_v1.py',['--build-report',str(out/'absent-report'),'--library',str(out/'absent-library'),'--output',str(out/'forbidden-native')],'Atomic64 derived native checks require assertions')]
for level in ['-O','-OO']:
 for name,path,args,diagnostic in components:
  done=run(name+'-'+level[1:],[sys.executable,'-I','-S','-B',level,path,*args])
  assert done.returncode==1 and not done.stdout and done.stderr==(diagnostic+'\n').encode(),(name,level,done.returncode,done.stdout,done.stderr)
  assert not (out/'forbidden-build').exists() and not (out/'forbidden-native').exists()
report=dict(schema='heptakernel.linux-atomic64-derived-pre-native-checks.v1',status='PASS',commands=commands,
 source_check_passed=True,native_make_dry_run_passed=True,optimization_rejections=6,
 new_hia_compiler_invocations=0,new_reference_c_compiler_invocations=0,new_native_calls=0,guest_executions=0)
p=out/'report.json';p.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(identity(p),sort_keys=True))
