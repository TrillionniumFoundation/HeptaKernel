#!/usr/bin/env python3
"""Record source-only checks and assertion refusals; no HIA/C/native invocation."""
import ast,hashlib,json
from pathlib import Path
import subprocess,sys,time
ROOT=Path('/tmp/heptakernel-a10c-linux-atomic32-conditional-v2/source')
OUT=ROOT.parent/'guard-checks'
OUT.mkdir(exist_ok=False)
def identity(p):
 raw=Path(p).read_bytes()
 return dict(path=str(Path(p).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
commands=[]
def run(label,argv):
 start=time.monotonic_ns();done=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=30)
 row=dict(label=label,argv=list(map(str,argv)),exit_code=done.returncode,duration_monotonic_ns=time.monotonic_ns()-start)
 for name,raw in [('stdout',done.stdout),('stderr',done.stderr)]:
  p=OUT/(label+'.'+name);p.write_bytes(raw);row[name]=identity(p)
 commands.append(row);return done
for rel in ['tools/author_linux_atomic32_conditional_v1.py','tests/linux_atomic32_conditional_v1/plan.py','tests/linux_atomic32_conditional_v1/check_source.py']:
 ast.parse((ROOT/rel).read_bytes())
done=run('author-check',[sys.executable,'-I','-S','-B',ROOT/'tools/author_linux_atomic32_conditional_v1.py','--check'])
assert done.returncode==0
entries=[
 ('author','tools/author_linux_atomic32_conditional_v1.py',['--check'],'Atomic32 conditional source author requires assertions'),
 ('plan','tests/linux_atomic32_conditional_v1/plan.py',[],'Atomic32 conditional plan requires assertions'),
 ('checker','tests/linux_atomic32_conditional_v1/check_source.py',['--output',str(OUT/'forbidden')],'Atomic32 conditional source checks require assertions')]
for level in ['-O','-OO']:
 for name,relative,args,message in entries:
  done=run(name+'-'+level[1:],[sys.executable,'-I','-S','-B',level,ROOT/relative,*args])
  assert done.returncode==1 and done.stdout==b'' and done.stderr==(message+'\n').encode()
  assert not (OUT/'forbidden').exists()
report=dict(schema='heptakernel.linux-atomic32-conditional-source-controls.v1',status='PASS',
 python_executable=identity(sys.executable),python_version=sys.version,
 python_ast_parse_count=3,author_exact_byte_check=True,optimization_rejections=6,
 commands=commands,hia_compiler_invocations=0,c_compiler_invocations=0,
 native_subject_calls=0,native_reference_calls=0,guest_executions=0)
(OUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(identity(OUT/'report.json'),sort_keys=True))
