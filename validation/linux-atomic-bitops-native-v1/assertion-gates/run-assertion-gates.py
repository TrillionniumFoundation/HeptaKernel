import hashlib,json,pathlib,subprocess,sys
root=pathlib.Path('/tmp/heptakernel-a10c-bitops-assertion-gates-v1')
root.mkdir(exist_ok=False)
task=pathlib.Path('/tmp/heptakernel-a10c-linux-atomic-bitops-local-v1')
source=task/'source'
def identity(p):
 p=pathlib.Path(p).resolve(strict=True);b=p.read_bytes()
 return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
before=identity(source/'src/linux_atomic_bitops_v1.hepta')
report=dict(schema='heptakernel.atomic-bitops-assertion-gates.v1',status='FAIL',commands=[],python=identity(sys.executable),source_before=before)
def save():(root/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
specs=[
 ('author',source/'tools/author_linux_atomic_bitops_v1.py',['--check'],'Atomic bitops author requires assertions'),
 ('builder',source/'tools/build_linux_atomic_bitops_v1.py',['--compiler-dir','/tmp/heptakernel-a10c-kernel-restore-local-v1/restored/profiles/kernel','--qualification-root','/tmp/heptakernel-a10c-kernel-restore-local-v1/source'],'Atomic bitops qualification requires assertions'),
 ('native',source/'tests/test_linux_atomic_bitops_v1.py',['--build-report',str(task/'build-correct/report.json'),'--library',str(task/'build-correct/linux-atomic-bitops.so')],'Atomic bitops native checks require assertions')]
try:
 for name,path,extra,expected in specs:
  for flag in ['-O','-OO']:
   label=name+'-'+flag[1:];output=root/(label+'-output')
   argv=[sys.executable,flag,'-I','-S','-B',str(path),*extra]
   if name!='author':argv+=['--output',str(output)]
   row=dict(label=label,argv=argv,script=identity(path),expected_stderr=expected+'\n',started=False)
   report['commands'].append(row);save()
   p=subprocess.run(argv,capture_output=True,timeout=30)
   row.update(started=True,exit_code=p.returncode,output_directory_created=output.exists())
   for kind,raw in [('stdout',p.stdout),('stderr',p.stderr)]:
    target=root/(label+'.'+kind);target.write_bytes(raw);row[kind]=identity(target)
   save()
   assert p.returncode==1 and p.stdout==b'' and p.stderr==(expected+'\n').encode() and not output.exists(),label
 report['source_after']=identity(source/'src/linux_atomic_bitops_v1.hepta')
 assert report['source_after']==before
 report.update(status='PASS',rejections=6,compiler_invocations=0,native_subject_calls=0,guest_executions=0)
except BaseException as e:
 report.update(error=repr(e),execution_counts_known=False)
finally:save()
print(json.dumps({k:report[k] for k in ['status','rejections','compiler_invocations','native_subject_calls','guest_executions'] if k in report}))
sys.exit(0 if report['status']=='PASS' else 1)
