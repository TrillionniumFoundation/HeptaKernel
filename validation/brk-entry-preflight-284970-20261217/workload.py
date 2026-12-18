import ast,hashlib,importlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
A=Path(__file__).resolve().parent;ROOT=A/'source'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
def ident(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):
 with Path(path).open('x') as out:json.dump(value,out,indent=2,sort_keys=True);out.write('\n')
old=(A/'original-guest.py').read_text()
new=(ROOT/'tests/test_guest_brk_coordinator_qemu.py').read_text()
first,second=ast.parse(old),ast.parse(new)
assert ast.dump(ast.Module(body=[n for n in first.body if not isinstance(n,ast.FunctionDef) or n.name!='qemu_identity'],type_ignores=[]),include_attributes=False)==ast.dump(ast.Module(body=[n for n in second.body if not isinstance(n,ast.FunctionDef) or n.name!='qemu_identity'],type_ignores=[]),include_attributes=False)
for name in ('tests/record_brk_coordinator_ci.py','tests/test_guest_brk_coordinator_qemu.py'):
 ast.parse((ROOT/name).read_bytes())
guest=importlib.import_module('test_guest_brk_coordinator_qemu')
assert Path(guest.__file__).resolve()==ROOT/'tests/test_guest_brk_coordinator_qemu.py'
wrapper=Path('/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu')
binary=wrapper.parent/'usr/bin/qemu-system-x86_64'
before={str(p):ident(p) for p in (wrapper,binary)}
old_fn=next(n for n in first.body if isinstance(n,ast.FunctionDef) and n.name=='qemu_identity')
scope=dict(Path=Path,identity=guest.identity,QEMU_WRAPPER_SHA256=guest.QEMU_WRAPPER_SHA256,QEMU_BINARY_SHA256=guest.QEMU_BINARY_SHA256)
exec(compile(ast.Module(body=[old_fn],type_ignores=[]),'<original-qemu-helper>','exec'),scope)
legacy=scope['qemu_identity'](wrapper);assert guest.qemu_identity(wrapper)==legacy
direct=guest.qemu_identity(binary)
assert direct['launcher']==direct['binary']==legacy['binary']
controls=[]
bad=A/'wrong-qemu';bad.write_bytes(b'not the qualified executable\n')
cases=[('unknown-launcher',bad)]
clone=A/'wrong-wrapper-tree'/'run-qemu';clone.parent.mkdir()
clone.write_bytes(wrapper.read_bytes())
wrong=clone.parent/'usr/bin/qemu-system-x86_64';wrong.parent.mkdir(parents=True);wrong.write_bytes(b'wrong binary\n')
cases.append(('qualified-wrapper-with-wrong-binary',clone))
for name,path in cases:
 try:guest.qemu_identity(path)
 except AssertionError:controls.append(dict(name=name,status='REJECTED'))
 else:raise AssertionError(('accepted invalid emulator',name))
assert len(controls)==2 and {str(p):ident(p) for p in (wrapper,binary)}==before
report=dict(schema='heptakernel.brk-entry-source-preflight.v1',status='RUNNING',
 native_executions=0,guest_executions=0,compiler_executions=0,
 original_guest_functions_preserved_except_qemu_identity=True,
 original_wrapper_identity_unchanged=legacy,direct_binary_identity=direct,
 emulator_refusals=controls,commands=[])
def invoke(name,argv):
 start=time.monotonic()
 with (A/(name+'.stdout')).open('xb') as out,(A/(name+'.stderr')).open('xb') as err:
  result=subprocess.run(argv,cwd=ROOT,stdout=out,stderr=err,stdin=subprocess.DEVNULL,timeout=90)
 row=dict(name=name,argv=argv,exit_code=result.returncode,duration_seconds=time.monotonic()-start,
  stdout=ident(A/(name+'.stdout')),stderr=ident(A/(name+'.stderr')))
 save(A/(name+'.status.json'),row);report['commands'].append(row)
 assert result.returncode==0,(name,result.returncode)
 return (A/(name+'.stdout')).read_text()
try:
 for index,script in enumerate(('tests/disk_init_brk_coordinator_build_support.py','tests/test_disk_init_brk_coordinator.py','tests/test_guest_brk_coordinator_qemu.py','tests/record_brk_coordinator_ci.py')):
  invoke('help-'+str(index),[sys.executable,'-I','-S','-B',str(ROOT/script),'--help'])
 authored=invoke('author-check',[sys.executable,'-I','-S','-B',str(ROOT/'tools/author_disk_init_brk_coordinator.py'),'--check'])
 author_report=json.loads(authored)
 assert author_report['status']=='SOURCE_REPRODUCED'
 assert author_report['functions']==45 and author_report['external_calls']==9 and author_report['records']==10
 assert author_report['native_compilations']==author_report['guest_executions']==author_report['physical_commits']==0
 report['author_check']=author_report
 config=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
 pairs=json.loads(config.read_bytes())['compiler_arguments'];producer=dict(zip(pairs[::2],pairs[1::2],strict=True))
 variables=dict(PYTHON=sys.executable,HEPTA_COMPILER=producer['--core-compiler'],
  HEPTA_KERNEL_COMPILER_DIR=producer['--kernel-compiler-dir'],
  HEPTA_LINK_VIEWS_COMPILER_DIR=producer['--views-compiler-dir'],
  HEPTA_LINK_DISJOINT_COMPILER_DIR=producer['--disjoint-compiler-dir'],
  HEPTA_VM_VIEWS_COMPILER_DIR=producer['--vm-views-compiler-dir'],QEMU=str(wrapper))
 prefix=['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory','--jobs=2']
 suffix=[key+'='+value for key,value in variables.items()]
 planned={}
 for name,target in (('fresh','test-native-brk-coordinator'),('saved','verify-native-brk-coordinator'),('receipt','record-native-brk-coordinator-ci')):
  planned[name]=invoke('make-'+name,prefix+[target]+suffix)
 script_paths=['tools/author_disk_init_brk_coordinator.py','tests/disk_init_brk_coordinator_build_support.py',
  'tests/test_disk_init_brk_coordinator.py','tests/test_guest_brk_coordinator_qemu.py']
 assert all(planned['fresh'].count(name)==1 for name in script_paths)
 assert '--verify-saved' not in planned['fresh']
 assert all(name not in planned['saved'] for name in script_paths[:2])
 assert planned['saved'].count('--verify-saved')==2
 assert planned['receipt'].count('tests/record_brk_coordinator_ci.py')==1
 assert all(name not in planned['receipt'] for name in script_paths)
 assert not (ROOT/'build').exists(),'read-only preflight unexpectedly produced a build directory'
 report['make_plans']=dict(fresh_native_graph_builds_requested=1,host_campaigns_requested=1,
  guest_campaigns_requested=1,saved_reader_commands=2,CI_receipt_commands=1,
  actual_build_commands_executed=0,actual_test_commands_executed=0)
 imported={}
 for mod in list(sys.modules.values()):
  value=getattr(mod,'__file__',None)
  if value:
   path=Path(value).resolve()
   if path.is_relative_to(ROOT):imported[str(path.relative_to(ROOT))]=ident(path)
 report['actual_imported_modules']=imported
 report['status']='PASS'
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 save(A/'report.json',report)
 print(json.dumps({key:report[key] for key in ('status','error','make_plans','native_executions','guest_executions','compiler_executions') if key in report},sort_keys=True),flush=True)
sys.exit(0 if report['status']=='PASS' else 1)
