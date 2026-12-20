import hashlib,json,os,pathlib,subprocess,sys,time,traceback
candidate='67a32464ec69cfbd04eec6e824f761d532beaa8a'
root=pathlib.Path('/home/qq/heptakernel-owner-v2-r4-951e7f116f9f')
upstream=pathlib.Path('/home/qq/heptakernel-owner-v2-r3-951e7f116f9f')
profiles=pathlib.Path('/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain')
assert not root.exists(),str(root)
subprocess.run(['git','clone','--shared','--no-checkout',str(upstream),str(root)],check=True,timeout=120,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
url=subprocess.check_output(['git','-C',str(upstream),'remote','get-url','origin'],text=True).strip()
assert url.endswith('TrillionniumFoundation/HeptaKernel.git') or url.endswith('TrillionniumFoundation/HeptaKernel'),url
subprocess.run(['git','-C',str(root),'remote','set-url','origin',url],check=True,timeout=30)
subprocess.run(['git','-C',str(root),'fetch','--no-tags','origin',candidate],check=True,timeout=300,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
subprocess.run(['git','-C',str(root),'sparse-checkout','set','--no-cone','/src/','/arch/','/tests/','/tools/','/compatibility/','/docs/','/.github/','/Makefile','/README.md','/.gitignore','/scripts/','/licenses/'],check=True,timeout=60,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
subprocess.run(['git','-C',str(root),'checkout','--detach',candidate],check=True,timeout=120,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
os.chdir(root)
assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==candidate
assert subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],text=True)==''
output=root/'build/owner-v2-stack-ai395-r4-20261219';output.mkdir(parents=True,exist_ok=False)
def write(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def identity(path):
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
write(output/'checkout.json',dict(candidate=candidate,root=str(root),tracked_clean=True,upstream=str(upstream),python=identity(pathlib.Path(sys.executable).resolve())))
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_workspace_retirement_owner_v2_build_support as native
binding=native.source_binding();closure={}
for path in native.source_paths():
 name=str(path.relative_to(root));raw=path.read_bytes()
 assert subprocess.check_output(['git','show',candidate+':'+name])==raw,name
 closure[name]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
write(output/'source-closure.json',dict(candidate=candidate,source_paths=closure,source_path_count=len(closure),all_sources_match_candidate=True,binding=binding))
qualifications={}
for name,module in [('disjoint-compiler',native.disjoint),('views-compiler',native.views)]:
 qualifications[name]=module.validate_compiler(profiles/name)
core=profiles/'core-compiler/native-compiler'
assert hashlib.sha256(core.read_bytes()).hexdigest()==json.loads((root/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
write(output/'producer-validation.json',dict(status='PASS',qualifications=qualifications,core=identity(core)))
commands=[]
def run(label,args,timeout):
 started=time.monotonic();out=output/(label+'.stdout');err=output/(label+'.stderr')
 with out.open('xb') as stdout,err.open('xb') as stderr:
  completed=subprocess.run(args,stdout=stdout,stderr=stderr,timeout=timeout)
 record=dict(label=label,args=args,returncode=completed.returncode,elapsed_seconds=time.monotonic()-started,
  timeout_seconds=timeout,stdout=identity(out),stderr=identity(err),candidate=candidate)
 commands.append(record);write(output/(label+'-command.json'),record)
 print(json.dumps(dict(stage=label,returncode=completed.returncode,elapsed_seconds=record['elapsed_seconds'])),flush=True)
 assert completed.returncode==0,record
 return record
try:
 driver=str(root/'tests/default_task_workspace_retirement_owner_v2_build_support.py')
 run('strict-native',[sys.executable,driver,'--output',str(output/'native'),'--core-compiler',str(core),
  '--views-compiler-dir',str(profiles/'views-compiler'),'--disjoint-compiler-dir',str(profiles/'disjoint-compiler')],300)
 run('saved-native-verification',[sys.executable,driver,'--verify-report',str(output/'native/report.json')],300)
 report=json.loads((output/'native/report.json').read_bytes())
 assert report['status']=='COMPILED' and report['stack']['status']=='PASS'
 assert report['stack']['complete_export_count']==14
 assert report['total_subject_object_compiles']==44 and report['original_native_gate_calls_with_subject_inputs']==8
 for name,row in closure.items():
  raw=(root/name).read_bytes();assert dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())==row,name
 assert subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],text=True)==''
 summary=dict(status='PASS',candidate=candidate,source_path_count=len(closure),commands=commands,native_report=identity(output/'native/report.json'),
  stack_report=identity(output/'native/standalone-stack.json'),owner_v2_report=identity(output/'native/owner-v2-reference/report.json'),
  owner_v2_object=report['domain_owner']['object_sha256'],subject_compilations=44,native_gates=8,complete_exports=14,
  max_required=report['stack']['required_stack_bytes'],fixed_stack_bytes=65536,subject_entry_calls=0,guest_executions=0,runtime_qualified=False,
  all_export_bounds={name:dict(C=row['export_stack_bytes'],required=row['required_stack_bytes']) for name,row in report['stack']['exports'].items()})
 write(output/'summary.json',summary);print(json.dumps(summary,sort_keys=True),flush=True)
except BaseException as error:
 write(output/'driver-failure.json',dict(status='FAIL',candidate=candidate,error=repr(error),commands=commands,traceback=traceback.format_exc()))
 raise
