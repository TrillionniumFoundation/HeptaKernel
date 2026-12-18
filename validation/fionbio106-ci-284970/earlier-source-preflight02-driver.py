import ast,hashlib,importlib.util,json,subprocess,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parent
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
old_plan="['make','--dry-run','--trace','--no-print-directory',*argv[1:]]"
new_plan="['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',*[value for value in argv[1:] if value!='--output-sync=target']]"
proofs={}
for name in ('prepared106_matrix_driver.py','run_disk_init_fionbio_ci.py'):
 old=(ROOT/(name+'.before-plan-fix')).read_text();new=(ROOT/name).read_text();ast.parse(new);compile(new,name,'exec')
 assert new.count(new_plan)==1 and old.count(old_plan)==1
 reverted=new.replace(new_plan,old_plan)
 if name=='run_disk_init_fionbio_ci.py':reverted=reverted.replace('choices=(1,2,3,4)','choices=(1,2,3,4,8)')
 assert reverted==old,name
 def functions(s):return {n.name:ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(s)) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
 a,b=functions(old),functions(new);changed=[n for n in a if a[n]!=b[n]]
 expected=['expanded_plan'] if name.startswith('prepared') else ['plan','main']
 assert set(changed)==set(expected),(name,changed)
 proofs[name]=dict(before=identity(ROOT/(name+'.before-plan-fix')),after=identity(ROOT/name),
  changes=changed,all_other_functions_ast_identical=True,actual_make_argv_construction_unchanged=True,
  original_target_order_and_timeout_construction_unchanged=True)
spec=importlib.util.spec_from_file_location('ci_candidate_source_only',ROOT/'run_disk_init_fionbio_ci.py');ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)
observed=ROOT/'actual-C-locale-exact.stdout'
assert identity(observed)['sha256']=='a292faa19d0889c1cdc67bb31572a93a6a8ba8fd4039ca68f95bb307f3f6ceca'
targets=['test-disk-init-nonblock-binding','test-disk-init-nonblock-transport','test-disk-init-nonblock-runtime']
plan=ci.expanded_recipes(observed.read_text(),targets,0)
assert len(plan['commands'])==4 and all(plan['by_target'].values())
assert [r['target'] for r in plan['commands']]==['disk-init-nonblock-runtime',*targets]
assert sum(plan['expanded_recipe_counter'].values())==4
old=yaml.load((ROOT/'original-workflow.yml').read_text(),Loader=yaml.BaseLoader)
new=yaml.load((ROOT/'native-hia-fionbio-default-matrix.yml').read_text(),Loader=yaml.BaseLoader)
oldjob=next(iter(old['jobs'].values()));job=next(iter(new['jobs'].values()))
assert job['runs-on']==oldjob['runs-on'] and job['container']==oldjob['container'] and job['timeout-minutes']==oldjob['timeout-minutes']=='360'
prefix=oldjob['steps'][:25]
assert [step for step in job['steps'] if step in prefix]==prefix
scripts=[]
for step in job['steps']:
 if 'run' not in step:continue
 run=step['run'];result=subprocess.run(['bash','-n'],input=run.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert result.returncode==0,(step.get('name'),result.stderr.decode());scripts.append(step.get('name'))
 lines=run.splitlines();capture=False;body=[]
 for line in lines:
  if "<<'PY'" in line:assert not capture;capture=True;body=[];continue
  if capture and line.strip()=='PY':ast.parse('\n'.join(body));capture=False;continue
  if capture:body.append(line)
 assert not capture
def paths(j):return [line.strip() for step in j['steps'] if step.get('uses')=='actions/upload-artifact@v4' for line in step['with']['path'].splitlines() if line.strip()]
assert set(paths(oldjob))<=set(paths(job))
block=ci.workflow_block((ROOT/'original-workflow.yml').read_text(),'Qualify actual boot memory admission and the standalone disk runtime')
assert len(ci.targets_in(block))==len(set(ci.targets_in(block)))==102 and len(ci.PRODUCERS)==15
assert ci.targets_in(block)[0]=='test-disk-init-runtime-cache'
assert '--history-execution-report' in (ROOT/'run_disk_init_fionbio_ci.py').read_text()
report=dict(schema='heptakernel.fionbio106-ci-source-preflight.v2',status='PASS',proofs=proofs,
 files={name:identity(ROOT/name) for name in ('run_disk_init_fionbio_ci.py','native-hia-fionbio-default-matrix.yml','prepared106_matrix_driver.py')},
 actual_make43_C_locale_output=identity(observed),actual_output_reparsed_recipe_count=4,
 original_workflow=identity(ROOT/'original-workflow.yml'),original_prefix_steps_unchanged=len(prefix),
 original_artifact_path_lines=len(paths(oldjob)),original_artifact_paths_retained=len(set(paths(oldjob))),new_artifact_paths=len(set(paths(job))-set(paths(oldjob))),
 original_make_targets=102,original_producer_inputs=15,workflow_timeout_minutes=360,
 shell_scripts_parsed=len(scripts),runtime_verifiers_executed=0,native_compilations=0,guest_executions=0,
 original_builds_restarted=0,duplicate_binding_execution_removed=True,complete_runtime_qualification_claimed=False,full_linux_acceptance='HOLD')
(ROOT/'ci-preflight02.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,sort_keys=True))
