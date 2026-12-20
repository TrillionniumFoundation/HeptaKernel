import ast,concurrent.futures,json,pathlib,subprocess,sys,time,os,hashlib
root=pathlib.Path('/home/qq/heptakernel-work/2d97/main-owned')
assert subprocess.check_output(['/usr/bin/git','rev-parse','HEAD'],cwd=root).decode().strip()=='1688ca06efb15993c51b6591ad0649e6f4ce2bdb'
out=root/'build/owned-ci-sparse-bootstrap-r1';out.mkdir(parents=True,exist_ok=False)
up=root/'.upstream';up.mkdir(exist_ok=True)
env={k:v for k,v in os.environ.items() if not k.startswith('HEPTA_HIA_')}
env.update(GIT_TERMINAL_PROMPT='0',LC_ALL='C')
def run(name,args,timeout=900,input_bytes=None):
 start=time.monotonic()
 with (out/(name+'.stdout')).open('wb') as stdout,(out/(name+'.stderr')).open('wb') as stderr:
  result=subprocess.run(args,cwd=root,env=env,stdout=stdout,stderr=stderr,timeout=timeout,input=input_bytes)
 row=dict(name=name,args=args,exit_code=result.returncode,elapsed_seconds=time.monotonic()-start)
 (out/(name+'.json')).write_text(json.dumps(row,indent=2)+'\n')
 print(json.dumps(row),flush=True)
 assert result.returncode==0,(name,result.returncode)
 return row
core=json.loads((root/'compatibility/hia-toolchain-lock.json').read_bytes())['commit']
kernel=json.loads((root/'compatibility/hia-kernel-toolchain-lock.json').read_bytes())['commit']
def clone(name,commit):
 target=up/name;assert not target.exists()
 label='core' if 'core' in name else 'kernel'
 source=up/('hepta-'+label+'-2d97')
 assert subprocess.check_output(['/usr/bin/git','-C',str(source),'rev-parse','HEAD']).decode().strip()==commit
 run('clone-'+name,['/usr/bin/git','clone','--shared','--no-checkout',str(source),str(target)],600)
 run('sparse-init-'+label,['/usr/bin/git','-C',str(target),'sparse-checkout','init','--no-cone'])
 patterns=['*.py','/examples/hia_bootstrap/selfhost.hepta','/docs/HIA_SELFHOST_CORE_SUPPORT.json']
 if label=='kernel':patterns+=['/tests/fixtures/hia_kernel_atomic64_observer.c']
 run('sparse-set-'+label,['/usr/bin/git','-C',str(target),'sparse-checkout','set','--no-cone','--stdin'],input_bytes=('\n'.join(patterns)+'\n').encode())
 run('checkout-'+name,['/usr/bin/git','-C',str(target),'checkout','--detach',commit],600)
 tree=ast.parse((target/'tools/hia_selfhost_contract.py').read_text())
 entries=[n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='SOURCE_FILES' for t in n.targets)]
 assert len(entries)==1
 files=ast.literal_eval(entries[0])
 assert all(isinstance(n,str) and not pathlib.Path(n).is_absolute() and '..' not in pathlib.Path(n).parts for n in files)
 run('materialize-'+label,['/usr/bin/git','-C',str(target),'sparse-checkout','add','--stdin'],input_bytes=(''.join('/'+n+'\n' for n in files)).encode())
 actual={}
 for n in files:
  b=(target/n).read_bytes();actual[n]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
 assert subprocess.check_output(['/usr/bin/git','-C',str(target),'rev-parse','HEAD']).decode().strip()==commit
 (out/('sparse-'+label+'-source-inputs.json')).write_text(json.dumps(dict(commit=commit,files=actual,initial_patterns=patterns,same_source_files_materialization_as_ci=True),indent=2)+'\n')
 return target
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
 fcore=pool.submit(clone,'hepta-core-ci-sparse-2d97',core);fkernel=pool.submit(clone,'hepta-kernel-ci-sparse-2d97',kernel)
 core_root,kernel_root=fcore.result(),fkernel.result()
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
 futures=[pool.submit(run,'bootstrap-core',[sys.executable,'-I','-S','-B',str(root/'tools/bootstrap_hia.py'),'--root',str(core_root),'--output',str(out/'core')]),
          pool.submit(run,'bootstrap-kernel',[sys.executable,'-I','-S','-B',str(root/'tools/bootstrap_hia_kernel.py'),'--root',str(kernel_root),'--output',str(out/'kernel')])]
 for f in futures:f.result()
with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
 futures=[pool.submit(run,'bootstrap-'+name,[sys.executable,'-I','-S','-B',str(root/script),'--root',str(core_root),'--kernel-compiler-dir',str(out/'kernel'),'--output',str(out/name)]) for name,script in [('views','tools/bootstrap_hia_link_views.py'),('subviews','tools/bootstrap_hia_link_subviews.py'),('disjoint','tools/bootstrap_hia_link_disjoint.py')]]
 for f in futures:f.result()
run('bootstrap-user-views',[sys.executable,'-I','-S','-B',str(root/'tools/bootstrap_hia_user_views.py'),'--root',str(core_root),'--kernel-compiler-dir',str(out/'kernel'),'--views-compiler-dir',str(out/'views'),'--subviews-compiler-dir',str(out/'subviews'),'--disjoint-compiler-dir',str(out/'disjoint'),'--core-compiler',str(out/'core/native-compiler'),'--output',str(out/'user-views')])
result=dict(schema='heptakernel.owned-ci-sparse-bootstrap-check.v1',status='PASS_SPARSE_COLD_BOOTSTRAPS',output=str(out),profiles=['core','kernel','views','subviews','disjoint','user-views'],native_kernel_subject_calls=0,guest_executions=0,not_a_github_actions_run=True)
(out/'completion.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result),flush=True)