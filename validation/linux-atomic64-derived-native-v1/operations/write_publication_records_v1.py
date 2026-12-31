import ast,difflib,hashlib,json,pathlib,subprocess
base=pathlib.Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1')
out=base/'publication-r2'
out.mkdir(exist_ok=False)
def identity(p):
 p=pathlib.Path(p).resolve();r=p.read_bytes()
 return dict(path=str(p),bytes=len(r),sha256=hashlib.sha256(r).hexdigest(),git_sha1=hashlib.sha1(b'blob '+str(len(r)).encode()+b'\0'+r).hexdigest())
def read(p):return json.loads(pathlib.Path(p).read_text())
def save(p,obj):p.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
probe="import fcntl,json,os,sys; print(json.dumps(dict(executable=sys.executable,version=sys.version,fcntl_origin=fcntl.__spec__.origin,seals={n:getattr(fcntl,n,None) for n in ('F_SEAL_SEAL','F_SEAL_SHRINK','F_SEAL_GROW','F_SEAL_WRITE','F_ADD_SEALS','F_GET_SEALS')},memfd_allow_sealing=os.MFD_ALLOW_SEALING),sort_keys=True))"
environments=[]
for label,python in [('failed-runtime','/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3'),('qualified-campaign','/usr/bin/python3')]:
 argv=[python,'-I','-S','-B','-c',probe];r=subprocess.run(argv,capture_output=True)
 (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
 assert r.returncode==0
 environments.append(dict(label=label,argv=argv,exit_code=r.returncode,python=identity(python),observed=json.loads(r.stdout),stdout=identity(out/(label+'.stdout')),stderr=identity(out/(label+'.stderr'))))
save(out/'runtime-environments.json',dict(schema='heptakernel.atomic64-derived-python-environments.v1',status='PASS',environments=environments,hia_compiler_invocations=0,c_compiler_invocations=0,native_calls=0))
campaign=read(base/'campaign-r2/report.json')
correct=read(base/'native-correct-r2/report.json')
replay=read('/tmp/heptakernel-a10c-derived-pure-replay-r2/report.json')
seal=read(base/'native-evidence-r2/report.json')
assert campaign['status']==correct['status']==replay['status']==seal['status']=='PASS'
qualification=dict(schema='heptakernel.linux-atomic64-derived-host-qualification.v1',status='PASS',
 source=identity(base/'source/src/linux_atomic64_derived_v1.hepta'),
 frozen_abi=identity(base/'source/compatibility/linux-atomic64-derived-v1-abi.json'),
 reference_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
 interface_count=6,original_unsuffixed_function_partition_size=35,
 correct_native=dict(subject_calls=correct['native_subject_calls'],reference_calls=correct['native_reference_calls'],
 sequential_return_pairs=correct['execution']['sequential_return_pairs'],eight_thread_trials=correct['execution']['concurrent_trials'],
 per_export_subject_returns=correct['execution']['per_export_subject_returns'],
 per_export_reference_returns=correct['execution']['per_export_reference_returns'],
 full_pages_and_sealed_loaded_images_read_back=True,report=identity(base/'native-correct-r2/report.json')),
 controls=campaign['variants'][1:],
 campaign_totals=dict(subject_calls=campaign['native_subject_calls'],reference_calls=campaign['native_reference_calls'],
 new_hia_compiler_invocations=4,reference_c_compiler_invocations=3,report=identity(base/'campaign-r2/report.json')),
 cumulative_history=dict(hia_compiler_invocations=6,reference_c_compiler_invocations=4,
 subject_calls=campaign['native_subject_calls'],reference_calls=campaign['native_reference_calls'],
 first_attempt_reference_c_compilations=1,first_attempt_native_calls=0,
 correct_build_recompiled_during_campaign=False,failed_first_attempt_preserved=True),
 assertion_optimization_rejections=6,
 full_capsule=seal['archive'],full_capsule_index=seal['index'],
 portable_replay=identity('/tmp/heptakernel-a10c-derived-pure-replay-r2/report.json'),
 portable_replay_new_native_calls=0,guest_executions=0,runtime_integrated=False,
 weak_memory_model_proof_claimed=False,full_linux_acceptance='HOLD')
save(out/'qualification.json',qualification)
save(out/'portable-replay-operation.json',dict(schema='heptakernel.atomic64-derived-portable-replay-operation.v1',status='PASS',
 argv=['/usr/bin/python3','-I','-S','-B',str(base/'replay_native_capsule_v1.py'),'--archive',str(base/'native-evidence-r2/native-r2.tar.xz'),'--index',str(base/'native-evidence-r2/index.json'),'--output','/tmp/heptakernel-a10c-derived-pure-replay-r2'],
 exit_code=0,source=identity(base/'replay_native_capsule_v1.py'),stdout=identity(base/'portable-replay-r2.stdout'),stderr=identity(base/'portable-replay-r2.stderr'),
 report=identity('/tmp/heptakernel-a10c-derived-pure-replay-r2/report.json'),new_hia_compiler_invocations=0,new_c_compiler_invocations=0,new_native_calls=0))
print(json.dumps(dict(qualification=identity(out/'qualification.json'),environment=identity(out/'runtime-environments.json'),replay_operation=identity(out/'portable-replay-operation.json')),sort_keys=True))
