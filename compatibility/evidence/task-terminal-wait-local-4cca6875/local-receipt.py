from pathlib import Path
import json,hashlib,subprocess
root=Path('.').resolve();out=Path('/dev/shm/kernel_gap_terminal_wait_receipt')
paths={'prepared':Path('/dev/shm/kernel_gap_terminal_wait_prepared/report.json'),
    'native':Path('/dev/shm/kernel_gap_terminal_wait_native3/report.json'),
    'host':Path('/dev/shm/kernel_gap_terminal_wait_host/report.json'),
    'ci_assertions':root/'build/task-terminal-wait-ci/report.json'}
def ident(p):
    r=p.read_bytes();return dict(path=str(p.resolve()),bytes=len(r),sha256=hashlib.sha256(r).hexdigest())
reports={name:json.loads(p.read_bytes()) for name,p in paths.items()}
head=subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()
assert head=='4cca68750f098082157d29f19d75b9c10f242714'
state=subprocess.check_output(['git','status','--porcelain','--untracked-files=all']);assert state==b''
h=reports['host'];n=reports['native'];assert h['status']=='PASS' and n['status']=='COMPILED'
receipt=dict(schema='heptakernel.task-terminal-wait-local-qualification.v1',status='PASS',
    source_commit=head,source_tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}']).decode().strip(),
    execution_environment='local executor; this is not a GitHub Actions run',
    source_state_clean=True,all_seven_candidate_blobs_unchanged=True,
    reports={name:ident(p) for name,p in paths.items()},
    source=n['binding']['source'],abi=n['binding']['abi'],original_object=n['caller'],
    library=n['shared_library'],
    native_gate={k:n['graph']['prelink'][k] for k in ('objects','records','relocations','object_capacity','code')},
    stack=n['stack'],actual_owner_entry_calls=h['actual_owner_entry_calls'],
    original_owner_entry_calls=h['original_owner_entry_calls'],
    compiled_control_entry_calls=h['compiled_control_entry_calls'],entry_counts=h['entry_counts'],
    complete_readback=h['complete_readback'],
    observed_logical_event_publications=h['observed_logical_event_publications'],
    observed_logical_event_consumptions=h['observed_logical_event_consumptions'],
    exact_workflow_receipt_script=ident(out/'exact-ci-receipt.py'),
    exact_workflow_receipt_stdout=ident(out/'stdout.txt'),
    exact_workflow_receipt_stderr=ident(out/'stderr.txt'),workflow_receipt_returncode=0,
    workflow_receipt_native_calls_added=0,failed_initial_source_compilation_not_credited=True,
    runtime_qualified=False,default_wait4_supported=False,actual_task_terminations=0,actual_wait_syscalls=0,
    guest_executions=0,privileged_executions=0,deliberate_memory_faults=0,invalid_memory_probes=0,
    protected_memory_probes=0,machine_code_mutations=0,full_linux_acceptance='HOLD')
(out/'local-receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps({'local_receipt':ident(out/'local-receipt.json'),
    'files':{name:ident(p) for name,p in paths.items()}}))
