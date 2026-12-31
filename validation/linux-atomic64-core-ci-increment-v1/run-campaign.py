import importlib.util,json,os,pathlib,signal,subprocess,sys,time,traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 core CI campaign requires assertions')

root=pathlib.Path(sys.argv[1]).resolve(strict=True)
checkout=pathlib.Path.cwd().resolve()
spec=importlib.util.spec_from_file_location('atomic64_core_ci_decoder',root/'atomic64-core-report-readback.py')
decoder=importlib.util.module_from_spec(spec);spec.loader.exec_module(decoder)
for leaf in ('atomic64-core-run-campaign.py','atomic64-core-report-readback.py'):
    decoder.inline_checked(checkout,root,leaf)
frozen=decoder.source_readback(root,checkout)
output=root/'atomic64-core'
output.mkdir(mode=0o700,exist_ok=False)
commands=output/'commands';commands.mkdir(mode=0o700)
report=dict(schema='heptakernel.atomic64-core-ci-commands.v1',status='FAIL',commands=[],
    source_inputs=frozen,source_inputs_unchanged=False,campaign='independent-new-github-ci',
    previous_local_full_evidence='UNAVAILABLE_NOT_USED')
report_path=output/'operation.json'

def save():
    report_path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

def run(plan):
    label=plan['label'];argv=plan['argv']
    row=dict(label=label,argv=argv,cwd=str(checkout),started=False,exit_code=None,
        timeout_seconds=600,timed_out=False,start_new_session=True,process_group_stopped=False)
    report['commands'].append(row)
    argv_path=commands/(label+'.argv.json');argv_path.write_text(json.dumps(argv)+'\n')
    row['argv_file']=decoder.identity(argv_path)
    save();process=None;started=time.monotonic_ns()
    if 'guard_output' in plan:
        assert not pathlib.Path(plan['guard_output']).exists()
    try:
        process=subprocess.Popen(argv,cwd=checkout,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        row['started']=True;save()
        try:
            stdout,stderr=process.communicate(timeout=600)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;os.killpg(process.pid,signal.SIGKILL)
            stdout,stderr=process.communicate()
        row['exit_code']=process.returncode
        for name,raw in (('stdout',stdout),('stderr',stderr)):
            path=commands/(label+'.'+name);path.write_bytes(raw);row[name]=decoder.identity(path)
        path=commands/(label+'.exitcode');path.write_text(str(process.returncode)+'\n')
        row['exitcode_file']=decoder.identity(path)
    except OSError as error:
        row['launch_error']=repr(error);raise
    finally:
        if process is not None:
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            if process.poll() is None:process.wait(timeout=10)
            try:os.killpg(process.pid,0)
            except ProcessLookupError:row['process_group_stopped']=True
        row['duration_monotonic_ns']=time.monotonic_ns()-started
        save()
    assert row['process_group_stopped'] is True and row['timed_out'] is False
    assert row['exit_code']==plan['exit_code'],(label,row['exit_code'],plan['exit_code'])
    if 'guard_output' in plan:
        assert stdout==b'' and stderr.decode()==plan['guard_stderr']
        assert not pathlib.Path(plan['guard_output']).exists()
        row.update(guard_refused_before_output=True,guard_new_compiler_invocations=0,guard_new_native_calls=0)
        save()
    # A control Make exit of 2 is only a recorded command outcome here.
    # The separate decoder requires its exact executed functional counterexample.
    print(json.dumps(dict(label=label,exit_code=row['exit_code'],stdout=row['stdout'],stderr=row['stderr'])),flush=True)

save()
try:
    for plan in decoder.plans(root,checkout):run(plan)
    assert decoder.source_readback(root,checkout)==frozen
    report['source_inputs_unchanged']=True
    report['status']='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK'
except BaseException as error:
    report.update(error=repr(error),traceback=traceback.format_exc())
finally:
    save()
raise SystemExit(0 if report['status']=='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK' else 1)
