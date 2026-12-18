#!/usr/bin/env python3
"""Stage-only validation of immutable external106 collectors and frozen3d imports."""
import ast, copy, gzip, hashlib, importlib, json, os, shutil, subprocess, sys, time, traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'config.json').read_bytes())
SOURCE=TASK/'source';RUNTIME=Path(CONFIG['runtime_source_root'])
OUTPUT=TASK/'preparation';OUTPUT.mkdir(exist_ok=False)
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())
def save(path,value):
    with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
freeze_path=Path(CONFIG['freeze_manifest']);freeze_identity=identity(freeze_path)
freeze=json.loads(freeze_path.read_bytes())
git_manifest=json.loads(gzip.decompress((TASK/'runtime-git-tree.json.gz').read_bytes()))
def sources():
    assert identity(freeze_path)==freeze_identity
    assert (freeze['source_commit'],freeze['source_tree'])==(CONFIG['source_commit'],CONFIG['source_tree'])
    assert (git_manifest['source_commit'],git_manifest['source_tree'])==(CONFIG['source_commit'],CONFIG['source_tree'])
    assert freeze['source_root']==str(RUNTIME) and not freeze['problems']
    assert freeze['staged_file_count']==len(freeze['all_files'])==CONFIG['expected_source_files']
    rows={}
    for name,old in sorted(freeze['all_files'].items()):
        path=RUNTIME/name
        assert Path(name).as_posix()==name and not Path(name).is_absolute() and '..' not in Path(name).parts
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(RUNTIME)
        item=identity(path);mode='100755' if path.stat().st_mode&0o111 else '100644'
        assert old['absolute_path']==str(path) and old['mode']==mode
        assert all(item[key]==old[key] for key in ('bytes','sha256','git_blob_sha1')),(name,item,old)
        assert git_manifest['files'][name]==dict(sha=item['git_blob_sha1'],mode=mode),name
        rows[name]=dict(**item,mode=mode)
    return rows
started=time.monotonic()
report=dict(schema='heptakernel.fionbio106-external-collector-preparation.v1',status='FAIL',
    task=str(TASK),tool_root=str(SOURCE),runtime_source_root=str(RUNTIME),source_commit=CONFIG['source_commit'],
    source_tree=CONFIG['source_tree'],collector_source_commit=CONFIG['collector_source_commit'],
    collector_source_tree=CONFIG['collector_source_tree'],collector_source_is_explicit_blob_overlay=True,new_native_executions=0,new_guest_executions=0,
    new_Linux_executions=0,collector_execution_performed=False,transport_readback_performed=False,
    matrix_or_runtime_qualification_claimed=False,old_unobserved_preflight_replayed=False,full_linux_acceptance='HOLD')
try:
    assert not sys.flags.optimize and __debug__
    assert identity(sys.executable)['sha256']==CONFIG['python_sha256']
    assert sys.executable==CONFIG['python_invocation']=='/usr/bin/python3.12'
    assert str(Path(shutil.which('python3')).resolve())=='/usr/bin/python3.12'
    assert str(Path(sys.executable).resolve())=='/usr/bin/python3.12'
    before=sources()
    published={}
    for name,expected in CONFIG['published'].items():
        path=SOURCE/name;item=identity(path)
        assert item['git_blob_sha1']==expected['blob']
        assert ('100755' if path.stat().st_mode&0o111 else '100644')==expected['mode']
        compile(ast.parse(path.read_bytes()),str(path),'exec',dont_inherit=True)
        published[name]=dict(**item,mode=expected['mode'])
    assert len(published)==4
    for name in ('stage.py','collect.py','launch.py'):
        compile(ast.parse((TASK/name).read_bytes()),str(TASK/name),'exec',dont_inherit=True)
    sys.argv=['collector-stage','--runtime-source-root',str(RUNTIME)]
    sys.path[:0]=[str(SOURCE/'tools'),str(SOURCE/'tests'),str(RUNTIME/'tools'),str(RUNTIME/'tests')]
    modules={}
    for name,relative in (
        ('disk_init_fionbio_receipt_support','tools/disk_init_fionbio_receipt_support.py'),
        ('check_disk_init_fionbio_full_qualification','tools/check_disk_init_fionbio_full_qualification.py'),
        ('check_disk_init_fionbio_default_receipts','tools/check_disk_init_fionbio_default_receipts.py'),
        ('test_disk_init_nonblock106_transport','tests/test_disk_init_nonblock106_transport.py')):
        module=importlib.import_module(name)
        assert Path(module.__file__).resolve()==SOURCE/relative
        modules[name]=module
    full=modules['check_disk_init_fionbio_full_qualification']
    reader=modules['test_disk_init_nonblock106_transport']
    assert full.ROOT==SOURCE and full.RUNTIME_ROOT==RUNTIME
    assert reader.ROOT==SOURCE and reader._RUNTIME_ROOT==RUNTIME
    assert reader.runtime.ROOT==RUNTIME
    inventory=full.source_inventory()
    for name,item in inventory.items():
        path=Path(name)
        assert identity(path)==dict(**item,git_blob_sha1=identity(path)['git_blob_sha1'])
        if path.is_relative_to(SOURCE):
            assert published[path.relative_to(SOURCE).as_posix()]['sha256']==item['sha256']
        else:
            relative=path.relative_to(RUNTIME).as_posix()
            assert before[relative]['sha256']==item['sha256'] and before[relative]['bytes']==item['bytes']
    loaded={}
    for name,module in sorted(sys.modules.items()):
        value=getattr(module,'__file__',None)
        if not value:continue
        path=Path(value).resolve()
        if path.is_relative_to(RUNTIME):
            relative=path.relative_to(RUNTIME).as_posix()
            assert relative in before and identity(path)=={k:v for k,v in before[relative].items() if k!='mode'}
            loaded[name]=identity(path)
        elif path.is_relative_to(SOURCE):
            assert path.relative_to(SOURCE).as_posix() in published
    commands=[]
    for index,name in enumerate(('tools/check_disk_init_fionbio_default_receipts.py',
        'tools/check_disk_init_fionbio_full_qualification.py','tests/test_disk_init_nonblock106_transport.py')):
        argv=[sys.executable,'-I','-S','-B',str(SOURCE/name),'--runtime-source-root',str(RUNTIME),'--help']
        out=OUTPUT/(str(index)+'-help.stdout');err=OUTPUT/(str(index)+'-help.stderr')
        stamp=time.time_ns()
        with out.open('xb') as stdout,err.open('xb') as stderr:
            result=subprocess.run(argv,cwd=RUNTIME,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=90)
        row=dict(argv=argv,cwd=str(RUNTIME),exit_code=result.returncode,started_unix_ns=stamp,
            finished_unix_ns=time.time_ns(),stdout=identity(out),stderr=identity(err))
        commands.append(row);assert result.returncode==0 and err.read_bytes()==b'',row
        assert b'--runtime-source-root' in out.read_bytes() and b'--output' in out.read_bytes()
    orchestrators={}
    for name,expected in CONFIG['orchestrators'].items():
        item=identity(expected['path']);assert item['git_blob_sha1']==expected['blob']
        assert item['bytes']==expected['bytes']
        ast.parse(Path(expected['path']).read_bytes())
        orchestrators[name]=item

    for name,expected in CONFIG['original_request_blobs'].items():
        assert identity(TASK/name)['git_blob_sha1']==expected
    approved={}
    for name,expected in CONFIG['approved_request_blobs'].items():
        assert identity(TASK/name)['git_blob_sha1']==expected
        approved[name]=json.loads((TASK/name).read_bytes())
    prepared_matrix=approved['matrix-request.approved.json']
    prepared_history=approved['history-request.approved.json']
    prepared_collect=json.loads((TASK/'collect-request.json').read_bytes())
    assert json.loads((TASK/'history-request.json').read_bytes())==prepared_history
    assert prepared_matrix['host']==prepared_history['host']==prepared_collect['host']=='desktop'
    assert prepared_matrix['executable']==prepared_history['executable']==prepared_collect['executable']=='/usr/bin/bwrap'
    matrix_args=prepared_matrix['args'];history_args=prepared_history['args']
    matrix_separator=matrix_args.index('--');history_separator=history_args.index('--')
    assert matrix_args[:matrix_separator]==history_args[:history_separator]
    assert matrix_args[matrix_separator+1:matrix_separator+5]==history_args[history_separator+1:history_separator+5]==[
        CONFIG['python_invocation'],'-I','-S','-B']
    assert matrix_args[matrix_separator+5]==CONFIG['orchestrators']['matrix']['path']
    assert history_args[history_separator+5:]==[CONFIG['orchestrators']['histories']['path']]
    assert matrix_args[matrix_separator+6:]==[
        '--campaign-root',str(RUNTIME.parent),'--source-commit',CONFIG['source_commit'],
        '--source-tree',CONFIG['source_tree'],'--expected-source-files',str(CONFIG['expected_source_files']),
        '--matrix-backing',CONFIG['matrix_backing'],'--evidence-name','complete-gates02']
    assert prepared_history['idempotency_key']==CONFIG['history_idempotency_key']
    assert prepared_collect['idempotency_key']==CONFIG['collector_idempotency_key']
    python_root='/data/heptakernel-284970-build/python312-original-release-001/root'
    references=('nonblock-pinned-linux','linux-ofd-nonblock-reference105',
                'pinned-linux-shmem-cloexec','linux-owned-cloexec-reference')
    def namespace(readonly):
        result=['--ro-bind','/','/','--bind',str(TASK/'tmp'),'/tmp','--dev','/dev',
            '--bind',str(TASK),str(TASK),
            '--ro-bind' if readonly else '--bind',CONFIG['matrix_backing'],str(RUNTIME/'build'),
            '--ro-bind',str(RUNTIME.parent/'output/runtime'),str(RUNTIME/'build/disk-init-runtime')]
        for name in references:
            result.extend(['--ro-bind',str(Path(CONFIG['reference_backing'])/name),str(RUNTIME/'build'/name)])
        result.extend(['--ro-bind',python_root+'/usr/bin/python3.12','/usr/bin/python3.12',
            '--ro-bind',python_root+'/usr/lib/python3.12','/usr/lib/python3.12',
            '--unsetenv','LD_LIBRARY_PATH','--unsetenv','LD_PRELOAD',
            '--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin','--setenv','LC_ALL','C',
            '--setenv','GITHUB_SHA',CONFIG['source_commit'],'--setenv','PYTHONDONTWRITEBYTECODE','1',
            '--setenv','TMPDIR',str(TASK/'tmp'),'--chdir',str(RUNTIME)])
        return result
    assert prepared_collect['args']==namespace(False)+[
        '--',CONFIG['python_invocation'],'-I','-S','-B',str(TASK/'collect.py'),'--run-ready-collection']
    actual_stage=json.loads((TASK/'stage-bwrap-request.json').read_bytes())
    assert actual_stage==['/usr/bin/bwrap',*namespace(True),
        '--',CONFIG['python_invocation'],'-I','-S','-B',str(TASK/'stage.py')]
    for name in references:
        triple=['--ro-bind',str(Path(CONFIG['reference_backing'])/name),str(RUNTIME/'build'/name)]
        assert any(matrix_args[index:index+3]==triple for index in range(matrix_separator))
    request_files=(*CONFIG['original_request_blobs'],*CONFIG['approved_request_blobs'],
                   'history-request.json','collect-request.json','stage-bwrap-request.json')
    request_bindings={name:identity(TASK/name) for name in request_files}

    # Read existing native56 and closure records only. No native/project verifier is run.
    support=modules['disk_init_fionbio_receipt_support']
    built_path=Path(CONFIG['fixed_runtime_report'])
    native_summary_path=Path(CONFIG['native_build_summary'])
    built_id=identity(built_path);summary_id=identity(native_summary_path)
    assert built_id['sha256']==CONFIG['fixed_runtime_sha256'] and built_id['bytes']==40416011
    assert summary_id['sha256']==CONFIG['native_build_summary_sha256'] and summary_id['bytes']==9053
    built=json.loads(built_path.read_bytes());native_summary=json.loads(native_summary_path.read_bytes())
    closure=built['native']['fionbio_usercopy_closure']
    execution_binding=support.execution_python_binding(
        summary_id,native_summary,built['native'],CONFIG['python_invocation'],'python3')
    assert set(execution_binding)=={'invocation','python','native_build_summary','closure_report',
        'worker_argv0','original_workflow_python','actual_make_python'}
    commands_original={label:closure['input_verifications'][label]['command'] for label in ('original105','component')}
    actual_python=identity(sys.executable)
    assert actual_python['bytes']==8025024
    assert actual_python['git_blob_sha1']=='a6fb98067b06d944e53c2402004b523fd56849a9'
    projected=dict(build_execution=native_summary,worker_commands=commands_original,
        actual_make_python=CONFIG['python_invocation'],current_invocation=sys.executable,
        current_python=actual_python,original_workflow_python='python3')
    assert support.check_execution_python_records(**projected)==CONFIG['python_invocation']
    controls=[dict(name='actual-native56-and-two-original-workers',status='PASS',
        copied_actual_records_only=True,new_native_executions=0)]
    mutations=[]
    for name,key,value in (
        ('wrong-make-alias','actual_make_python','/usr/bin/python3'),
        ('wrong-current-alias','current_invocation','/usr/bin/python3'),
        ('different-real-binary','current_python',identity('/usr/bin/true')),
    ):
        changed=copy.deepcopy(projected);changed[key]=value;mutations.append((name,changed))
    changed=copy.deepcopy(projected)
    changed['worker_commands']['component']['python']['bytes']+=1
    mutations.append(('component-python-metadata-differs',changed))
    changed=copy.deepcopy(projected)
    changed['worker_commands']['original105']['argv'][0]='/usr/bin/python3'
    mutations.append(('saved-worker-alias-differs',changed))
    changed=copy.deepcopy(projected)
    changed['build_execution']['independent_verify_command'][0]='/usr/bin/python3'
    mutations.append(('independent-verify-alias-differs',changed))
    for name,changed in mutations:
        try:support.check_execution_python_records(**changed)
        except AssertionError as error:
            controls.append(dict(name=name,status='REJECT',reason=repr(error),
                mutation_is_in_memory_only=True,new_native_executions=0))
        else:raise AssertionError(('interpreter mutation accepted',name))
    assert len(controls)==7
    root_projections={}
    for name,row in CONFIG['orchestrators'].items():
        tree=ast.parse(Path(row['path']).read_bytes())
        functions=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='bound_execution_python']
        assert len(functions)==1
        environment=dict(sys=sys,Path=Path,hashlib=hashlib,json=json)
        # Execute the pure saved-file identity function only, never either runner.
        exec(compile(ast.Module(body=functions,type_ignores=[]),'<approved interpreter binding only>','exec'),environment)
        root_projections[name]=environment['bound_execution_python'](native_summary,built,native_summary_path)
        assert root_projections[name]==execution_binding
    record_paths=[built_path,native_summary_path,Path(execution_binding['closure_report']['path'])]
    record_paths.extend(Path(closure['output'])/('verify-'+label)/'command.json' for label in commands_original)
    actual_record_identities={str(path):identity(path) for path in record_paths}
    save(OUTPUT/'execution-python-controls.json',dict(status='PASS',cases=controls,
        execution_python_binding=execution_binding,approved_runner_bindings=root_projections,
        actual_original_records=actual_record_identities,new_native_executions=0,new_guest_executions=0,
        old_reports_modified=False,complete_runtime_verifier_executed=False))
    history_source=Path(CONFIG['orchestrators']['histories']['path']).read_bytes()
    history_ast=ast.parse(history_source)
    function=[n for n in history_ast.body if isinstance(n,ast.FunctionDef) and n.name=='argv']
    assert len(function)==1
    bootstrap=next(ast.literal_eval(n.value) for n in history_ast.body if isinstance(n,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=='BOOTSTRAP' for t in n.targets))
    environment=dict(sys=sys,ROOT=RUNTIME,EXTRA=RUNTIME,BOOTSTRAP=bootstrap)
    # Only the argv-list constructor is executed, never the runner module.
    exec(compile(ast.Module(body=function,type_ignores=[]),'<bound history argv only>','exec'),environment)
    future_argv={name:environment['argv'](name,'--output',TASK/'not-executed') for name in (
        'test_disk_init_nonblock106_runtime.py','test_disk_init_nonblock106_dupfd_runtime.py',
        'test_disk_init_nonblock106_pinned_history.py')}
    assert all(row[:5]==[CONFIG['python_invocation'],'-I','-S','-B','-c'] for row in future_argv.values())
    assert all(row['argv'][0]==CONFIG['python_invocation'] for row in commands)
    python_binding=dict(invocation=sys.executable,PATH_python3=shutil.which('python3'),
        resolved=str(Path(sys.executable).resolve()),identity=identity(sys.executable),
        original_make_recipe_invocation='python3',actual_make_invocation=CONFIG['python_invocation'],
        literal_spelling_matches_original_native_workers_and_future_commands=True)
    assert {str(path):identity(path) for path in record_paths}==actual_record_identities
    assert sources()==before
    assert full.source_inventory()==inventory
    manifest=dict(schema='heptakernel.fionbio106-external-toolroot-inputs.v1',status='BOUND',
        tool_root=str(SOURCE),runtime_source_root=str(RUNTIME),source_commit=CONFIG['source_commit'],
        source_tree=CONFIG['source_tree'],collector_source_commit=CONFIG['collector_source_commit'],
        collector_source_tree=CONFIG['collector_source_tree'],collector_source_is_explicit_blob_overlay=True,source_freeze=freeze_identity,
        runtime_git_tree=identity(TASK/'runtime-git-tree.json.gz'),published_sources=published,
        frozen_runtime_files=before,collector_source_inventory=inventory,actual_imported_runtime_modules=loaded,
        orchestrators=orchestrators,python=identity(sys.executable),python_invocation=sys.executable,
        config=identity(TASK/'config.json'),
        prepared_execution_requests=request_bindings,python_binding=python_binding,
        execution_python_binding=execution_binding,actual_original_records=actual_record_identities,
        frozen_source_modified=False,original_dependencies_imported_from_original_root=True)
    save(TASK/'toolroot-inputs.json',manifest)
    (TASK/'toolroot-inputs.json.gz').write_bytes(gzip.compress((TASK/'toolroot-inputs.json').read_bytes(),mtime=0))
    report.update(status='IMPORT_AND_CLI_READY',frozen_file_count=len(before),published_file_count=4,
        actual_imports=4,actual_runtime_modules=len(loaded),collector_inventory_files=len(inventory),
        help_commands=commands,toolroot_inputs=identity(TASK/'toolroot-inputs.json'),
        collect_driver=identity(TASK/'collect.py'),prepared_request=identity(TASK/'collect-request.json'),
        frozen_sources_unchanged=True,tool_sources_unchanged=True,python_binding=python_binding,
        prepared_execution_requests=request_bindings,history_argv_constructor=future_argv,
        history_module_executed=False,matrix_and_history_modules_executed=False,
        matrix_and_history_approved_requests_exact=True,execution_python_binding=execution_binding,
        execution_python_controls=identity(OUTPUT/'execution-python-controls.json'),
        private_tmp_binding=CONFIG['private_tmp_binding'],
        toolroot_inputs_gzip=identity(TASK/'toolroot-inputs.json.gz'))
except BaseException as error:
    report.update(error=repr(error));traceback.print_exc();raise
finally:
    report['duration_seconds']=time.monotonic()-started
    save(OUTPUT/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','error','duration_seconds','frozen_file_count',
        'published_file_count','actual_imports','actual_runtime_modules','collector_inventory_files') if k in report},sort_keys=True),flush=True)
