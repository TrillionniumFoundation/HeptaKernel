#!/usr/bin/env python3
"""Stage-only validation of immutable external106 collectors and frozen3d imports."""
import ast, gzip, hashlib, importlib, json, os, subprocess, sys, time, traceback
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
    collector_source_tree=CONFIG['collector_source_tree'],new_native_executions=0,new_guest_executions=0,
    new_Linux_executions=0,collector_execution_performed=False,transport_readback_performed=False,
    matrix_or_runtime_qualification_claimed=False,old_unobserved_preflight_replayed=False,full_linux_acceptance='HOLD')
try:
    assert not sys.flags.optimize and __debug__
    assert identity(sys.executable)['sha256']==CONFIG['python_sha256']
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
        assert item['bytes']==expected['bytes'] and item['sha256']==expected['sha256']
        ast.parse(Path(expected['path']).read_bytes())
        orchestrators[name]=item
    assert sources()==before
    assert full.source_inventory()==inventory
    manifest=dict(schema='heptakernel.fionbio106-external-toolroot-inputs.v1',status='BOUND',
        tool_root=str(SOURCE),runtime_source_root=str(RUNTIME),source_commit=CONFIG['source_commit'],
        source_tree=CONFIG['source_tree'],collector_source_commit=CONFIG['collector_source_commit'],
        collector_source_tree=CONFIG['collector_source_tree'],source_freeze=freeze_identity,
        runtime_git_tree=identity(TASK/'runtime-git-tree.json.gz'),published_sources=published,
        frozen_runtime_files=before,collector_source_inventory=inventory,actual_imported_runtime_modules=loaded,
        orchestrators=orchestrators,python=identity(sys.executable),
        frozen_source_modified=False,original_dependencies_imported_from_original_root=True)
    save(TASK/'toolroot-inputs.json',manifest)
    report.update(status='IMPORT_AND_CLI_READY',frozen_file_count=len(before),published_file_count=4,
        actual_imports=4,actual_runtime_modules=len(loaded),collector_inventory_files=len(inventory),
        help_commands=commands,toolroot_inputs=identity(TASK/'toolroot-inputs.json'),
        collect_driver=identity(TASK/'collect.py'),prepared_request=identity(TASK/'collect-request.json'),
        frozen_sources_unchanged=True,tool_sources_unchanged=True)
except BaseException as error:
    report.update(error=repr(error));traceback.print_exc();raise
finally:
    report['duration_seconds']=time.monotonic()-started
    save(OUTPUT/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','error','duration_seconds','frozen_file_count',
        'published_file_count','actual_imports','actual_runtime_modules','collector_inventory_files') if k in report},sort_keys=True),flush=True)
