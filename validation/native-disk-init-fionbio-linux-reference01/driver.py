#!/usr/bin/env python3
"""Execute four fresh FIONBIO Linux histories and exact PC/Q35 replays."""
from __future__ import annotations
import ast,gzip,hashlib,json,secrets,shutil,struct,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'launch-config.json').read_bytes())
SOURCE=TASK/'source';FROZEN=Path(CONFIG['frozen_source']);OUT=TASK/'output'
SCHEMA='heptakernel.fionbio-linux-reference-components.v1'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob_sha1=git(raw))
def plain(path):
    value=identity(path);value.pop('git_blob_sha1');return value
def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def mark(name,**fields):print(json.dumps(dict(event=name,**fields),sort_keys=True),flush=True)
def preserve_closure():
    old=Path(CONFIG['closure02']);target=TASK/'evidence/closure02-preservation'
    target.mkdir(parents=True,exist_ok=False)
    summary=json.loads((old/'evidence/summary.json').read_bytes())
    assert summary['status']=='FOUR_REAL_OBJECT_CLOSURE_BOUND'
    assert json.loads((old/'exit.json').read_bytes())['exit_code']==0
    report=json.loads((old/'closure/report.json').read_bytes())
    assert git((old/'closure/report.json').read_bytes())=='596f17c7fdb739ec128e01737ca33c42e25f0ef4'
    assert report['status']=='BOUND' and report['new_mixed_native_gate_executed'] is False
    paths=[old/name for name in ('closure/report.json','closure/fionbio-usercopy-closure.so',
        'closure/verify-original105/command.json','closure/verify-original105/stdout',
        'closure/verify-original105/stderr','closure/verify-component/command.json',
        'closure/verify-component/stdout','closure/verify-component/stderr',
        'closure/link-command.json','closure/link.stdout','closure/link.stderr',
        'evidence/summary.json','stdout','stderr','exit.json')]
    receipts=[]
    for index,path in enumerate(paths):
        raw=path.read_bytes();out=target/('%02d-'%index+path.name+'.gz')
        out.write_bytes(gzip.compress(raw,mtime=0,compresslevel=9))
        assert gzip.decompress(out.read_bytes())==raw and path.read_bytes()==raw
        receipts.append(dict(original=identity(path),compressed=identity(out),original_unchanged=True))
    saved=TASK/'evidence/closure02-preservation.json'
    save(saved,dict(status='PRESERVED',entries=receipts,original_closure_job='1a2862f27c7-774e-34bb',
        new_native_or_guest_executions=0,privileged_entries=0,new_mixed_native_gate_executed=False))
    return identity(saved)
def load_helpers():
    assert identity(Path(sys.executable).resolve())['sha256']==CONFIG['python_sha256']
    for name,item in CONFIG['published_sources'].items():
        path=SOURCE/name;raw=path.read_bytes()
        assert path.is_file() and not path.is_symlink()
        assert git(raw)==item['blob'] and len(raw)==item['bytes']
        if path.suffix=='.py':ast.parse(raw,filename=str(path));compile(raw,str(path),'exec')
    sys.path[:0]=[str(SOURCE/'tests'),str(FROZEN/'tests'),str(FROZEN/'tools'),str(FROZEN)]
    global host,pinned,history
    import linux_fionbio_runtime_reference as host
    import linux_fionbio_pinned_reference as pinned
    import disk_init_fionbio_runtime_support as history
    assert Path(host.__file__).resolve()==SOURCE/'tests/linux_fionbio_runtime_reference.py'
    assert Path(pinned.__file__).resolve()==SOURCE/'tests/linux_fionbio_pinned_reference.py'
    assert Path(history.__file__).resolve()==SOURCE/'tests/disk_init_fionbio_runtime_support.py'
    assert Path(host.baseline.__file__).resolve()==SOURCE/'tests/linux_ofd_nonblock_reference.py'
    assert Path(pinned.prior.__file__).resolve()==SOURCE/'tests/linux_nonblock_pinned_history_reference.py'
    assert Path(pinned.SOURCE).resolve()==SOURCE/'tests/linux_reference/nonblock_history_supervisor.c'
    assert history.support.ROOT==FROZEN
    selected=json.loads(Path(CONFIG['selected_reference']).read_bytes())
    assert selected['source_repository']==str(FROZEN)
    assert identity(CONFIG['selected_reference'])['sha256']==CONFIG['selected_reference_sha256']
    try:host.baseline.verify_saved(selected)
    except AssertionError:direct_rejected=True
    else:raise AssertionError('old direct verifier unexpectedly accepts a different root')
    checked=host.verify_selected_reference(CONFIG['selected_reference'])
    assert checked['status']=='VERIFIED' and checked['source_repository']==str(FROZEN)
    assert checked['same_verifier_bytes_across_roots'] is True
    assert checked['current_verifier_source']['path']!=checked['verifier']['path']
    assert selected['reference_kernel']['sha256']==CONFIG['kernel_sha256']
    tools={name:plain(Path(shutil.which(name) or '').resolve()) for name in ('gcc','nm','readelf','as','ld','objdump')}
    tools.update(python=plain(Path(sys.executable).resolve()),qemu=plain(CONFIG['qemu']),qemu_binary=plain(CONFIG['qemu_binary']))
    assert {name:tools[name] for name in selected['tools']}==selected['tools']
    assert tools['qemu']['sha256']==CONFIG['qemu_sha256']
    assert tools['qemu_binary']['sha256']==CONFIG['qemu_binary_sha256']
    return selected,checked,tools,dict(original_direct_call_rejected_different_root=direct_rejected,
        unchanged_public_original_root_verifier_passed=True,original_report_rebased=False,
        current_and_original_verifier_bytes_identical=True)
def source_paths(selected):
    paths=set(history.base.source_paths())|set(host.source_paths(selected))
    paths|={SOURCE/name for name in CONFIG['published_sources']}
    paths|={Path(__file__).resolve(),TASK/'launch-config.json',Path(pinned.pinned.__file__).resolve()}
    return sorted(path.resolve() for path in paths)
def freeze_sources(selected):
    result={}
    for index,path in enumerate(source_paths(selected)):
        assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes()
        if path.is_relative_to(FROZEN):
            assert git(raw)==CONFIG['frozen_git'][path.relative_to(FROZEN).as_posix()],str(path)
        out=OUT/'source-custody'/('%04d-'%index+path.name)
        out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(raw)
        result[str(path)]=dict(plain(path),snapshot=plain(out))
    return result
def verify_sources(report,selected):
    assert set(report['source_inputs'])==set(map(str,source_paths(selected)))
    for name,row in report['source_inputs'].items():
        assert plain(name)=={key:row[key] for key in ('path','bytes','sha256')}
        assert plain(row['snapshot']['path'])==row['snapshot']
        assert Path(name).read_bytes()==Path(row['snapshot']['path']).read_bytes()
    return dict(files=len(report['source_inputs']),all_input_snapshot_bytes_reread=True,
        original8d_sources_bound_to_exact_git_blobs=True,reported_sources_rebased=False)
def inventory():
    result={}
    for path in sorted(OUT.rglob('*')):
        assert not path.is_symlink()
        if path.is_dir():continue
        assert path.is_file()
        name=path.relative_to(OUT).as_posix()
        if name in ('component-report.json','artifacts.json','failure-files.json'):continue
        result[name]=plain(path)
    return result
def verify_component(report,selected):
    assert report['status']=='PASS' and report['schema']==SCHEMA
    assert report['source_commit']==CONFIG['source_commit']
    assert report['program_source_git_blob']==CONFIG['program_source_git_blob']
    assert report['source_binding']==verify_sources(report,selected)
    assert host.verify_selected_reference(CONFIG['selected_reference'])==report['selected_reference_reverification']
    assert len(report['results'])==4 and [x['variant'] for x in report['results']]==list(history.VARIANTS)
    host_calls=pinned_calls=0
    for result in report['results']:
        variant=result['variant'];current=OUT/variant
        program=json.loads(Path(result['program']['path']).read_bytes())
        assert plain(result['program']['path'])==result['program']
        assert program['plan']==history.plan(variant)
        for key in ('source','object','linked','syscall_plan'):
            assert plain(program[key]['path'])==program[key]
        assert sha(Path(program['path']).read_bytes())==program['sha256']
        code_page=Path(program['path']).read_bytes()[:4096]
        observed=json.loads(Path(result['host_report']['path']).read_bytes())
        assert plain(result['host_report']['path'])==result['host_report']
        assert host.verify_saved(observed)==result['host_readback']
        payloads=[Path(current/'inputs'/(name+'.bin')).read_bytes() for name in ('alpha','beta')]
        assert Path(observed['inputs']['path']).read_bytes()==host.encode(program['plan'],payloads,code_page)
        assert history.semantic_witnesses(program,observed)==result['semantic_witnesses']
        assert result['status']=='PASS' and set(result['pinned'])=={'pc','q35'}
        host_calls+=len(program['plan'])
        for board in ('pc','q35'):
            item=result['pinned'][board];path=Path(item['report']['path'])
            assert plain(path)==item['report']
            replay=json.loads(path.read_bytes())
            assert replay['board']==board and replay['host_history_report']==result['host_report']
            assert pinned.verify_saved(replay)==item['readback']
            assert replay['observer']==observed['init'] and replay['inputs']==observed['inputs']
            assert replay['code_page']==observed['code_page']
            pinned_calls+=len(program['plan'])
    assert report['host_target_syscalls']==host_calls and report['pinned_target_syscalls']==pinned_calls==2*host_calls
    assert report['new_host_history_executions']==4 and report['new_pinned_linux_boots']==8
    assert report['heptakernel_guest_executions']==report['native_hia_kernel_calls']==0
    assert report['full_runner_same_inputs_qualified'] is report['runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    assert plain(report['artifact_manifest']['path'])==report['artifact_manifest']
    assert json.loads(Path(report['artifact_manifest']['path']).read_bytes())==inventory()
    return dict(status='VERIFIED',new_host_histories=4,new_pinned_linux_boots=8,
        host_target_syscalls=host_calls,pinned_target_syscalls=pinned_calls,
        all_four_program_code_pages_and_input_bytes_replayed=True,
        complete_fixed_windows_and_files_compared=True,new_linux_executions_by_readback=0,
        heptakernel_guest_executions=0,full_runner_same_inputs_qualified=False)
def main():
    OUT.mkdir()
    report=dict(schema=SCHEMA,status='FAIL',source_commit=CONFIG['source_commit'],
        program_source_git_blob=CONFIG['program_source_git_blob'],output=str(OUT),
        runtime_qualified=False,full_linux_acceptance='HOLD',full_runner_same_inputs_qualified=False,
        heptakernel_guest_executions=0,native_hia_kernel_calls=0,new_host_history_executions=0,
        new_pinned_linux_boots=0,results=[],selected604_is_separate_preexisting_qualification=True)
    def checkpoint():save(OUT/'component-report.json',report)
    checkpoint()
    try:
        report['closure02_preservation']=preserve_closure();checkpoint()
        selected,checked,tools,cross=load_helpers()
        report.update(selected_reference=plain(CONFIG['selected_reference']),selected_reference_reverification=checked,
            cross_root_regression=cross,tools=tools)
        report['source_inputs']=freeze_sources(selected);report['source_binding']=verify_sources(report,selected)
        frozen=time.monotonic_ns();report['sources_frozen_monotonic_ns']=frozen;checkpoint()
        mark('source_and_cross_root_verified',source_files=len(report['source_inputs']),cross_root=cross)
        for variant in history.VARIANTS:
            current=OUT/variant;current.mkdir();inputs=current/'inputs';inputs.mkdir()
            result=dict(variant=variant,status='FAIL',pinned={});report['results'].append(result);checkpoint()
            program=history.user_program(current/'program',frozen,variant)
            assert program['plan']==history.plan(variant)
            code_page=Path(program['path']).read_bytes()[:4096]
            payloads=[secrets.token_bytes(1024),secrets.token_bytes(1536)]
            for name,raw in zip(('alpha','beta'),payloads,strict=True):(inputs/(name+'.bin')).write_bytes(raw)
            result['program']=plain(current/'program/program.json')
            host.validate_rows(program['plan']);mark('host_start',variant=variant,calls=len(program['plan']))
            observed=host.run(current/'host',program['plan'],payloads,code_page,Path(CONFIG['selected_reference']))
            result.update(host_report=plain(current/'host/report.json'),host_readback=host.verify_saved(observed),
                semantic_witnesses=history.semantic_witnesses(program,observed))
            pages=history.expected_user_pages(program,observed)
            result['reference_page_contract']={name:dict(bytes=len(value),sha256=sha(value))
                for name,value in pages.items() if isinstance(value,bytes)}
            report['new_host_history_executions']+=1;checkpoint()
            mark('host_complete',variant=variant,calls=len(program['plan']),ioctls=result['semantic_witnesses']['ioctl_calls'])
        report['host_target_syscalls']=sum(x['host_readback']['actual_host_history_syscalls'] for x in report['results'])
        checkpoint();mark('four_hosts_complete',calls=report['host_target_syscalls'])
        for result in report['results']:
            for board in ('pc','q35'):
                variant=result['variant'];current=OUT/variant
                mark('pinned_start',variant=variant,board=board)
                replay=pinned.run(current/('pinned-'+board),Path(result['host_report']['path']),
                    Path(CONFIG['qemu']),Path(CONFIG['qemu_binary']),board)
                result['pinned'][board]=dict(report=plain(current/('pinned-'+board)/'report.json'),
                    readback=pinned.verify_saved(replay))
                report['new_pinned_linux_boots']+=1;checkpoint()
                mark('pinned_complete',variant=variant,board=board,comparison=replay['comparison'])
            result['status']='PASS';checkpoint()
        report['pinned_target_syscalls']=2*report['host_target_syscalls']
        report.update(status='PASS',source_binding=verify_sources(report,selected),
            finished_monotonic_ns=time.monotonic_ns())
        save(OUT/'artifacts.json',inventory());report['artifact_manifest']=plain(OUT/'artifacts.json');checkpoint()
        report['complete_saved_readback']=verify_component(report,selected);checkpoint()
        assert verify_component(json.loads((OUT/'component-report.json').read_bytes()),selected)==report['complete_saved_readback']
        mark('FIONBIO_REFERENCE_PASS',report=identity(OUT/'component-report.json'),readback=report['complete_saved_readback'])
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        checkpoint();save(OUT/'failure-files.json',inventory());traceback.print_exc();raise
    finally:checkpoint()
if __name__=='__main__':main()
