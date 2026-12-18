#!/usr/bin/env python3
"""One explicit saved-evidence collection, only after all original jobs succeed."""
import argparse,hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'config.json').read_bytes())
ROOT=Path(CONFIG['runtime_source_root']);BUILD=ROOT/'build';TOOLS=TASK/'source';ATT=TASK/'collect01'
def identity(path,git=True):
    path=Path(path).resolve();raw=path.read_bytes()
    item=dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    if git:item['git_blob_sha1']=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()
    return item
def load(path):return json.loads(Path(path).read_bytes())
def save(path,value):
    with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
def input_sources():
    manifest=load(TASK/'toolroot-inputs.json')
    prepared=load(TASK/'preparation/report.json')
    assert prepared['status']=='IMPORT_AND_CLI_READY'
    assert identity(TASK/'toolroot-inputs.json')==prepared['toolroot_inputs']
    assert identity(Path(__file__))==prepared['collect_driver']
    assert identity(TASK/'collect-request.json')==prepared['prepared_request']
    assert manifest['tool_root']==str(TOOLS) and manifest['runtime_source_root']==str(ROOT)
    assert manifest['source_commit']==CONFIG['source_commit'] and manifest['source_tree']==CONFIG['source_tree']
    assert identity(sys.executable)==manifest['python']
    assert sys.executable==CONFIG['python_invocation']==manifest['python_invocation']=='/usr/bin/python3.12'
    assert identity(TASK/'config.json')==manifest['config']
    for name,row in manifest['prepared_execution_requests'].items():
        assert identity(TASK/name)==row
    assert identity(CONFIG['freeze_manifest'])==manifest['source_freeze']
    for group in ('published_sources','frozen_runtime_files'):
        for row in manifest[group].values():
            path=Path(row['path']);assert path.is_file() and not path.is_symlink()
            assert identity(path)=={k:v for k,v in row.items() if k!='mode'}
            assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode']
    for name,row in manifest['orchestrators'].items():
        assert identity(row['path'])==row
        assert row['git_blob_sha1']==CONFIG['orchestrators'][name]['blob']
    return manifest
def current_runtime():
    cache=BUILD/'disk-init-runtime';names=('report.json','kernel-multiboot.elf','kernel.elf')
    assert (cache/'current').is_symlink() and (cache/'current').resolve().is_relative_to(cache/'revisions')
    assert all((cache/name).is_symlink() for name in names)
    return dict(current=os.readlink(cache/'current'),symlinks={name:os.readlink(cache/name) for name in names},
        files={name:identity(cache/name) for name in names},revisions=sorted(p.name for p in (cache/'revisions').iterdir()))
def equivalent_snapshot(old,new):
    assert old['current']==new['current'] and old['symlinks']==new['symlinks'] and old['revisions']==new['revisions']
    assert set(old['files'])==set(new['files'])
    for name,row in old['files'].items():
        assert set(row) in ({'path','bytes','sha256'},{'path','bytes','sha256','git_blob_sha1'})
        assert row=={key:new['files'][name][key] for key in row}
def prerequisite(path,schema,status):
    path=Path(path)
    assert path.is_file(),('prerequisite not produced',str(path))
    row=load(path);assert row['schema']==schema and row['status']==status,(str(path),row.get('status'))
    assert row['source_commit']==CONFIG['source_commit']
    return row,identity(path)
def command(name,argv):
    row=dict(name=name,argv=list(map(str,argv)),cwd=str(ROOT),started_unix_ns=time.time_ns())
    save(ATT/(name+'.command.json'),row);start=time.monotonic()
    with (ATT/(name+'.stdout')).open('xb') as out,(ATT/(name+'.stderr')).open('xb') as err:
        result=subprocess.run(row['argv'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=False)
    row.update(exit_code=result.returncode,finished_unix_ns=time.time_ns(),duration_seconds=time.monotonic()-start,
        stdout=identity(ATT/(name+'.stdout')),stderr=identity(ATT/(name+'.stderr')))
    save(ATT/(name+'.status.json'),row);return row
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-ready-collection',action='store_true',required=True)
    args=parser.parse_args()
    assert args.run_ready_collection and not sys.flags.optimize and __debug__
    assert os.environ['GITHUB_SHA']==CONFIG['source_commit']
    ATT.mkdir(exist_ok=False);started=time.monotonic()
    report=dict(schema='heptakernel.fionbio106-external-collection-execution.v1',status='PREREQUISITES_BLOCKED',
        source_commit=CONFIG['source_commit'],source_tree=CONFIG['source_tree'],runtime_source_root=str(ROOT),
        tool_root=str(TOOLS),collector_source_commit=CONFIG['collector_source_commit'],commands=[],
        collector_source_is_explicit_blob_overlay=True,
        new_guest_executions=0,new_runtime_image_executions=0,original_matrix_or_history_jobs_restarted=False,
        original_runtime_reports_modified=False,full_linux_acceptance='HOLD',full_hia_rewrite_complete=False)
    try:
        manifest=input_sources();report['toolroot_inputs']=identity(TASK/'toolroot-inputs.json')
        matrix,matrix_id=prerequisite(CONFIG['matrix_execution_report'],
            'heptakernel.native106-original102-and-fionbio-execution.v1','NATIVE106_ORIGINAL102_AND_FIONBIO_GATES_PASS')
        history,history_id=prerequisite(CONFIG['history_execution_report'],
            'heptakernel.native106-original-nonblock-histories-execution.v1','ORIGINAL_NONBLOCK_HISTORIES_ON106_PASS')
        assert matrix['source_tree']==history['source_tree']==CONFIG['source_tree']
        assert not matrix['blocked'] and not history['blocked']
        assert matrix['original102_make_passed'] is matrix['fionbio_eight_case_campaign_passed'] is True
        assert matrix['sources_unchanged'] is history['sources_unchanged'] is True
        assert history['additional_test_sources_unchanged'] is True
        assert matrix['original102_execution_prerequisites']==dict(cache_exit_code=0,remaining101_exit_code=0,pio_provider_exit_code=0)
        assert matrix['fionbio_execution_prerequisites']==dict(additional_make_exit_code=0,saved_readback_exit_code=0)
        assert len(matrix['commands'])==9 and len(history['commands'])==3
        assert all(row['exit_code']==0 for row in matrix['commands']+history['commands'])
        assert all(row['argv'][0]==CONFIG['python_invocation'] for row in history['commands'])
        assert matrix['execution_python_binding']==history['execution_python_binding']==manifest['execution_python_binding']
        built_summary=load(Path(CONFIG['runtime_source_root']).parent/'evidence/build01/summary.json')
        refs_summary=load(Path(CONFIG['runtime_source_root']).parent/'evidence/reference01/summary.json')
        assert built_summary['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and built_summary['exit_code']==0
        assert refs_summary['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS'
        assert built_summary['source_commit']==refs_summary['source_commit']==CONFIG['source_commit']
        initial=current_runtime()
        for old in (matrix['initial_runtime'],matrix['final_runtime'],history['initial_runtime'],history['final_runtime']):
            equivalent_snapshot(old,initial)
        report.update(status='COLLECTING',matrix_execution=matrix_id,history_execution=history_id,initial_runtime=initial)
        cache=BUILD/'disk-init-runtime';readback=BUILD/'disk-init-nonblock-runtime106-transport'
        original=BUILD/'fionbio-default106-receipts';final=BUILD/'fionbio-default106-qualification'
        assert all(not path.exists() for path in (readback,original,final)), 'collection outputs must be new'
        inputs=dict(runtime=str(cache/'report.json'),original102=str(original/'report.json'),
            binding=str(BUILD/'disk-init-syscall-exit-stack-host/report.json'),
            transport_component=str(BUILD/'disk-init-fionbio-runtime106-transport/report.json'),
            transport_readback=str(readback/'report.json'),
            nonblock_guest=str(BUILD/'disk-init-nonblock-runtime106-guest/report.json'),
            nonblock_pinned=str(BUILD/'disk-init-nonblock-runtime106-pinned-history/report.json'),
            nonblock_dupfd=str(BUILD/'disk-init-nonblock-runtime106-dupfd/report.json'),
            fionbio_guest=str(BUILD/'disk-init-fionbio-runtime106-guest/report.json'),
            fionbio_stack=str(BUILD/'disk-init-fionbio-runtime106-stack/report.json'),
            linux_reference=str(BUILD/'linux-ofd-nonblock-reference105/report.json'))
        save(ATT/'inputs.json',inputs)
        python=[sys.executable,'-I','-S','-B']
        invocations=[
            ('00-preserved140-readback',python+[str(TOOLS/'tests/test_disk_init_nonblock106_transport.py'),
                '--runtime-source-root',str(ROOT),'--runtime-report',inputs['runtime'],
                '--component-report',inputs['transport_component'],'--output',str(readback)]),
            ('01-original102-receipts',python+[str(TOOLS/'tools/check_disk_init_fionbio_default_receipts.py'),
                '--runtime-report',inputs['runtime'],'--matrix-output-root',str(BUILD),
                '--runtime-source-root',str(ROOT),'--freeze-manifest',CONFIG['freeze_manifest'],
                '--execution-report',CONFIG['matrix_execution_report'],'--source-commit',CONFIG['source_commit'],
                '--output',str(original)]),
            ('02-complete106-qualification',python+[str(TOOLS/'tools/check_disk_init_fionbio_full_qualification.py'),
                '--inputs',str(ATT/'inputs.json'),'--history-execution-report',CONFIG['history_execution_report'],
                '--runtime-source-root',str(ROOT),'--source-commit',CONFIG['source_commit'],'--output',str(final)])]
        save(ATT/'planned-commands.json',invocations)
        for name,argv in invocations:
            row=command(name,argv);report['commands'].append(row)
            if row['exit_code']!=0:
                report.update(status='COLLECTOR_FAILED',failed_command=name);return 1
            assert input_sources()==manifest and current_runtime()==initial
            assert identity(CONFIG['matrix_execution_report'])==matrix_id
            assert identity(CONFIG['history_execution_report'])==history_id
        verified=load(final/'report.json')
        assert verified['schema']=='heptakernel.fionbio106-complete-default-matrix.v1'
        assert verified['candidate_default106_qualified'] is True
        assert verified['default_runtime_replaced'] is False and verified['full_linux_acceptance']=='HOLD'
        report.update(status='COMPLETE_DEFAULT106_QUALIFICATION_PASS',final_runtime=current_runtime(),
            transport_readback=identity(readback/'report.json'),original102_receipt=identity(original/'report.json'),
            complete_qualification=identity(final/'report.json'),source_inputs_unchanged=True,
            original_producer_reports_modified=False)
        return 0
    except BaseException as error:
        if report['status']!='PREREQUISITES_BLOCKED':report['status']='COLLECTOR_ERROR'
        report['error']=repr(error);traceback.print_exc();return 1
    finally:
        report['duration_seconds']=time.monotonic()-started
        save(ATT/'summary.json',report)
        print(json.dumps({k:report[k] for k in ('status','error','failed_command','duration_seconds') if k in report},sort_keys=True),flush=True)
if __name__=='__main__':raise SystemExit(main())
