#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New actual CPL3 heap and scalar heap-usercopy campaign over frozen runtime120."""
from __future__ import annotations
import argparse,json,shutil,sys,time,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if not __debug__ or sys.flags.optimize:raise SystemExit('Heap qualification requires assertions')
import disk_init_runtime_support as support
import run_disk_init_prepared_shared_vm_guest_v1 as retained
import disk_init_prepared_heap_reference_v1 as oracle
import disk_init_prepared_heap_program_v1 as programs
import disk_init_prepared_heap_observer_helpers_v1 as helpers
import disk_init_prepared_heap_observer_v1 as observer
import author_disk_init_prepared_heap_observer_v1 as author
from disk_init_prepared_heap_replay_contract_v1 import capture_debug_log,prepare_debug_log,canonical_json
SCHEMA='heptakernel.prepared-heap-guest-campaign.v1'
save,identity,sha=support.write_json,support.identity,support.sha

def cases(mode):
    assert mode in ('smoke','full')
    definitions=oracle.definitions()
    if mode=='smoke':definitions=[r for r in definitions if r['label'] in ('load-store','read-cross-page')]
    rows=[]
    for board in ('pc','q35'):
        for row in definitions:
            rows.append(dict(name=board+'-'+row['label'],scenario=row['label'],
                board=board,variant='a' if board=='pc' else 'b',kind='positive',
                ram_mib=64 if board=='pc' else 32,block_size=1024 if board=='pc' else 4096,
                module_bytes=0))
    assert len(rows)==(4 if mode=='smoke' else 34)
    return rows

def verify_inputs(report):
    assert retained.source_inputs()==report['source_inputs']
    assert author.check()==report['observer_derivation']
    assert retained.build_view(report['build_report']['path'],
        report['view']['executable']['linked']['path'],report['view']['executable']['image']['path'])==report['view']
    assert identity(report['build_report']['path'])==report['build_report']
    for row in report['tools'].values():assert identity(row['path'])==row
    retained.verify_qemu(report['qemu_qualification'])
    assert report['cases']==cases(report['mode'])
    assert report['old_prepared_guest_credit_inherited'] is False
    assert report['remote_original_build_reader_reexecuted'] is False
    assert report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD'

def inspect_case(result,report,output=None):
    case=result['case'];fixture=result['fixture'];machine=result['machine']
    proof=programs.verify(fixture['program'],case)
    retained.machine_custody(machine,fixture,case,report['view'])
    assert sha(Path(fixture['image']).read_bytes())==result['disk_before_sha256']==fixture['image_sha256']
    destination=Path(output) if output is not None else Path(report['output'])/case['name']
    prepare_debug_log(result['debug_log'],report['output'],case['name'],destination)
    observed=observer.observe(destination,report['view'],fixture,machine,'positive')
    assert observed['completed_returns']==len(oracle.stimulus(case)[0])
    observed['heap_program']=proof
    observed['heap_cpl3_load_store_observed']=True
    observed['heap_scalar_usercopy_observed']=next(r for r in oracle.definitions() if r['label']==case['scenario'])['operation'] is not None
    return observed

def run_case(output,case,report):
    output.mkdir();result=dict(case=case,status='FAIL',guest_executions=0)
    try:
        program=programs.make(output/'program',report['frozen_monotonic_ns'],case)
        fixture=support.make_disk(output/'disk',program,case['block_size'],report['frozen_monotonic_ns'])
        disk=Path(fixture['image']).read_bytes()
        result.update(fixture=fixture,disk_before_sha256=sha(disk),
            program_created_after_freeze=program['created_monotonic_ns']>report['frozen_monotonic_ns'])
        save(output/'report.json',result)
        result['guest_executions']=1
        machine=support.run_machine(output,case['board'],case['ram_mib'],
            Path(report['qemu_qualification']['runtime'])/'run-qemu',report['view'],fixture,
            timeout=480,readonly=True,frame_dumper=helpers.dump_frames(fixture,True))
        result['machine']=machine
        result['debug_log']=capture_debug_log(report['output'],case['name'])
        save(output/'report.json',result)
        observed=inspect_case(result,report)
        assert Path(fixture['image']).read_bytes()==disk
        result.update(status='PASS',observations=observed,disk_unchanged=True,
            disk_after_sha256=sha(disk),backing_disk_bytes_compared=len(disk))
    except BaseException as error:
        result['error']=repr(error);(output/'failure.txt').write_text(traceback.format_exc());raise
    finally:save(output/'report.json',result)
    return result

def run(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),mode=args.mode,
        build_report=identity(args.build_report),
        view=retained.build_view(args.build_report,args.linked,args.image),
        source_inputs=retained.source_inputs(),observer_derivation=author.check(),
        cases=cases(args.mode),results=[],old_prepared_guest_credit_inherited=False,
        old_runtime109_qualification_inherited=False,remote_original_build_reader_reexecuted=False,
        full_linux_acceptance='HOLD',default_runtime_integrated=False,
        controller_subject_native_calls=0,controller_hia_compiler_invocations=0,
        heap_cpl3_load_store_qualified=False,heap_backed_scalar_usercopy_qualified=False)
    save(output/'report.json',report)
    try:
        report['qemu_qualification']=retained.qualify_qemu(Path(args.qemu_runtime).resolve(),output/'qemu-qualification')
        report['tools']={name:identity(shutil.which(name)) for name in ('as','ld','objdump','mke2fs','debugfs','e2fsck')}
        report['tools']['python']=identity(Path(sys.executable).resolve())
        report['frozen_monotonic_ns']=time.monotonic_ns();save(output/'report.json',report)
        for case in report['cases']:
            verify_inputs(report)
            result=run_case(output/case['name'],case,report);report['results'].append(result)
            save(output/'report.json',report)
            print(json.dumps(dict(case=case['name'],status='PASS',completed_returns=result['observations']['completed_returns'])),flush=True)
        verify_inputs(report)
        report.update(status='PASS',guest_executions=len(report['results']),
            completed_returns=sum(r['observations']['completed_returns'] for r in report['results']),
            heap_cpl3_load_store_qualified=args.mode=='full',
            heap_backed_scalar_usercopy_qualified=args.mode=='full',
            complete_heap_page_bytes_compared=sum(r['observations']['prepared_state']['heap_frames']['complete_bytes_compared'] for r in report['results']))
        assert report['completed_returns']==(18 if args.mode=='smoke' else 172)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    return report

def read_saved(path,output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    report=json.loads(Path(path).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    verify_inputs(report)
    assert [r['case'] for r in report['results']]==report['cases']
    total=0
    for result in report['results']:
        assert result['status']=='PASS' and result['guest_executions']==1
        destination=output/result['case']['name'];destination.mkdir()
        observed=inspect_case(result,report,destination)
        assert canonical_json(observed)==canonical_json(result['observations'])
        assert result['disk_unchanged'] is True and result['backing_disk_bytes_compared']==support.IMAGE_BYTES
        assert result['disk_after_sha256']==result['disk_before_sha256']
        total+=observed['completed_returns']
    assert report['guest_executions']==len(report['results'])==len(cases(report['mode']))
    assert report['completed_returns']==total==(18 if report['mode']=='smoke' else 172)
    expected_full=report['mode']=='full'
    assert report['heap_cpl3_load_store_qualified'] is expected_full
    assert report['heap_backed_scalar_usercopy_qualified'] is expected_full
    return dict(schema=SCHEMA+'.saved-replay',status='SAVED_REPLAY_PASS',report=identity(path),
        replayed_guests=len(report['results']),completed_returns=total,
        new_guest_executions=0,subject_native_calls=0,hia_compiler_invocations=0,
        heap_cpl3_load_store_qualified=expected_full,heap_backed_scalar_usercopy_qualified=expected_full,
        remote_original_build_reader_reexecuted=False,full_linux_acceptance='HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build-report','linked','image','qemu-runtime'):p.add_argument('--'+name,type=Path)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--mode',choices=('smoke','full'),default='full')
    p.add_argument('--read-saved',type=Path)
    args=p.parse_args()
    if args.read_saved:
        args.output.mkdir(parents=True,exist_ok=False)
        result=read_saved(args.read_saved,args.output/'observations')
        save(args.output/'report.json',result)
    else:
        assert all((args.build_report,args.linked,args.image,args.qemu_runtime))
        result=run(args)
    print(json.dumps({k:result[k] for k in ('schema','status','completed_returns','full_linux_acceptance')}),flush=True)

if __name__=='__main__':main()
