#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute runtime109 after this CI's fresh complete runtime105 guest matrix."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Runtime109 CI requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import archive_umask_runtime109_ci_v1 as custody
import run_disk_init_uname_runtime107_ci_v1 as process_runner
SCHEMA='heptakernel.disk-init-umask-runtime109-ci.v1'
ORIGINAL=Path('/__w/_temp/production-kernel-entry-v3-52919358826-1')
BUILD_SHA256='f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47'
PYTHON_SHA256='889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9'

def identity(path):
    path=Path(path).resolve(strict=True);before=path.stat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
    raw=path.read_bytes();after=path.stat()
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
    assert all(getattr(before,k)==getattr(after,k) for k in fields) and len(raw)==before.st_size
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def pairs(items):
    result={}
    for key,value in items:
        assert key not in result,('Duplicate JSON key',key)
        result[key]=value
    return result

def read(path):return json.loads(Path(path).read_bytes(),object_pairs_hook=pairs)
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n')

def original_baseline_gate(root):
    path=ORIGINAL/'entry/runtime105/report.json';baseline=identity(path);build=read(path)
    assert baseline['bytes']==6907194 and baseline['sha256']==BUILD_SHA256
    assert build['status']=='BUILT' and build['native_linked_object_count']==105
    assert build['tools']['python']==identity(sys.executable)
    assert build['tools']['python']['sha256']==PYTHON_SHA256
    paths={name:root/'evidence'/name/'report.json' for name in ('execution','aggregate','restoration')}
    execution,aggregate,restoration=(read(paths[n]) for n in ('execution','aggregate','restoration'))
    schema='heptakernel.disk-init-user-entry-restored-runtime-qualification.v1'
    for value,expected in ((execution,schema),(aggregate,schema+'.aggregate')):
        assert value['schema']==expected and value['status']=='PASS'
        assert value['runtime_qualified'] is True and value['complete_production_matrix_qualified'] is True
        assert value['all_captured_cases_semantically_replayed'] is True and value['original_functions_unchanged'] is True
        assert value['build_report']==baseline and value['restoration_receipt']==identity(paths['restoration'])
        assert value['counts']['boots']==24 and value['counts']['complete_24_case_matrix'] is True
        assert {n:r['boots'] for n,r in value['counts']['suites'].items()}==dict(runtime=12,anon=4,mprotect=4,usercopy=4)
        assert value['counts']['successful_user_entry_observations']==16 and value['counts']['early_user_entry_refusals']==8
        assert value['default_runtime_installed'] is False and value['full_linux_acceptance']=='HOLD'
    assert execution['new_guest_executions']==24 and aggregate['new_guest_executions']==0
    assert aggregate['qualified_observed_guest_boots']==24 and execution['counts']==aggregate['counts']
    assert restoration['status']=='DIAGNOSTIC_INPUTS_RESTORED'
    assert restoration['source_run_id']==52919358826 and restoration['source_artifact_id']==18319201391
    assert restoration['source_run_conclusion']=='failure' and restoration['successful_checkpoint_selected'] is False
    assert restoration['original_reports_rewritten'] is False
    completion=read(root/'evidence/completion.json')
    assert completion['status']=='COMPLETE_24_CASE_GUEST_AND_REPLAY_PASS'
    assert completion['new_guest_executions']==24 and completion['counts']==aggregate['counts']
    return dict(build_report=baseline,**{n:identity(p) for n,p in paths.items()},
        completion=identity(root/'evidence/completion.json'),counts=aggregate['counts'],
        original_workflow_conclusion='failure',fresh_observed_guest_boots=24,
        original_successful_checkpoint_selector_used=False)

def run(output,label,arguments,journal,timeout):
    command=[str(Path(sys.executable).resolve()),'-I','-S','-B',*map(str,arguments)]
    specification=dict(label=label,argv=command,timeout_seconds=timeout)
    environment=dict(PATH=os.defpath+':/usr/sbin:/sbin',LC_ALL='C',LANG='C',
                     TMPDIR=str(output/'temporary'/label))
    try:
        process_runner.run_stage(output,specification,environment,journal,
            lambda:save(output/'commands.json',journal),cwd=ROOT)
    except BaseException:
        if journal and journal[-1].get('stderr'):
            print(Path(journal[-1]['stderr']['path']).read_text(errors='replace')[-16384:],
                  file=sys.stderr,flush=True)
        raise
    finally:
        if journal:print(json.dumps(journal[-1],sort_keys=True),flush=True)

def qualification_gate(output,build_path):
    ep,rp=output/'guest/report.json',output/'guest-replay/report.json';execution,replay=read(ep),read(rp)
    schema='heptakernel.disk-init-umask-runtime109-qualification.v1'
    assert execution['schema']==schema and replay['schema']==schema+'.aggregate'
    for value in (execution,replay):
        assert value['status']=='PASS' and value['full_linux_acceptance']=='HOLD'
        assert value['build_report']==identity(build_path)
        assert value['unconnected_report']==identity(ORIGINAL/'entry/runtime105/report.json')
        assert value['default_runtime_installed'] is False
    assert replay['execution']==identity(ep)
    assert execution['native_linked_object_count']==109 and execution['new_guest_executions']==45
    assert execution['retained_case_count']==24 and len(execution['umask_results'])==19
    assert len(execution['unconnected_controls'])==2
    assert execution['umask_totals']['actual_syscalls']==execution['umask_totals']['completed_returns']==184
    assert execution['umask_totals']['umask_calls']==104
    assert execution['prefix_transition_observation']['observed_prefixes']==16
    assert execution['bounded_singleton_umask_qualified'] is True
    assert execution['runtime_qualified'] is True and execution['complete_production_matrix_qualified'] is True
    assert replay['new_guest_executions']==0 and replay['recorded_guest_executions']==45
    assert replay['retained_cases']==24 and replay['umask_cases']==19 and replay['negative_controls']==2
    assert replay['positive_and_retained_boots']==43
    return dict(build_report=identity(build_path),execution_report=identity(ep),replay_report=identity(rp),
        fresh_runtime109_guests=45,retained_cases=24,umask_cases=19,unconnected_controls=2,
        observed_umask_calls=104,observed_syscall_returns=184,observed_prefixes=16)

def execute(root):
    root=Path(root).resolve(strict=True)
    assert root.is_dir() and not root.is_relative_to(ROOT) and not ROOT.is_relative_to(root)
    frozen=custody.reread_sources(root);baseline=original_baseline_gate(root)
    output=root/'runtime109-campaign';output.mkdir(mode=0o700)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),source_commit=frozen['source_commit'],
        baseline=baseline,commands=[],runtime_qualified=False,default_runtime_integrated=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report)
    profiles=ORIGINAL/'entry/baseline104/baseline102/toolchains/profiles'
    core,disjoint=profiles/'core/native-compiler-rebuilt-2',profiles/'disjoint'
    qemu=output/'qemu';built=output/'build/report.json'
    try:
        specs=[
          ('compositor-help',['tools/build_disk_init_umask_runtime109_v1.py','--help'],120),
          ('guest-source-check',['tools/run_disk_init_umask_runtime109_v1.py','--check-sources'],300),
          ('qualified-qemu-restore',['tools/restore_hia_qualified_qemu_v1.py','--output',qemu],900),
          ('initializer-build',['tests/disk_init_fs_umask_boot_v1_build_support.py','--core-compiler',core,
             '--disjoint-compiler-dir',disjoint,'--output',output/'initializer/build'],600),
          ('initializer-native',['tests/test_disk_init_fs_umask_boot_v1.py','--build-report',
             output/'initializer/build/report.json','--output',output/'initializer/host'],600),
          ('route-build',['tests/disk_init_umask_frame_v1_build.py','--user-views-compiler-dir',
             profiles/'user-views','--output',output/'route'],600),
          ('frame-build',['tests/fs_umask_frame_v1_build_support.py','--core-compiler',core,
             '--disjoint-compiler-dir',disjoint,'--output',output/'frame/build'],600),
          ('frame-native',['tests/test_fs_umask_frame_v1.py','--native-report',output/'frame/build/report.json',
             '--output',output/'frame/execution.json'],600),
          ('build109',['tools/build_disk_init_umask_runtime109_v1.py','--baseline-report',
             ORIGINAL/'entry/runtime105/report.json','--route-report',output/'route/report.json',
             '--initializer-report',output/'initializer/host/report.json','--frame-build-report',
             output/'frame/build/report.json','--frame-execution-report',output/'frame/execution.json',
             '--output',output/'build'],8400),
          ('build109-readback',['tools/build_disk_init_umask_runtime109_v1.py','--verify-only',built],8400),
          ('guest109',['tools/run_disk_init_umask_runtime109_v1.py','--build-report',built,
             '--qemu',qemu/'runtime/run-qemu','--qemu-binary',qemu/'runtime/usr/bin/qemu-system-x86_64',
             '--qemu-restoration',qemu,'--output',output/'guest'],7200),
          ('guest109-replay',['tools/run_disk_init_umask_runtime109_v1.py','--build-report',built,
             '--replay',output/'guest/report.json','--output',output/'guest-replay'],7200)]
        for label,arguments,timeout in specs:
            run(output,label,arguments,report['commands'],timeout);save(output/'report.json',report)
        assert original_baseline_gate(root)==baseline and custody.reread_sources(root)==frozen
        qualification=qualification_gate(output,built)
        report.update(status='PASS',qualification=qualification,runtime_qualified=True,
            fresh_baseline105_guests=24,fresh_runtime109_guests=45,total_fresh_guest_boots=69,
            qualified_scope='singleton bootstrap fs lifetime and syscall95 with retained production workloads')
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args();assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    report=execute(args.root)
    print(json.dumps({k:report[k] for k in ('schema','status','output','runtime_qualified',
      'fresh_baseline105_guests','fresh_runtime109_guests','total_fresh_guest_boots',
      'default_runtime_integrated','full_linux_acceptance')},sort_keys=True))
if __name__=='__main__':main()
