#!/usr/bin/env python3
"""One fresh two-phase build of the ordinary numeric resource-value component."""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
ROOT = WORKSPACE / 'task-rusage-native148/validation-root'
OUTPUT = Path('/tmp/heptakernel-284970-rusage-build162/execution01/native')
PLAN = HERE / 'plan.json'
REVIEW = HERE / 'readonly-preflight.json'
MANIFEST = HERE / 'source-manifest.json'
KEY = 'heptakernel-284970-rusage-build162-execution01'


def identity(path):
    p = Path(path).resolve()
    raw = p.read_bytes()
    return dict(path=str(p), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def write_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()
    temporary = path.with_name(path.name+'.new')
    with temporary.open('wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes() == raw


def finish_process_group(process,grace_seconds=5.0,kill_seconds=5.0):
    """Confirm our isolated child and its process group have stopped."""
    receipt=dict(pid=process.pid,status='UNKNOWN',leader_returncode=None,group_absent=False,
        signals=[],errors=[],cleanup_started_monotonic=time.monotonic())
    def inspect():
        receipt['leader_returncode']=process.poll()
        try:os.killpg(process.pid,0);receipt['group_absent']=False
        except ProcessLookupError:receipt['group_absent']=True
        return receipt['leader_returncode'] is not None and receipt['group_absent']
    def wait_until(deadline):
        while True:
            if inspect():return True
            remaining=deadline-time.monotonic()
            if remaining<=0:return False
            time.sleep(min(0.02,remaining))
    try:
        if inspect():
            receipt['status']='TERMINAL_CONFIRMED';return receipt
        for sig,seconds in ((signal.SIGTERM,grace_seconds),(signal.SIGKILL,kill_seconds)):
            try:
                os.killpg(process.pid,sig)
                receipt['signals'].append(dict(signal=int(sig),outcome='DELIVERED'))
            except ProcessLookupError:
                receipt['signals'].append(dict(signal=int(sig),outcome='GROUP_ALREADY_ABSENT'))
            if wait_until(time.monotonic()+seconds):
                receipt['status']='TERMINAL_CONFIRMED';break
        inspect()
    except BaseException as error:
        receipt['errors'].append(repr(error))
        try:
            os.killpg(process.pid,signal.SIGKILL)
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='DELIVERED_AFTER_ERROR'))
        except ProcessLookupError:
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='GROUP_ALREADY_ABSENT'))
        except BaseException as kill_error:receipt['errors'].append(repr(kill_error))
        try:
            if wait_until(time.monotonic()+kill_seconds):receipt['status']='TERMINAL_CONFIRMED'
        except BaseException as inspect_error:receipt['errors'].append(repr(inspect_error))
    finally:
        receipt['elapsed_seconds']=time.monotonic()-receipt['cleanup_started_monotonic']
    return receipt

def execute_phase(spec,phase,commands,save,child_limits):
    """Keep process termination independent of every evidence-write operation."""
    label=spec['label'];start=time.monotonic();process=None;failure=None
    stdout=commands/(label+'.stdout');stderr=commands/(label+'.stderr')
    phase['evidence_errors']=[]
    try:
        with stdout.open('xb') as out,stderr.open('xb') as err:
            try:
                process=subprocess.Popen(spec['argv'],cwd=ROOT,
                    env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},
                    stdout=out,stderr=err,start_new_session=True,preexec_fn=child_limits)
                phase.update(pid=process.pid,status='RUNNING');save()
                try:phase['wait_returncode']=process.wait(timeout=spec['timeout_seconds'])
                except subprocess.TimeoutExpired:phase['wall_timeout']=True
            finally:
                if process is not None:
                    phase['termination']=finish_process_group(process)
                    phase['returncode']=phase['termination']['leader_returncode']
    except BaseException as error:
        failure=error;phase['execution_error']=repr(error)
    finally:
        phase['elapsed_seconds']=time.monotonic()-start
        terminal=phase.get('termination',{}).get('status')=='TERMINAL_CONFIRMED'
        unexpected_group_cleanup=bool(phase.get('termination',{}).get('signals')) and 'wait_returncode' in phase
        phase['unexpected_group_cleanup_after_wait']=unexpected_group_cleanup
        phase['status']=('PASS' if failure is None and terminal and phase.get('returncode')==0
            and not phase.get('wall_timeout') and not unexpected_group_cleanup else
            'UNKNOWN' if process is not None and not terminal else 'FAIL')
        for key,path in (('stdout',stdout),('stderr',stderr)):
            try:
                if path.is_file():phase[key]=identity(path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage=key,error=repr(error)))
        if phase.get('returncode') is not None:
            try:
                exit_path=commands/(label+'.exit');exit_path.write_text(str(phase['returncode'])+'\n')
                phase['exit']=identity(exit_path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage='exit',error=repr(error)))
        if phase['evidence_errors'] and phase['status']=='PASS':phase['status']='FAIL'
        try:save()
        except BaseException as error:
            phase['evidence_errors'].append(dict(stage='phase-save',error=repr(error)))
            if phase['status']=='PASS':phase['status']='FAIL'
            if failure is None:failure=error
    if failure is not None:raise failure
    assert phase['status']=='PASS',(label,phase)
    return phase



def retain_output(label):
    """Retain complete, unchanged raw output on the durable workspace."""
    paths = sorted(p for p in OUTPUT.rglob('*') if p.is_file())
    assert all(not p.is_symlink() for p in OUTPUT.rglob('*'))
    members = {str(p.relative_to(OUTPUT)): identity(p) for p in paths}
    archive = HERE / (label+'-original-output.tar.xz')
    with tarfile.open(archive, 'x:xz', preset=6) as tf:
        for p in paths:
            tf.add(p, arcname=str(p.relative_to(OUTPUT)), recursive=False)
    with tarfile.open(archive, 'r:xz') as tf:
        assert tf.getnames() == list(members)
        for member in tf:
            assert member.isfile()
            raw = tf.extractfile(member).read()
            row = members[member.name]
            assert len(raw) == row['bytes']
            assert hashlib.sha256(raw).hexdigest() == row['sha256']
            assert raw == (OUTPUT/member.name).read_bytes()
    receipt = dict(schema='heptakernel.raw-output-retention.v1', archive=identity(archive),
                   original_root=str(OUTPUT), report_paths_not_rewritten=True,
                   full_bytes_read_back=True, files=members)
    write_json(HERE/(label+'-retention.json'), receipt)
    return identity(HERE/(label+'-retention.json'))


def main():
    if not __debug__ or sys.flags.optimize:
        raise RuntimeError('Resource build recorder requires assertions enabled')
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2] == (3, 12)
    assert not (HERE/'execution-started.json').exists()
    plan_id = identity(PLAN)
    plan = json.loads(PLAN.read_bytes())
    review = json.loads(REVIEW.read_bytes())
    basis = review['actual_readonly_observations']
    manifest = json.loads(MANIFEST.read_bytes())
    assert identity(__file__) == plan['driver']
    assert identity(REVIEW) == plan['review']
    assert identity(MANIFEST) == plan['source_manifest']
    assert plan['phases'] == review['proposed_argv']
    assert plan['output'] == str(OUTPUT)
    assert not OUTPUT.parent.exists()
    assert manifest['baseline_commit'] == plan['baseline_commit'] == 'd5699d292d1985cee4c80d8de97a51bcaaa2dae7'
    assert identity(Path(plan['source_peer']['path'])) == plan['source_peer']
    assert json.loads(Path(plan['source_peer']['path']).read_bytes())['status'] == 'SOURCE_REVIEW_PASS'
    assert manifest['baseline_tree'] == plan['baseline_tree'] == '1e46ab42046bac1b2d78ed4bdbe081b3a8fe0b41'
    original_report = Path(basis['disjoint_report']['path']).read_bytes()
    started = time.monotonic()
    report = dict(schema='heptakernel.local-rusage-build162.v1', execution_key=KEY,
                  status='PREFLIGHT', plan=plan_id, output=str(OUTPUT),
                  baseline_commit=plan['baseline_commit'], baseline_tree=plan['baseline_tree'],
                  exact_overlays=manifest['overlays'], source_peer=plan['source_peer'],
                  latest_owner_whole_tree_not_claimed=True,
                  scope_expected=review['scope_expected_if_later_executed'],
                  old126_not_executed=True, old_formatter_UNKNOWN_unchanged=True,
                  GitHub_runs_not_replaced=True, full_linux_acceptance='HOLD',
                  phases=[dict(**p, status='NOT_STARTED') for p in plan['phases']])

    def save():
        report['elapsed_seconds'] = time.monotonic()-started
        write_json(HERE/'report.json', report)

    def check_inputs():
        assert identity(PLAN) == plan_id and identity(__file__) == plan['driver']
        assert identity(REVIEW) == plan['review'] and identity(MANIFEST) == plan['source_manifest']
        expected = {row['path']: row for row in manifest['files']}
        actual_paths = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()}
        assert actual_paths == set(expected) and len(expected) == manifest['available_source_count']
        for name, row in expected.items():
            actual = identity(ROOT/name)
            assert all(actual[k] == row[k] for k in ('bytes','sha256','git_blob')), name
        for row in basis['original_compiler_files']:
            actual = identity(row['path'])
            assert all(actual[k] == row[k] for k in actual), row['path']
            assert oct(stat.S_IMODE(Path(row['path']).stat().st_mode)) == row['mode']
        assert Path(basis['disjoint_report']['path']).read_bytes() == original_report
        sources = json.loads(original_report)['source_inputs']
        assert len(sources) == 27
        for name, digest in sources.items():
            assert identity(ROOT/name)['sha256'] == digest, name
        assert identity(sys.executable) == basis['python']
        for row in basis['host_tools'].values():
            assert identity(row['path']) == row
        return dict(available_sources=len(expected), original_compiler_files=8,
                    original_report_source_inputs=27, original_report_unchanged=True,
                    exact_component_closure_recomputed_by_original_builder=True)

    try:
        report['preflight_inputs'] = check_inputs()
        assert not any(name.startswith('HEPTA') for name in os.environ)
        allowed = sorted(os.sched_getaffinity(0))
        assert allowed
        cpu = plan['selected_cpu']; assert cpu in allowed
        report['environment'] = dict(uname=list(os.uname()), python_version=sys.version,
            allowed_cpus=allowed, selected_cpu=cpu,
            tmp_available_bytes=shutil.disk_usage('/tmp').free,
            durable_available_bytes=shutil.disk_usage(HERE).free)
        assert report['environment']['tmp_available_bytes'] >= 250*1024**2
        assert report['environment']['durable_available_bytes'] >= 32*1024**2
        report['resource_limits'] = dict(cpu_count=1, address_space_bytes_per_child=2*1024**3,
            child_nice_increment=15, aggregate_cgroup_limit_not_claimed=True,
            tmp_minimum_available_bytes=250*1024**2,
            phase_wall_seconds=[1200,300], cpu_soft_grace_seconds=30, cpu_hard_grace_seconds=35)
        OUTPUT.parent.mkdir(parents=True, exist_ok=False)
        commands = HERE/'commands'
        commands.mkdir(exist_ok=False)
        write_json(HERE/'execution-started.json', dict(execution_key=KEY, plan=plan_id,
            pid=os.getpid(), monotonic=time.monotonic(), output=str(OUTPUT)))
        report['status'] = 'RUNNING'
        save()
        for index, spec in enumerate(plan['phases']):
            check_inputs()
            if index:
                assert report['after_build_retention']
                assert identity(OUTPUT/'report.json') == report['build_original_report']
            seconds = spec['timeout_seconds']
            def child_limits():
                os.nice(15)
                os.sched_setaffinity(0, {cpu})
                resource.setrlimit(resource.RLIMIT_AS, (2*1024**3, 2*1024**3))
                resource.setrlimit(resource.RLIMIT_CPU, (seconds+30, seconds+35))
            execute_phase(spec, report['phases'][index], commands, save, child_limits)
            raw_stdout = (commands/(spec['label']+'.stdout')).read_bytes()
            report['phases'][index]['original_stdout_json'] = json.loads(raw_stdout)
            if index == 0:
                native = json.loads((OUTPUT/'report.json').read_bytes())
                assert native['status'] == 'COMPILED'
                assert native['object_count'] == 1 and native['export_count'] == 3
                assert native['completed_component_source_pairs'] == 1
                assert native['completed_component_compiles'] == 2
                assert native['subject_entry_calls'] == 0
                gate = native['graph']['prelink']
                assert (gate['objects'],gate['records'],gate['relocations']) == (1,3,0)
                assert native['native_text_binding']['metadata']['bytes'] == 992
                assert native['stack']['required_stack_bytes'] <= native['stack']['fixed_stack_bytes'] == 65536
                report['actual_graph'] = dict(objects=1,abi_records=gate['records'],
                    rel32=gate['relocations'],exports=native['export_count'],
                    metadata_bytes=native['native_text_binding']['metadata']['bytes'],
                    required_stack_bytes=native['stack']['required_stack_bytes'],fixed_stack_bytes=65536)
                report['actual_input_counts'] = dict(source_inputs=len(native['source_inputs']),
                    fresh_critical_ASTs=len(native['source_check']['fresh_critical_ASTs']))
                report['build_original_report'] = identity(OUTPUT/'report.json')
                report['completed_build_counts'] = {
                    k: native[k] for k in ('object_count','export_count',
                    'completed_component_source_pairs','completed_component_compiles')}
                report['after_build_retention'] = retain_output('after-build')
            else:
                assert report['phases'][index]['original_stdout_json']['status'] == 'COMPILED'
                assert identity(OUTPUT/'report.json') == report['build_original_report']
                report['after_verify_original_report'] = identity(OUTPUT/'report.json')
                report['after_verify_retention'] = retain_output('after-verify')
            save()
        report['final_inputs'] = check_inputs()
        report.update(status='BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED',
                      subject_component_entries=0, direct_provider_entries=0, host_entries=0,
                      native_tool_activity_executed=True, original_native_report_unchanged=True)
    except BaseException as error:
        report['status'] = ('UNKNOWN' if any(p.get('pid') is not None and
            p.get('termination',{}).get('status') != 'TERMINAL_CONFIRMED' for p in report['phases']) else 'FAIL')
        report['error'] = repr(error)
        report['traceback'] = traceback.format_exc()
        if OUTPUT.exists() and report['status'] != 'UNKNOWN':
            try:
                report['failure_retention'] = retain_output('failure')
            except BaseException as save_error:
                report['failure_retention_error'] = repr(save_error)
    finally:
        save()
    print(json.dumps(dict(status=report['status'], report=str(HERE/'report.json'),
                         elapsed_seconds=report['elapsed_seconds'], full_linux_acceptance='HOLD'),sort_keys=True))
    return 0 if report['status'] == 'BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
