#!/usr/bin/env python3
"""One fresh bounded resource-value host and independent saved verification."""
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
OUTPUT = HERE / 'execution01/host'
PLAN = HERE / 'plan.json'
BINDING = HERE / 'source-binding.json'
MANIFEST = HERE / 'source-manifest162.original.json'
KEY = 'heptakernel-284970-rusage-host164-execution01'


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
        raise RuntimeError('Resource host recorder requires assertions enabled')
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2] == (3, 12)
    assert not (HERE/'execution-started.json').exists()
    assert not OUTPUT.parent.exists()
    plan_id = identity(PLAN)
    plan = json.loads(PLAN.read_bytes())
    binding = json.loads(BINDING.read_bytes())
    manifest = json.loads(MANIFEST.read_bytes())
    assert plan['schema'] == 'heptakernel.rusage164-plan.v1'
    assert plan['execution_key'] == KEY and plan['output'] == str(OUTPUT)
    assert identity(__file__) == plan['driver']
    assert identity(BINDING) == plan['source_binding']
    assert identity(MANIFEST) == plan['source_manifest']
    assert plan['phases'] == binding['proposed_phases']
    assert [p['label'] for p in plan['phases']] == ['host', 'saved-verify']
    assert [p['timeout_seconds'] for p in plan['phases']] == [1200, 300]
    assert plan['source_peer'] == binding['source_peer']
    assert identity(plan['source_peer']['path']) == plan['source_peer']
    assert json.loads(Path(plan['source_peer']['path']).read_bytes())['status'] == 'SOURCE_REVIEW_PASS'
    assert manifest['baseline_commit'] == binding['baseline_commit']
    assert manifest['baseline_tree'] == binding['baseline_tree']
    native_report = Path(binding['native_report']['path'])
    original_native_report = native_report.read_bytes()
    planned = binding['planned_totals']
    assert planned['entries'] == 142 and planned['entry_source_checks'] == 284
    started = time.monotonic()
    report = dict(schema='heptakernel.local-rusage-host164.v1', execution_key=KEY,
        status='PREFLIGHT', plan=plan_id, output=str(OUTPUT),
        baseline_commit=binding['baseline_commit'], baseline_tree=binding['baseline_tree'],
        exact_overlays=manifest['overlays'], source_peer=plan['source_peer'],
        native_build_report=binding['native_report'], native_build162=binding['native_build162_report'],
        planned_totals=planned, actual_host_counts=None, saved_original_verified=False,
        latest_owner_whole_tree_not_claimed=True, no_build_phase=True,
        old126_not_executed=True, old_formatter_UNKNOWN_unchanged=True,
        GitHub_runs_not_replaced=True, full_linux_acceptance='HOLD',
        phases=[dict(**p, status='NOT_STARTED') for p in plan['phases']])

    def save():
        report['elapsed_seconds'] = time.monotonic()-started
        write_json(HERE/'report.json', report)

    def check_inputs():
        assert identity(PLAN) == plan_id and identity(__file__) == plan['driver']
        assert identity(BINDING) == plan['source_binding']
        assert identity(MANIFEST) == plan['source_manifest']
        assert identity(plan['source_peer']['path']) == plan['source_peer']
        expected = {row['path']: row for row in manifest['files']}
        assert len(expected) == len(manifest['files']) == manifest['available_source_count'] == 223
        assert {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()} == set(expected)
        for name, row in expected.items():
            actual = identity(ROOT/name)
            assert all(actual[k] == row[k] for k in ('bytes', 'sha256', 'git_blob')), name
        for row in binding['original_compiler_files']:
            actual = identity(row['path'])
            assert all(actual[k] == row[k] for k in actual), row['path']
            assert oct(stat.S_IMODE(Path(row['path']).stat().st_mode)) == row['mode']
        assert len(binding['original_compiler_files']) == 8
        assert identity(binding['disjoint_report']['path']) == binding['disjoint_report']
        assert json.loads(Path(binding['disjoint_report']['path']).read_bytes())['source_inputs'] == binding['original_report_source_inputs']
        assert len(binding['original_report_source_inputs']) == 27
        for name, digest in binding['original_report_source_inputs'].items():
            assert identity(ROOT/name)['sha256'] == digest
        assert identity(sys.executable) == binding['python']
        for row in binding['host_tools'].values():
            assert identity(row['path']) == row
        native_root = native_report.parent
        assert {str(p.relative_to(native_root)) for p in native_root.rglob('*') if p.is_file()} == set(binding['native_files'])
        for name, row in binding['native_files'].items():
            assert identity(native_root/name) == row
        assert native_report.read_bytes() == original_native_report
        assert identity(native_report) == binding['native_report']
        assert identity(binding['native_build162_report']['path']) == binding['native_build162_report']
        return dict(available_sources=len(expected), original_compiler_files=8,
            original_report_source_inputs=27, original_native_files=len(binding['native_files']),
            original_native_report_unchanged=True, original_compiler_report_unchanged=True)

    def persisted_prefix():
        path = OUTPUT/'counters.json'
        if not path.is_file():
            return dict(state='UNKNOWN', counts=None, reason='No counters original exists')
        raw = path.read_bytes()
        original = identity(path)
        assert path.read_bytes() == raw
        try:
            value = json.loads(raw)
        except (ValueError, TypeError) as error:
            return dict(state='INVALID_ORIGINAL', original=original, counts=None, error=repr(error))
        return dict(state='UNREVERIFIED_PERSISTED_ORIGINAL', original=original,
            recorded_prefix=value, terminal_subject_outcome='UNKNOWN',
            later_in_memory_events_not_inferred=True)

    def completed_host_counts(value):
        assert value['status'] == 'PASS'
        assert value['totals'] == planned
        assert value['subject_entry_calls'] == planned['entries']
        assert value['native_compilation_performed'] is False
        assert value['host_runtime_qualified'] is value['native_library_loaded'] is value['all_roots_retained_to_final_readback'] is True
        assert value['full_linux_acceptance'] == 'HOLD'
        prefix = value['last_persisted_prefix']
        assert prefix['state'] == 'LAST_PERSISTED_PREFIX' and prefix['terminal_subject_outcome'] == 'PASS'
        counters = prefix['counts']
        assert counters['phase'] == 'DONE' and counters['status'] == 'PASS'
        assert counters['planned_entries'] == planned['entries']
        for field in ('attempts', 'returns', 'raw_records', 'verified'):
            assert type(counters[field]) is int and counters[field] == planned['entries']
        assert counters['attempts_by_operation'] == counters['verified_by_operation'] == planned['by_operation']
        assert counters['entry_source_checks'] == planned['entry_source_checks']
        assert value['verification']['status'] == 'PASS'
        for field, expected in planned.items():
            assert value['verification'][field] == expected
        for field in ('full_current_and_saved_inputs', 'four_phase_journal_equal',
                      'full_original_observations', 'ordinary_disjoint_roots'):
            assert value['verification'][field] is True
        assert value['source_check']['current_source_count'] == binding['native_source_input_count']
        assert len(value['source_check']['fresh_critical_ASTs']) == 2
        assert value['native_report'] == {k:binding['native_report'][k] for k in ('path','bytes','sha256')}
        saved_native = OUTPUT/'native-report.original.json'
        assert saved_native.read_bytes() == original_native_report
        assert value['ownership']['allocations'] == planned['allocations']
        assert value['ownership']['all_live_allocations_disjoint'] is True
        assert value['ownership']['guard_bytes_each_side'] == 64
        assert value['ownership']['exact_logical_lengths'] is True
        assert value['real_task_accounting_sampled'] is False
        assert value['actual_getrusage_calls'] == value['actual_wait4_calls'] == 0
        assert value['user_memory_access'] is value['protected_pointers_tested'] is value['fault_behavior_qualified'] is value['syscall_complete'] is False
        return {field:counters[field] for field in ('attempts','returns','raw_records','verified',
            'entry_source_checks','attempts_by_operation','verified_by_operation')}

    try:
        report['preflight_inputs'] = check_inputs()
        assert not any(name.startswith('HEPTA') for name in os.environ)
        allowed = sorted(os.sched_getaffinity(0))
        cpu = plan['selected_cpu']
        assert cpu == 2 and cpu in allowed
        free = shutil.disk_usage(HERE).free
        assert free >= 64*1024**2
        report['environment'] = dict(uname=list(os.uname()), python_version=sys.version,
            allowed_cpus=allowed, selected_cpu=cpu, durable_available_bytes=free)
        report['resource_limits'] = dict(cpu_count=1, address_space_bytes_per_child=2*1024**3,
            child_nice_increment=15, aggregate_cgroup_limit_not_claimed=True,
            durable_minimum_available_bytes=64*1024**2, phase_wall_seconds=[1200,300],
            cpu_soft_grace_seconds=30, cpu_hard_grace_seconds=35)
        OUTPUT.parent.mkdir(parents=True, exist_ok=False)
        commands = HERE/'commands'; commands.mkdir(exist_ok=False)
        write_json(HERE/'execution-started.json', dict(execution_key=KEY, plan=plan_id,
            pid=os.getpid(), monotonic=time.monotonic(), output=str(OUTPUT)))
        report['status'] = 'RUNNING'; save()
        host_original = None
        after_host_files = None
        for index, spec in enumerate(plan['phases']):
            check_inputs()
            if index:
                assert report['after_host_retention']
                assert (OUTPUT/'report.json').read_bytes() == host_original
                assert {str(p.relative_to(OUTPUT)) for p in OUTPUT.rglob('*') if p.is_file()} == set(after_host_files)
                for name, row in after_host_files.items():
                    assert identity(OUTPUT/name) == row
            seconds = spec['timeout_seconds']
            def child_limits():
                os.nice(15)
                os.sched_setaffinity(0, {cpu})
                resource.setrlimit(resource.RLIMIT_AS, (2*1024**3, 2*1024**3))
                resource.setrlimit(resource.RLIMIT_CPU, (seconds+30, seconds+35))
            execute_phase(spec, report['phases'][index], commands, save, child_limits)
            assert (commands/(spec['label']+'.stderr')).read_bytes() == b''
            stdout = json.loads((commands/(spec['label']+'.stdout')).read_bytes())
            report['phases'][index]['original_stdout_json'] = stdout
            assert stdout['status'] == 'PASS' and stdout['subject_entry_calls'] == planned['entries']
            assert stdout['planned'] == planned and stdout['host_runtime_qualified'] is True
            value = json.loads((OUTPUT/'report.json').read_bytes())
            counts = completed_host_counts(value)
            check_inputs()
            if index == 0:
                host_original = (OUTPUT/'report.json').read_bytes()
                report['host_original_report'] = identity(OUTPUT/'report.json')
                report['actual_host_counts'] = counts
                after_host_files = {str(p.relative_to(OUTPUT)):identity(p)
                    for p in sorted(OUTPUT.rglob('*')) if p.is_file()}
                report['after_host_files'] = after_host_files
                report['after_host_retention'] = retain_output('after-host')
            else:
                assert (OUTPUT/'report.json').read_bytes() == host_original
                assert identity(OUTPUT/'report.json') == report['host_original_report']
                assert counts == report['actual_host_counts']
                assert {str(p.relative_to(OUTPUT)) for p in OUTPUT.rglob('*') if p.is_file()} == set(after_host_files)
                for name, row in after_host_files.items():
                    assert identity(OUTPUT/name) == row
                report['after_saved_retention'] = retain_output('after-saved')
                report['after_saved_original_report'] = identity(OUTPUT/'report.json')
                report['saved_original_verified'] = True
            save()
        report['final_inputs'] = check_inputs()
        report.update(status='HOST_AND_ORIGINAL_SAVED_REPORT_VERIFIED',
            actual_host_entries=planned['entries'], new_project_compilation_performed=False,
            new_native_objects_built=False, original_native_report_unchanged=True,
            original_host_report_unchanged_through_saved=True,
            real_task_accounting_sampled=False, syscall_complete=False)
    except BaseException as error:
        report['status'] = ('UNKNOWN' if any(p.get('pid') is not None and
            p.get('termination',{}).get('status') != 'TERMINAL_CONFIRMED' for p in report['phases']) else 'FAIL')
        report['error'] = repr(error); report['traceback'] = traceback.format_exc()
        if report['status'] == 'UNKNOWN':
            report['last_persisted_counters'] = dict(state='UNKNOWN', counts=None,
                reason='Child or group termination unconfirmed; no stable output snapshot claimed')
        else:
            try: report['last_persisted_counters'] = persisted_prefix()
            except BaseException as prefix_error:
                report['last_persisted_counters'] = dict(state='UNKNOWN', counts=None, error=repr(prefix_error))
            if OUTPUT.exists():
                try: report['failure_retention'] = retain_output('failure')
                except BaseException as save_error: report['failure_retention_error'] = repr(save_error)
    finally:
        save()
    print(json.dumps(dict(status=report['status'],report=str(HERE/'report.json'),
        elapsed_seconds=report['elapsed_seconds'],full_linux_acceptance='HOLD'),sort_keys=True))
    return 0 if report['status'] == 'HOST_AND_ORIGINAL_SAVED_REPORT_VERIFIED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
