#!/usr/bin/env python3
"""One fresh validation-only fixed owned-group three-object build; no subject entries."""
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
ROOT = Path('/tmp/heptakernel-284970-owned-group-source254/source-root')
OUTPUT = Path('/tmp/heptakernel-284970-owned-group-build254/execution01/native')
PLAN = HERE / 'plan.json'
REVIEW = HERE / 'readonly-preflight.json'
MANIFEST = HERE / 'source-manifest.json'
KEY = 'heptakernel-284970-owned-group-build254-execution01'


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
    if sys.flags.optimize or not __debug__:
        raise RuntimeError('Owned-group build validation requires unoptimized Python')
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
    assert manifest['source_overlay_not_a_git_tree'] and plan['source_basis'] == review['source_basis']
    peer_path = Path(plan['source_peer']['path'])
    assert identity(peer_path) == plan['source_peer']
    assert identity(plan['source_peer_tool']['path']) == plan['source_peer_tool']
    peer = json.loads(peer_path.read_bytes())
    assert peer['schema'] == 'heptakernel.root-source229-revision2-review.v1'
    assert peer['status'] == 'SOURCE_REVIEW_PASS_BUILD_PENDING'
    assert peer['archive_bytes_and_modes_match_all_current_originals'] is True
    assert peer['source_packet_matches'] is peer['original_source_fields_not_rewritten'] is True
    expected_components = {row['path']:{k:row[k] for k in ('bytes','sha256','git_blob')}
        for row in manifest['component_files']['caller229']}
    assert peer['sources'] == expected_components
    assert peer['source_freeze'] == {k:manifest['source_freezes']['caller229'][k] for k in ('bytes','sha256','git_blob')}
    assert peer['source_external_callsites'] == 7 and peer['source_loans_and_ends'] == 39
    assert all(peer[name] == 0 for name in ('root_new_compiler_calls','root_new_decoder_calls',
        'root_new_model_runs','root_new_native_calls','root_new_project_imports'))
    assert identity(plan['source_handoff']['path']) == plan['source_handoff']
    assert peer['handoff'] == {k:plan['source_handoff'][k] for k in ('bytes','sha256','git_blob')}
    hia_peer_path = Path(plan['source_hia_author_peer']['path'])
    assert identity(hia_peer_path) == plan['source_hia_author_peer']
    assert identity(plan['source_hia_author_peer_tool']['path']) == plan['source_hia_author_peer_tool']
    hia_peer = json.loads(hia_peer_path.read_bytes())
    assert hia_peer['status'] == 'PASS_PASSIVE_DIAGNOSIS_AND_ORIGINAL_FAILURE_RETENTION'
    assert hia_peer['actual_build_grade'] == 'FAIL'  # Historical build234, never this new attempt.
    assert hia_peer['revision2_targeted_review']['status'] == 'SOURCE_REVIEW_PASS_NATIVE_PENDING'
    assert hia_peer['source_revision2']['findings'] == []
    assert all(hia_peer['new_execution'][key] == 0 for key in (
        'project_imports','model_runs','HIA_or_C_compiler_runs','DSO_loads','decoders','subject_entries','Git_writes'))
    for name,row in (
        ('src/task_accounting_owned_group.hepta',hia_peer['source_revision2']['identity']),
        ('tools/author_task_accounting_owned_group.py',hia_peer['revision2_targeted_review']['author_new'])):
        assert {k:row[k] for k in ('bytes','sha256','git_blob')} == expected_components[name]
    source_review_path = HERE / 'launch-review.json'
    source_review = json.loads(source_review_path.read_bytes())
    assert source_review['status'] == 'SOURCE_REVIEW_PASS_EXECUTION_AUTHORIZED'
    assert source_review['reviewer'] == '/root'
    assert source_review['driver'] == plan['driver']
    assert source_review['plan'] == plan_id
    assert source_review['wrapper'] == plan['wrapper']
    assert source_review['source_manifest'] == plan['source_manifest']
    assert source_review['source_peer'] == plan['source_peer']
    assert source_review['source_peer_tool'] == plan['source_peer_tool']
    assert source_review['source_freeze229'] == manifest['source_freezes']['caller229']
    assert source_review['source_hia_author_peer'] == plan['source_hia_author_peer']
    assert source_review['source_hia_author_peer_tool'] == plan['source_hia_author_peer_tool']
    assert source_review['source_handoff'] == plan['source_handoff']
    assert source_review['execution_key'] == KEY
    source_review_id = identity(source_review_path)
    original_report = Path(basis['disjoint_report']['path']).read_bytes()
    source_only_path = Path(plan['source_only_check']['path'])
    source_only = json.loads(source_only_path.read_bytes())
    assert source_only['status'] == 'SOURCE_ONLY_PREPARATION_PASS_NATIVE_NOT_STARTED'
    started = time.monotonic()
    report = dict(schema='heptakernel.local-owned-group-build254.v1', execution_key=KEY,
                  status='PREFLIGHT', plan=plan_id, output=str(OUTPUT),
                  source_basis=plan['source_basis'],
                  latest_owner_whole_tree_not_claimed=True,
                  scope_expected=review['scope_expected_if_later_executed'],
                  all_previous_UNKNOWN_records_unchanged=True,
                  historical218_reports_not_rewritten=True,
                  historical234_failure_reports_not_rewritten=True,
                  GitHub_runs_not_replaced=True, full_linux_acceptance='HOLD',
                  phases=[dict(**p, status='NOT_STARTED') for p in plan['phases']])

    def save():
        report['elapsed_seconds'] = time.monotonic()-started
        write_json(HERE/'report.json', report)

    def check_inputs():
        assert identity(PLAN) == plan_id and identity(__file__) == plan['driver']
        assert identity(REVIEW) == plan['review'] and identity(MANIFEST) == plan['source_manifest']
        assert identity(plan['wrapper']['path']) == plan['wrapper']
        assert identity(source_only_path) == plan['source_only_check']
        assert identity(plan['source_only_checker']['path']) == plan['source_only_checker']
        assert identity(peer_path) == plan['source_peer']
        assert identity(hia_peer_path) == plan['source_hia_author_peer']
        assert identity(plan['source_hia_author_peer_tool']['path']) == plan['source_hia_author_peer_tool']
        assert identity(plan['source_handoff']['path']) == plan['source_handoff']
        assert identity(plan['source_peer_tool']['path']) == plan['source_peer_tool']
        assert identity(source_review_path) == source_review_id
        for row in plan['historical234_failure_bindings']:
            assert identity(row['path']) == row
        for role, freeze_row in manifest['source_freezes'].items():
            assert identity(freeze_row['path']) == freeze_row
            document = json.loads(Path(freeze_row['path']).read_bytes())
            frozen = document[manifest['source_freeze_keys'][role]]
            records = [dict(path=row['path'], **{k:row[k] for k in ('bytes','sha256','git_blob')}) for row in frozen]
            assert records == manifest['component_files'][role]
            for row in records:
                actual = identity(ROOT/row['path'])
                assert all(actual[k] == row[k] for k in ('bytes','sha256','git_blob'))
        expected = {row['path']:row for row in manifest['files']}
        assert len(expected) == len(manifest['files']) == manifest['available_source_count']
        actual_paths = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()}
        assert not any(p.is_symlink() for p in ROOT.rglob('*'))
        assert actual_paths == set(expected) == set(source_only['inputs'])
        for name, row in expected.items():
            actual = identity(ROOT/name)
            assert all(actual[k] == row[k] for k in ('bytes','sha256','git_blob')), name
            assert oct(stat.S_IMODE((ROOT/name).stat().st_mode)) == row['mode']
            saved = (source_only_path.parent/'inputs'/name).read_bytes()
            assert (ROOT/name).read_bytes() == saved
            assert len(saved) == source_only['inputs'][name]['bytes']
            assert hashlib.sha256(saved).hexdigest() == source_only['inputs'][name]['sha256']
        for row in basis['original_compiler_files']:
            actual = identity(row['path'])
            assert all(actual[k] == row[k] for k in actual), row['path']
            assert oct(stat.S_IMODE(Path(row['path']).stat().st_mode)) == row['mode']
        assert Path(basis['disjoint_report']['path']).read_bytes() == original_report
        sources = json.loads(original_report)['source_inputs']
        assert len(sources) == 27 and set(sources) == set(manifest['original_27_compiler_input_paths'])
        for name, digest in sources.items():
            assert identity(ROOT/name)['sha256'] == digest, name
        assert identity(sys.executable) == basis['python']
        for row in basis['host_tools'].values():
            assert identity(row['path']) == row
        return dict(available_sources=len(expected), source_only_saved_sources=len(source_only['inputs']),
                    original_compiler_files=8, original_report_source_inputs=27,
                    original_report_unchanged=True,
                    exact_component_closure_recomputed_by_frozen_wrapper=True)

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
            phase_disk = dict(tmp_available_bytes=shutil.disk_usage('/tmp').free,
                durable_available_bytes=shutil.disk_usage(HERE).free,
                tmp_minimum_available_bytes=250*1024**2,
                durable_minimum_available_bytes=32*1024**2,
                observed_monotonic=time.monotonic())
            report['phases'][index]['prelaunch_disk_observation'] = phase_disk
            save()
            assert phase_disk['tmp_available_bytes'] >= 250*1024**2, ('phase tmp reserve',phase_disk)
            assert phase_disk['durable_available_bytes'] >= 32*1024**2, ('phase durable reserve',phase_disk)
            execute_phase(spec, report['phases'][index], commands, save, child_limits)
            raw_stdout = (commands/(spec['label']+'.stdout')).read_bytes()
            report['phases'][index]['original_stdout_json'] = json.loads(raw_stdout)
            if index == 0:
                native = json.loads((OUTPUT/'report.json').read_bytes())
                assert native['status'] == 'COMPILED'
                assert (native['object_count'],native['record_count'],native['external_relocations'],
                        native['export_count'],native['metadata_bytes']) == (3,10,7,7,3296)
                assert native['completed_component_source_pairs'] == 3
                assert native['completed_component_compiles'] == 6
                assert native['subject_entry_calls'] == native['direct_provider_entry_calls'] == native['host_entries'] == 0
                assert native['graph']['linked']['native_observations'] == []
                gate = native['graph']['prelink']
                assert (gate['objects'],gate['records'],gate['relocations']) == (3,10,7)
                assert native['native_text_binding']['metadata']['bytes'] == 3296
                assert native['native_text_binding']['metadata']['record_counts'] == [6,3,1]
                assert native['native_text_binding']['all_seven_exports_preserved'] is True
                assert native['stack']['required_stack_bytes'] <= native['stack']['fixed_stack_bytes'] == 65536
                report['actual_graph'] = dict(objects=native['object_count'],abi_records=gate['records'],
                    rel32=gate['relocations'],exports=native['export_count'],
                    metadata_bytes=native['native_text_binding']['metadata']['bytes'],
                    required_stack_bytes=native['stack']['required_stack_bytes'],fixed_stack_bytes=65536)
                report['actual_input_counts'] = dict(source_inputs=len(native['source_inputs']),
                    tool_sources=sum(name.startswith('tools/') for name in native['source_inputs']))
                report['build_original_report'] = identity(OUTPUT/'report.json')
                report['completed_build_counts'] = {
                    k: native[k] for k in ('object_count','export_count',
                    'completed_component_source_pairs','completed_component_compiles')}
                report['separate_tool_compile_receipts'] = native['tool_compile_receipts']
                report['compiler_invocation_total'] = native['compiler_invocation_total']
                report['after_build_retention'] = retain_output('after-build')
            else:
                assert report['phases'][index]['original_stdout_json']['status'] == 'NATIVE_REPORT_VERIFIED'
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
