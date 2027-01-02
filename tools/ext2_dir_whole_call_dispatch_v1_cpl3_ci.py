#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged single-call directory CLIs in a fresh isolated CI cohort.

Source checks, actual compilation/execution, saved replay, and archive integrity
have distinct receipts. Failed stages retain their raw commands and streams.
The campaign never changes the original validators, native stack policy, or
default runtime selection.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Directory CI qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/native-ext2-dir-whole-call-dispatch-v1-cpl3.yml'
WORKFLOW_BLOB = "60ea86c9a7e7560f4ab2a191807550edf8f519dc"

SCHEMA = 'heptakernel.directory-whole-dispatch-cpl3-ci.v1'
CONTAINER = 'debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979'
PROFILES = ('core', 'kernel', 'views', 'subviews', 'disjoint', 'capture',
    'user-frame', 'irq', 'vm-views', 'user-views', 'anoncall', 'bootcall', 'timercall')
PHASES = ('toolchains', 'toolchains-readback', 'qemu', 'qemu-readback',
    'entry', 'graph', 'native', 'saved', 'controls', 'toolchains-final', 'qemu-final')


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    metadata = path.stat()
    assert stat.S_ISREG(metadata.st_mode)
    return dict(path=str(path), bytes=metadata.st_size,
        sha256=digest(path), mode=stat.S_IMODE(metadata.st_mode))


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n')


def resources():
    result = {}
    for name in ('/proc/meminfo', '/proc/self/limits', '/proc/self/cgroup',
                 '/sys/fs/cgroup/memory.events', '/sys/fs/cgroup/memory.current',
                 '/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory.peak'):
        try:
            result[name] = dict(text=Path(name).read_text())
        except OSError as error:
            result[name] = dict(error=repr(error))
    result['limits'] = {name:list(resource.getrlimit(getattr(resource, name)))
        for name in ('RLIMIT_AS', 'RLIMIT_DATA', 'RLIMIT_CPU', 'RLIMIT_NOFILE', 'RLIMIT_STACK')}
    return result


def workflow_contract(raw):
    actual = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
    assert actual == WORKFLOW_BLOB, ('complete workflow bytes', actual)
    data = json.loads(raw)
    assert data['permissions'] == {'contents':'read'}
    assert data['concurrency']['cancel-in-progress'] is False
    job = data['jobs']['directory-dispatch-cpl3']
    assert job['container'] == CONTAINER and job['timeout-minutes'] == 240
    assert job['runs-on'] == 'ubuntu-24.04'
    for trigger in ('push', 'pull_request'):
        paths = data['on'][trigger]['paths']
        assert len(paths) == len(set(paths)) and not any('*' in name for name in paths)
        assert WORKFLOW.relative_to(ROOT).as_posix() in paths
        assert Path(__file__).resolve().relative_to(ROOT).as_posix() in paths
    uploads = [step for step in job['steps'] if step.get('uses', '').startswith('actions/upload-artifact@')]
    assert len(uploads) == 2 and all('always()' in step['if'] for step in uploads)
    assert all(step['with']['if-no-files-found'] == 'error' for step in uploads)
    assert '--check' in job['steps'][3]['run'] and '--run' in job['steps'][4]['run']
    assert job['steps'][5]['id'] == 'archive' and 'always()' in job['steps'][5]['if']
    return data


def commands(output):
    py = [sys.executable, '-I', '-S', '-B']
    def command(name, timeout, script, *args):
        return dict(name=name, timeout_seconds=timeout,
            argv=[*py, str(ROOT / script), *map(str, args)])
    profiles = output / 'toolchains/runtime-v1/profiles'
    core = output / 'toolchains/core/native-compiler-rebuilt-2'
    entry, graph, native = (output / name for name in ('entry', 'graph', 'native'))
    runner = 'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3.py'
    toolchains = 'tools/restore_hia_production_runtime_toolchains_v2.py'
    qemu = 'tools/restore_hia_qualified_qemu_v1.py'
    return [
        command('toolchains', 900, toolchains, '--output', output / 'toolchains'),
        command('toolchains-readback', 900, toolchains, '--verify-only', output / 'toolchains'),
        command('qemu', 900, qemu, '--output', output / 'qemu'),
        command('qemu-readback', 600, qemu, '--verify-only', output / 'qemu'),
        command('entry', 900, 'tools/prepare_ext2_dir_owned_count_budget_cpl3.py',
            '--kernel-compiler-dir', profiles / 'kernel', '--capture-compiler-dir', profiles / 'capture',
            '--output', entry),
        command('graph', 1200, 'tests/ext2_dir_whole_call_dispatch_v1_cpl3_build.py',
            '--core-compiler', core, '--views-compiler-dir', profiles / 'views',
            '--kernel-compiler-dir', profiles / 'kernel', '--disjoint-compiler-dir', profiles / 'disjoint',
            '--user-views-compiler-dir', profiles / 'user-views', '--entry-report', entry / 'report.json',
            '--output', graph),
        command('native', 7200, runner, '--graph-report', graph / 'report.json',
            '--core-compiler', core, '--qemu', output / 'qemu/runtime/run-qemu',
            '--qemu-binary', output / 'qemu/runtime/usr/bin/qemu-system-x86_64',
            '--boards', 'pc', 'q35', '--output', native),
        command('saved', 3600, runner, '--verify-only', native / 'report.json', '--output', output / 'saved'),
        command('controls', 1200, 'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py',
            '--report', native / 'report.json', '--output', output / 'controls'),
        command('toolchains-final', 900, toolchains, '--verify-only', output / 'toolchains'),
        command('qemu-final', 600, qemu, '--verify-only', output / 'qemu'),
    ]


def check_commands(rows):
    assert tuple(row['name'] for row in rows) == PHASES
    for row in rows:
        argv = row['argv']
        assert argv[:4] == [sys.executable, '-I', '-S', '-B']
        assert Path(argv[4]).is_relative_to(ROOT) and Path(argv[4]).is_file()
        assert row['timeout_seconds'] > 0
        assert '--candidate' not in argv and '--qualification-only' not in argv
    by_name = {row['name']:row['argv'] for row in rows}
    native, saved = by_name['native'], by_name['saved']
    restorer = str(ROOT / 'tools/restore_hia_production_runtime_toolchains_v2.py')
    assert all(by_name[name][4] == restorer for name in
        ('toolchains', 'toolchains-readback', 'toolchains-final'))
    output = Path(by_name['toolchains'][by_name['toolchains'].index('--output')+1]).parent
    core = str(output / 'toolchains/core/native-compiler-rebuilt-2')
    for name in ('graph', 'native'):
        argv = by_name[name]
        assert argv[argv.index('--core-compiler')+1] == core, 'original Core bootstrap receipt path required'
    graph = by_name['graph']
    for name in ('views', 'kernel', 'disjoint', 'user-views'):
        assert graph[graph.index('--'+name+'-compiler-dir')+1] == str(output / 'toolchains/runtime-v1/profiles' / name)
    assert '--cases' not in native and native[native.index('--boards')+1:native.index('--boards')+3] == ['pc', 'q35']
    assert '--graph-report' in native and '--verify-only' not in native
    assert '--verify-only' in saved and '--graph-report' not in saved
    assert by_name['controls'][4].endswith('test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py')
    assert PHASES.index('native') < PHASES.index('saved') < PHASES.index('controls')


def source_paths():
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
    import test_ext2_dir_whole_call_dispatch_v1_cpl3 as subject
    import author_ext2_dir_whole_call_dispatch_v1_cpl3 as author
    import prepare_ext2_dir_owned_count_budget_cpl3 as preparation
    import restore_hia_production_runtime_toolchains_v2 as toolchains
    import restore_hia_qualified_qemu_v1 as qemu
    base = toolchains.base
    paths = set(subject.source_paths()) | set(author.source_paths())
    paths |= {Path(__file__).resolve(), WORKFLOW, Path(preparation.__file__).resolve(),
        Path(toolchains.__file__).resolve(), Path(base.__file__).resolve(),
        Path(qemu.__file__).resolve(), toolchains.CATALOG, base.CATALOG}
    catalog, _ = toolchains.load_catalog()
    original = toolchains.check_sources(catalog)
    paths |= {ROOT / name for name in catalog['consumer_inputs']}
    paths |= {ROOT / name for name in original['validator_inputs']}
    for row in original['capsules'].values():
        paths |= {ROOT / row[field]['path'] for field in ('archive', 'manifest')}
    paths.add(qemu.CAPSULE / 'manifest.json')
    paths |= {qemu.CAPSULE / ('raw-evidence.tar.xz.part-%02d' % index) for index in range(3)}
    paths |= {ROOT / name for name in qemu.source_inputs()}
    return sorted(path.resolve(strict=True) for path in paths)


def git_read(*arguments):
    argv = ['git', '-c', 'safe.directory=' + str(ROOT), '-C', str(ROOT), *arguments]
    result = subprocess.run(argv, capture_output=True, check=True)
    return result.stdout


def freeze(output):
    rows = {}
    for path in source_paths():
        assert path.is_relative_to(ROOT) and not path.is_symlink()
        row = identity(path)
        relative = path.relative_to(ROOT).as_posix()
        target = output / 'source' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with path.open('rb') as source, target.open('xb') as destination:
            shutil.copyfileobj(source, destination, 1024 * 1024)
        target.chmod(row['mode'])
        assert digest(target) == row['sha256'] and identity(path) == row
        rows[relative] = row
    commit = git_read('rev-parse', 'HEAD').decode().strip()
    if 'GITHUB_SHA' in os.environ:
        assert commit == os.environ['GITHUB_SHA']
    assert git_read('diff', '--binary', 'HEAD') == b''
    (output / 'git-tree.bin').write_bytes(git_read('ls-tree', '-r', '-z', 'HEAD'))
    tools = {}
    for name in ('python3', 'git', 'cc', 'as', 'ld', 'nm', 'objcopy', 'objdump', 'mke2fs', 'debugfs', 'e2fsck'):
        found = shutil.which(name)
        assert found is not None, ('host tool unavailable', name)
        tools[name] = identity(found)
    result = dict(schema=SCHEMA + '.inputs', source_commit=commit, source_root=str(ROOT),
        sources=rows, git_tree=identity(output / 'git-tree.bin'), tools=tools,
        full_linux_acceptance='HOLD')
    write(output / 'inputs.json', result)
    return result


def verify_sources(output):
    data = json.loads((output / 'inputs.json').read_bytes())
    assert data['source_root'] == str(ROOT)
    assert git_read('rev-parse', 'HEAD').decode().strip() == data['source_commit']
    assert git_read('diff', '--binary', 'HEAD') == b''
    assert git_read('ls-tree', '-r', '-z', 'HEAD') == (output / 'git-tree.bin').read_bytes()
    assert identity(output / 'git-tree.bin') == data['git_tree']
    for name, row in data['sources'].items():
        assert identity(ROOT / name) == row, ('source changed', name)
        saved = output / 'source' / name
        assert saved.stat().st_size == row['bytes'] and digest(saved) == row['sha256']
        assert stat.S_IMODE(saved.stat().st_mode) == row['mode']
    for row in data['tools'].values():
        assert identity(row['path']) == row
    return data


def check(output):
    directory = output / 'check'
    directory.mkdir(parents=True, exist_ok=False)
    data = workflow_contract(WORKFLOW.read_bytes())
    planned = commands(output)
    check_commands(planned)
    for row in planned:
        ast.parse(Path(row['argv'][4]).read_text(), filename=row['argv'][4])
    sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
    import author_ext2_dir_whole_call_dispatch_v1_cpl3 as author
    authored = author.check()
    assert authored['output_files'] == 8 and authored['actual_guest_executions'] == 0
    controls = []
    changes = [
        ('missing-q35', lambda rows: rows[6]['argv'].remove('q35')),
        ('selected-case-only', lambda rows: rows[6]['argv'].extend(['--cases', 'whole-129-records'])),
        ('saved-replaced-by-graph', lambda rows: rows[7]['argv'].__setitem__(5, '--graph-report')),
        ('core-without-original-bootstrap', lambda rows: rows[5]['argv'].__setitem__(
            rows[5]['argv'].index('--core-compiler')+1,
            str(output / 'toolchains/runtime-v1/profiles/core/native-compiler-rebuilt-2'))),
    ]
    for name, alter in changes:
        copied = json.loads(json.dumps(planned))
        alter(copied)
        refused = False
        try:
            check_commands(copied)
        except (AssertionError, ValueError):
            refused = True
        assert refused, name
        controls.append(dict(name=name, rejected=True, synthetic_plan_only=True))
    refused = False
    try:
        workflow_contract(WORKFLOW.read_bytes() + b'\n')
    except AssertionError:
        refused = True
    assert refused
    controls.append(dict(name='changed-workflow-bytes', rejected=True, synthetic_workflow_only=True))
    sources = freeze(output)
    report = dict(schema=SCHEMA + '.check', status='PASS', workflow=identity(WORKFLOW),
        source_author=authored, planned_commands=planned, controls=controls,
        source_count=len(sources['sources']), planned_profiles=list(PROFILES),
        planned_entry_compilations=10, planned_graph_compilations=24,
        planned_fresh_guests=20, planned_observer_controls=30,
        actual_hia_compiler_invocations=0, actual_native_subject_calls=0,
        actual_guest_executions=0, functional_qualification_claimed=False,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')
    write(directory / 'report.json', report)
    return report


def stop_owned(process):
    if process is None:
        return
    # The session belongs to this stage. Its descendants must also be stopped
    # when the stage leader was the process killed by an external resource limit.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=10)


def stage(output, specification):
    directory = output / 'logs' / specification['name']
    directory.mkdir(parents=True, exist_ok=False)
    record = dict(specification, cwd=str(ROOT), status='RUNNING', process_started=False,
        started_monotonic_ns=time.monotonic_ns())
    write(directory / 'command.json', record)
    write(directory / 'resources-before.json', resources())
    process = None
    try:
        with (directory / 'stdout').open('xb') as stdout, (directory / 'stderr').open('xb') as stderr:
            process = subprocess.Popen(specification['argv'], cwd=ROOT, stdout=stdout, stderr=stderr,
                start_new_session=True)
            record.update(process_started=True, pid=process.pid)
            write(directory / 'status.json', record)
            code = process.wait(timeout=specification['timeout_seconds'])
        record['returncode'] = code
        assert code == 0, (specification['name'], 'stage process failed', code)
        record['status'] = 'PASS'
    except BaseException as error:
        stop_owned(process)
        record.update(status='FAIL', error_type=type(error).__name__, error=repr(error),
            timed_out=isinstance(error, subprocess.TimeoutExpired),
            returncode=process.returncode if process is not None else None)
        raise
    finally:
        record['finished_monotonic_ns'] = time.monotonic_ns()
        for name in ('stdout', 'stderr'):
            path = directory / name
            if path.exists():
                record[name] = identity(path)
        write(directory / 'resources-after.json', resources())
        write(directory / 'status.json', record)
    return record


def run(output):
    checked = json.loads((output / 'check/report.json').read_bytes())
    assert checked['status'] == 'PASS' and checked['workflow'] == identity(WORKFLOW)
    workflow_contract(WORKFLOW.read_bytes())
    assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
    planned = commands(output)
    assert planned == checked['planned_commands']
    check_commands(planned)
    report = dict(schema=SCHEMA, status='RUNNING', stages=[],
        check=identity(output / 'check/report.json'), default_runtime_integrated=False,
        full_linux_acceptance='HOLD', internal_provider_calls_instrumented=False)
    write(output / 'report.json', report)
    try:
        for specification in planned:
            verify_sources(output)
            report['stages'].append(stage(output, specification))
            write(output / 'report.json', report)
            print(json.dumps(dict(stage=specification['name'], status='PASS')), flush=True)
        entry = json.loads((output / 'entry/report.json').read_bytes())
        graph = json.loads((output / 'graph/report.json').read_bytes())
        native = json.loads((output / 'native/report.json').read_bytes())
        saved = json.loads((output / 'saved/report.json').read_bytes())
        controls = json.loads((output / 'controls/report.json').read_bytes())
        assert entry['status'] == 'PASS' and entry['actual_new_compiler_invocations'] == 10
        assert graph['status'] == 'COMPILED' and graph['actual_subject_compilations'] == 24
        assert graph['linked_object_count'] == 15 and graph['current_cohort_total_compilations'] == 34
        assert native['status'] == saved['status'] == controls['status'] == 'PASS'
        assert native['complete_selected_matrix_qualified'] is True
        assert native['actual_guest_executions'] == native['qualified_guest_executions'] == 20
        assert native['qualified_native_returns'] == saved['checked_native_returns'] == 144
        assert native['qualified_cpl3_capture_entries'] == 82 and native['qualified_cpl3_user_returns'] == 62
        assert native['actual_core_gate_compilations'] == native['actual_native_gate_calls'] == 1
        assert saved['checked_guest_records'] == 20
        assert saved['actual_compiler_invocations'] == saved['actual_native_gate_calls'] == 0
        assert saved['actual_native_calls'] == saved['actual_guest_executions'] == 0
        assert controls['rejected_controls'] == 30
        assert controls['new_compiler_processes'] == controls['new_native_calls'] == controls['new_guest_executions'] == 0
        assert all(row['default_runtime_integrated'] is False and row['full_linux_acceptance'] == 'HOLD'
            for row in (native, saved, controls))
        verify_sources(output)
        report.update(status='PASS', qualified_scope='full selected single-call directory CPL3 matrix',
            actual_entry_compilations=10, actual_graph_compilations=24, actual_gate_compilations=1,
            actual_native_gate_calls=1, qualified_guest_executions=20,
            qualified_native_returns=native['qualified_native_returns'],
            qualified_sector_reads=native['qualified_native_sector_reads'],
            qualified_cpl3_capture_entries=82, qualified_cpl3_user_returns=62,
            rejected_trace_controls=30, saved_replay_new_guest_executions=0,
            reports={name:identity(output / name / 'report.json')
                for name in ('entry', 'graph', 'native', 'saved', 'controls')})
    except BaseException as error:
        report.update(status='FAIL', error_type=type(error).__name__, error=repr(error))
        raise
    finally:
        write(output / 'resources-final.json', resources())
        write(output / 'report.json', report)
    return report


def archive(output):
    packed = Path(str(output) + '.tar.gz')
    receipt = Path(str(packed) + '.index.json')
    partial = Path(str(packed) + '.partial')
    assert not packed.exists() and not partial.exists() and not receipt.exists()
    def inventory():
        rows = []
        for path in sorted(output.rglob('*')):
            metadata = path.lstat()
            row = dict(path=path.relative_to(output).as_posix(), mode=stat.S_IMODE(metadata.st_mode))
            if stat.S_ISLNK(metadata.st_mode):
                target = os.readlink(path)
                assert not Path(target).is_absolute() and path.resolve().is_relative_to(output)
                row.update(kind='symlink', target=target)
            elif stat.S_ISDIR(metadata.st_mode):
                row['kind'] = 'directory'
            else:
                assert stat.S_ISREG(metadata.st_mode), ('unarchivable special file', str(path))
                row.update(kind='file', bytes=metadata.st_size, sha256=digest(path))
            rows.append(row)
        return rows
    rows = inventory()
    manifest = dict(schema=SCHEMA + '.archive', canonical_output=str(output),
        source_root=str(ROOT), members=rows, original_report_outcomes_rewritten=False,
        scope='archive integrity only; original stage and subject reports remain authoritative')
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
    with tarfile.open(partial, 'w:gz', compresslevel=6) as tar:
        item = tarfile.TarInfo('manifest.json')
        item.size, item.mode = len(raw), 0o644
        tar.addfile(item, io.BytesIO(raw))
        for row in rows:
            item = tarfile.TarInfo('payload/' + row['path'])
            item.mode = row['mode']
            if row['kind'] == 'directory':
                item.type = tarfile.DIRTYPE
                tar.addfile(item)
            elif row['kind'] == 'symlink':
                item.type, item.linkname = tarfile.SYMTYPE, row['target']
                tar.addfile(item)
            else:
                item.size = row['bytes']
                with (output / row['path']).open('rb') as stream:
                    tar.addfile(item, stream)
    expected = {'payload/' + row['path']:row for row in rows}
    seen = set()
    with tarfile.open(partial, 'r|gz') as tar:
        for item in tar:
            name = PurePosixPath(item.name)
            assert not name.is_absolute() and '..' not in name.parts and item.name not in seen
            seen.add(item.name)
            if item.name == 'manifest.json':
                assert item.isfile() and tar.extractfile(item).read() == raw
                continue
            row = expected[item.name]
            assert item.mode == row['mode']
            if row['kind'] == 'file':
                assert item.isfile() and item.size == row['bytes']
                value = hashlib.sha256()
                with tar.extractfile(item) as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        value.update(block)
                assert value.hexdigest() == row['sha256']
            elif row['kind'] == 'directory':
                assert item.isdir()
            else:
                assert item.issym() and item.linkname == row['target']
    assert seen == set(expected) | {'manifest.json'} and inventory() == rows
    partial.replace(packed)
    result = dict(schema=SCHEMA + '.archive.readback', status='PASS',
        archive=identity(packed), manifest_sha256=hashlib.sha256(raw).hexdigest(),
        members=len(seen), complete_hash_size_mode_link_readback=True,
        original_outcomes_unchanged=True, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_guest_executions=0)
    write(receipt, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--run', action='store_true')
    mode.add_argument('--archive', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    output = args.output.resolve(strict=True)
    assert output.is_dir() and output != ROOT and not output.is_relative_to(ROOT)
    def interrupted(signum, frame):
        raise InterruptedError('CI received signal ' + str(signum))
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    result = check(output) if args.check else run(output) if args.run else archive(output)
    print(json.dumps({key:value for key,value in result.items() if key in
        ('schema', 'status', 'qualified_guest_executions', 'qualified_native_returns',
         'rejected_trace_controls', 'members')}, sort_keys=True))


if __name__ == '__main__':
    main()
