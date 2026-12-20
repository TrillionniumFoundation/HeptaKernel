import datetime
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import traceback

candidate = 'b9ba901bedd10af6bb16a160f890a91eb9500f7b'
root = pathlib.Path('/home/qq/heptakernel-retirement-owner-v2-r1-951e7f116f9f')
upstream = pathlib.Path('/home/qq/heptakernel-owner-v2-r4-951e7f116f9f')
profiles = pathlib.Path('/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain')
output = root / 'build/retirement-owner-v2-ai395-r1-20261219'
assert not root.exists(), str(root)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')

def identity(path):
    path = pathlib.Path(path).resolve()
    h = hashlib.sha256()
    size = 0
    before = path.stat()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
            size += len(block)
    after = path.stat()
    assert (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=h.hexdigest())

clone_args = ['git', 'clone', '--shared', '--no-checkout', str(upstream), str(root)]
start = time.monotonic()
cloned = subprocess.run(clone_args, check=True, timeout=120, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
output.mkdir(parents=True, exist_ok=False)
(output / 'clone.stdout').write_bytes(cloned.stdout)
(output / 'clone.stderr').write_bytes(cloned.stderr)
commands = [dict(label='clone', args=clone_args, returncode=cloned.returncode,
    elapsed_seconds=time.monotonic()-start, timeout_seconds=120,
    stdout=identity(output / 'clone.stdout'), stderr=identity(output / 'clone.stderr'))]
write(output / 'clone-command.json', commands[0])

def run(label, args, timeout):
    out, err = output / (label + '.stdout'), output / (label + '.stderr')
    started = time.monotonic()
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    returncode, timed_out, exception = None, False, None
    try:
        with out.open('xb') as stdout, err.open('xb') as stderr:
            completed = subprocess.run(args, stdout=stdout, stderr=stderr, timeout=timeout)
        returncode = completed.returncode
    except subprocess.TimeoutExpired as error:
        timed_out = True
        exception = error
    recorded_args = list(args)
    if label == 'set-origin':
        recorded_args[-1] = '<unchanged-upstream-origin>'
    record = dict(label=label, args=recorded_args, returncode=returncode,
        timed_out=timed_out, elapsed_seconds=time.monotonic()-started,
        started_utc=stamp, timeout_seconds=timeout, candidate=candidate,
        stdout=identity(out), stderr=identity(err))
    commands.append(record)
    write(output / (label + '-command.json'), record)
    print(json.dumps(dict(stage=label, returncode=returncode, timed_out=timed_out,
        elapsed_seconds=record['elapsed_seconds'])), flush=True)
    if exception is not None:
        raise exception
    assert returncode == 0, record
    return record

try:
    url = subprocess.check_output(['git', '-C', str(upstream), 'remote', 'get-url', 'origin'], text=True).strip()
    assert url.endswith('TrillionniumFoundation/HeptaKernel.git') or url.endswith('TrillionniumFoundation/HeptaKernel')
    run('set-origin', ['git', '-C', str(root), 'remote', 'set-url', 'origin', url], 30)
    run('fetch', ['git', '-C', str(root), 'fetch', '--no-tags', 'origin', candidate], 300)
    run('sparse-checkout', ['git', '-C', str(root), 'sparse-checkout', 'set', '--no-cone',
        '/src/', '/arch/', '/tests/', '/tools/', '/compatibility/', '/docs/', '/.github/',
        '/Makefile', '/README.md', '/.gitignore', '/scripts/', '/licenses/'], 60)
    run('checkout', ['git', '-C', str(root), 'checkout', '--detach', candidate], 120)
    os.chdir(root)
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == candidate
    assert subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], text=True) == ''
    write(output / 'checkout.json', dict(candidate=candidate, root=str(root), upstream=str(upstream),
        tracked_clean=True, python=identity(pathlib.Path(sys.executable)),
        free_bytes_at_start=shutil.disk_usage(root).free))
    sys.path[:0] = [str(root / 'tests'), str(root / 'tools')]
    import default_task_workspace_retirement_owner_v2_build_support as native
    import default_task_workspace_retirement_owner_v2_host_support as custody
    import test_default_task_workspace_retirement_owner_v2 as host
    binding = native.source_binding()
    host.verify_model_inputs()
    write(output / 'source-custody.json', custody.verify_variant_derivation())
    native_names = {str(p.relative_to(root)) for p in native.source_paths()}
    host_names = {str(p.relative_to(root)) for p in host.source_paths()}
    closure = {}
    for name in sorted(native_names | host_names):
        path = root / name
        raw = path.read_bytes()
        assert subprocess.check_output(['git', 'show', candidate + ':' + name]) == raw, name
        closure[name] = dict(bytes=len(raw), sha256=sha(raw))
    write(output / 'source-closure.json', dict(candidate=candidate, source_paths=closure,
        all_sources_match_candidate=True, native_source_count=len(native_names),
        host_source_count=len(host_names), union_source_count=len(closure),
        native_sources=sorted(native_names), host_sources=sorted(host_names)))

    def reread_sources():
        for name, expected in closure.items():
            raw = (root / name).read_bytes()
            assert dict(bytes=len(raw), sha256=sha(raw)) == expected, name
        assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == candidate
        assert subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], text=True) == ''

    qualifications = {}
    for name, module in [('disjoint-compiler', native.disjoint), ('views-compiler', native.views)]:
        qualifications[name] = module.validate_compiler(profiles / name)
    core = profiles / 'core-compiler/native-compiler'
    assert sha(core.read_bytes()) == json.loads((root / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    write(output / 'producer-validation.json', dict(status='PASS', qualifications=qualifications,
        core=identity(core)))
    host_driver = str(root / 'tests/test_default_task_workspace_retirement_owner_v2.py')
    native_driver = str(root / 'tests/default_task_workspace_retirement_owner_v2_build_support.py')
    run('prepare', [sys.executable, host_driver, '--output', str(output / 'prepared'), '--prepare-only'], 600)
    reread_sources()
    run('strict-native', [sys.executable, native_driver, '--output', str(output / 'native'),
        '--core-compiler', str(core), '--views-compiler-dir', str(profiles / 'views-compiler'),
        '--disjoint-compiler-dir', str(profiles / 'disjoint-compiler')], 300)
    run('saved-native-verification', [sys.executable, native_driver, '--verify-report',
        str(output / 'native/report.json')], 300)
    reread_sources()
    run('host', [sys.executable, host_driver, '--output', str(output / 'host'),
        '--native-report', str(output / 'native/report.json'),
        '--prepared', str(output / 'prepared')], 1200)
    reread_sources()
    run('saved-replay', [sys.executable, host_driver, '--output', str(output / 'host'),
        '--replay-only'], 900)
    reread_sources()
    built = json.loads((output / 'native/report.json').read_bytes())
    prepared = json.loads((output / 'prepared/report.json').read_bytes())
    report = json.loads((output / 'host/report.json').read_bytes())
    assert built['status'] == 'COMPILED' and built['stack']['status'] == 'PASS'
    assert built['stack']['complete_export_count'] == 14
    assert built['total_subject_object_compiles'] == 44
    assert built['original_native_gate_calls_with_subject_inputs'] == 8
    assert report['status'] == 'PASS' and report['host_qualified'] is True
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == 18849
    assert report['execution']['actual_by_entry'] == dict(check=10135, prepare=1048, validate=7666)
    assert report['execution']['actual_root_reuses'] == 800
    assert report['execution']['allocated_roots'] == 45612
    assert report['complete_readback']['status'] == 'PASS'
    assert report['complete_readback']['complete_calls'] == 18849
    assert report['complete_readback']['additional_subject_calls'] == 0
    assert prepared['status'] == 'PREPARED' and prepared['actual_subject_calls'] == 0
    assert json.loads((output / 'saved-replay.stdout').read_bytes()) == report
    assert report['guest_executions'] == 0 and report['runtime_qualified'] is False
    summary = dict(schema='heptakernel.retirement-owner-v2-full-campaign.v1',
        status='PASS', candidate=candidate, checkout=str(root), commands=commands,
        native_report=identity(output / 'native/report.json'),
        host_report=identity(output / 'host/report.json'),
        prepared_report=identity(output / 'prepared/report.json'),
        source_closure=identity(output / 'source-closure.json'),
        native_source_count=len(native_names), host_source_count=len(host_names),
        union_source_count=len(closure), actual_subject_calls=18849,
        actual_by_entry=report['execution']['actual_by_entry'],
        actual_root_reuses=800, actual_allocations=45612,
        saved_replay_additional_subject_calls=0,
        actual_subject_compiles=44, actual_native_gates=8,
        all_declared_exports=14, fixed_stack_bytes=65536,
        required_stack_bytes=built['stack']['required_stack_bytes'],
        owner_v2_object=built['domain_owner']['object_sha256'],
        guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD', free_bytes_at_finish=shutil.disk_usage(root).free)
    write(output / 'summary.json', summary)
    print(json.dumps(summary, sort_keys=True), flush=True)
except BaseException as error:
    write(output / 'driver-failure.json', dict(status='FAIL', candidate=candidate,
        error=repr(error), commands=commands, traceback=traceback.format_exc()))
    raise
