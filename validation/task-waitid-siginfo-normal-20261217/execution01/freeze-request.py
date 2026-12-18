"""Bind the execution input to root's already observed Git publication.

This generator reads local evidence only. It never calls h, Git, or a compiler.
"""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
COMMIT = '76fa80e31ca04d70252a16e4bed831bb9a3bd861'
TREE = '4b1d50f707d5dbec910c290035652e3a0d422979'
REMOTE_WORK = '/data/heptakernel-284970-build/waitid-siginfo-normal-native01-107'
RELEASED = '/data/heptakernel-284970-build/python312-original-release-001/root'
BASE = '/data/heptakernel-284970-build/waitid-normal-step-native01-100'
PUBLICATION = WORKSPACE / 'wait-family-100/publication105'
CANDIDATE = WORKSPACE / 'toolchain-waitid-siginfo103/revision2/candidate-six-source-packet.json'
ORIGINAL_NATIVE = WORKSPACE / 'wait-family-100/recovery103/ci-qualification-preservation/normal101_native_report_raw.original.txt'
NORMAL_PACKET = WORKSPACE / 'wait-family-100/normal-source-packet.json'


def raw_identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def identity(path):
    path = Path(path)
    return dict(path=str(path), **raw_identity(path.read_bytes()))


def write_new(name, value):
    path = ROOT / name
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as stream:
        assert stream.write(raw) == len(raw)
    assert path.read_bytes() == raw
    return identity(path)


publication = json.loads((PUBLICATION / 'publication-receipt.json').read_bytes())
assert publication['status'] == 'PUBLISHED_WITH_LEASE_AND_FULL_TREE_READBACK'
assert (publication['commit'], publication['tree'], publication['leaf_count']) == (COMMIT, TREE, 8427)
ref_response = json.loads((PUBLICATION / 'ref-readback-original.json').read_bytes())
assert not ref_response['isError']
ref = json.loads(ref_response['original_content'])
assert ref['object']['sha'] == COMMIT and ref['object']['type'] == 'commit'
assert ref['ref'] == 'refs/heads/' + publication['branch']
created = json.loads((PUBLICATION / 'commit-create-original.json').read_bytes())
assert not created['isError'] and created['structuredContent']['sha'] == COMMIT
tree_response = json.loads((PUBLICATION / 'tree-readback-original.json').read_bytes())
assert not tree_response['isError']
tree = json.loads(tree_response['original_content'])
assert tree['sha'] == TREE and tree['truncated'] is False
leaves = {row['path']: row for row in tree['tree'] if row['type'] != 'tree'}
assert len(leaves) == 8427
candidate = json.loads(CANDIDATE.read_bytes())
assert candidate['revision'] == 2 and candidate['source_commit'] is None
assert len(candidate['files']) == 6
native_raw = ORIGINAL_NATIVE.read_bytes()
assert raw_identity(native_raw) == dict(bytes=119244,
    sha256='401324535076f91b4a0e6b8c6228eb54c5d98a395eed31905e9f9ad607204a53',
    git_blob='79ddeffba190ce66e7d5c70074b59890f3abec8f')
native = json.loads(native_raw)
assert native['status'] == 'COMPILED' and len(native['source_inputs']) == 190
normal = json.loads(NORMAL_PACKET.read_bytes())
assert normal['component_commit'] == '12b767e7423a5e103d250c1b0d7b027d105e691e'
available = candidate['source_paths']['available_exact_source_superset']
assert len(available) == 196
published = {}
dependencies = {}
for name, row in native['source_inputs'].items():
    assert available[name] == {key: row[key] for key in ('bytes', 'sha256')}
    git = normal['published_leaf_git'][name]
    assert leaves[name]['type'] == 'blob' and leaves[name]['sha'] == git
    dependencies[name] = dict(bytes=row['bytes'], sha256=row['sha256'], git_blob=git)
    published[name] = git
files = []
for name, row in sorted(candidate['files'].items()):
    raw = row['content'].encode()
    expected = dict(bytes=row['bytes'], sha256=row['sha256'], git_blob=row['git_blob_sha1'])
    assert raw_identity(raw) == expected
    assert Path(row['path']).read_bytes() == raw
    assert leaves[name]['type'] == 'blob' and leaves[name]['mode'] == '100644'
    assert leaves[name]['sha'] == expected['git_blob']
    assert available[name] == {key: expected[key] for key in ('bytes', 'sha256')}
    files.append(dict(path=name, content=row['content'], **expected))
    published[name] = expected['git_blob']
assert set(published) == set(available)
available = {name: dict(row, git_blob=published[name]) for name, row in sorted(available.items())}
driver = (ROOT / 'driver.py').read_text()
stage = (ROOT / 'stage.py').read_text()
trees = {}
for name, source in (('driver.py', driver), ('stage.py', stage), ('freeze-request.py', Path(__file__).read_text())):
    trees[name] = ast.parse(source, filename=name)
    compile(source, name, 'exec')

run_calls = [node for node in ast.walk(trees['driver.py'])
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'run']
command_sequence = [(node.args[0].value, node.args[2].value) for node in run_calls]
assert command_sequence == [('author-check', 60), ('prepare', 600), ('build', 900),
                            ('native-saved', 600), ('host', 10800), ('saved', 1800)]
assert 'normal-linux-comparison-report' not in driver
assert stage.index("assert packet['publication_verified'] is True") < stage.index('W.mkdir(exist_ok=False)')
assert "'--ro-bind', str(W / 'source'), str(W / 'source')" in stage
assert "'--ro-bind', '/', '/'" in stage and "'--die-with-parent'" in stage
assert sum(timeout for name, timeout in command_sequence) == 14760

publication_evidence = [identity(PUBLICATION / name) for name in (
    'publication-receipt.json', 'tree-readback-original.json', 'tree-verification.json',
    'commit-create-original.json', 'ref-update-original.json', 'ref-readback-original.json')]
source_binding = dict(schema='heptakernel.waitid-siginfo-normal-published-source-binding.v1',
    status='EXACT_LOCAL_REVIEW_OF_PUBLISHED_TREE', source_commit=COMMIT, source_tree=TREE,
    full_remote_leaf_count=8427, original_dependencies=190, new_formatter_files=6,
    available_superset_count=196, actual_dependency_count=None,
    actual_dependency_count_must_be_discovered=True,
    original_dependencies_unchanged_at_published_tree=True,
    all_six_formatter_file_bytes_and_git_ids_match=True, full_git_checkout=False,
    full_tree_executed=False, publication_evidence=publication_evidence,
    candidate=identity(CANDIDATE), original_native_report=identity(ORIGINAL_NATIVE),
    dependencies=dependencies, formatter_files=[{key: value for key, value in row.items() if key != 'content'} for row in files])
write_new('published-source-binding.json', source_binding)

packet = dict(schema='heptakernel.waitid-siginfo-normal-execution-input.v1',
    source_commit=COMMIT, source_tree=TREE, publication_verified=True,
    publication_evidence=publication_evidence, work_directory=REMOTE_WORK,
    full_git_checkout=False, full_tree_executed=False,
    original_component=dict(commit='12b767e7423a5e103d250c1b0d7b027d105e691e',
        source_root=BASE + '/source', file_count=3050, dependencies=dependencies,
        native_report=dict(path=BASE + '/native/report.json', **raw_identity(native_raw))),
    files=files, available_source_superset=available, published_leaf_git=published,
    actual_dependency_count_must_be_discovered=True, optional_linux_comparison_report=None,
    compilers=native['compilers'],
    python=dict(source_executable=RELEASED + '/usr/bin/python3.12',
                source_library=RELEASED + '/usr/lib/python3.12',
                sha256='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'),
    driver=driver, driver_sha256=hashlib.sha256(driver.encode()).hexdigest(),
    planned=dict(formatter_entries=1400, production_model_entries=1376,
        controlled_formatter_entries=24, production_identical_compiles=2,
        controlled_formatter_compiles=48, host_timeout_seconds=10800,
        fresh_Linux_waitid_calls=0, fresh_Linux_children=0, guest_executions=0),
    scope=dict(ordinary_owned_buffers=True, original_component_source_written=False,
        original_native_report_written=False, compiler_policy_changed=False,
        usercopy_qualified=False, runtime_qualified=False,
        default_waitid_qualified=False, full_linux_acceptance='HOLD'))
request = dict(host='desktop', executable='/usr/bin/python3', cwd='/data/heptakernel-284970-build',
    args=['-I', '-S', '-B', '-c', stage], stdin=json.dumps(packet, separators=(',', ':')),
    idempotency_key='heptakernel-284970-waitid-siginfo-native01-source76fa80e31ca0',
    timeout_seconds=16200, cpu_quota_percent=100, memory_max_bytes=2147483648, nice=15)
assert len(request['stdin'].encode()) < 1048576
assert json.loads(request['stdin']) == packet
assert request['args'][-1] == stage
write_new('frozen-source-packet.json', packet)
write_new('frozen-request.json', request)
request_identity = identity(ROOT / 'frozen-request.json')
source_check = dict(schema='heptakernel.waitid-siginfo-normal-execution-source-check.v1',
    status='SOURCE_ONLY_CHECK_PASS_NOT_SUBMITTED', actual_Python_AST=3, actual_compile_source=3,
    driver_command_sequence=[dict(name=name, timeout_seconds=timeout) for name, timeout in command_sequence],
    source_inputs_checked=196, six_new_source_contents_checked=6,
    source_superset_is_not_actual_dependency_count=True,
    original_native_report_bytes_hash_git_checked=True,
    complete_remote_tree_read_locally=True, original_ref_and_publication_receipts_read_locally=True,
    publication_guards_precede_work_directory_creation=True,
    fresh_work_directory_refuses_overwrite=True,
    readonly_original_paths_and_readonly_staged_source=True,
    independent_prepare_and_host_seeds_not_assumed_equal=True,
    optional_saved_Linux_comparison_disabled=True,
    whole_export_stack_bound_measured_at_execution=True,
    plan_is_not_execution=True, project_imports=0, author_checks=0, prepare=0,
    HIA_compiler=0, C_compiler=0, native_entries=0, Linux_waits=0,
    h_calls=0, Git_calls=0, guest_executions=0, ref_mutations=0,
    full_linux_acceptance='HOLD', request=request_identity,
    files=[identity(ROOT / name) for name in ('driver.py', 'stage.py', 'freeze-request.py',
        'published-source-binding.json', 'frozen-source-packet.json')])
write_new('source-check-report.json', source_check)
freeze = dict(schema='heptakernel.waitid-siginfo-normal-execution-freeze.v1',
    status='FROZEN_PUBLISHED_SOURCE_REQUEST_NOT_SUBMITTED', source_commit=COMMIT, source_tree=TREE,
    work_directory=REMOTE_WORK, idempotency_key=request['idempotency_key'],
    exact_request=request_identity, request_stdin_bytes=len(request['stdin'].encode()),
    outer_timeout_seconds=16200, isolated_timeout_seconds=15900, host_timeout_seconds=10800,
    per_command_timeout_sum_seconds=14760, source_only_checks=identity(ROOT / 'source-check-report.json'),
    submission_owner='/root', submitted_by_this_agent=False, h_calls=0, Git_calls=0,
    native_entries=0, full_linux_acceptance='HOLD')
write_new('request-freeze-receipt.json', freeze)
print(json.dumps(freeze, sort_keys=True))
