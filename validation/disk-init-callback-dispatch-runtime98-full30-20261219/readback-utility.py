#!/usr/bin/env python3
"""Read complete original runtime98 receipts; no compiler, subject, guest, or verifier rerun."""
from pathlib import Path
import ast
import gzip
import hashlib
import json
import shlex
import subprocess
import tarfile
import traceback

ROOT = Path('/home/qq/heptakernel-runtime98-951e7f116f9f')
RUN = ROOT / 'build/runtime98-focused-runner-r4'
SOURCE = '51d3e6c1af9ddb7fe661ceaad7369a0c6e9a059b'
TREE = '6ee5c461c218870d9c00348653dc9154baa08762'
REFERENCE = Path('/home/qq/heptakernel-runtime98-full30-reference-r1-951e7f116f9f.py')
REFERENCE_SHA = 'f83a65b2354194b45d7f7b0b8bee350d28454ca3bf48ab21ca9de16208430691'
OUT = Path('/home/qq/heptakernel-runtime98-full30-return-r1-951e7f116f9f')
Q = ROOT / 'build/import-prepare-dispatch-ci/report.json'
Q_BYTES = 52680527
Q_SHA = '79defdfb26d394c51511b3799573d75a602fc7be72925f483ff60fe22fd336ad'
Q_FIRST64_SHA = '7fc6b5c09f676a9d1358e2fdd149a31354abdadc5ac3d70662630b29b4487f6e'
STEPS_SHA = 'f48797f656488af18e75a4887ac3bf17877b38f5ef434df38c2140c6900f14b3'
WORKFLOW_SHA = 'a37a608bb6a7d03969b5a93daee06f20e3ac4ff4287a17f22712faaa9e682a4e'
QEMU = Path('/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/usr/bin/qemu-system-x86_64')
QEMU_SHA = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'


def identity(path):
    path = Path(path)
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1048576), b''):
            size += len(raw)
            digest.update(raw)
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest())


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT).decode().strip()


def authenticated(receipt):
    assert identity(receipt['path']) == receipt, receipt['path']
    return json.loads(Path(receipt['path']).read_bytes())


def main():
    assert REFERENCE.is_absolute() and len(REFERENCE_SHA) == 64
    OUT.mkdir(exist_ok=False)
    assert git('rev-parse', 'HEAD') == SOURCE
    assert git('rev-parse', 'HEAD^{tree}') == TREE
    assert git('status', '--porcelain=v1', '-uno') == ''
    reference_id = identity(REFERENCE)
    assert reference_id['sha256'] == REFERENCE_SHA
    workflow = ROOT / '.github/workflows/native-disk-init-import-prepare.yml'
    assert identity(workflow)['sha256'] == WORKFLOW_SHA
    qid = identity(Q)
    assert qid['bytes'] == Q_BYTES and qid['sha256'] == Q_SHA
    with Q.open('rb') as stream:
        assert hashlib.sha256(stream.read(65536)).hexdigest() == Q_FIRST64_SHA
    q = json.loads(Q.read_bytes())
    assert q['schema'] == 'heptakernel.disk-init-callback-dispatch-runtime-ci.v1'
    assert q['status'] == 'PASS' and q['source_commit'] == SOURCE
    assert q['campaign_count'] == len(q['reports']) == 30
    assert q['native_objects'] == 98 and q['assembly_call_sites'] == 26
    assert q['prior_campaign_count'] == 27 and q['added_campaign_count'] == 3
    assert q['actual_guest_boots'] == 42 and q['additional_guest_executions'] == 0
    assert q['callback_dispatch_runtime_qualified'] is True
    assert q['full_linux_acceptance'] == 'HOLD'
    assert q['full_hia_rewrite_complete'] is False
    assert q['complete_runtime_matrix_qualified'] is False
    prior = authenticated(q['prior_qualification'])
    built = authenticated(q['runtime'])
    assert prior['status'] == 'PASS' and prior['source_commit'] == SOURCE
    assert prior['campaign_count'] == len(prior['reports']) == 27
    assert prior['runtime'] == q['runtime']
    assert prior['actual_guest_boots'] == 42
    assert built['status'] == 'BUILT'
    assert built['native']['linked_object_count'] == 98
    assert len(built['native_call_binding']) == 26
    assert len(built['source_inputs']) == 510
    steps_path = RUN / 'steps.json'
    assert identity(steps_path)['sha256'] == STEPS_SHA
    steps = json.loads(steps_path.read_bytes())
    assert len(steps) == 4 and [row['index'] for row in steps] == list(range(4))
    assert all(row['exit_code'] == 0 for row in steps)
    driver_ast = ast.parse(REFERENCE.read_bytes())
    assignments = {target.id: node.value for node in driver_ast.body
                   if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
    expected_paths = ast.literal_eval(assignments['expected_paths'])
    assert expected_paths == sorted(built['source_inputs'])
    declared_steps = json.loads(ast.literal_eval(assignments['steps'].args[0]))
    assert [row['name'] for row in declared_steps] == [row['name'] for row in steps]
    names = ast.literal_eval(assignments['names'])
    values = {key: str(ROOT / '.toolchain' / (name + '-compiler')) for key, name in names.items()}
    values.update(HEPTA_COMPILER=str(ROOT / '.toolchain/core-compiler/native-compiler'),
                  PYTHON='/usr/bin/python3', QEMU=str(QEMU.parents[2] / 'run-qemu'),
                  QEMU_BINARY=str(QEMU))
    command_ids = []
    for number, step in enumerate(declared_steps):
        if number == 0:
            expected = shlex.split(step['run'].replace('\\\n', ' '))
            expected = [(arg.split('=', 1)[0] + '=' + values[arg.split('=', 1)[0]])
                        if '=' in arg and arg.split('=', 1)[0] in values else arg
                        for arg in expected]
        else:
            expected = ['/bin/bash', '-e', '-o', 'pipefail', '-c', step['run']]
        command_path = RUN / (str(number) + '.command.json')
        assert json.loads(command_path.read_bytes()) == expected, number
        command_ids.append(identity(command_path))
    source_inputs = {}

    def add_sources(rows):
        for name, receipt in rows.items():
            assert not Path(name).is_absolute() and '..' not in Path(name).parts
            assert identity(ROOT / name) == receipt, name
            if name in source_inputs:
                assert source_inputs[name] == receipt, name
            source_inputs[name] = receipt

    add_sources(built['source_inputs'])
    campaign_ids = {}
    files = {f'run/{p.relative_to(RUN)}': p for p in RUN.rglob('*') if p.is_file()}
    files.update({'orchestration/reference-driver.py': REFERENCE,
                  'qualification/full30-report.json': Q,
                  'qualification/prior27-report.json': Path(q['prior_qualification']['path']),
                  'qualification/runtime-report.json': Path(q['runtime']['path']),
                  'orchestration/readback-utility.py': Path(__file__).resolve()})
    for name, row in q['reports'].items():
        observed = authenticated(row['receipt'])
        assert observed == row['report'], name
        assert observed['status'] == 'PASS', name
        campaign_ids[name] = row['receipt']
        files[f'campaigns/{name}/report.json'] = Path(row['receipt']['path'])
        if 'source_inputs' in observed:
            add_sources(observed['source_inputs'])
        if name in prior['reports']:
            assert prior['reports'][name] == row
    for value in (q, prior):
        for key in ('checker', 'workflow', 'entrypoint', 'expected_counts',
                    'descriptor_expected_counts', 'device_expected_counts'):
            if key in value:
                receipt = value[key]
                path = Path(receipt['path'])
                assert identity(path) == receipt
                name = str(path.relative_to(ROOT))
                add_sources({name: receipt})
    add_sources({str(workflow.relative_to(ROOT)): identity(workflow)})
    for key in ('expected_counts', 'descriptor_expected_counts', 'device_expected_counts'):
        assert q[key] == prior[key]
    source_rows = {}
    for name, receipt in sorted(source_inputs.items()):
        raw = (ROOT / name).read_bytes()
        oid = git('rev-parse', SOURCE + ':' + name)
        assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid, name
        source_rows[name] = dict(**receipt, git_blob=oid)
        files['source/' + name] = ROOT / name
    qemu_id = identity(QEMU)
    assert qemu_id['sha256'] == QEMU_SHA
    qualified_path = ROOT / '.toolchain/qualified-compilers.json'
    qualified = json.loads(qualified_path.read_bytes())
    assert qualified['status'] == 'PASS' and len(qualified['profiles']) == 12
    files['orchestration/original-qualified-compilers.json'] = qualified_path
    stacks = q['stacks']
    assert stacks == prior['stacks']
    assert all(row['status'] == 'PASS' for row in stacks.values())
    summary = dict(
        schema='heptakernel.runtime98-full30-original-byte-readback.v1', status='PASS',
        source_commit=SOURCE, source_tree=TREE, qualification=qid,
        prior_qualification=q['prior_qualification'], runtime=q['runtime'],
        reference_driver=reference_id, original_driver_path_authenticated=False,
        original_driver_identity_limitation='Exact original external driver path was not retained locally; controller paginated job metadata refused its entry bound. This preserved reference is authenticated against all four complete original command.json files, not represented as the remote original driver.',
        complete_original_commands_authenticated_to_reference=True,
        original_commands=command_ids, original_driver_steps=identity(steps_path),
        original_stages=steps, original_campaign_receipts=campaign_ids,
        campaign_count=30, campaign_names=sorted(q['reports']), native_objects=98,
        assembly_call_sites=26, actual_guest_boots=42, source_files=len(source_rows),
        builder_source_files=510, source_inputs=source_rows,
        additional_source_paths=sorted(set(source_rows)-set(built['source_inputs'])),
        original_qualified_compilers=identity(qualified_path), original_profiles=12,
        emulator=qemu_id, source_git_tree_unchanged=True,
        original_complete_qualification_and_embedded_receipts_authenticated=True,
        original_campaigns_not_rerun=True, individual_raw_trace_replay_rerun=False,
        new_compiler_invocations=0, new_native_entries=0, new_guest_boots=0,
        full_linux_acceptance='HOLD', full_hia_rewrite_complete=False,
        complete_runtime_matrix_qualified=False,
        scope='Lossless byte readback of original full30/prior27/runtime/campaign reports, original four-step logs and frozen Git sources; no campaign replay or full82 claim')
    readback = OUT / 'readback.json'
    dump(readback, summary)
    files['readback.json'] = readback
    rows = {name: identity(path) for name, path in sorted(files.items())}
    archive = OUT / 'original-full30.tar.gz'
    with archive.open('xb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0, compresslevel=9) as zipped, tarfile.open(fileobj=zipped, mode='w|', format=tarfile.PAX_FORMAT) as tar:
        for name, path in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = rows[name]['bytes']
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            with path.open('rb') as source:
                tar.addfile(info, source)
    for name, path in files.items():
        assert identity(path) == rows[name], name
    assert identity(QEMU) == qemu_id
    assert git('rev-parse', 'HEAD') == SOURCE
    assert git('rev-parse', 'HEAD^{tree}') == TREE
    assert git('status', '--porcelain=v1', '-uno') == ''
    manifest = dict(schema='heptakernel.runtime98-full30-compact-archive.v1', status='PASS',
                    source_commit=SOURCE, source_tree=TREE, archive=identity(archive),
                    file_count=len(rows), files=rows, readback=identity(readback),
                    original_files_unchanged=True, new_native_entries=0, new_guest_boots=0)
    manifest_path = OUT / 'manifest.json'
    dump(manifest_path, manifest)
    print(json.dumps(dict(status='PASS', archive=identity(archive), manifest=identity(manifest_path),
                         readback=identity(readback), file_count=len(rows),
                         source_files=len(source_rows), new_native_entries=0, new_guest_boots=0), sort_keys=True), flush=True)


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        if OUT.is_dir():
            dump(OUT / 'failure.json', dict(status='FAIL', error=repr(error), traceback=traceback.format_exc(),
                                           new_native_entries=0, new_guest_boots=0))
        raise
