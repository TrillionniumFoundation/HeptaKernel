#!/usr/bin/env python3
"""Independently read, compare and publish the fixed AI395 owned archive."""
from collections import Counter
import hashlib
import json
import os
import sys
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Archive verification requires Python assertions")

ROOT = Path('/workspace/scratch/2d97dcf93b90/HeptaKernel')
EVIDENCE = ROOT.parent / 'kernel-continuation-evidence'
ARCHIVE = Path('/dev/shm/heptakernel-ai395-owned-evidence-download-2d97/evidence.tar.xz')
PUBLICATION = ROOT / 'validation/task-getrusage-owned-ai395-20261220'
LOCAL_REPORT = EVIDENCE / 'owned-native-r2/report.json'
FRAME_REPORT = Path('/dev/shm/heptakernel-owned-frame-2d97/native-r1/report.json')
EXPECTED_ARCHIVE = (2665132, '0f30a3a0485a593df00016f945a137329231b6d9f5ba89777e93217f2e94af49')
EXPECTED_MANIFEST = (1141347, 'b6ed6cb25544ea7b841ade8570360ae1cb40eca696b652b553e371e02caa241b')
SOURCE_COMMIT = '1688ca06efb15993c51b6591ad0649e6f4ce2bdb'
LOCAL_SOURCE_COMMIT = '4eab4775149b09fbe8393ae6875699ea79109665'
SOURCE_TREE = '56e289d2814cd0292c90b759e74ebd30db95b604'
REMOTE_ROOT = '/home/qq/heptakernel-work/2d97/main-owned/'


def identity_bytes(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def identity(path):
    return identity_bytes(Path(path).read_bytes())


def text_section(raw):
    assert raw[:7] == b'\x7fELF\x02\x01\x01'
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert header[1] == 3 and header[2] == 62 and header[3] == 1
    offset, size, count, strings_index = header[6], header[11], header[12], header[13]
    assert size == 64 and 0 < strings_index < count
    assert offset + size * count <= len(raw)
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, offset + i * size) for i in range(count)]
    string_row = sections[strings_index]
    assert string_row[4] + string_row[5] <= len(raw)
    strings = raw[string_row[4]:string_row[4] + string_row[5]]
    found = []
    for row in sections:
        assert row[0] < len(strings)
        end = strings.find(b'\0', row[0]); assert end >= 0
        if strings[row[0]:end] == b'.text':
            assert row[1] == 1 and row[2] & 6 == 6 and row[4] + row[5] <= len(raw)
            found.append((row[3], raw[row[4]:row[4] + row[5]]))
    assert len(found) == 1
    return found[0]


def walk_identities(value):
    if isinstance(value, dict):
        if isinstance(value.get('path'), str) and isinstance(value.get('bytes'), int) and isinstance(value.get('sha256'), str):
            yield value
        for child in value.values():
            yield from walk_identities(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk_identities(child)


assert identity(ARCHIVE) == dict(zip(('bytes', 'sha256'), EXPECTED_ARCHIVE))
local = json.loads(LOCAL_REPORT.read_bytes())
frame = json.loads(FRAME_REPORT.read_bytes())
source_names = set(local['source_inputs'])
assert len(source_names) == 175 and len(frame['source_inputs']) == 185 and source_names <= set(frame['source_inputs'])
frozen = {name: identity(ROOT / name) for name in frame['source_inputs']}
assert frozen == {name: {key: row[key] for key in ('bytes', 'sha256')} for name, row in frame['source_inputs'].items()}
assert all(frozen[name] == {key: local['source_inputs'][name][key] for key in ('bytes', 'sha256')} for name in source_names)
git_env = os.environ.copy(); git_env['GIT_NO_LAZY_FETCH'] = '1'
subprocess.run(['git', 'cat-file', '-e', LOCAL_SOURCE_COMMIT + '^{commit}'], cwd=ROOT, env=git_env, check=True)
assert subprocess.check_output(['git', 'rev-parse', LOCAL_SOURCE_COMMIT + '^{tree}'], cwd=ROOT, env=git_env, text=True).strip() == SOURCE_TREE
git_raw = subprocess.check_output(['git', 'ls-tree', '-rz', LOCAL_SOURCE_COMMIT, '--', *sorted(source_names)], cwd=ROOT, env=git_env)
git_sources = {}
for record in git_raw.split(b'\0'):
    if not record:
        continue
    header, name = record.split(b'\t', 1)
    mode, kind, blob = header.decode().split()
    assert kind == 'blob' and mode in ('100644', '100755')
    git_sources[name.decode()] = blob
assert set(git_sources) == source_names

saved = {}
byte_total = 0
groups = Counter()
source_git_blobs = {}
with tarfile.open(ARCHIVE, 'r:xz') as tar:
    members = tar.getmembers()
    names = [member.name for member in members]
    assert len(members) == len(set(names)) == 3645
    assert all(member.isfile() for member in members)
    manifest_raw = tar.extractfile('MANIFEST.json').read()
    assert identity_bytes(manifest_raw) == dict(zip(('bytes', 'sha256'), EXPECTED_MANIFEST))
    manifest = json.loads(manifest_raw)
    files = manifest['files']
    assert isinstance(files, dict) and len(files) == 3644 and set(names) == set(files) | {'MANIFEST.json'}
    assert manifest['source_commit'] == SOURCE_COMMIT
    assert manifest['native_subject_calls_added'] == manifest['guest_executions_added'] == manifest['privileged_calls_added'] == 0
    assert manifest['full_linux_acceptance'] == 'HOLD' and manifest['runtime_portability_claimed'] is False
    assert {name.removeprefix('sources/') for name in files if name.startswith('sources/')} == source_names
    assert {name.removeprefix('native/native/inputs/') for name in files if name.startswith('native/native/inputs/')} == source_names
    for member in members:
        path = PurePosixPath(member.name)
        assert not path.is_absolute() and '..' not in path.parts and str(path) == member.name
        if member.name == 'MANIFEST.json':
            continue
        expected = files[member.name]
        assert member.size == expected['bytes'] and member.mode == expected['mode'], member.name
        assert path.parts[0] in ('native', 'sources', 'toolchains')
        groups[path.parts[0]] += 1
        sha = hashlib.sha256()
        source_name = None
        for prefix in ('sources/', 'native/native/inputs/'):
            if member.name.startswith(prefix):
                source_name = member.name.removeprefix(prefix)
        native_small = member.name.startswith('native/') and member.name.count('/') == 1
        keep = native_small or member.name in ('native/native/report.json', 'native/native/terminal/report.json') or member.name.startswith('native/native/objects/') and member.name.endswith('.o') or member.name in ('native/native/terminal/transfer/named.o', 'native/native/production/native_task_getrusage_owned_copyout.so')
        chunks = [] if keep else None
        source_file = (ROOT / source_name).open('rb') if source_name is not None else None
        blob = hashlib.sha1(b'blob ' + str(member.size).encode() + b'\0') if source_file else None
        size = 0
        with tar.extractfile(member) as stream:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk); sha.update(chunk)
                if source_file:
                    assert source_file.read(len(chunk)) == chunk, member.name
                    blob.update(chunk)
                if keep:
                    chunks.append(chunk)
        if source_file:
            assert source_file.read() == b''
            source_file.close()
            assert blob.hexdigest() == git_sources[source_name]
            source_git_blobs[source_name] = blob.hexdigest()
        assert size == member.size and sha.hexdigest() == expected['sha256'], member.name
        byte_total += size
        if keep:
            saved[member.name] = b''.join(chunks)
assert len(source_git_blobs) == 175

remote_raw = saved['native/native/report.json']
remote = json.loads(remote_raw)
remote_readback = json.loads(saved['native/independent-readback.json'])
remote_command = json.loads(saved['native/command.json'])
assert identity_bytes(remote_raw)['sha256'] == remote_readback['report_sha256'] == remote_command['report']['sha256']
assert remote['status'] == 'COMPILED' and remote['objects_total'] == 6
assert remote['completed_source_compiles'] == 12 and remote['completed_source_pairs'] == 6
assert remote['source_check'] == dict(current_and_saved_equal=True, source_count=175)
assert remote_command['head'] == remote_readback['source_head'] == SOURCE_COMMIT
assert remote_command['returncode'] == 0 and remote_readback['status'] == 'PASS' and remote_readback['saved_replay_returncode'] == 0
assert remote['native_subject_calls'] == remote['privileged_host_calls'] == remote['guest_executions'] == 0
assert remote_readback['kernel_subject_calls'] == remote_readback['privileged_calls'] == remote_readback['guest_executions'] == 0
for key in ('production_library_loaded', 'integrated_caller_stack_proved', 'default_runtime_qualified', 'real_production_memory_copy', 'standalone_65536_qualified'):
    assert remote[key] is False
assert remote['standalone_65536_status'] == remote['full_linux_acceptance'] == 'HOLD'
assert remote['production_stack']['maximum_required_stack_bytes'] == 72880
assert remote['production_stack']['exports'] == local['production_stack']['exports']
assert len(remote['production_stack']['exports']) == 8
assert set(remote['source_inputs']) == source_names
for name in source_names:
    assert {key: remote['source_inputs'][name][key] for key in ('bytes', 'sha256')} == frozen[name]

bound_rows = 0
for row in walk_identities(remote):
    path = row['path']
    archive_name = None
    for prefix, replacement in ((REMOTE_ROOT + 'build/owned-toolchains-2d97/', 'toolchains/'), (REMOTE_ROOT + 'build/owned-native-remote-r1-2d97/', 'native/')):
        if path.startswith(prefix):
            archive_name = replacement + path.removeprefix(prefix)
            break
    if archive_name is None and path.startswith(REMOTE_ROOT) and path.removeprefix(REMOTE_ROOT) in source_names:
        archive_name = 'sources/' + path.removeprefix(REMOTE_ROOT)
    if archive_name is not None:
        assert archive_name in files, archive_name
        assert all(files[archive_name][key] == row[key] for key in ('bytes', 'sha256')), archive_name
        bound_rows += 1

object_rows = []
for path in local['production_object_paths']:
    local_path = Path(path)
    name = 'native/native/terminal/transfer/named.o' if local_path.name == 'named.o' else 'native/native/objects/' + local_path.name
    raw = saved[name]
    assert raw == local_path.read_bytes(), name
    row = dict(name=name, **identity_bytes(raw), original_path=str(local_path), exact_original_bytes=True)
    if local_path.name != 'named.o':
        label = local_path.stem
        assert row['sha256'] == remote['objects'][label]['object_sha256'] == local['objects'][label]['object_sha256']
        assert remote['objects'][label]['empty_PATH_identical_compiles'] == 2
    object_rows.append(row)
assert len(object_rows) == 6
library_name = 'native/native/production/native_task_getrusage_owned_copyout.so'
address, text = text_section(saved[library_name])
local_address, local_text = text_section(Path(local['production_library']['path']).read_bytes())
assert text == local_text and address == local_address == 4096
assert identity_bytes(text) == dict(bytes=191708, sha256='d9a49f5fafe6a4c074a7331b58ce9b91f461f496a23dc5328c41efd6a7aa04f8')
assert remote_readback['complete_text'] == dict(address=address, **identity_bytes(text))
assert identity_bytes(saved[library_name]) == {key: remote['production_library'][key] for key in ('bytes', 'sha256')}
assert frozen == {name: identity(ROOT / name) for name in frozen}
assert identity(ARCHIVE) == dict(zip(('bytes', 'sha256'), EXPECTED_ARCHIVE))

PUBLICATION.mkdir(exist_ok=True)
outputs = {'evidence.tar.xz': ARCHIVE.read_bytes(), 'manifest.json': manifest_raw, 'native/report.json': remote_raw, 'native/terminal-report.json': saved['native/native/terminal/report.json']}
for name, raw in saved.items():
    if name.startswith('native/') and name.count('/') == 1:
        outputs[name] = raw
outputs['verify_archive.py'] = Path(__file__).read_bytes()
outputs['local-git-attempt-r1.json'] = (EVIDENCE / 'ai395-owned-archive-local-git-attempt-r1.json').read_bytes()
published = {}
for name, raw in outputs.items():
    target = PUBLICATION / name
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as stream:
        stream.write(raw)
    assert target.read_bytes() == raw
    published[name] = identity_bytes(raw)
result = dict(schema='heptakernel.ai395-owned-archive-independent-readback.v1', status='PASS', archive=published['evidence.tar.xz'], manifest=published['manifest.json'], recorded_remote_source_commit=SOURCE_COMMIT, verified_local_source_commit=LOCAL_SOURCE_COMMIT, verified_local_source_tree=SOURCE_TREE, remote_commit_tree_binding_independently_fetched=False, members=3645, payload_members=3644, payload_bytes=byte_total, group_members=dict(groups), all_member_names_unique_regular_relative=True, all_payload_sizes_modes_sha256_exact=True, archived_source_inputs=175, duplicate_native_source_snapshots=175, source_inputs_equal_current_saved_and_bound_local_tree=True, original_175_and_frame_185_inputs_unchanged=True, source_git_blobs=source_git_blobs, saved_report_identity_rows_bound=bound_rows, original_six_objects=object_rows, production_library=identity_bytes(saved[library_name]), complete_production_text=dict(address=address, **identity_bytes(text), byte_identical_to_original=True), native_report=identity_bytes(remote_raw), original_native_report=identity(LOCAL_REPORT), original_frame_report=identity(FRAME_REPORT), recorded_source_compiles=12, recorded_source_pairs=6, recorded_remote_saved_replay_returncode=0, recorded_native_subject_calls=0, verifier=published['verify_archive.py'], published_files=published, local_compiler_invocations_added=0, native_subject_calls_added=0, guest_executions_added=0, privileged_calls_added=0, production_library_loaded=False, local_native_cli_replay_claimed=False, stack_required_bytes=72880, standalone_65536_status='HOLD', integrated_caller_stack_proved=False, runtime_portability_claimed=False, remote_actions_execution_claimed=False, full_linux_acceptance='HOLD', prior_nonqualifying_attempt=identity(EVIDENCE / 'ai395-owned-archive-local-git-attempt-r1.json'), scope='Read-only complete archive and exact original saved/current/local-Git-tree source/object/text comparison; root separately binds remote1688ca06 to the verified local tree56e289d2. Remote saved replay is preserved evidence, not a newly executed local replay.')
receipt = PUBLICATION / 'readback.json'
with receipt.open('x') as stream:
    stream.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
assert json.loads(receipt.read_bytes()) == result
print(json.dumps(dict(status='PASS', publication=str(PUBLICATION), archive=published['evidence.tar.xz'], manifest=published['manifest.json'], payload_members=3644, payload_bytes=byte_total, six_objects_exact=True, complete_text=identity_bytes(text), report=identity_bytes(remote_raw), receipt=identity(receipt), source_inputs_unchanged=185, new_native_subject_calls=0, new_compiler_invocations=0, published_paths=sorted(published) + ['readback.json']), sort_keys=True))
