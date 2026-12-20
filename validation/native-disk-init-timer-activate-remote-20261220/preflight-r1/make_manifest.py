from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import subprocess
import sys

assert __debug__ and not sys.flags.optimize
base = Path(__file__).resolve().parent
root = Path('/workspace/scratch/8a1b0a69d7ca/HeptaKernel-runtime101-fix')
commit = '70ae388d2d870a337271f7674f3a8cfdb7d3166d'
tree = '97f0d673c895de049759b8b3e8ca6e21b710f19a'
local = 'ac746532'
sha = lambda raw: hashlib.sha256(raw).hexdigest()
git = lambda *args: subprocess.check_output(['git', *args], cwd=root)
assert git('rev-parse', local + '^{tree}').decode().strip() == tree
old = json.loads((base.parent / 'runtime101-runner-r2/source-manifest.json').read_bytes())
probe = (base / 'probe_source.py').read_text()
kinds = ('native101', 'native', 'image', 'guest', 'producer_restore')

def inspect(kind):
    result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', probe, str(root), kind],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    (base / (kind + '-source.stdout')).write_bytes(result.stdout)
    (base / (kind + '-source.stderr')).write_bytes(result.stderr)
    assert result.returncode == 0, (kind, result.stderr.decode())
    data = json.loads(result.stdout)
    assert data['status'] == 'PASS_SOURCE_ONLY' and data['group'] == kind
    return data

with ThreadPoolExecutor(max_workers=3) as pool:
    observed = dict(zip(kinds, pool.map(inspect, kinds), strict=True))
groups = {kind: observed[kind]['source_paths'] for kind in kinds}
tests = [
    dict(path='tests/test_disk_init_import_start_provider_custody.py', output=True),
    dict(path='tests/test_disk_init_import_start_image_layout.py', output=True),
    dict(path='tests/test_disk_init_import_start_guest_contract.py', output=False),
    dict(path='tests/test_disk_init_timer_activate_runtime_source.py', output=False),
    dict(path='tests/test_disk_init_timer_activate_guest_contract.py', output=False),
    dict(path='tests/test_disk_init_timer_activate_image_layout.py', output=True),
    dict(path='tools/check_disk_init_timer_activate_runtime_source.py', output=True),
]
archive = 'validation/native-hia-timercall-20261218/native-hia-timercall-complete.tar.xz'
members = 'validation/native-hia-timercall-20261218/complete-members.json'
# Keep every prior source/Make dependency and append exact new closures.
names = set(old['files']) | set().union(*map(set, groups.values()))
names |= {row['path'] for row in tests} | {archive, members, 'Makefile'}
entries = {}
for item in git('ls-tree', '-r', '-z', local).split(b'\0'):
    if item:
        meta, name = item.split(b'\t', 1)
        entries[name.decode()] = meta.decode().split()
files = {}
for name in sorted(names):
    mode, kind, oid = entries[name]
    assert kind == 'blob' and mode in ('100644', '100755')
    raw = git('cat-file', 'blob', oid)
    if (root / name).exists():
        assert (root / name).is_file() and not (root / name).is_symlink()
        assert (root / name).read_bytes() == raw, ('working source differs from published tree', name)
    else:
        assert name in (archive, members), ('source unavailable', name)
    files[name] = dict(bytes=len(raw), sha256=sha(raw), git_blob=oid, git_mode=mode)
assert (files[archive]['bytes'], files[archive]['sha256']) == (1421904, 'cd531ee93f08d63703c5417ab6d397d4aafce33f828334931773b9a5853771f8')
assert (files[members]['bytes'], files[members]['sha256']) == (272289, '6caf152298505fe944ca5fdb690d23fd0e5735269de4199c95598431411f1490')
manifest = {key: value for key, value in old.items() if key not in
    ('schema', 'files', 'groups', 'source_commit', 'source_tree', 'source_files', 'source_bytes', 'source_context', 'source_test_paths')}
manifest.update(schema='heptakernel.runtime102-complete-fixed-source-manifest.v1',
    source_commit=commit, source_tree=tree, files=files, groups=groups,
    source_files=len(files), source_bytes=sum(row['bytes'] for row in files.values()),
    source_context='Published immutable tree, isolated native101/native102/image/guest/producer closures, all prior source and Make dependencies retained',
    source_tests=tests, source_test_paths=[row['path'] for row in tests],
    prior_runtime101_manifest_sha256=sha((base.parent / 'runtime101-runner-r2/source-manifest.json').read_bytes()),
    additional_timercall_producer_profiles=1, timercall_archive=archive, timercall_member_manifest=members,
    timercall_compiler_sha256='04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759',
    timercall_report_sha256='68c3f2c6ce672c24ee8369ddb4e583c49fc43aea25bf3603d64fb4c5e2bd923c',
    timercall_source_inputs_sha256='5c7c70f2aa916f2491ab09dccf32010fb7a4ff3e789ecad4925e74244b99cd4e',
    timercall_archive_members=1554, timercall_release_files=776)
raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
packed = gzip.compress(raw, mtime=0)
(base / 'source-manifest.json').write_bytes(raw)
(base / 'source-manifest.json.gz').write_bytes(packed)
summary = dict(status='PASS_PUBLISHED_SOURCE_MANIFEST', source_commit=commit, source_tree=tree,
    source_files=len(files), source_bytes=manifest['source_bytes'], groups={key:len(value) for key,value in groups.items()},
    plain_manifest_sha256=sha(raw), manifest_sha256=sha(packed), packed_bytes=len(packed),
    native_entries=0, guest_executions=0)
(base / 'manifest-summary.json').write_text(json.dumps(summary, indent=2, sort_keys=True)+'\n')
print(json.dumps(summary, sort_keys=True))
