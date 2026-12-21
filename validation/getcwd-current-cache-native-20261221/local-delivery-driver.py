from pathlib import Path
import gzip
import hashlib
import json
import subprocess
import sys
import tarfile
import time

ROOT = Path('/tmp/heptakernel-279157f5dc56/delivery-cache-r1')
PREFIX = 'validation/getcwd-current-cache-native-20261221'

def put(name, value):
    with (ROOT / name).open('xb') as stream:
        stream.write((json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode())

def identity(path):
    digest, count = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            digest.update(block)
            count += len(block)
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())

def blob(path):
    data = path.read_bytes()
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()

report = json.loads((ROOT / 'report.json').read_bytes())
archive = ROOT / 'current102-cache-cold-hit-evidence.tar.xz'
assert report['status'] == 'PASS' and report['source_count'] == 602
assert all(identity(archive)[k] == report['archive'][k] for k in ('bytes', 'sha256'))
manifest = ROOT / 'manifest.json'
with tarfile.open(archive, mode='r|xz') as stream:
    seen = False
    for member in stream:
        if member.name != 'manifest.json':
            continue
        assert not seen and member.isfile() and member.size == report['manifest']['bytes']
        seen = True
        with manifest.open('xb') as target:
            source = stream.extractfile(member)
            for block in iter(lambda: source.read(1048576), b''):
                target.write(block)
        break
assert seen and identity(manifest)['sha256'] == report['manifest']['sha256']
validator = ROOT / 'verify_archive.py'
assert identity(validator)['sha256'] == report['verifier']['sha256']
argv = [sys.executable, '-I', '-S', '-B', str(validator), '--archive', str(archive),
        '--manifest', str(manifest), '--expected-manifest-sha256', report['manifest']['sha256'],
        '--expected-archive-sha256', report['archive']['sha256']]
put('local-readback.command.json', dict(argv=argv, cwd=str(ROOT), validator=identity(validator),
    archive=identity(archive), manifest=identity(manifest), started_monotonic_ns=time.monotonic_ns()))
with (ROOT / 'local-readback.stdout').open('xb') as stdout, (ROOT / 'local-readback.stderr').open('xb') as stderr:
    result = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                            timeout=600, check=False)
put('local-readback.status.json', dict(exit_code=result.returncode,
    finished_monotonic_ns=time.monotonic_ns(), stdout=identity(ROOT / 'local-readback.stdout'),
    stderr=identity(ROOT / 'local-readback.stderr')))
assert result.returncode == 0
verified = json.loads((ROOT / 'local-readback.stdout').read_bytes())
assert verified['status'] == 'PASS' and verified['members'] == report['archive_members'] == 25775
assert all(verified[k] == report['tar_stream'][k] for k in ('tar_bytes', 'tar_sha256'))
assert verified['fresh_compiler_invocations'] == verified['fresh_guest_executions'] == 0
assert verified['native_oracle_reexecuted'] is False and verified['tools'] == {}
put('local-readback.json', verified)
original_parts = json.loads((ROOT / 'archive-parts.json').read_bytes())
assert original_parts['chunk_bytes'] == 1048576 and len(original_parts['parts']) == 18
part_dir = ROOT / 'parts'
part_dir.mkdir(exist_ok=False)
parts, combined, total = [], hashlib.sha256(), 0
with archive.open('rb') as source:
    for index, expected in enumerate(original_parts['parts']):
        data = source.read(1048576)
        assert len(data) == expected['bytes'] and hashlib.sha256(data).hexdigest() == expected['sha256']
        assert expected['index'] == index and len(data) <= 1048576
        path = part_dir / Path(expected['path']).name
        with path.open('xb') as target:
            target.write(data)
        row = dict(index=index, relative_path=str(path.relative_to(ROOT)),
                   repository_path=PREFIX + '/' + str(path.relative_to(ROOT)),
                   git_blob_sha=blob(path), **identity(path))
        parts.append(row)
        combined.update(data)
        total += len(data)
    assert source.read(1) == b''
assert total == report['archive']['bytes'] and combined.hexdigest() == report['archive']['sha256']
put('archive-parts-local.json', dict(schema='heptakernel.ordered-binary-archive-parts.v1', status='PASS',
    original=identity(archive), parts=parts, chunk_bytes=1048576, recompression_performed=False,
    complete_archive_downloaded_once=True, original_parts_manifest=identity(ROOT / 'archive-parts.json')))
journal = ROOT / 'chunk-readback.jsonl'
rows = [json.loads(line) for line in journal.read_bytes().splitlines()]
assert len(rows) == 277
offset, version = 0, rows[0]['version']
for index, row in enumerate(rows):
    assert row['version'] == version and row['offset'] == offset and row['host'] == 'rog'
    assert row['requested_expected_version'] == (None if index == 0 else version)
    assert row['chunk_sha256'] == row['local_chunk_sha256']
    offset = row['next_offset']
assert offset == total and rows[-1]['eof'] is True
with (ROOT / 'chunk-readback.jsonl.gz').open('xb') as target:
    with gzip.GzipFile(filename='', mode='wb', fileobj=target, mtime=0) as stream:
        stream.write(journal.read_bytes())
put('local-delivery-receipt.json', dict(schema='heptakernel.current102-cache-local-delivery.v1', status='PASS',
    archive=identity(archive), manifest=identity(manifest), validator=identity(validator),
    local_readback=identity(ROOT / 'local-readback.json'), chunks=277, version=version,
    local_archive_members_verified=25775, original_source_count=602,
    cold_cache_original_cli_stages=4, actual_cache_hit_original_saved_verifier_stages=2,
    external_archive_members_rechecked_locally=False, external_manifest_bindings_checked_locally=True,
    complete_external_archives_reread_by_remote_package=True,
    new_native_calls=0, new_compiler_invocations=0, new_guest_executions=0,
    runtime_qualified=False, default_runtime_integrated=False, full_linux_acceptance='HOLD'))
notes = '''# Publication of the actual current102 cache

The complete cold-build and cache-hit archive is published as 18 ordered slices of at most 1 MiB under parts/. Reassemble the exact order in archive-parts-local.json and check every length and SHA256. The original archive-parts.json preserves the producer's identities; every local slice matches its original byte identity without recompression.

The full compressed archive has 18,149,920 bytes and SHA256 1f9915cdd60f679ba73d49510427ccb5a300848846b8271ea51e9fa1eef1df26. Its embedded manifest.json has 47,433,561 bytes and SHA256 405a64069cce3101674599efd622efbfb623aad8efc9801667ffc63932db7921. Extract that single regular member without rebasing report paths, then run:

    python3 -I -S -B verify_archive.py --archive current102-cache-cold-hit-evidence.tar.xz --manifest manifest.json --expected-manifest-sha256 405a64069cce3101674599efd622efbfb623aad8efc9801667ffc63932db7921 --expected-archive-sha256 1f9915cdd60f679ba73d49510427ccb5a300848846b8271ea51e9fa1eef1df26

The fixed-version transfer read each of 277 blocks once. The independent local CLI verified all 25,775 members, exact types, modes, sizes, hashes, complete tar identity and external manifest mappings. The remote package additionally read every member of both pinned compiler/QEMU archives and reread all live evidence/tool files. The local CLI did not repeat those external archive member reads. Full large manifests remain inside the archive instead of being duplicated in Git.

The archive retains 602 source files, all original native/image/transport output, four completed cold CLI stages, an actual cache hit with two independent saved-verifier stages, exact unchanged managed-link targets, and the original source-preparation and packaging failure records. The packaging job's completed durable records are adjacent to the archive because a running job cannot include its own future completion. Managed symlinks are represented by explicit target records, not tar symlink entries. Original absolute report paths remain unchanged.

This publication adds zero native calls, HIA compiler invocations or guest executions. Default-runtime integration and full Linux acceptance remain unqualified (HOLD). Read README.md for the original execution scope and external host/tool requirements.
'''
with (ROOT / 'PUBLICATION.md').open('x') as stream:
    stream.write(notes)
names = ['README.md', 'PUBLICATION.md', 'verify_archive.py', 'report.json', 'readback.json',
         'archive-parts.json', 'archive-parts-local.json', 'inventory-summary.json',
         'archive.command.json', 'archive.stdout', 'archive.stderr', 'archive.status.json',
         'package-terminal.json', 'download-source.json', 'download-receipt.json',
         'metadata-download-receipt.json', 'local-readback.command.json', 'local-readback.stdout',
         'local-readback.stderr', 'local-readback.status.json', 'local-readback.json',
         'local-delivery-receipt.json', 'chunk-readback.jsonl.gz', 'local-delivery-driver.py']
names += [str(path.relative_to(ROOT)) for path in sorted((ROOT / 'package-job').iterdir())]
names += [row['relative_path'] for row in parts]
files = []
for name in names:
    path = ROOT / name
    files.append(dict(relative_path=name, repository_path=PREFIX + '/' + name,
        binary=name.endswith('.gz') or name.startswith('parts/'), git_blob_sha=blob(path), **identity(path)))
assert len(files) == len(set(row['repository_path'] for row in files)) == 52
put('source-blob-manifest.json', dict(schema='heptakernel.source-blob-manifest.v1', status='LOCAL_IDENTITIES_VERIFIED',
    files=files, binary_blobs=19, full_archive_retained=str(archive), full_manifest_retained=str(manifest),
    github_blobs_created=False, github_ref_updated=False))
print(json.dumps(dict(status='PASS', files=len(files), binary_blobs=19, archive=identity(archive),
    members=25775, source_count=602, parts=len(parts), local_readback=identity(ROOT / 'local-readback.json')), sort_keys=True))
