#!/usr/bin/env python3
"""Deduplicate complete retained VFS campaigns by their original byte SHA-256."""
import argparse, collections, gzip, hashlib, io, json, stat, tarfile
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def split_archive(path):
    limit = 2 * 1024 * 1024
    expected = digest(path)
    parts = []
    with path.open('rb') as source:
        while data := source.read(limit):
            name = path.name + f'.part{len(parts):03d}'
            target = path.with_name(name)
            assert not target.exists()
            target.write_bytes(data)
            parts.append(dict(path=name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
    h = hashlib.sha256()
    for row in parts:
        raw = path.with_name(row['path']).read_bytes()
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
        h.update(raw)
    assert h.hexdigest() == expected
    index = dict(schema='heptakernel.exact-archive-parts.v1', archive=path.name,
        bytes=path.stat().st_size, sha256=expected, maximum_part_bytes=limit,
        parts=parts, complete_joined_bytes_verified=True)
    path.with_name('archive-parts.json').write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    path.unlink()
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--campaign', action='append', required=True, metavar='NAME=PATH')
    parser.add_argument('--candidate-source', type=Path, required=True)
    parser.add_argument('--source-identity', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--metadata', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / 'evidence.tar.xz'
    assert not archive.exists()
    roots = {}
    for value in args.campaign:
        name, raw_path = value.split('=', 1)
        assert name and '/' not in name and name not in ('.', '..') and name not in roots
        roots[name] = Path(raw_path).resolve()
    identity = json.loads(args.source_identity.read_bytes())
    reports, entries, blobs, sources = {}, [], {}, {}
    stats = collections.Counter()

    def admit(path, name):
        assert path.is_file() and not path.is_symlink(), str(path)
        before = path.stat()
        sha = digest(path)
        after = path.stat()
        identity_fields = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        assert all(getattr(before, key) == getattr(after, key) for key in identity_fields), ('input changed', str(path))
        row = dict(path=name, bytes=before.st_size, mode=stat.S_IMODE(before.st_mode), sha256=sha)
        entries.append(row)
        sources[name] = path
        if sha in blobs:
            assert blobs[sha].stat().st_size == before.st_size
        else:
            blobs[sha] = path

    for name, root in sorted(roots.items()):
        report = json.loads((root / 'report.json').read_bytes())
        assert report['status'] == 'PASS', name
        if name != 'host':
            assert report['live_inputs_reread'] is True and report['worker_exit'] == 0
            statuses = dict(collections.Counter(row['status'] for row in report['observations']))
            assert sum(statuses.values()) == report['guest_runs']
            stats.update(statuses)
            reports[name] = dict(status='PASS', guest_runs=report['guest_runs'], observations=statuses,
                live_inputs_reread=True, worker_exit=0,
                positive_raw_captures=report.get('positive_raw_captures'),
                positive_unified_routes=report.get('positive_unified_routes'),
                production_prelink={key: report['production_bundle']['prelink'][key]
                    for key in ('objects', 'records', 'relocations', 'object_capacity', 'profile')},
                linked_case_prelinks={row['case']: {key: row['guest_prelink'][key]
                    for key in ('objects', 'object_capacity', 'profile') if key in row['guest_prelink']}
                    for row in report.get('builds', [])})
        else:
            assert report['all_source_inputs_reread'] and report['full_loaded_text_unchanged']
            linux = report['linux']
            reports[name] = dict(status='PASS', raw=report['raw'],
                campaigns={key: report[key]['calls'] for key in ('rwf', 'legacy_vectors', 'legacy_scalar', 'shapes', 'mixed')},
                linux={key: value for key, value in linux.items() if not isinstance(value, (dict, list))},
                linux_list_counts={key: len(value) for key, value in linux.items() if isinstance(value, list)},
                protected_calls=report['protected']['calls'], compiled_control_calls=report['controls']['calls'],
                compiled_control_cases=len(report['controls']['cases']),
                all_compiled_controls_detected=report['controls']['all_native_compiled_controls_detected'],
                all_source_inputs_reread=True, full_loaded_text_unchanged=True)
        for path in sorted(root.rglob('*')):
            if path.is_dir():
                continue
            admit(path, 'campaign/' + name + '/' + str(path.relative_to(root)))
        admit(args.metadata / (name + '.log'), 'campaign/' + name + '.log')
    for name, expected in sorted(identity['source_files'].items()):
        path = args.candidate_source / name
        assert digest(path) == expected, name
        admit(path, 'candidate-sources/' + name)
    complete_sources = json.loads((args.metadata / 'source-manifest.json').read_bytes())
    for name, expected in sorted(complete_sources.items()):
        if name in identity['source_files']:
            continue
        path = args.candidate_source / name
        assert digest(path) == expected['sha256'], name
        admit(path, 'candidate-sources/' + name)
    admit(args.source_identity, 'candidate-sources/source-identity.json')
    for path in sorted(args.metadata.iterdir()):
        if path.is_file() and not path.name.endswith(('.tar.xz', '.partial', '-report.json.gz')):
            admit(path, 'run-metadata/' + path.name)
    admit(Path(__file__).resolve(), 'evidence-tools/pack_evidence.py')
    admit(args.output / 'verify_evidence.py', 'evidence-tools/verify_evidence.py')
    assert len({row['path'] for row in entries}) == len(entries)
    manifest = dict(schema='heptakernel.native-vfs-common-evidence.cas.v1',
        hash='sha256', blob_name='blobs/<sha256>', paths=entries,
        original_campaign_roots={name: str(path) for name, path in sorted(roots.items())},
        source_identity=identity, complete_file_count=len(entries), unique_blob_count=len(blobs),
        logical_bytes=sum(row['bytes'] for row in entries),
        unique_bytes=sum(path.stat().st_size for path in blobs.values()))
    manifest_raw = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
    (args.output / 'manifest.json.gz').write_bytes(gzip.compress(manifest_raw, mtime=0))
    print(json.dumps({k: manifest[k] for k in ('complete_file_count', 'unique_blob_count', 'logical_bytes', 'unique_bytes')}), flush=True)
    with tarfile.open(archive, 'w:xz', preset=6) as tar:
        info = tarfile.TarInfo('manifest.json')
        info.size, info.mode, info.mtime = len(manifest_raw), 0o444, 0
        tar.addfile(info, io.BytesIO(manifest_raw))
        for sha, path in sorted(blobs.items()):
            assert digest(path) == sha, str(path)
            info = tarfile.TarInfo('blobs/' + sha)
            info.size, info.mode, info.mtime = path.stat().st_size, 0o444, 0
            with path.open('rb') as source:
                tar.addfile(info, source)
    seen = {}
    with tarfile.open(archive, 'r:xz') as tar:
        header = tar.next()
        assert header.isfile() and header.name == 'manifest.json'
        assert tar.extractfile(header).read() == manifest_raw
        for member in tar:
            if member.name == 'manifest.json':
                continue
            assert member.isfile() and member.name.startswith('blobs/') and len(member.name) == 70
            sha = member.name[6:]
            assert sha in blobs and sha not in seen
            body = tar.extractfile(member)
            h, length = hashlib.sha256(), 0
            for chunk in iter(lambda: body.read(1024 * 1024), b''):
                h.update(chunk)
                length += len(chunk)
            assert h.hexdigest() == sha and length == member.size
            seen[sha] = length
    assert set(seen) == set(blobs)
    for row in entries:
        assert seen[row['sha256']] == row['bytes']
        path = sources[row['path']]
        assert digest(path) == row['sha256'] and stat.S_IMODE(path.stat().st_mode) == row['mode']
    summary = dict(schema='heptakernel.native-vfs-fionread-regression-qualification.v1',
        status='PASS', base_commit=identity['parent_commit'],
        current_candidate_sources=identity['source_files'], campaigns=reports,
        guest_runs=sum(stats.values()), guest_observations=dict(stats),
        archive=dict(path=archive.name, bytes=archive.stat().st_size, sha256=digest(archive),
            manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
            complete_file_count=len(entries), unique_blob_count=len(blobs),
            logical_bytes=manifest['logical_bytes'], unique_bytes=manifest['unique_bytes'],
            complete_reconstruction_bytes_and_modes_verified=True),
        previous_attempt=json.loads((args.metadata / 'previous-attempt.json').read_bytes()),
        qualification_scope='Existing VFS guest and host campaigns with the new native FIONREAD provider linked.',
        native_host_objects=23, native_shared_guest_objects=25, native_host_gate_capacity=24,
        native_guest_gate_capacity=32, original_case_count_unchanged=True,
        all_target_code_hia=False, full_linux_acceptance='HOLD')
    split = split_archive(archive)
    summary['archive']['parts_manifest'] = 'archive-parts.json'
    summary['archive']['parts'] = len(split['parts'])
    (args.output / 'summary.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    print(json.dumps(summary['archive'], sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
