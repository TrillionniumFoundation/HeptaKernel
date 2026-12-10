#!/usr/bin/env python3
"""Independently verify exact archive parts and every reconstructed evidence file."""
import argparse, gzip, hashlib, json, re, shutil, stat, tarfile, tempfile
from pathlib import Path, PurePosixPath


def sha256(path):
    value = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--extract', type=Path, help='Optionally reconstruct all paths into a new, absent directory.')
    parser.add_argument('--verify-reconstructed', action='store_true', help='Restore and reread each exact path, deleting verified files to bound temporary disk use.')
    args = parser.parse_args()
    root = args.root.resolve()
    summary = json.loads((root / 'summary.json').read_bytes())
    parts = json.loads((root / 'archive-parts.json').read_bytes())
    assert parts['schema'] == 'heptakernel.exact-archive-parts.v1'
    assert parts['sha256'] == summary['archive']['sha256']
    assert parts['bytes'] == summary['archive']['bytes']
    if args.extract:
        assert not args.extract.exists(), str(args.extract)
    with tempfile.TemporaryFile() as archive, tempfile.TemporaryDirectory(prefix='vfs-cas-check-') as temporary:
        overall, length = hashlib.sha256(), 0
        for number, row in enumerate(parts['parts']):
            assert row['path'] == parts['archive'] + f'.part{number:03d}'
            assert 0 < row['bytes'] <= parts['maximum_part_bytes'] == 2 * 1024 * 1024
            raw = (root / row['path']).read_bytes()
            assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
            archive.write(raw)
            overall.update(raw)
            length += len(raw)
        assert length == parts['bytes'] and overall.hexdigest() == parts['sha256']
        archive.seek(0)
        reconstruct = args.extract is not None or args.verify_reconstructed
        with tarfile.open(fileobj=archive, mode='r:xz') as tar:
            header = tar.next()
            assert header and header.isfile() and header.name == 'manifest.json' and header.size <= 32 * 1024 * 1024
            raw_manifest = tar.extractfile(header).read()
            assert hashlib.sha256(raw_manifest).hexdigest() == summary['archive']['manifest_sha256']
            assert raw_manifest == gzip.decompress((root / 'manifest.json.gz').read_bytes())
            manifest = json.loads(raw_manifest)
            assert manifest['schema'] == 'heptakernel.native-vfs-common-evidence.cas.v1'
            assert manifest['source_identity']['source_files'] == summary['current_candidate_sources']
            wanted, paths = {}, set()
            for row in manifest['paths']:
                path = PurePosixPath(row['path'])
                assert not path.is_absolute() and path.parts and all(part not in ('', '.', '..') for part in path.parts)
                assert str(path) == row['path'] and row['path'] not in paths
                assert type(row['bytes']) is int and row['bytes'] >= 0
                assert type(row['mode']) is int and 0 <= row['mode'] <= 0o7777
                assert re.fullmatch('[0-9a-f]{64}', row['sha256'])
                paths.add(row['path'])
                assert wanted.setdefault(row['sha256'], row['bytes']) == row['bytes']
            seen = set()
            for index, member in enumerate(tar):
                if index == 0:
                    assert member is header
                    continue
                assert member.isfile() and re.fullmatch('blobs/[0-9a-f]{64}', member.name)
                name = member.name[6:]
                assert name in wanted and name not in seen and member.size == wanted[name]
                stream, value, count = tar.extractfile(member), hashlib.sha256(), 0
                cache = (Path(temporary) / name).open('wb') if reconstruct else None
                try:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        value.update(chunk)
                        count += len(chunk)
                        if cache:
                            cache.write(chunk)
                finally:
                    if cache:
                        cache.close()
                assert count == wanted[name] and value.hexdigest() == name
                seen.add(name)
            assert seen == set(wanted)
            assert len(paths) == manifest['complete_file_count'] == summary['archive']['complete_file_count']
            assert len(seen) == manifest['unique_blob_count'] == summary['archive']['unique_blob_count']
        if reconstruct:
            destination = args.extract or (Path(temporary) / 'reconstructed')
            destination.mkdir(parents=True)
            for row in manifest['paths']:
                target = destination / row['path']
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(Path(temporary) / row['sha256'], target)
                target.chmod(row['mode'])
                assert target.stat().st_size == row['bytes'] and sha256(target) == row['sha256']
                assert stat.S_IMODE(target.stat().st_mode) == row['mode']
                if args.extract is None:
                    target.unlink()
        print(json.dumps(dict(status='PASS', exact_archive_sha256=parts['sha256'],
            logical_files=len(paths), unique_blobs=len(seen),
            all_reconstruction_bytes_verified=True, all_paths_reconstructed_and_reread=reconstruct,
            reconstruction_modes_checked=reconstruct, restored_paths=args.extract is not None)), flush=True)


if __name__ == '__main__':
    main()
