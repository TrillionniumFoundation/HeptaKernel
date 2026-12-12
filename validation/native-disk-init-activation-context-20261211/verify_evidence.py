#!/usr/bin/env python3
"""Read retained evidence without extracting or executing archive members."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import tarfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            h.update(block)
            size += len(block)
    return size, h.hexdigest()


def relative_name(name):
    p = PurePosixPath(name)
    require(not p.is_absolute() and '..' not in p.parts and str(p) == name,
            f'non-relative or non-canonical path: {name}')
    return name


class PartStream(io.RawIOBase):
    def __init__(self, paths):
        self.paths = iter(paths)
        self.active = None

    def readable(self):
        return True

    def readinto(self, buffer):
        while True:
            if self.active is None:
                path = next(self.paths, None)
                if path is None:
                    return 0
                self.active = path.open('rb')
            count = self.active.readinto(buffer)
            if count:
                return count
            self.active.close()
            self.active = None

    def close(self):
        if self.active is not None:
            self.active.close()
            self.active = None
        super().close()


def verify(capsule):
    capsule = Path(capsule).resolve()
    package = json.loads((capsule / 'package.json').read_text())
    require(package['schema'] == 'heptakernel.native-disk-init-activation-context-package.v1',
            'unexpected package schema')
    for name, record in package['sidecars'].items():
        relative_name(name)
        require(digest(capsule / name) == (record['bytes'], record['sha256']),
                f'sidecar content mismatch: {name}')
    index = json.loads((capsule / 'artifact-index.json').read_text())
    expected = index['files']
    require(len(expected) == package['files'], 'inventory count mismatch')
    combined = hashlib.sha256()
    offset = 0
    parts = []
    for part in package['archive']['ordered_parts']:
        name = relative_name(part['path'])
        require(part['archive_offset'] == offset, f'part offset mismatch: {name}')
        path = capsule / name
        h = hashlib.sha256()
        blob = hashlib.sha1(f"blob {part['bytes']}\0".encode())
        size = 0
        with path.open('rb') as stream:
            while block := stream.read(1024 * 1024):
                h.update(block)
                blob.update(block)
                combined.update(block)
                size += len(block)
        require(size == part['bytes'] and h.hexdigest() == part['sha256'],
                f'archive part mismatch: {name}')
        require(blob.hexdigest() == part['git_blob_sha1'], f'Git blob mismatch: {name}')
        require(size <= package['archive'].get('part_limit_bytes', 2 * 1024 * 1024), f'part exceeds size policy: {name}')
        offset += size
        parts.append(path)
    require(offset == package['archive']['bytes'], 'archive length mismatch')
    require(combined.hexdigest() == package['archive']['sha256'], 'archive hash mismatch')
    replay_index = json.loads((capsule / 'replay-inputs.json').read_bytes())
    wanted = {r['artifact'] for r in replay_index['inputs'].values()} | {r['artifact'] for r in replay_index['reports'].values()}
    require(wanted <= set(expected), 'replay inputs missing from inventory')
    retained = {}
    seen = set()
    total = 0
    with PartStream(parts) as raw, io.BufferedReader(raw) as joined:
        with lzma.LZMAFile(joined, 'rb') as decoded:
            with tarfile.open(fileobj=decoded, mode='r|') as archive:
                for member in archive:
                    name = relative_name(member.name)
                    require(member.isfile(), f'non-file archive member: {name}')
                    require(name in expected and name not in seen,
                            f'unexpected or repeated archive member: {name}')
                    record = expected[name]
                    require(member.size == record['bytes'], f'member size: {name}')
                    require(member.mode == record['mode'], f'member mode: {name}')
                    stream = archive.extractfile(member)
                    require(stream is not None, f'unreadable member: {name}')
                    h = hashlib.sha256()
                    size = 0
                    chunks = [] if name in wanted else None
                    with stream:
                        while block := stream.read(1024 * 1024):
                            h.update(block)
                            size += len(block)
                            if chunks is not None:
                                chunks.append(block)
                    require((size, h.hexdigest()) == (record['bytes'], record['sha256']),
                            f'member contents: {name}')
                    if chunks is not None:
                        retained[name] = b''.join(chunks)
                    total += size
                    seen.add(name)
            while decoded.read(1024 * 1024):
                pass
    require(seen == set(expected), 'missing archive members')
    require(total == package['uncompressed_bytes'], 'payload byte count mismatch')
    require(set(retained) == wanted, 'archival replay content incomplete')
    reports = {name: json.loads(retained[row['artifact']]) for name, row in replay_index['reports'].items()}
    def read_bytes(original_path):
        key = str(original_path)
        require(key in replay_index['inputs'], 'undeclared replay input: ' + key)
        row = replay_index['inputs'][key]
        data = retained[row['artifact']]
        require(len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row['sha256'], 'replay input identity: ' + key)
        return data
    from native_binding_readback import replay_native
    from independent_readback import replay
    result = {'native_image_binding': replay_native(reports['runtime'], read_bytes),
              'guest_and_context': replay(reports, read_bytes, replay_index['report_paths'])}
    require(result == json.loads((capsule / 'independent-readback.json').read_bytes()), 'archive-only independent replay differs')
    return {'status': 'PASS', 'files': len(seen), 'uncompressed_bytes': total,
            'archive_bytes': offset, 'archive_sha256': combined.hexdigest(),
            'archive_parts': len(parts), 'sidecars': len(package['sidecars']),
            'all_relative_member_paths_sizes_modes_and_sha256_checked': True,
            'all_parts_offsets_sizes_sha256_and_git_blob_sha1_checked': True,
            'all_sidecar_bytes_and_sha256_checked': True,
            'xz_checksum_checked': True, 'archive_members_executed': False,
            'independent_replay_rerun_from_archive_only': True,
            'replay_original_input_paths': len(replay_index['inputs']),
            'replay_archive_bytes_retained': sum(map(len, retained.values())),
            'original_build_paths_opened_during_verification': False,
            'full_linux_acceptance': 'HOLD'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capsule', nargs='?', type=Path, default=Path(__file__).parent)
    print(json.dumps(verify(parser.parse_args().capsule), sort_keys=True))
