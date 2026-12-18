#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the published raw parts; optionally reconstruct the exact core archive.

Run beside evidence-core.publication.json and evidence-core.parts/:
  python reassemble_core.py --output evidence-core.tar.xz
Omit --output to verify every part and the complete concatenated identity only.
An existing output is never replaced. Failed reconstructions retain .incomplete.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


def verify(manifest_path, output=None):
    manifest_path = Path(manifest_path).resolve()
    manifest = json.loads(manifest_path.read_bytes())
    assert manifest['schema'] == 'heptakernel.runtime91-evidence-core-git-publication.v1'
    assert manifest['status'] == 'VERIFIED_GIT_BLOB_PARTS'
    parts, archive = manifest['parts'], manifest['archive']
    assert len(parts) == manifest['part_count'] and parts
    total = hashlib.sha256()
    git = hashlib.sha1(('blob ' + str(archive['bytes']) + '\0').encode())
    offset = 0
    target = Path(output).resolve() if output is not None else None
    pending = target.with_name(target.name + '.incomplete') if target else None
    if target:
        assert not target.exists() and not target.is_symlink()
    writer = pending.open('xb') if pending else None
    try:
        for index, row in enumerate(parts):
            assert row['index'] == index and row['offset'] == offset
            assert row['filename'] == 'evidence-core.parts/part-%03d.bin' % index
            assert 0 < row['bytes'] <= manifest['maximum_part_bytes']
            part = manifest_path.parent / row['filename']
            assert not part.parent.is_symlink() and not part.is_symlink()
            assert stat.S_ISREG(part.stat().st_mode)
            digest = hashlib.sha256()
            part_git = hashlib.sha1(('blob ' + str(row['bytes']) + '\0').encode())
            size = 0
            with part.open('rb') as source:
                before = os.fstat(source.fileno())
                assert before.st_size == row['bytes']
                for block in iter(lambda: source.read(65536), b''):
                    size += len(block)
                    digest.update(block)
                    part_git.update(block)
                    total.update(block)
                    git.update(block)
                    if writer:
                        writer.write(block)
                after = os.fstat(source.fileno())
                stable = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
                assert all(getattr(before, field) == getattr(after, field) for field in stable)
            assert size == row['bytes'] and digest.hexdigest() == row['sha256']
            assert part_git.hexdigest() == row['git_blob_sha1'] == row['uploaded_git_blob_sha1']
            offset += size
        assert offset == archive['bytes'] and total.hexdigest() == archive['sha256']
        assert git.hexdigest() == archive['expected_whole_git_blob_sha1']
        if writer:
            writer.flush()
            os.fsync(writer.fileno())
            writer.close()
            writer = None
            os.link(pending, target)
            pending.unlink()
        return dict(status='VERIFIED', parts=len(parts), bytes=offset,
            sha256=total.hexdigest(), git_blob_sha1=git.hexdigest(),
            reconstructed=target is not None, output=str(target) if target else None)
    finally:
        if writer:
            writer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path,
        default=Path(__file__).with_name('evidence-core.publication.json'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.manifest, args.output), sort_keys=True))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Reassembly verification requires Python assertions; disable -O')
    main()
