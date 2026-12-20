#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore and validate the exact released timercall producer, without execution."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timercall release restoration requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / 'validation/native-hia-timercall-20261218'
ARCHIVE = dict(bytes=1421904, sha256='cd531ee93f08d63703c5417ab6d397d4aafce33f828334931773b9a5853771f8')
MANIFEST = dict(bytes=272289, sha256='6caf152298505fe944ca5fdb690d23fd0e5735269de4199c95598431411f1490')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def pinned_bytes(path, expected):
    raw = Path(path).resolve(strict=True).read_bytes()
    observed = dict(bytes=len(raw), sha256=sha(raw))
    if observed != expected:
        raise ValueError(f'Released input identity differs: {path}: {observed}')
    return raw


def checked_release(archive, manifest):
    archive_raw = pinned_bytes(archive, ARCHIVE)
    expected = json.loads(pinned_bytes(manifest, MANIFEST))
    if not isinstance(expected, dict) or len(expected) != 1554:
        raise ValueError('Released member inventory differs')
    observed, release = {}, {}
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode='r:xz') as stream:
        for member in stream:
            name, parts = member.name, PurePosixPath(member.name)
            if (not member.isfile() or parts.is_absolute() or '..' in parts.parts
                    or str(parts) != name or name in observed or name not in expected
                    or member.mode not in (0o644, 0o755)):
                raise ValueError(f'Invalid released member: {name!r}')
            data = stream.extractfile(member).read()
            row = dict(bytes=len(data), sha256=sha(data))
            if row != expected[name] or len(data) != member.size:
                raise ValueError(f'Released member identity differs: {name}')
            observed[name] = row
            if parts.parts[0] == 'release':
                release[name] = (data, member.mode)
    if observed != expected or len(release) != 776:
        raise ValueError('Incomplete released archive')
    return release


def restore(archive, manifest, output):
    output = Path(output).absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f'Restoration output already exists: {output}')
    release = checked_release(archive, manifest)
    sys.path.insert(0, str(ROOT / 'tools'))
    import bootstrap_hia_timercall as original
    paths = sorted({Path(__file__).resolve(), original.LOCK, *original.input_paths()})
    before = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = dict(schema='heptakernel.hia-timercall-release-restoration.v1',
        status='FAIL', archive=ARCHIVE, member_manifest=MANIFEST,
        archive_members=1554, restored_release_files=776, source_inputs=before,
        compiler_executions=0, native_entries=0, privileged_terminal_calls=0,
        guest_executions=0, release_rebuilt=False, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        for name, (raw, mode) in release.items():
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(raw)
            target.chmod(mode)
        report['compiler'] = original.validate_compiler(output / 'release')
        after = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        if before != after:
            raise ValueError('Current validator inputs changed during restoration')
        for name, (raw, mode) in release.items():
            target = output / name
            if target.read_bytes() != raw or target.stat().st_mode & 0o777 != mode:
                raise ValueError(f'Restored member changed: {name}')
        pinned_bytes(archive, ARCHIVE)
        pinned_bytes(manifest, MANIFEST)
        report.update(status='PASS_RELEASE_RESTORATION',
                      source_and_restored_members_reread_unchanged=True)
    except Exception as error:
        report['error'] = repr(error)
        raise
    finally:
        with (output / 'restoration-report.json').open('x') as stream:
            stream.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=EVIDENCE / 'native-hia-timercall-complete.tar.xz')
    parser.add_argument('--manifest', type=Path, default=EVIDENCE / 'complete-members.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = restore(args.archive, args.manifest, args.output)
    print(json.dumps({key: report[key] for key in ('status', 'archive_members',
        'restored_release_files', 'compiler_executions', 'native_entries',
        'privileged_terminal_calls', 'guest_executions', 'release_rebuilt',
        'runtime_qualified')}, sort_keys=True))


if __name__ == '__main__':
    main()
