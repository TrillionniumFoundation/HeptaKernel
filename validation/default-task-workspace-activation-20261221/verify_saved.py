#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every archive byte; optionally replay ELF bindings and native stack."""
import argparse
import hashlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions must remain enabled')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import default_task_workspace_activation_verify as replay

ARCHIVE_SHA256 = '9ccef4590823607684d52536351c0fb16b44c6e0e81e6ab503d905a4ef915389'
MANIFEST_SHA256 = '3323eb0ca31cc277a1048d13b75ce4c2155704e33e89e6e93ea7113006b1b710'
REPLAYER_SHA256 = '4865e15c6e7b8f5be882b0694242eff469eeee64ce3cccf2b0f4ce88f381c587'


def verify_archive():
    raw = (HERE / 'workspace-activation-evidence.tar.xz').read_bytes()
    assert len(raw) == 116792 and hashlib.sha256(raw).hexdigest() == ARCHIVE_SHA256
    payloads = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as archive:
        members = archive.getmembers()
        assert len(members) == len({member.name for member in members}) == 1374
        for member in members:
            path = Path(member.name)
            assert member.isfile() and not path.is_absolute() and '..' not in path.parts
            payloads[member.name] = archive.extractfile(member).read()
    manifest_raw = payloads['MANIFEST.json']
    assert hashlib.sha256(manifest_raw).hexdigest() == MANIFEST_SHA256
    assert manifest_raw == (HERE / 'archive-manifest.json').read_bytes()
    manifest = json.loads(manifest_raw)
    assert set(manifest['members']) == set(payloads) - {'MANIFEST.json'}
    for name, row in manifest['members'].items():
        raw = payloads[name]
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], name
    assert sum(map(len, payloads.values())) == 4395168
    assert payloads['activation-r3/report.json'] == (HERE / 'report.json').read_bytes()
    assert payloads['activation-r3.saved-replay.json'] == (HERE / 'saved-replay.json').read_bytes()
    assert payloads['qualified-qemu-readback.json'] == (HERE / 'qualified-qemu-readback.json').read_bytes()
    report = json.loads(payloads['activation-r3/report.json'])
    for name, row in report['source_inputs'].items():
        replay.check_identity(ROOT / name, row)
    # The archive retains the first successful replay and its original checker.
    # This separately pinned revision additionally binds each recorded command
    # to the exact QEMU executable and the corresponding case's kernel image.
    current = (ROOT / 'tests/default_task_workspace_activation_verify.py').read_bytes()
    assert hashlib.sha256(current).hexdigest() == REPLAYER_SHA256
    return payloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-only', action='store_true',
                        help='Verify complete artifact/source integrity; do not rerun the stack decoder')
    parser.add_argument('--objdump', type=Path, default=Path(shutil.which('objdump') or 'objdump'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    assert args.output is None or not args.output.exists()
    payloads = verify_archive()
    result = dict(schema='heptakernel.workspace-activation-packaged-replay.v1', status='PASS',
                  archive_sha256=ARCHIVE_SHA256, archive_members=len(payloads),
                  replayer_revision=2, replayer_sha256=REPLAYER_SHA256,
                  all_members_rehashed=True, current_source_inputs_identical=True,
                  new_guest_executions=0, stack_replayed=False)
    if not args.archive_only:
        with tempfile.TemporaryDirectory(prefix='hepta-workspace-evidence-') as temporary:
            extracted = Path(temporary)
            for name, raw in payloads.items():
                path = extracted / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            result['saved_replay'] = replay.verify(extracted / 'activation-r3', args.objdump.resolve())
            result['stack_replayed'] = True
    if args.output is not None:
        replay.runner.save(args.output, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
