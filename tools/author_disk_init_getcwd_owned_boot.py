#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the retained 77-object bootstrap with exactly one owned-getcwd call change."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'tests/fixtures/disk_init_getcwd_owned_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_boot.ld'
COMMIT = 'f0974c2adb60015aa7fb902fad9ae24cb70af470'
ORIGINAL_BLOB = 'b6d84ae0df0543d708003612d901de33cc7a3de5'
ORIGINAL_SHA256 = '6c36315123d2e29468c69f5909def799f830eaf0497b39038401a9e0bd19de96'
SOURCE_SHA256 = '23f4db1308372a78cbd25dd5db8b3a90ddea15674aa5f5be318d64cba7ffa78f'
LINKER_SHA256 = '3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf'
ORIGINAL_CALL = b'    call native_disk_init_usercopy_frame\n'
OWNED_CALL = b'    call native_disk_init_getcwd_owned_frame\n'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def check(source=SOURCE, linker=LINKER):
    source, linker = Path(source).resolve(), Path(linker).resolve()
    raw, script = source.read_bytes(), linker.read_bytes()
    require(raw.count(OWNED_CALL) == 1 and ORIGINAL_CALL not in raw,
            'Expected exactly one owned getcwd call replacement')
    original = raw.replace(OWNED_CALL, ORIGINAL_CALL, 1)
    require(len(original) == 22728 and sha(original) == ORIGINAL_SHA256,
            'Complete retained bootstrap inverse differs')
    blob = hashlib.sha1(b'blob ' + str(len(original)).encode() + b'\0' + original).hexdigest()
    require(blob == ORIGINAL_BLOB and sha(raw) == SOURCE_SHA256,
            'Retained Git blob or derived source identity differs')
    require(sha(script) == LINKER_SHA256, 'Retained bounded linker script differs')
    return dict(schema='heptakernel.disk-init-getcwd-owned-boot-source.v1', status='SOURCE_BOUND',
        source=dict(path=str(source), bytes=len(raw), sha256=sha(raw)),
        linker=dict(path=str(linker), bytes=len(script), sha256=sha(script)),
        retained_commit=COMMIT, retained_path='arch/x86_64/disk_init_boot.S',
        retained_git_blob=blob, retained_sha256=sha(original), retained_bytes=len(original),
        only_change='native_disk_init_usercopy_frame call targets native_disk_init_getcwd_owned_frame',
        complete_inverse_byte_identical=True, original_observation_symbols_preserved=True,
        root_bytes=[160, 4096, 122880], stack_bytes=[65536, 16384, 262144, 262144],
        kernel_start=0x100000, writable_start_minimum=0x400000, kernel_end_maximum=0x5df000,
        native_compiler_invocations=0, assembler_invocations=0, linker_invocations=0,
        native_calls=0, guest_executions=0, runtime_qualified=False,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='reread the pinned source and linker without writing')
    parser.parse_args(argv)
    print(json.dumps(check(), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
