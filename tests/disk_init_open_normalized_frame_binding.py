#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the unchanged usercopy caller to the explicit normalized-open candidate."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized-open frame binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_usercopy_frame_build_support as frame
import author_x86_vfs_open_normalized as normalized

PROVIDER = 'vfs_open_syscalls'
ORIGINAL_ABI = ROOT / 'compatibility/disk-init-usercopy-frame-abi.json'
ABI = ROOT / 'compatibility/disk-init-open-normalized-usercopy-frame-abi.json'
SOURCE = ROOT / 'src/disk_init_usercopy_frame.hepta'
ORIGINAL_PROVIDER = ROOT / 'src/x86_vfs_open_syscalls.hepta'
SELECTED_PROVIDER = ROOT / 'src/x86_vfs_open_normalized.hepta'
OLD_NAME = str(ORIGINAL_PROVIDER.relative_to(ROOT))
NEW_NAME = str(SELECTED_PROVIDER.relative_to(ROOT))


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest())


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def source_paths():
    return sorted({Path(__file__).resolve(), ORIGINAL_ABI, ABI, SOURCE,
                   ORIGINAL_PROVIDER, SELECTED_PROVIDER, normalized.ABI,
                   Path(normalized.__file__).resolve(),
                   Path(frame.__file__).resolve(),
                   Path(frame.author.__file__).resolve()})


def _basis():
    assert frame.ROOT == frame.author.ROOT == normalized.ROOT == ROOT
    assert frame.SOURCE == frame.author.SOURCE == SOURCE
    assert frame.author.ABI == ORIGINAL_ABI
    assert normalized.SOURCE == SELECTED_PROVIDER
    assert normalized.PREDECESSOR == ORIGINAL_PROVIDER
    normalized.check()
    current = (frame.ABI, frame.author.PROVIDERS[PROVIDER])
    assert current in ((ORIGINAL_ABI, OLD_NAME), (ABI, NEW_NAME)), current
    original = json.loads(ORIGINAL_ABI.read_bytes())
    assert ORIGINAL_ABI.read_bytes() == encoded(original)
    assert original['source'] == str(SOURCE.relative_to(ROOT))
    assert original['source_sha256'] == identity(SOURCE)['sha256']
    assert original['providers'][PROVIDER] == dict(
        source=OLD_NAME, source_sha256=identity(ORIGINAL_PROVIDER)['sha256'])
    selected = copy.deepcopy(original)
    selected['providers'][PROVIDER] = dict(
        source=NEW_NAME, source_sha256=identity(SELECTED_PROVIDER)['sha256'])
    authored, declared = frame.author.compose()
    assert authored == SOURCE.read_bytes()
    assert declared == (original if current[0] == ORIGINAL_ABI else selected)
    return original, selected


def binding():
    """Read and validate both complete ABIs without writing or selecting anything."""
    original, selected = _basis()
    assert ABI.read_bytes() == encoded(selected)
    # Retain the complete original validator; it observes whichever ABI the
    # explicit selection context currently owns.
    frame.source_binding()
    restored = copy.deepcopy(selected)
    restored['providers'][PROVIDER] = copy.deepcopy(original['providers'][PROVIDER])
    assert restored == original
    return dict(
        schema='heptakernel.disk-init-open-normalized-frame-binding.v1',
        status='PASS', default_runtime_selected=False,
        caller_source=identity(SOURCE),
        predecessor_abi=identity(ORIGINAL_ABI), selected_abi=identity(ABI),
        predecessor_provider=identity(ORIGINAL_PROVIDER),
        selected_provider=identity(SELECTED_PROVIDER),
        changed_abi_fields=['providers.vfs_open_syscalls.source',
                            'providers.vfs_open_syscalls.source_sha256'],
        caller_source_bytes_unchanged=True,
        caller_interface_and_import_contract_unchanged=True,
        original_abi_file_unchanged=True,
        native_calls=0, guest_executions=0, full_linux_acceptance='HOLD',
        source_inputs={str(path.relative_to(ROOT)): identity(path)
                       for path in source_paths()})


def prepare():
    """Explicitly create the candidate ABI, or verify the identical existing file."""
    _, selected = _basis()
    data = encoded(selected)
    if ABI.exists():
        assert ABI.read_bytes() == data, 'candidate ABI differs; refusing to overwrite'
    else:
        assert ABI.parent.is_dir()
        with ABI.open('xb') as stream:
            stream.write(data)
    return binding()


@contextmanager
def selected():
    """Select only this candidate ABI and provider; always restore both slots."""
    before = binding()
    previous_abi = frame.ABI
    previous_provider = frame.author.PROVIDERS[PROVIDER]
    frame.ABI = ABI
    frame.author.PROVIDERS[PROVIDER] = NEW_NAME
    try:
        assert binding() == before
        yield before
        assert binding() == before
    finally:
        frame.ABI = previous_abi
        frame.author.PROVIDERS[PROVIDER] = previous_provider


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare', action='store_true')
    mode.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result = prepare() if args.prepare else binding()
    print(json.dumps({key: result[key] for key in
        ('status', 'caller_source', 'selected_abi', 'changed_abi_fields',
         'native_calls', 'guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()
