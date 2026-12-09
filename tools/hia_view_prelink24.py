#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Load the separately locked 24-object native borrowed-view prelink gate."""
from __future__ import annotations
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from hia_link_scalar_support import load_gate as load_native_gate, sha

LOCK_PATH = ROOT / 'compatibility/hia-view-prelink24-lock.json'
SOURCE = ROOT / 'src/hia_view_prelink24.hepta'


def load_lock():
    lock = json.loads(LOCK_PATH.read_bytes())
    assert lock['schema'] == 'heptakernel.hia-view-prelink24-lock.v1'
    assert lock['object_capacity'] == 24 and lock['abi_record_capacity'] == 1024
    assert lock['output_bytes'] == 256 and lock['workspace_bytes'] == 65536
    assert ROOT / lock['source'] == SOURCE
    for name, expected in lock['preserved_inputs'].items():
        assert sha((ROOT / name).read_bytes()) == expected, name
    assert sha(SOURCE.read_bytes()) == lock['source_sha256']
    core = json.loads((ROOT / lock['compiler_lock']).read_bytes())
    assert core['compiler_sha256'] == lock['compiler_sha256']
    return lock


def load_gate(directory, core_compiler):
    """Compile exact pinned HIA and bind original, linked, and loaded text.

    The old 16-object gate and its toolchain lock remain mandatory unchanged
    inputs. This profile changes only the count bound and disjoint workspace
    addresses; it uses the same object format and rejection codes.
    """
    directory, core_compiler = Path(directory), Path(core_compiler)
    lock = load_lock()
    assert sha(core_compiler.read_bytes()) == lock['compiler_sha256']
    library, function, receipt = load_native_gate(directory, SOURCE, core_compiler)
    assert receipt['source_sha256'] == lock['source_sha256']
    assert receipt['object_sha256'] == lock['object_sha256']
    assert receipt['loaded_complete_text_sha256'] == lock['text_sha256']
    receipt.update(profile=lock['profile'], lock_sha256=sha(LOCK_PATH.read_bytes()),
                   object_capacity=24, abi_record_capacity=1024,
                   output_bytes=256, workspace_bytes=65536,
                   original_16_object_gate_and_locks_unchanged=True)
    assert load_lock() == lock
    return library, function, receipt
