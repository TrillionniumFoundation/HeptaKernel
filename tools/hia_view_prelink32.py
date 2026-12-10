#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Load the separately locked 32-object native borrowed-view prelink gate."""
from __future__ import annotations
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from hia_link_scalar_support import load_gate as load_native_gate, sha
from hia_link_views_support import gate_call_guarded
from author_hia_view_prelink32 import validate_layout

LOCK_PATH = ROOT / 'compatibility/hia-view-prelink32-lock.json'
SOURCE = ROOT / 'src/hia_view_prelink32.hepta'
OBJECT_CAPACITY = 32
OUTPUT_BYTES = 320
WORKSPACE_BYTES = 65536


def load_lock():
    lock = json.loads(LOCK_PATH.read_bytes())
    assert lock['schema'] == 'heptakernel.hia-view-prelink32-lock.v1'
    assert lock['object_capacity'] == OBJECT_CAPACITY and lock['abi_record_capacity'] == 1024
    assert lock['output_bytes'] == OUTPUT_BYTES and lock['workspace_bytes'] == WORKSPACE_BYTES
    assert lock['workspace_layout'] == validate_layout()
    assert ROOT / lock['source'] == SOURCE
    for name, expected in lock['preserved_inputs'].items():
        assert sha((ROOT / name).read_bytes()) == expected, name
    assert sha(SOURCE.read_bytes()) == lock['source_sha256']
    core = json.loads((ROOT / lock['compiler_lock']).read_bytes())
    assert core['compiler_sha256'] == lock['compiler_sha256']
    return lock


def load_gate(directory, core_compiler):
    """Compile pinned HIA with an empty PATH and bind every loaded text byte."""
    directory, core_compiler = Path(directory), Path(core_compiler)
    lock = load_lock()
    assert sha(core_compiler.read_bytes()) == lock['compiler_sha256']
    library, function, receipt = load_native_gate(directory, SOURCE, core_compiler)
    assert receipt['source_sha256'] == lock['source_sha256']
    assert receipt['object_sha256'] == lock['object_sha256']
    assert receipt['loaded_complete_text_sha256'] == lock['text_sha256']
    receipt.update(profile=lock['profile'], lock_sha256=sha(LOCK_PATH.read_bytes()),
        object_capacity=OBJECT_CAPACITY, abi_record_capacity=1024,
        output_bytes=OUTPUT_BYTES, workspace_bytes=WORKSPACE_BYTES,
        original_16_and_24_object_gates_and_locks_unchanged=True)
    assert load_lock() == lock
    return library, function, receipt


def gate_call(function, raw):
    """The 32-object profile requires its own exact 320-byte output root."""
    code, output, scratch, _ = gate_call_guarded(function, raw,
        output_size=OUTPUT_BYTES, scratch_size=WORKSPACE_BYTES)
    return code, output, scratch
