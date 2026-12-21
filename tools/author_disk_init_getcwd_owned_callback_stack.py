#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the unchanged callback proof over the explicit owned-current prior."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL_COMMIT = '6a4c1ff5b2b54c21e2b8db426003afedd4eefbb6'
ORIGINAL = ROOT / 'tools/check_disk_init_callback_dispatch_stack.py'
TARGET = ROOT / 'tools/check_disk_init_getcwd_owned_callback_stack.py'
TEST = ROOT / 'tests/test_disk_init_getcwd_owned_callback_stack.py'
PINS = {
    'tools/check_disk_init_callback_dispatch_stack.py':
        (14663, 'b72dac917a9a3bc9ac277d29a8237bd39b16d1f434ed20a21948827905418a1c'),
    'compatibility/disk-init-callback-dispatch-stack-abi.json':
        (1412, '6ee3636637caaaabec0f5bc209d0d0bce73f460f9282dbf6da43c1dd33162e9f'),
    'tools/check_disk_init_getcwd_owned_current_stack.py':
        (21649, 'a0dc7eb3712c6ec2ad1a11f089ba37b8bbd9e6b82aa5a406df6e2ed6b7c4bc89'),
    'tools/author_disk_init_getcwd_owned_current.py':
        (8945, 'e2918bc50f7ad61df9295de1f1a9655de7d5cada08649fffcbaab183050b3b4a'),
}
OLD_IMPORT = b'import check_disk_init_syscall_exit_stack as prior\n'
NEW_IMPORT = b'import check_disk_init_getcwd_owned_current_stack as prior\n'
OLD_SCHEMA = b"SCHEMA='heptakernel.disk-init-callback-dispatch-stack-proof.v1'\n"
NEW_SCHEMA = b"SCHEMA='heptakernel.disk-init-getcwd-owned-callback-stack-proof.v1'\n"
GUARD_IMPORT = b'import author_disk_init_getcwd_owned_callback_stack as derivation\n'
COMPONENT_IMPORT = b'import disk_init_callback_dispatch_build_support as component\n'
SOURCE_ENTRY = b'def source_paths():\n    return '
GUARDED_SOURCE_ENTRY = SOURCE_ENTRY + b'derivation.source_paths()|'
PROOF_ENTRY = b'def prove(executable,physical_binding):\n'
GUARDED_PROOF_ENTRY = PROOF_ENTRY + b'    derivation.check()\n'
REPLACEMENTS = (
    (OLD_IMPORT, NEW_IMPORT),
    (OLD_SCHEMA, NEW_SCHEMA),
    (COMPONENT_IMPORT, COMPONENT_IMPORT + GUARD_IMPORT),
    (SOURCE_ENTRY, GUARDED_SOURCE_ENTRY),
    (PROOF_ENTRY, GUARDED_PROOF_ENTRY),
)
SCHEMA = 'heptakernel.disk-init-getcwd-owned-callback-stack-source.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def receipt(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=sha(raw))


def source_paths():
    """Add the independent derivation guard to the original proof inventory."""
    return {ROOT / relative for relative in PINS} | {
        Path(__file__).resolve(), TARGET, TEST}


def read_pins():
    result, contents = {}, {}
    for relative, (size, digest) in PINS.items():
        path = ROOT / relative
        raw = path.read_bytes()
        require(len(raw) == size and sha(raw) == digest, 'Fixed input differs: ' + relative)
        contents[relative] = raw
        result[relative] = receipt(path, raw)
    return result, contents


def inverse(raw):
    for original, changed in reversed(REPLACEMENTS):
        require(raw.count(changed) == 1, 'Derived replacement is not unique')
        raw = raw.replace(changed, original, 1)
    return raw


def rendered(original):
    size, digest = PINS['tools/check_disk_init_callback_dispatch_stack.py']
    require(len(original) == size and sha(original) == digest, 'Complete original checker differs')
    result = original
    for old, new in REPLACEMENTS:
        require(result.count(old) == 1, 'Original replacement is not unique')
        result = result.replace(old, new, 1)
    require(inverse(result) == original, 'Complete callback checker inverse differs')
    return result


def render():
    _, inputs = read_pins()
    return rendered(inputs['tools/check_disk_init_callback_dispatch_stack.py'])


def functions(raw):
    source = raw.decode()
    result = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef):
            require(node.name not in result, 'Duplicate checker function')
            result[node.name] = ast.get_source_segment(source, node).encode()
    return result


def check():
    pins, inputs = read_pins()
    original = inputs['tools/check_disk_init_callback_dispatch_stack.py']
    actual = TARGET.read_bytes()
    require(actual == rendered(original), 'Complete derived callback checker differs')
    restored = inverse(actual)
    require(restored == original, 'Complete original callback checker was not retained')
    originals, derived = functions(original), functions(restored)
    require(originals == derived and set(originals) == {
        'source_paths', 'load_policy', 'bind_restore', 'prove', 'main'},
        'Complete original function inventory differs')
    return dict(schema=SCHEMA, status='SOURCE_BOUND', original_commit=ORIGINAL_COMMIT,
        pins=pins, author=receipt(__file__, Path(__file__).read_bytes()),
        derived=receipt(TARGET, actual), complete_original_inverse=True,
        original_functions={name: dict(bytes=len(raw), sha256=sha(raw))
                            for name, raw in originals.items()},
        changes=['explicit owned-current prior import', 'distinct result schema'],
        independent_guard={'entry': 'prove', 'original_source_and_policy_pinned': True,
                           'guard_sources_in_original_before_after_inventory': True},
        original_policy_unchanged=True, original_checker_unchanged=True,
        stack_margin_multiple=3, additional_reserve_bytes=4096,
        runtime_qualified=False, guest_executions=0, compiler_invocations=0,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='verify the complete deterministic derivation')
    parser.parse_args(argv)
    print(json.dumps(check(), sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
