#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive fresh prepared-runtime stack readers from the frozen runtime109 readers.

This is a new source revision after a local executor reset. It does not claim
byte identity with the historical, uncommitted prepared stack author.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared stack derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_prepared_shared_vm_boot_v1 as boot_author
import author_disk_init_umask_runtime109_v1 as retained_author

REVISION = 'reconstructed-after-executor-reset-v2'
BOOT = ROOT / boot_author.SOURCE
LINKER = ROOT / 'arch/x86_64/disk_init_boot.ld'
STACK = ROOT / 'tools/check_disk_init_prepared_shared_vm_syscall_stack_v1.py'
CALLBACK = ROOT / 'tools/check_disk_init_prepared_shared_vm_callback_stack_v1.py'
PINS = {
    'tools/check_disk_init_umask_runtime109_v1_stack.py':
        '60c0f08891c9b0c0df0e6ca9af09f2dc4e7838038c0b8777d455d128e317f752',
    'tools/check_disk_init_umask_runtime109_v1_callback_stack.py':
        '79e870bbf8f5e6b6a8db73a02dd5c247261c7ce771e0909b26bfabd2bf2d7887',
}


def require(value, message):
    if not value:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def check_originals():
    retained_author.check()
    for name, digest in PINS.items():
        require(sha((ROOT / name).read_bytes()) == digest, 'Pinned runtime109 source changed: ' + name)
    for name, raw in boot_author.generated().items():
        require((ROOT / name).read_bytes() == raw, 'Prepared boot derivation changed: ' + str(name))
    return dict(PINS)


def transform(raw, replacements):
    """Apply counted edits and prove their inverse is the complete old source."""
    text = raw.decode('utf-8')
    for before, after, count in replacements:
        require(before != after and count > 0 and text.count(before) == count,
                'Derivation occurrence mismatch: ' + before)
        require(after not in text, 'Derivation output already present')
        text = text.replace(before, after)
    inverse = text
    for before, after, count in reversed(replacements):
        require(inverse.count(after) == count, 'Derivation inverse occurrence mismatch')
        inverse = inverse.replace(after, before)
    require(inverse.encode('utf-8') == raw, 'Complete runtime109 source inverse differs')
    return text.encode('utf-8')


def selected_count(executable, rows, bound_objects):
    """Bind the complete selected inventory to both images and reread raw objects.

    The existing bind_native/bind_original_objects readers own ELF coverage,
    raw exports, every relocation and loaded text. This function binds their
    ordered result to the independently selected input inventory.
    """
    inventory = executable['native_inventory']
    require(type(inventory) is dict and set(inventory) == {
        'object_paths', 'object_sha256', 'selected_object_count'}, 'Unknown native inventory shape')
    paths, digests, count = (inventory[key] for key in (
        'object_paths', 'object_sha256', 'selected_object_count'))
    require(type(count) is int and count > 0, 'Invalid selected native count')
    require(type(paths) is list and type(digests) is list and
            len(paths) == len(digests) == len(rows) == len(bound_objects) == count,
            'Incomplete selected native inventory')
    require(all(type(path) is str and Path(path).is_absolute() and
                str(Path(path).resolve()) == path for path in paths), 'Native paths are not canonical')
    require(len(set(paths)) == count and len(set(digests)) == count,
            'Duplicate native path or object identity')
    require(all(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) for value in digests),
            'Malformed native object identity')
    images = executable['executable_binding']['images']
    require(type(images) is list and [image['bits'] for image in images] == [64, 32],
            'Both image inventories are required')
    require(all(image['native'] == rows for image in images), 'Image native inventories differ')
    for index, (path, digest, row, bound) in enumerate(zip(paths, digests, rows, bound_objects, strict=True)):
        require(row['path'] == bound['object']['path'] == path and
                row['object_sha256'] == bound['object']['sha256'] == digest,
                'Ordered native identity differs at ' + str(index))
        require(type(bound['object']['bytes']) is int and bound['object']['bytes'] > 0,
                'Empty raw native object')
        for key in ('text_base', 'text_bytes', 'original_text_sha256', 'loaded_text_sha256', 'exports'):
            require(row[key] == bound[key], 'Native raw/image binding differs: ' + key)
    return count


def render():
    check_originals()
    old = (ROOT / 'tools/check_disk_init_umask_runtime109_v1_stack.py').read_bytes()
    syscall = transform(old, [
        ('import author_disk_init_umask_runtime109_v1 as author',
         'import author_disk_init_prepared_shared_vm_runtime_stack_v1 as author', 1),
        ("require(len(rows)==len(bound_objects)==109, 'owned uname stack requires the full 109-object image')",
         "require(len(rows)==len(bound_objects)==author.selected_count(executable,rows,bound_objects), "
         "'prepared stack requires the complete selected native image')", 1),
        ('heptakernel.disk-init-umask-runtime109-v1-stack-proof.v1',
         'heptakernel.prepared-shared-vm-syscall-stack-proof.v2', 1),
        ('heptakernel.disk-init-umask-runtime109-v1-stack-proof.v2',
         'heptakernel.prepared-shared-vm-syscall-stack-proof.v3', 1),
    ])
    old = (ROOT / 'tools/check_disk_init_umask_runtime109_v1_callback_stack.py').read_bytes()
    callback = transform(old, [
        ('import check_disk_init_umask_runtime109_v1_stack as selected_syscall',
         'import check_disk_init_prepared_shared_vm_syscall_stack_v1 as selected_syscall', 1),
        ('import author_disk_init_umask_runtime109_v1 as author',
         'import author_disk_init_prepared_shared_vm_runtime_stack_v1 as author', 1),
        ('heptakernel.disk-init-umask-runtime109-v1-callback-stack-proof.v1',
         'heptakernel.prepared-shared-vm-callback-stack-proof.v2', 1),
    ])
    return {STACK: syscall, CALLBACK: callback}


def check():
    for path, raw in render().items():
        require(path.read_bytes() == raw, 'Generated stack source changed: ' + str(path))
    return dict(source_revision=REVISION, historical_source_identity_restored=False,
                original_sources=dict(PINS), complete_source_inverse=True,
                native_count_bound_to_complete_selected_objects=True,
                original_capture_dispatch_return_exit_guards_unchanged=True,
                original_stack_budgets_and_margin_unchanged=True,
                original_checkers_modified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        for path, raw in render().items():
            path.write_bytes(raw)
    print(json.dumps(dict(status='SOURCE_DERIVATION_PASS', **check()), sort_keys=True))


if __name__ == '__main__':
    main()
