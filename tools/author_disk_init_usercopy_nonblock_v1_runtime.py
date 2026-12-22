#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a fixed default full-bridge transport and its complete stack proofs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_disk_init_wait4_nochild_runtime as derivation
import author_disk_init_usercopy_nonblock_v1 as source_author

BOOT = ROOT / 'arch/x86_64/disk_init_usercopy_nonblock_v1_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_usercopy_nonblock_v1_boot.ld.in'
STACK = ROOT / 'tools/check_disk_init_usercopy_nonblock_v1_stack.py'
CALLBACK = ROOT / 'tools/check_disk_init_usercopy_nonblock_v1_callback_stack.py'
OLD_CALL = b'    call native_disk_init_usercopy_frame\n'
NEW_CALL = b'    call native_disk_init_usercopy_nonblock_v1\n'
TOKENS = ('@USERCOPY_NONBLOCK_CALLER@', '@USERCOPY_NONBLOCK_PROVIDER@')
OWNED_SECTION = '.hia.uabi.usercopy_nonblock_v1'
NONBLOCK_SECTION = '.hia.abi.usercopy_nonblock_v1'
DERIVATION_SHA256 = '8c2436cffb6c307dc078fdf9ca84ec0517b684b1386dee1db5102ba55920b2e3'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def identity(path):
    path = Path(path).resolve()
    content = path.read_bytes()
    return dict(path=str(path), bytes=len(content), sha256=sha(content))


def check_originals():
    result = derivation.check_originals()
    path = Path(derivation.__file__).resolve()
    require(sha(path.read_bytes()) == DERIVATION_SHA256, 'Pinned additive stack derivation changed')
    result['tools/author_disk_init_wait4_nochild_runtime.py'] = identity(path)
    source_author.inputs()
    return result


def selected_stack(content, *, callback=False):
    check_originals()
    before = (derivation.rendered_callback(content) if callback else derivation.rendered_stack(content))
    result = before
    substitutions = [
        (b'native_disk_init_wait4_nochild_frame', source_author.EXPORT.encode()),
        (b'wait4_nochild', b'usercopy_nonblock_v1'),
        (b'wait4-nochild', b'usercopy-nonblock-v1'),
        (b'wait4 no-child', b'User-view NONBLOCK'),
        (b'Wait4 no-child', b'User-view NONBLOCK'),
        (b'Wait4 callback', b'User-view NONBLOCK callback'),
        (b'new wait4 proof', b'new full-bridge proof'),
    ]
    for old, new in substitutions:
        result = result.replace(old, new)
    if not callback:
        require(result.count(b'len(rows)==len(bound_objects)==102') == 1,
                'Derived full native-object count check differs')
        result = result.replace(b'len(rows)==len(bound_objects)==102', b'len(rows)==len(bound_objects)==103', 1)
        result = result.replace(b'full 102-object image', b'full 103-object image', 1)
    require(b'wait4_nochild' not in result and b'native_disk_init_usercopy_nonblock_v1_frame' not in result,
            'Stack derivation retained a wrong bridge or checker target')
    return result


def render():
    check_originals()
    boot = (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes()
    require(boot.count(OLD_CALL) == 1 and NEW_CALL not in boot, 'Original full bridge call count differs')
    linker = (ROOT / 'arch/x86_64/disk_init_boot.ld').read_bytes()
    require(linker.endswith(b'\n}\n') and b'.hia.' not in linker, 'Original linker structure differs')
    metadata = (
        '    ' + OWNED_SECTION + ' 0 : { KEEP("' + TOKENS[0] + '"(.hia.uabi)) } :NONE\n'
        '    ' + NONBLOCK_SECTION + ' 0 : { KEEP("' + TOKENS[1] + '"(.hia.abi)) } :NONE\n'
        '    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n'
        '    .hia.abi 0 : { *(.hia.abi) } :NONE\n'
    ).encode()
    return {
        BOOT: boot.replace(OLD_CALL, NEW_CALL, 1),
        LINKER: linker[:-2] + metadata + b'}\n',
        STACK: selected_stack((ROOT / 'tools/check_disk_init_syscall_exit_stack.py').read_bytes()),
        CALLBACK: selected_stack((ROOT / 'tools/check_disk_init_callback_dispatch_stack.py').read_bytes(), callback=True),
    }


def descriptor_pattern(descriptor):
    require(type(descriptor) is int and descriptor >= 0, 'Expected a sealed descriptor integer')
    return '/proc/self/fd/' + ''.join('[' + digit + ']' for digit in str(descriptor))


def linker_bytes(caller_descriptor, nonblock_descriptor):
    require(caller_descriptor != nonblock_descriptor, 'Caller and NONBLOCK descriptors alias')
    template = LINKER.read_bytes()
    require(template == render()[LINKER], 'Complete linker template differs')
    result = template
    for token, fd in zip(TOKENS, (caller_descriptor, nonblock_descriptor), strict=True):
        require(result.count(token.encode()) == 1, 'Linker selector token differs')
        result = result.replace(token.encode(), descriptor_pattern(fd).encode(), 1)
    return result


def check():
    originals = check_originals()
    generated = render()
    for path, content in generated.items():
        require(path.read_bytes() == content, 'Complete derived source differs: ' + str(path))
    boot = BOOT.read_bytes()
    require(boot.count(NEW_CALL) == 1 and OLD_CALL not in boot and
            boot.replace(NEW_CALL, OLD_CALL, 1) ==
            (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes(),
            'Complete boot inverse differs from the original')
    return dict(schema='heptakernel.disk-init-usercopy-nonblock-runtime-source.v1', status='SOURCE_BOUND',
                originals=originals,
                derived={p.relative_to(ROOT).as_posix(): identity(p) for p in generated},
                observer_changes=1, observer_change='only the full bridge call target',
                complete_observer_inverse=True, original_linker_constraints_preserved=True,
                preserved_metadata_sections=['.hia.uabi', '.hia.abi'],
                new_metadata_sections=[OWNED_SECTION, NONBLOCK_SECTION],
                new_metadata_nonallocated=True, original_checker_unchanged=True,
                original_stack_policy_and_complete_conditions_preserved=True,
                required_complete_native_objects=103, stack_margin_multiple=3,
                stack_reserve_bytes=4096, original_dispatch_finish_exactly_once=True,
                default_task_pair_integrated=False, privileged_host_calls=0,
                guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    if args.write:
        for path, content in render().items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    result = check()
    print(json.dumps(dict(status=result['status'], derived_files=list(result['derived']),
                          observer_changes=1, original_native_objects=101, new_native_objects=2)))


if __name__ == '__main__':
    main()
