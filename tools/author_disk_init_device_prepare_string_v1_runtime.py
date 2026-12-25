#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the additive 103-object device-preparation/string candidate transport."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOT = ROOT / 'arch/x86_64/disk_init_device_prepare_string_v1_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_device_prepare_string_v1_boot.ld.in'
PREDECESSOR = 'native_disk_init_device_prepare'
EXPORT = 'native_disk_init_device_prepare_string_v1'
OLD_CALL = ('    call ' + PREDECESSOR + '\n').encode()
NEW_CALL = ('    call ' + EXPORT + '\n').encode()
CALLER_SECTION = '.hia.abi.device_prepare_string_v1.caller'
PROVIDER_SECTION = '.hia.abi.device_prepare_string_v1.provider'
TOKENS = ('@DEVICE_PREPARE_STRING_CALLER@', '@DEVICE_PREPARE_STRING_PROVIDER@')
ORIGINAL_HASHES = {
    'arch/x86_64/disk_init_callback_dispatch_boot.S': '06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8',
    'arch/x86_64/disk_init_boot.ld': '3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf',
    'tools/build_disk_init_runtime.py': '18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4',
    'tools/check_disk_init_boot_stack.py': '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb',
    'tools/check_disk_init_fault_stack.py': '6e6f45c1cf3c1a643f0299e9a17e887c2d5b4b36b33c1ef58a29d72e1ce7952c',
    'tools/check_disk_init_syscall_exit_stack.py': 'c1d33118b0a922c7e299c0aecef36da95d6faa8e5d4d7f81e7015ad435b5e764',
    'tools/check_disk_init_callback_dispatch_stack.py': 'b72dac917a9a3bc9ac277d29a8237bd39b16d1f434ed20a21948827905418a1c',
    'tools/build_disk_init_workspace_claim_runtime.py': 'a6a05fc8be7874125274875904cb4ffd5b3a2d704148dd2a707165aae8bec0fa',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def original_identities(root=ROOT):
    result = {}
    for name, expected in ORIGINAL_HASHES.items():
        row = identity(Path(root) / name)
        require(row['sha256'] == expected, 'Original runtime source changed: ' + name)
        result[name] = row
    return result


def render():
    original_identities()
    boot = (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes()
    require(boot.count(OLD_CALL) == 1 and NEW_CALL not in boot,
            'Original device-prepare call is not unique')
    linker = (ROOT / 'arch/x86_64/disk_init_boot.ld').read_bytes()
    require(linker.endswith(b'\n}\n') and b'.hia.' not in linker,
            'Original linker structure changed')
    metadata = ''.join(
        '    ' + section + ' 0 : { KEEP("' + token + '"(.hia.abi)) } :NONE\n'
        for section, token in zip((CALLER_SECTION, PROVIDER_SECTION), TOKENS, strict=True))
    metadata += '    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n'
    metadata += '    .hia.abi 0 : { *(.hia.abi) } :NONE\n'
    return {BOOT: boot.replace(OLD_CALL, NEW_CALL, 1),
            LINKER: linker[:-2] + metadata.encode() + b'}\n'}


def descriptor_pattern(descriptor):
    require(type(descriptor) is int and descriptor >= 0, 'Expected a sealed descriptor')
    return '/proc/self/fd/' + ''.join('[' + digit + ']' for digit in str(descriptor))


def linker_bytes(caller_descriptor, provider_descriptor):
    require(caller_descriptor != provider_descriptor, 'New native objects alias')
    result = LINKER.read_bytes()
    require(result == render()[LINKER], 'Complete derived linker template changed')
    for token, descriptor in zip(TOKENS, (caller_descriptor, provider_descriptor), strict=True):
        require(result.count(token.encode()) == 1, 'Metadata selector token changed')
        result = result.replace(token.encode(), descriptor_pattern(descriptor).encode(), 1)
    return result


def check():
    originals = original_identities()
    generated = render()
    for path, raw in generated.items():
        require(path.read_bytes() == raw, 'Derived source changed: ' + str(path))
    boot = BOOT.read_bytes()
    require(boot.count(NEW_CALL) == 1 and OLD_CALL not in boot and
            boot.replace(NEW_CALL, OLD_CALL, 1) ==
            (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes(),
            'Complete boot inverse differs')
    return dict(schema='heptakernel.disk-init-device-prepare-string-runtime-source.v1',
                status='SOURCE_BOUND', originals=originals,
                derived={str(p.relative_to(ROOT)): identity(p) for p in generated},
                assembly_changes=1, changed_call='device_prepare', complete_boot_inverse=True,
                original_stack_checkers_unchanged=True, original_stack_limits_unchanged=True,
                original_linker_constraints_preserved=True,
                additional_nonallocated_sections=[CALLER_SECTION, PROVIDER_SECTION],
                original_native_objects=101, candidate_native_objects=103,
                direct_assembly_call_sites=25, default_profile_changed=False,
                guest_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    if args.write:
        for path, raw in render().items():
            path.write_bytes(raw)
    result = check()
    print(json.dumps({key: result[key] for key in
                     ('status', 'assembly_changes', 'candidate_native_objects', 'default_profile_changed')}))


if __name__ == '__main__':
    main()
