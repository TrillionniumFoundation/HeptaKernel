#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record the unchanged pre-existing whole-call guest stack allocation."""
import argparse
import hashlib
import json
from pathlib import Path


def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def run(root, guest_report, output):
    output.mkdir(parents=True, exist_ok=False)
    names = (
        'tests/ext2_dir_count_budget_guest_stack.py',
        'tests/ext2_dir_count_budget_guest_support.py',
        'tests/fixtures/ext2_dir_count_budget_guest.S',
        'tests/ext2_dir_whole_call_guest_stack.py',
        'tests/ext2_dir_whole_call_guest_support.py',
        'tests/fixtures/ext2_dir_whole_call.S',
        'tools/check_disk_init_boot_stack.py',
        'compatibility/disk-init-boot-stack-abi.json',
        'arch/x86_64/disk_init_boot.S',
    )
    sources = {}
    for name in names:
        path = root/name
        raw = path.read_bytes()
        dest = output/'inputs'/name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        assert path.read_bytes() == dest.read_bytes() == raw
        sources[name] = identity(path)
    old = (root/names[0]).read_text()
    new = (root/names[3]).read_text()
    substitutions = (
        ('whole-call directory-copyout fixture', 'bounded-count directory-copyout fixture'),
        ('ext2_dir_whole_call_build_support', 'ext2_dir_owned_count_budget_build_support'),
        ('native_ext2_dir_owned_field_plan_v2', 'native_ext2_dir_owned_field_plan'),
        ('native_ext2_dir_whole_call_begin', 'native_ext2_dir_owned_count_budget_begin'),
        ('native_ext2_dir_whole_call_copy', 'native_ext2_dir_owned_count_budget_copy'),
        ('heptakernel.ext2-dir-whole-call-guest-stack.v1',
         'heptakernel.ext2-dir-count-budget-guest-stack.v1'),
    )
    for before, after in substitutions:
        assert before in new
        new = new.replace(before, after)
    assert old.rstrip('\n') == new.rstrip('\n')
    assert 'STACK_BYTES, BOTTOM_GUARD, ENTRY_DEBT = 262144, 64, 24' in old
    for name in (names[1], names[4]):
        assert 'OWNER_BYTES, SYSTEM_BYTES, RAW_BYTES, GUARD, STACK_BYTES = 1336192, 122880, 160, 32, 262144' in (root/name).read_text()
    for name in (names[2], names[5]):
        assert '.skip 262144\nstack_top:' in (root/name).read_text()
    policy = json.loads((root/names[7]).read_bytes())
    assert policy['separate_stack_bytes']['syscall'] == 262144
    assert policy['minimum_capacity_multiple'] == 3
    assert policy['additional_reserve_bytes'] == 4096
    arch = (root/names[8]).read_text()
    assert 'boot_stack: .skip 65536' in arch and 'syscall_stack: .skip 262144' in arch
    report = json.loads(guest_report.read_bytes())
    assert report['status'] == 'PASS' and report['complete_whole_call_matrix_qualified']
    proofs = {}
    for case in report['builds']:
        path = Path(report['output'])/'stack'/case/'report.json'
        proof = json.loads(path.read_bytes())
        assert proof['status'] == 'PASS'
        assert proof['policy'] == sources[names[7]]
        assert proof['unchanged_analyzer'] == sources[names[6]]
        assert proof['source'] == sources[names[3]]
        assert (proof['allocation_bytes'], proof['bottom_guard_bytes'],
            proof['assembly_entry_debt']) == (262144, 64, 24)
        assert proof['native_stack_peak'] == 35368
        assert proof['total_peak_bytes'] == 35368 + 24
        assert proof['required_bytes'] == 3*(35368 + 24) + 4096 == 110272
        assert 65536 < proof['required_bytes'] <= 262144 - 64
        proofs[case] = identity(path)
    result = dict(schema='heptakernel.directory-whole-call-stack-budget-origin.v1',
        status='PASS', source=identity(Path(__file__).resolve()),
        guest_report=identity(guest_report), sources=sources, proofs=proofs,
        existing_guest_allocation_bytes=262144, existing_bottom_guard_bytes=64,
        existing_assembly_entry_debt=24, original_policy_multiple=3,
        original_policy_reserve=4096, new_allocation_bytes=262144,
        only_stack_verifier_changes=list(substitutions),
        native_stack_peak=35368, total_peak_bytes=35392, required_bytes=110272,
        default_boot_stack_bytes=65536, default_syscall_stack_bytes=262144,
        fits_64k_boot_stack_under_policy=False,
        fits_existing_guest_stack_under_policy=True,
        default_entry_call_chain_analyzed=False, default_runtime_integrated=False,
        budget_widened=False, analyzer_or_margin_policy_changed=False,
        new_compilers=0, new_native_calls=0, new_guests=0,
        full_linux_acceptance='HOLD')
    (output/'report.json').write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('status', 'required_bytes',
        'new_allocation_bytes', 'budget_widened', 'default_entry_call_chain_analyzed')}, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--guest-report', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    run(args.root.resolve(), args.guest_report.resolve(), args.output.resolve())
