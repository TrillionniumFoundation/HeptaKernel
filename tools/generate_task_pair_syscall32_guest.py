#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an additive syscall32 guest from exact, unchanged normal sources.

The generated checker preserves both analyzer classes, the complete assembly
walk, and the original stack policy. Only the binding module and result schema
change. Generation, checking, and source preparation execute no native subject
and no guest.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT = Path(__file__).resolve().parents[1]
ORIGINALS = {
    'compatibility/task-pair-normal-guest-abi.json': '53ad41bc6657bbecaee5f59d12f0177612a3044f6bbb3c32e2d7bdab429f815b',
    'compatibility/task-pair-normal-stack-abi.json': 'f74a96dbcc601df5c5789d6b81870b81120a45f403909e22cc35c041c02c132b',
    'tests/fixtures/task_pair_normal.inc.S': 'b9a080b3732adf9665f4740f5789f3e21bc8f77e2cb0211cca42b51b62f48290',
    'tests/task_pair_normal_guest_binding.py': '3cb4439d7b84ef50e45ea15a0535eac4a957a34ef76e643bdc08eed98a7daffa',
    'tests/task_pair_normal_guest_build_support.py': '2e53a9a65a44454007b94b0812b175aa34301117488bdaff53fdbfb8b381f917',
    'tests/task_pair_normal_oracle.py': '7702e04a14b91ef31197c9745caf345802f735b89dc69b64517260159fbdaa4b',
    # Reviewed d40408ff: add source-closure inputs; observation algorithms unchanged.
    'tests/test_task_pair_normal_guest.py': '7242d6df13d1d8a40fa898825292ebad68d76dadf45a69ef8c3e265f1c3a2e05',
    'tests/test_task_pair_qmp_stdio.py': 'aac16ff339cc5fff5e664958b075aeb9126c1ac8c3e7e88cf61165ad4198466e',
    'tests/test_task_pair_tr_cache.py': 'ef113d445f950ae1fc0fe268bd88840059a39665ccf21ba5c04e5025c0233339',
    'tools/check_task_pair_normal_stacks.py': 'c0b691e3b5cd88fdb977739d78a21ed91f006e030a203ee55384493525ada22c',
}
MATRIX = dict(original_zero_high32_cases=8, additional_nonzero_high32_cases=8,
    total_cases=16, machines=['pc', 'q35'], total_boots=32, captured_rax_bits=64,
    dispatch_number_bits=32, x32_bit_preserved=True, default_authority_switched=False)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def replace(source, before, after, count=1):
    assert source.count(before) == count, (before, count, source.count(before))
    return source.replace(before, after)

def original(name):
    raw = (ROOT/name).read_bytes()
    assert sha(raw) == ORIGINALS[name], ('original changed', name)
    return raw.decode('utf-8')

def render():
    # Read every pin, including the stack policy, even if not transformed.
    source = {name: original(name) for name in ORIGINALS}
    outputs = {}
    builder = source['tests/task_pair_normal_guest_build_support.py']
    builder = replace(builder, 'import task_pair_authority_build_support as native',
        'import task_pair_syscall32_build_support as native\nimport generate_task_pair_syscall32_guest as generation')
    builder = replace(builder, 'task-pair-normal-guest', 'task-pair-syscall32-guest', 5)
    builder = replace(builder, 'tests/fixtures/task_pair_normal.inc.S', 'tests/fixtures/task_pair_syscall32.inc.S')
    builder = replace(builder, 'task-pair-normal.inc.S', 'task-pair-syscall32.inc.S', 3)
    builder = replace(builder, 'task_pair_normal_guest_binding', 'task_pair_syscall32_guest_binding')
    builder = replace(builder, 'check_task_pair_normal_stacks', 'check_task_pair_syscall32_stacks', 3)
    builder = replace(builder, 'task_pair_authority_build_support', 'task_pair_syscall32_build_support', 2)
    builder = replace(builder, '    contract=json.loads(ABI.read_bytes())',
        '    generation.verify()\n    contract=json.loads(ABI.read_bytes())')
    builder = replace(builder, "    assert len(contract['core_providers'])==16",
        "    assert contract['syscall_number_cases']==generation.MATRIX\n    assert len(contract['core_providers'])==16")
    builder = replace(builder,
        "                    exact_pid=exact,exit_kind=kind,exit_code=codes[index%4],options_high=high[(index+pending)%4]))\n    assert len(result)==8\n",
        "                    exact_pid=exact,exit_kind=kind,exit_code=codes[index%4],options_high=high[(index+pending)%4],\n"
        "                    syscall_number_high=0))\n    assert len(result)==8\n"
        "    numbers=(0x100000000,0x8000000000000000,0xffffffff00000000,0x13579bdf00000000)\n"
        "    result.extend(dict(row,name=row['name']+'-n32',syscall_number_high=numbers[i%4])\n"
        "        for i,row in enumerate(tuple(result)))\n    assert len(result)==16\n")
    builder = replace(builder, 'return sorted(set(native.source_paths())|{',
        'return sorted(set(native.source_paths())|set(generation.source_paths())|{')
    builder = replace(builder,
        "TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'])",
        "TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'],\n"
        "        TP_SYSCALL_NUMBER_HIGH=case['syscall_number_high'])", 2)
    outputs['tests/task_pair_syscall32_guest_build_support.py'] = builder.encode()

    binding = source['tests/task_pair_normal_guest_binding.py']
    binding = replace(binding, 'task_pair_normal_guest_build_support', 'task_pair_syscall32_guest_build_support')
    binding = replace(binding, 'task-pair-normal-guest-binding', 'task-pair-syscall32-guest-binding')
    binding = replace(binding, "    tail=s['task_pair_iret']-(7+3+3+5+3+len(POPS))",
        "    timer_number=sequence(s['task_pair_timer_number_guard'],[('41837c24703d',None)])\n"
        "    timer_call=sequence(s['task_pair_timer_arm_call'],[('e8','task_pair_arm64')])\n"
        "    assert timer_number['address']+timer_number['bytes']<timer_call['address']\n"
        "    tail=s['task_pair_iret']-(7+3+3+5+3+len(POPS))")
    binding = replace(binding, '        protected_index_restore=restored,assembly_native_sites=3,call_before_kernel_stack_switch=False,',
        "        pit_arming_number_guard=dict(number=61,compare_bits=32,raw_saved_rax_bits=64,\n"
        "            raw_saved_rax_modified=False,number_test=timer_number,normal_arm_call=timer_call),\n"
        '        protected_index_restore=restored,assembly_native_sites=3,call_before_kernel_stack_switch=False,')
    outputs['tests/task_pair_syscall32_guest_binding.py'] = binding.encode()

    checker = source['tools/check_task_pair_normal_stacks.py']
    checker = replace(checker, "SCHEMA='heptakernel.task-pair-normal-stack-proof.v1'",
        "SCHEMA='heptakernel.task-pair-syscall32-stack-proof.v1'")
    checker = replace(checker, 'import task_pair_normal_guest_binding as binding',
        'import task_pair_syscall32_guest_binding as binding')
    outputs['tools/check_task_pair_syscall32_stacks.py'] = checker.encode()

    oracle = source['tests/task_pair_normal_oracle.py']
    oracle = replace(oracle, '        number=word(raw,112)',
        '        # Linux x86_64 dispatch consumes low32 while raw saved RAX stays intact.\n'
        "        number=struct.unpack_from('<I',raw,112)[0]")
    outputs['tests/task_pair_syscall32_guest_oracle.py'] = oracle.encode()

    template = source['tests/fixtures/task_pair_normal.inc.S']
    # The observer must arm PIT after the same low32 wait4 identity as HIA.
    # CMPL reads the saved low word; it never rewrites the full raw frame.
    template = replace(template, '    cmpq $61,112(%r12)',
        'task_pair_timer_number_guard:\n    cmpl $61,112(%r12)')
    template = replace(template, '    call task_pair_arm64',
        'task_pair_timer_arm_call:\n    call task_pair_arm64')
    for number, count in [('61', 3), ('60', 1), ('24', 1), ('TP_EXIT_KIND', 1)]:
        before = '    movl $'+number+',%eax'
        after = '#if TP_SYSCALL_NUMBER_HIGH\n    movabsq $(TP_SYSCALL_NUMBER_HIGH|'+number+'),%rax\n#else\n'+before+'\n#endif'
        template = replace(template, before, after, count)
    outputs['tests/fixtures/task_pair_syscall32.inc.S'] = template.encode()

    runner = source['tests/test_task_pair_normal_guest.py']
    runner = replace(runner, 'task_pair_normal_guest_build_support', 'task_pair_syscall32_guest_build_support', 3)
    runner = replace(runner, 'task_pair_normal_oracle', 'task_pair_syscall32_guest_oracle')
    runner = replace(runner, 'task-pair-normal-guest', 'task-pair-syscall32-guest', 3)
    runner = replace(runner, "DOC=ROOT/'docs/native-task-pair-syscall32-guest-observation.md'",
        "DOC=ROOT/'docs/native-task-pair-syscall32-guest.md'")
    runner = replace(runner, "TR_TEXT_TEST=ROOT/'tests/test_task_pair_tr_cache.py'",
        "TR_TEXT_TEST=ROOT/'tests/test_task_pair_syscall32_tr_cache.py'")
    runner = replace(runner, "QMP_STDIO_TEST=ROOT/'tests/test_task_pair_qmp_stdio.py'",
        "QMP_STDIO_TEST=ROOT/'tests/test_task_pair_syscall32_qmp_stdio.py'")
    runner = replace(runner, "WORKFLOW=ROOT/'.github/workflows/native-task-pair-normal.yml'",
        "WORKFLOW=ROOT/'.github/workflows/task-pair-syscall32-guest-source.yml'")
    for before, after, count in [
        ('guest_executions=0,images=8)', 'guest_executions=0,images=16)', 1),
        ('model_cases=8,modeled_owner_entries=60', 'model_cases=16,modeled_owner_entries=120', 2),
        ("cases=8,boots=16,owner_entries=120", "cases=16,boots=32,owner_entries=240", 2),
        ("report['model_cases']==8", "report['model_cases']==16", 1),
        ("report['modeled_owner_entries']==60", "report['modeled_owner_entries']==120", 1),
        ('len(chosen)!=8', 'len(chosen)!=16', 1),
        ('owner_entry_calls=120,init_entries=16,pit_entries=16,syscall_entries=88',
         'owner_entry_calls=240,init_entries=32,pit_entries=32,syscall_entries=176', 1),
        ('completed_syscall_returns=56,complete_trace_rows=104,complete_trace_bytes_compared=2850816',
         'completed_syscall_returns=112,complete_trace_rows=208,complete_trace_bytes_compared=5701632', 1),
        ('complete_final_authority_bytes_compared=20480,complete_parent_and_child_bytes_compared=393216',
         'complete_final_authority_bytes_compared=40960,complete_parent_and_child_bytes_compared=786432', 1),
        ('fixed_mapped_page_status_copyout_bytes=64', 'fixed_mapped_page_status_copyout_bytes=128', 1),
        ('dict(raw_wait=56,terminal_plan=56,terminal_consume=48,terminal_publish=16)',
         'dict(raw_wait=112,terminal_plan=112,terminal_consume=96,terminal_publish=32)', 1),
        ('blocked_parent_continuations_restored=8,bounded_children_terminated=16',
         'blocked_parent_continuations_restored=16,bounded_children_terminated=32', 1),
    ]:
        runner = replace(runner, before, after, count)
    outputs['tests/test_task_pair_syscall32_guest.py'] = runner.encode()

    for old, new, schema in [
        ('test_task_pair_tr_cache.py', 'test_task_pair_syscall32_tr_cache.py', 'task-pair-tr-cache-text'),
        ('test_task_pair_qmp_stdio.py', 'test_task_pair_syscall32_qmp_stdio.py', 'task-pair-qmp-stdio-tests'),
    ]:
        text = source['tests/'+old]
        text = replace(text, 'import test_task_pair_normal_guest as guest', 'import test_task_pair_syscall32_guest as guest')
        if 'import task_pair_normal_oracle as oracle' in text:
            text = replace(text, 'import task_pair_normal_oracle as oracle', 'import task_pair_syscall32_guest_oracle as oracle')
        text = replace(text, "SCHEMA='heptakernel."+schema+".v1'",
            "SCHEMA='heptakernel."+schema.replace('task-pair-', 'task-pair-syscall32-')+".v1'")
        outputs['tests/'+new] = text.encode()

    abi = json.loads(source['compatibility/task-pair-normal-guest-abi.json'])
    abi['schema'] = 'heptakernel.task-pair-syscall32-guest-abi.v1'
    abi['syscall_number_cases'] = MATRIX
    abi['pit_arming_number_guard'] = dict(number=61,compare_bits=32,
        raw_saved_rax_bits=64,raw_saved_rax_modified=False,comparison_instruction='41837c24703d',
        normal_wait_return_required=True,first_parent_nohang_only=True)
    abi['template'] = dict(path='tests/fixtures/task_pair_syscall32.inc.S',
        bytes=len(template.encode()), sha256=sha(template.encode()))
    abi['derivation'] = dict(original_guest_abi='compatibility/task-pair-normal-guest-abi.json',
        original_guest_abi_sha256=ORIGINALS['compatibility/task-pair-normal-guest-abi.json'],
        original_stack_policy='compatibility/task-pair-normal-stack-abi.json',
        original_stack_policy_sha256=ORIGINALS['compatibility/task-pair-normal-stack-abi.json'],
        source_author='tools/generate_task_pair_syscall32_guest.py',
        ordinary_provider='src/task_pair_syscall32_authority.hepta',
        default_build_or_guest_files_modified=False)
    outputs['compatibility/task-pair-syscall32-guest-abi.json'] = (json.dumps(abi, sort_keys=True, indent=2)+'\n').encode()
    return outputs

def source_paths():
    extra = {ROOT/'tools/verify_task_pair_source_closure.py',
        ROOT/'tests/test_task_pair_source_closure.py',
        ROOT/'tests/test_task_pair_syscall32_guest_source.py',
        ROOT/'tools/task_pair_syscall32_guest.mk',
        ROOT/'.github/workflows/task-pair-syscall32-guest-source.yml'}
    return sorted({ROOT/name for name in ORIGINALS}|{ROOT/name for name in render()}|{Path(__file__).resolve()}|extra)

def verify():
    outputs = render()
    for name, expected in outputs.items():
        assert (ROOT/name).read_bytes() == expected, ('derived source changed', name)
    return dict(status='PASS',original_files=len(ORIGINALS),derived_files=len(outputs),
        guest_executions=0,native_subject_entries=0,stack_policy_modified=False,
        default_authority_switched=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args = parser.parse_args()
    if not args.check:
        for name, raw in render().items():
            destination = ROOT/name
            destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(raw)
    print(json.dumps(verify(),sort_keys=True))

if __name__ == '__main__':
    main()
