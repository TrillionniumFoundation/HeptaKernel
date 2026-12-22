#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source and policy regression gates; this entrypoint executes no native code."""
from __future__ import annotations
import ast, json, sys, unittest
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import generate_task_pair_syscall32_guest as generation
import task_pair_syscall32_guest_build_support as images
import task_pair_syscall32_guest_oracle as oracle
import check_task_pair_syscall32_stacks as stacks

def definition(path,name):
    source=path.read_bytes();lines=source.splitlines(keepends=True)
    rows=[row for row in ast.parse(source).body
          if isinstance(row,(ast.FunctionDef,ast.ClassDef)) and row.name==name]
    assert len(rows)==1,(path,name)
    row=rows[0]
    return b''.join(lines[row.lineno-1:row.end_lineno])

class GuestSourceTests(unittest.TestCase):
    def test_deterministic_derivation_and_original_pins(self):
        result=generation.verify()
        self.assertEqual((result['original_files'],result['derived_files']),(10,9))
        self.assertEqual(images.load_contract()['syscall_number_cases'],generation.MATRIX)

    def test_complete_paired_matrix_and_raw_high_patterns(self):
        rows=images.cases();self.assertEqual(len(rows),16)
        self.assertEqual(len({row['name'] for row in rows}),16)
        expected={(p,s,e) for p in (0,1) for s in (0,1) for e in (60,231)}
        self.assertEqual({(r['wait_before_exit'],r['exact_pid'],r['exit_kind']) for r in rows[:8]},expected)
        self.assertEqual({r['syscall_number_high'] for r in rows[8:]},
            {0x100000000,0x8000000000000000,0xffffffff00000000,0x13579bdf00000000})
        for low,high in zip(rows[:8],rows[8:],strict=True):
            self.assertEqual(low['syscall_number_high'],0)
            self.assertEqual(high['name'],low['name']+'-n32')
            for key in ('wait_before_exit','exact_pid','exit_kind','exit_code','options_high'):
                self.assertEqual(low[key],high[key])
        self.assertEqual(sum(len(oracle.event_names(r))+1 for r in rows),120)

    def test_native_and_assembly_stack_algorithms_are_unchanged(self):
        old=ROOT/'tools/check_task_pair_normal_stacks.py'
        new=ROOT/'tools/check_task_pair_syscall32_stacks.py'
        for name in ('NativeAnalyzer','source_binding','decode32','AssemblyAnalyzer'):
            self.assertEqual(definition(old,name),definition(new,name),name)
        self.assertEqual(definition(old,'prove').replace(
            b'import task_pair_normal_guest_binding as binding',
            b'import task_pair_syscall32_guest_binding as binding'),definition(new,'prove'))
        self.assertEqual(stacks.POLICY,ROOT/'compatibility/task-pair-normal-stack-abi.json')
        self.assertTrue(stacks.source_binding()['old_checker_or_policy_modified'] is False)

    def test_complete_boot_and_native_object_binding_algorithms_preserved(self):
        old=ROOT/'tests/task_pair_normal_guest_build_support.py'
        new=ROOT/'tests/task_pair_syscall32_guest_build_support.py'
        for name in ('run','core_object_binding','compile_core','ordinary_bindings','bind_images','proof_differences'):
            self.assertEqual(definition(old,name),definition(new,name),name)
        old=ROOT/'tests/task_pair_normal_guest_binding.py'
        new=ROOT/'tests/task_pair_syscall32_guest_binding.py'
        for name in ('relocation_value','bind_boot_object','disjoint','physical','prove'):
            self.assertEqual(definition(old,name),definition(new,name),name)

    def test_high_rax_wait_arms_pit_without_mutating_raw_frame(self):
        template=(ROOT/'tests/fixtures/task_pair_syscall32.inc.S').read_text()
        self.assertEqual(template.count('task_pair_timer_number_guard:\n    cmpl $61,112(%r12)'),1)
        self.assertNotIn('cmpq $61,112(%r12)',template)
        guard=images.load_contract()['pit_arming_number_guard']
        self.assertEqual(guard,dict(number=61,compare_bits=32,raw_saved_rax_bits=64,
            raw_saved_rax_modified=False,comparison_instruction='41837c24703d',
            normal_wait_return_required=True,first_parent_nohang_only=True))
        # Reproduce the failed old predicate for every added raw number.
        for case in images.cases()[8:]:
            raw=case['syscall_number_high']|61
            self.assertNotEqual(raw,61)
            self.assertEqual(raw&0xffffffff,61)
            self.assertEqual(raw,case['syscall_number_high']|61)
        old=definition(ROOT/'tests/task_pair_normal_guest_binding.py','transport')
        new=definition(ROOT/'tests/task_pair_syscall32_guest_binding.py','transport')
        added=(b"    timer_number=sequence(s['task_pair_timer_number_guard'],[('41837c24703d',None)])\n"
               b"    timer_call=sequence(s['task_pair_timer_arm_call'],[('e8','task_pair_arm64')])\n"
               b"    assert timer_number['address']+timer_number['bytes']<timer_call['address']\n")
        field=(b"        pit_arming_number_guard=dict(number=61,compare_bits=32,raw_saved_rax_bits=64,\n"
               b"            raw_saved_rax_modified=False,number_test=timer_number,normal_arm_call=timer_call),\n")
        self.assertEqual(new.count(added),1)
        self.assertEqual(new.count(field),1)
        self.assertEqual(new.replace(added,b'').replace(field,b''),old)

    def test_hardware_observation_transport_and_frame_interpreter_preserved(self):
        old=ROOT/'tests/test_task_pair_normal_guest.py'
        new=ROOT/'tests/test_task_pair_syscall32_guest.py'
        for name in ('QMPStdio','ReadOnlyQMP','read_saved_registers','parsed_image',
                     'read_attempt','run_normal','validate_attempt','sum_results','replay'):
            self.assertEqual(definition(old,name),definition(new,name),name)
        old=ROOT/'tests/task_pair_normal_oracle.py'
        new=ROOT/'tests/task_pair_syscall32_guest_oracle.py'
        old_tree=ast.parse(old.read_bytes())
        for row in old_tree.body:
            if isinstance(row,(ast.FunctionDef,ast.ClassDef)) and row.name!='transition':
                self.assertEqual(definition(old,row.name),definition(new,row.name),row.name)

    def test_original_stack_capacity_and_scope(self):
        contract=images.load_contract();policy=contract['stack_policy']
        self.assertEqual([policy[n] for n in ('boot','fault','syscall','irq')],[65536,16384,262144,262144])
        self.assertEqual((policy['minimum_capacity_multiple'],policy['additional_reserve_bytes']),(3,4096))
        self.assertTrue(contract['candidate_only'])
        self.assertFalse(contract['runtime_qualified'])
        for name in ('fork','SMP','resource_reclamation','default_exit','default_wait4','general_usercopy'):
            self.assertFalse(contract['scope'][name])
        self.assertEqual(contract['native_graph']['total_native_objects'],19)
        self.assertEqual(contract['native_graph']['ordinary']['objects'],3)

if __name__=='__main__':
    unittest.main(verbosity=2)
