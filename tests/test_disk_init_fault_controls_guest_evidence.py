#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refusal controls for retained runtime102 native CPU execution evidence."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import disk_init_fault_controls_guest_evidence as evidence

POINTS = {name: 0x100000 + index * 0x100 for index, name in
          enumerate((*evidence.CHAIN, 'controls-refused'))}


def trace_record(name, *, thread=0, changes=None):
    state = {name: 0 for name in evidence.REGISTERS}
    state.update(rip=POINTS[name], rsp=0x500000, cr3=0x400000)
    if changes:
        state.update(changes)
    labels = {'controls-enter': 'native_disk_init_fault_controls',
              'publish-enter': 'native_disk_init_fault_publish', 'stop-enter': 'native_disk_init_stop_start'}
    row = 'Trace %d: 0x7fff1234 [00000000/%016x/0000c0b0/ff000000] %s\n' % (thread, POINTS[name], labels.get(name, ''))
    row += ' '.join(key.upper() + '=%016x' % value for key, value in state.items()) + '\nCPL=0\n'
    return row


class TraceControls(unittest.TestCase):
    def positive(self):
        expected = {name: dict(rsp=0x500000, cr3=0x400000) for name in evidence.CHAIN}
        return ''.join(trace_record(name) for name in evidence.CHAIN), expected

    def test_complete_actual_entry_return_order_and_cpu_states(self):
        raw, expected = self.positive()
        result = evidence.trace(raw, POINTS, evidence.CHAIN, expected)
        self.assertEqual(result['actual_native_calls'], 3)
        self.assertEqual([row['boundary'] for row in result['boundaries']], list(evidence.CHAIN))

    def test_normal_run_requires_no_fault_boundaries(self):
        self.assertEqual(evidence.trace('other hardware records\n', POINTS, (), {})['actual_native_calls'], 0)
        with self.assertRaises(ValueError):
            evidence.trace(trace_record('controls-enter'), POINTS, (), {})

    def test_missing_duplicate_and_reordered_boundaries(self):
        _, expected = self.positive()
        for names in (evidence.CHAIN[1:], (*evidence.CHAIN, 'controls-return'),
                      tuple(reversed(evidence.CHAIN))):
            with self.subTest(names=names), self.assertRaises(ValueError):
                evidence.trace(''.join(trace_record(name) for name in names), POINTS, evidence.CHAIN, expected)

    def test_refusal_branch_cannot_count_as_success(self):
        raw, expected = self.positive()
        raw = raw.replace(trace_record('publish-enter'), trace_record('controls-refused'))
        with self.assertRaises(ValueError):
            evidence.trace(raw, POINTS, evidence.CHAIN, expected)

    def test_actual_argument_result_and_control_registers_are_checked(self):
        raw, expected = self.positive()
        for name, register, value in (('controls-enter', 'rsp', 1), ('controls-return', 'rax', 1),
                                      ('publish-enter', 'rdi', 1), ('publish-return', 'rax', 2),
                                      ('stop-enter', 'r8', 1), ('stop-return', 'cr3', 1)):
            changed = copy.deepcopy(expected)
            changed[name][register] = 0x500000 if register == 'rsp' else 0x400000 if register == 'cr3' else 0
            mutated = raw.replace(trace_record(name), trace_record(name, changes={register: value}))
            with self.subTest(name=name, register=register), self.assertRaises(ValueError):
                evidence.trace(mutated, POINTS, evidence.CHAIN, changed)

    def test_missing_repeated_cpu_fields_and_wrong_cpl(self):
        raw, expected = self.positive()
        for changed in (raw.replace('RAX=0000000000000000 ', '', 1),
                        raw.replace('CPL=0', 'RAX=0000000000000000 CPL=0', 1),
                        raw.replace('CPL=0', 'CPL=3', 1)):
            with self.subTest(changed=changed[:100]), self.assertRaises(ValueError):
                evidence.trace(changed, POINTS, evidence.CHAIN, expected)

    def test_malformed_unknown_and_other_cpu_trace_records(self):
        raw, expected = self.positive()
        for changed in (raw.replace('Trace 0:', 'Trace 1:', 1),
                        raw.replace('0000000000100000/', '0000000000200000/', 1),
                        raw.replace('Trace 0:', 'Trace malformed:', 1),
                        raw + ' Trace 0: hidden duplicate\n',
                        raw.replace('native_disk_init_fault_controls', 'native_disk_init_stop_start', 1)):
            with self.subTest(changed=changed[:100]), self.assertRaises(ValueError):
                evidence.trace(changed, POINTS, evidence.CHAIN, expected)

    def test_rip_must_match_translated_block_address(self):
        raw, expected = self.positive()
        raw = raw.replace('RIP=0000000000100000', 'RIP=0000000000100001', 1)
        with self.assertRaises(ValueError):
            evidence.trace(raw, POINTS, evidence.CHAIN, expected)

    def test_filter_inventory_and_addresses_are_closed(self):
        self.assertEqual(len(evidence.filter_spec(POINTS).split(',')), 7)
        for changed in ({**POINTS, 'unexpected': 1}, {**POINTS, 'controls-return': POINTS['controls-enter']},
                        {**POINTS, 'controls-enter': True}):
            with self.assertRaises(ValueError):
                evidence.filter_spec(changed)


class LauncherControls(unittest.TestCase):
    def fixture(self):
        wrapper = dict(path='/saved/trace-qemu.py', bytes=1, sha256='x')
        config = dict(qemu={'path': '/original/qemu'}, qemu_binary={'path': '/original/qemu-bin'},
                      image={'path': '/candidate/image'}, points=POINTS, filter=evidence.filter_spec(POINTS))
        command = [wrapper['path'], '-kernel', '/candidate/image', '-d', 'int', '-D', '/saved/hardware.log']
        machine = dict(command=command, started_monotonic_ns=10, finished_monotonic_ns=30)
        executed = ['/original/qemu', *command[1:]]
        executed[executed.index('-d') + 1] = 'int,exec,cpu,nochain'
        executed += ['-dfilter', config['filter']]
        receipt = dict(input_command=command, executed_command=executed, config=config, wrapper=wrapper,
                       monotonic_ns=20, changes=['-d int,exec,cpu,nochain', '-dfilter ' + config['filter']])
        return machine, receipt, wrapper, config

    def test_only_trace_flags_may_change(self):
        args = self.fixture()
        self.assertTrue(evidence.execution_binding(*args)['actual_qemu_arguments_bound'])
        for change in ('kernel', 'debug', 'cpu', 'filter'):
            machine, receipt, wrapper, config = copy.deepcopy(args)
            if change == 'kernel':
                receipt['executed_command'][2] = '/another/image'
            elif change == 'debug':
                receipt['executed_command'][4] = 'int'
            elif change == 'cpu':
                receipt['executed_command'] += ['-cpu', 'host']
            else:
                receipt['executed_command'][-1] = '0+10000000'
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.execution_binding(machine, receipt, wrapper, config)

    def test_wrapper_and_clock_receipts_are_bound(self):
        args = self.fixture()
        for change in ('wrapper', 'time', 'source-argv'):
            machine, receipt, wrapper, config = copy.deepcopy(args)
            if change == 'wrapper':
                receipt['wrapper'] = dict(wrapper, sha256='changed')
            elif change == 'time':
                receipt['monotonic_ns'] = 31
            else:
                receipt['input_command'] = ['other']
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.execution_binding(machine, receipt, wrapper, config)

    def test_frozen_wrapper_source_is_python(self):
        import ast
        _, _, _, config = self.fixture()
        source = evidence.wrapper_source(config)
        ast.parse(source)
        self.assertIn("os.execv(executed[0], executed)", source)
        self.assertIn("with destination.open('x')", source)


class LedgerControls(unittest.TestCase):
    def test_every_required_tool_receipt_must_be_present(self):
        tools = {key: {} for key in ('as', 'ld', 'objdump', 'mke2fs', 'debugfs',
                                     'e2fsck', 'python', 'qemu', 'qemu_binary')}
        evidence.tool_inventory(tools)
        for key in tools:
            changed = dict(tools)
            del changed[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                evidence.tool_inventory(changed)
        with self.assertRaises(ValueError):
            evidence.tool_inventory(dict(tools, extra={}))

    def test_launch_fields_cannot_be_removed_or_rebound(self):
        launch = dict(command=['qemu'], readonly_media=True, image={'path': '/candidate'},
                      started_monotonic_ns=10, timeout_seconds=180,
                      termination_method='external observation', dumps={})
        machine = dict(launch, stopped_monotonic_ns=20, finished_monotonic_ns=30,
                       dumps={'observed': {}})
        evidence.launch_binding(launch, machine)
        for key in launch:
            changed = dict(launch)
            del changed[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                evidence.launch_binding(changed, machine)
        for key, value in (('image', {'path': '/other'}), ('readonly_media', False),
                           ('started_monotonic_ns', 11), ('dumps', {'not-empty': {}})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                evidence.launch_binding(dict(launch, **{key: value}), machine)


if __name__ == '__main__':
    unittest.main(verbosity=2)
