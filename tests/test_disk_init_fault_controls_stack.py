#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check HIA fault-control prefix binding and native machine stack analysis.

The caller fixtures assemble the complete actual candidate or predecessor
source, then link explicit no-op provider stubs solely to resolve addresses.
Those fixture images are never executed or credited as a verified runtime.
With --helper-object, the unchanged production Analyzer additionally checks the
real compiled helper and rejects altered copies of its machine stack operations.
Full runtime verification, native inventory binding and guest execution remain
separate integration gates.
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-controls stack checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import check_disk_init_fault_controls_stack as fault

HELPER_OBJECT = None
OBSERVED = {}


def command(args):
    return subprocess.run([str(item) for item in args], check=True,
                          capture_output=True, text=True).stdout


def caller_fixture(output, source):
    output.mkdir()
    obj = output / 'caller.o'
    command(['gcc', '-m64', '-ffreestanding', '-fno-pie', '-c', source, '-o', obj])
    undefined = {line.split()[-1] for line in command(['nm', '-u', obj]).splitlines()}
    provided = {'__kernel_start', '__kernel_end', '__writable_start'}
    names = sorted(undefined - provided)
    if not names or any(not (name.startswith('native_') or name == 'ext2_vfs_import') for name in names):
        raise AssertionError(('unexpected fixture relocation', names))
    stubs = ['.section .text', '.code64']
    for name in names:
        stubs += ['.globl ' + name, '.type ' + name + ',@function', name + ':',
                  'pushq %rbp', 'movq %rsp,%rbp', 'xorl %eax,%eax', 'leave', 'ret',
                  '.size ' + name + ',.-' + name]
    stubs += ['.section .note.GNU-stack,"",@progbits']
    asm = output / 'fixture-only-providers.S'
    asm.write_text('\n'.join(stubs) + '\n')
    stub_obj = output / 'fixture-only-providers.o'
    command(['gcc', '-m64', '-c', asm, '-o', stub_obj])
    executable = output / 'fixture64.elf'
    image = output / 'fixture32.elf'
    command(['ld', '-melf_x86_64', '--build-id=none', '-T',
             ROOT / 'arch/x86_64/disk_init_boot.ld', obj, stub_obj, '-o', executable])
    command(['objcopy', '-O', 'elf32-i386', executable, image])
    parsed = [stack.elf(path.read_bytes()) for path in (executable, image)]
    symbols = {name: row['value'] for name, row in parsed[0]['symbols'].items()}
    return parsed, symbols


def mutated_images(images, address, replacement, indices=(0, 1)):
    changed = copy.deepcopy(images)
    for index in indices:
        text = changed[index]['sections']['.text']
        offset = address - text['address']
        raw = bytearray(text['data'])
        if not 0 <= offset <= len(raw) - len(replacement):
            raise AssertionError('mutation outside text')
        raw[offset:offset + len(replacement)] = replacement
        text['data'] = bytes(raw)
    return changed


class CallerPrefix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='heptakernel-fault-stack-')
        root = Path(cls.temp.name)
        cls.candidate, cls.symbols = caller_fixture(root / 'candidate',
            ROOT / 'arch/x86_64/disk_init_fault_controls_candidate_boot.S')
        cls.predecessor, cls.old_symbols = caller_fixture(root / 'predecessor',
            ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S')
        cls.prefix = fault.bind_capture_prefix(cls.candidate, cls.symbols, fault.CAPTURE_KINDS[2])
        OBSERVED['prefix'] = {key: cls.prefix[key] for key in
            ('bytes', 'capture_bytes', 'temporary_control_bytes', 'machine_argument_words',
             'controls_machine_argument_words', 'restored_stack_bytes')}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_candidate_full_assembled_prefix(self):
        self.assertEqual(self.prefix['bytes'], 103)
        self.assertEqual(self.prefix['restored_stack_bytes'], 176)
        self.assertTrue(self.prefix['both_paths_release_control_prefix'])
        self.assertTrue(self.prefix['full_u64_capture_result_tested'])
        self.assertTrue(self.prefix['refusal_skips_publisher'])
        self.assertTrue(self.prefix['refusal_status_word_preserved'])
        self.assertFalse(self.prefix['assembly_fault_control_reads'])
        self.assertEqual(self.prefix['parts']['controls_call']['target'],
                         self.symbols[fault.CONTROLS_EXPORT])
        self.assertEqual(self.prefix['parts']['publisher_call']['target'],
                         self.symbols[fault.PUBLISH_EXPORT])

    def test_predecessor_full_assembled_prefix_unchanged(self):
        old = fault.bind_capture_prefix(self.predecessor, self.old_symbols, fault.CAPTURE_KINDS[1])
        self.assertEqual(old['bytes'], 82)
        self.assertEqual(old['restored_stack_bytes'], 176)
        with self.assertRaises((KeyError, stack.ProofError)):
            fault.bind_capture_prefix(self.predecessor, self.old_symbols, fault.CAPTURE_KINDS[2])
        with self.assertRaises(stack.ProofError):
            fault.bind_capture_prefix(self.candidate, self.symbols, fault.CAPTURE_KINDS[1])

    def test_every_prefix_byte_binds_both_images(self):
        raw = bytes.fromhex(self.prefix['hex'])
        count = 0
        for indices in ((0,), (1,), (0, 1)):
            for offset, value in enumerate(raw):
                with self.subTest(images=indices, offset=offset):
                    changed = mutated_images(self.candidate, self.prefix['site'] + offset,
                                             bytes((value ^ 1,)), indices)
                    with self.assertRaisesRegex(stack.ProofError, 'prefix byte binding'):
                        fault.bind_capture_prefix(changed, self.symbols, fault.CAPTURE_KINDS[2])
                    count += 1
        OBSERVED['changed_prefix_rejections'] = count

    def test_each_control_and_publisher_label_binds(self):
        names = (*fault.CONTROLS_LABELS, *fault.PUBLISH_LABELS,
                 fault.CONTROLS_EXPORT, fault.PUBLISH_EXPORT, 'fault_stack', 'fault_top',
                 'fault_record', 'exec_fetch_context')
        count = 0
        for name in names:
            for delta in (-1, 1):
                with self.subTest(symbol=name, delta=delta):
                    altered = dict(self.symbols)
                    altered[name] += delta
                    with self.assertRaises(stack.ProofError):
                        fault.bind_capture_prefix(self.candidate, altered, fault.CAPTURE_KINDS[2])
                    count += 1
        OBSERVED['changed_symbol_rejections'] = count

    def test_missing_second_image_and_wrong_kind_reject(self):
        with self.assertRaisesRegex(stack.ProofError, 'both loaded images'):
            fault.bind_capture_prefix(self.candidate[:1], self.symbols, fault.CAPTURE_KINDS[2])
        with self.assertRaisesRegex(stack.ProofError, 'unsupported'):
            fault.bind_capture_prefix(self.candidate, self.symbols, 'unqualified')

    def test_terminal_and_cli_bind_both_images(self):
        for name, width in (('fatal_status', 1), ('halt_forever', 4)):
            for indices in ((0,), (1,), (0, 1)):
                with self.subTest(name=name, images=indices):
                    changed = mutated_images(self.candidate, self.symbols[name], b'\x90' * width, indices)
                    with self.assertRaises(stack.ProofError):
                        fault.bind_capture_prefix(changed, self.symbols, fault.CAPTURE_KINDS[2])

    def test_refusal_cannot_publish_or_leak_reserved_prefix(self):
        parts = self.prefix['parts']
        patches = {
            'capture_success_condition': bytes.fromhex('90 85 c0'),
            'capture_success_branch': bytes.fromhex('75 06'),
            'restore_refused_controls': bytes.fromhex('48 83 c4 10'),
            'refuse_to_stop': b'\xeb\x00',
            'restore_controls': bytes.fromhex('48 83 c4 10'),
        }
        for name, replacement in patches.items():
            with self.subTest(part=name):
                self.assertEqual(len(replacement), parts[name]['bytes'])
                changed = mutated_images(self.candidate, parts[name]['address'], replacement)
                with self.assertRaisesRegex(stack.ProofError, 'prefix byte binding'):
                    fault.bind_capture_prefix(changed, self.symbols, fault.CAPTURE_KINDS[2])


class NativeHelperStack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if HELPER_OBJECT is None:
            raise unittest.SkipTest('pass --helper-object to check a real qualified native helper')
        cls.path = Path(HELPER_OBJECT).resolve()
        parsed = stack.elf(cls.path.read_bytes())
        cls.raw = parsed['sections']['.text']['data']
        cls.entry = parsed['symbols'][fault.CONTROLS_EXPORT]['value']
        cls.objdump = Path(shutil.which('objdump')).resolve()
        cls.instructions = stack.decode(cls.raw, 0, cls.objdump)
        cls.analyzer = cls.analyze(cls.raw)
        cls.result = cls.analyzer.function(cls.entry, 'native')
        OBSERVED['native_helper'] = dict(object=stack.identity(cls.path), text_bytes=len(cls.raw),
            entry=cls.entry, wrapper_transitive_bytes=cls.result['bytes'],
            full_capture_peak_bytes=208 + 8 + cls.result['bytes'],
            native_functions=len(cls.analyzer.functions),
            reachable_instructions=len(cls.analyzer.decoded_reachable),
            guest_executions=0, privileged_host_executions=0)

    @classmethod
    def analyze(cls, raw, spans=None):
        instructions = stack.decode(raw, 0, cls.objdump)
        analyzer = stack.Analyzer(instructions, [(0, len(raw))] if spans is None else spans,
                                  {}, -1, 16384 - 208)
        analyzer.function(cls.entry, 'native')
        return analyzer

    def test_actual_wrapper_and_internal_frame(self):
        self.assertEqual(self.result['bytes'], 1912)
        self.assertEqual(208 + 8 + self.result['bytes'], 2128)
        self.assertEqual(len(self.analyzer.functions), 2)
        self.assertEqual(self.result['calls'][0]['caller_debt'], 120)
        self.assertEqual(self.result['return_sites'], 1)
        self.assertFalse(self.analyzer.handoff_sites)

    def test_native_call_target_must_be_admitted_entry(self):
        call = self.result['calls'][0]
        instruction = self.instructions[call['address']]
        altered = bytearray(self.raw)
        altered[instruction.address + 1:instruction.address + 5] = struct.pack(
            '<i', call['target'] + 1 - instruction.following)
        with self.assertRaisesRegex(stack.ProofError, 'supported frame entry'):
            self.analyze(bytes(altered))

    def test_reachable_child_must_be_in_bound_native_span(self):
        with self.assertRaisesRegex(stack.ProofError, 'outside bound native text'):
            self.analyze(self.raw, [(self.entry, len(self.raw))])

    def test_private_frame_overflow_and_underallocation_reject(self):
        child = self.result['calls'][0]['target']
        allocation = self.instructions[child + 4]
        self.assertEqual(allocation.raw[:3], bytes.fromhex('48 81 ec'))
        for amount in (0x4000, 0x400):
            with self.subTest(private_frame_bytes=amount):
                altered = bytearray(self.raw)
                altered[allocation.address + 3:allocation.address + 7] = struct.pack('<I', amount)
                with self.assertRaises(stack.ProofError):
                    self.analyze(bytes(altered))

    def test_unbalanced_wrapper_return_rejects(self):
        leaves = [item for address, item in self.instructions.items()
                  if address >= self.entry and item.operation == 'leave']
        self.assertEqual(len(leaves), 1)
        altered = bytearray(self.raw)
        altered[leaves[0].address] = 0x90
        with self.assertRaisesRegex(stack.ProofError, 'unbalanced'):
            self.analyze(bytes(altered))


class MixedSourceRoots(unittest.TestCase):
    def test_cached_baseline_module_and_candidate_root_reach_input_guard(self):
        # Load the actual candidate checker at another root while the actual
        # pinned baseline module remains cached at its original root. The
        # deliberately incomplete input must reach the normal entry-symbol
        # refusal after source identity collection, not fail on relative paths
        # or module-name shadowing. This is not a successful runtime proof.
        with tempfile.TemporaryDirectory(prefix='heptakernel-mixed-roots-') as temp:
            path = Path(temp) / 'tools/check_disk_init_fault_controls_stack.py'
            path.parent.mkdir()
            path.write_bytes(Path(fault.__file__).read_bytes())
            spec = importlib.util.spec_from_file_location('heptakernel_mixed_root_test', path)
            mixed = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mixed)
            self.assertIs(mixed.original, fault.original)
            self.assertNotEqual(mixed.ROOT, mixed.original.ROOT)
            actual_sources = {Path(mixed.__file__).resolve(),
                              Path(mixed.original.__file__).resolve(),
                              mixed.POLICY, mixed.boot_stack.POLICY}
            with mock.patch.object(mixed, 'source_paths', return_value=actual_sources):
                with self.assertRaisesRegex(stack.ProofError, 'missing fault proof entry symbols'):
                    mixed.prove({}, {'symbols': {}})
            OBSERVED['mixed_source_root_rejection'] = 'missing fault proof entry symbols'


def main():
    global HELPER_OBJECT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--helper-object', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    HELPER_OBJECT = args.helper_object
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(schema='heptakernel.disk-init-fault-controls-stack-unit.v1',
        status='PASS' if result.wasSuccessful() else 'FAIL',
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), fixture_images_executed=0,
        full_runtime_verified=False, guest_executions=0, full_linux_acceptance='HOLD',
        observations=OBSERVED)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
