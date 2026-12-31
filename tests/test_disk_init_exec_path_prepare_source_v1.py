#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the private handoff using source text and Python-owned byte arrays.

The small evaluator reads the actual generated wrapper and retained word writer.
It substitutes explicit Python boundary models for capture and prepare. It does
not execute the other HIA functions, validate physical copies, compile, load a
generated library, or run a guest. These are source/data-flow checks only.
"""
from __future__ import annotations
import argparse
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHOR_PATH = ROOT / 'tools/author_disk_init_exec_path_prepare_v1.py'
spec = importlib.util.spec_from_file_location('exec_path_prepare_author', AUTHOR_PATH)
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
RAW_SOURCE = author.SOURCE.read_bytes()
U64 = (1 << 64) - 1
NEG = lambda n: (-n) & U64
TRACES = []


@dataclass
class Storage:
    data: bytearray
    loans: dict = field(default_factory=dict)
    next_loan: int = 0


@dataclass
class View:
    storage: Storage
    start: int
    size: int
    writable: bool
    loan: int | None = None

    def check(self, offset, count, write=False):
        assert 0 <= offset <= self.size and 0 <= count <= self.size - offset
        assert not write or self.writable
        assert self.loan is None or self.loan in self.storage.loans
        lo, hi = self.start + offset, self.start + offset + count
        for ident, other in self.storage.loans.items():
            if ident == self.loan:
                continue
            overlaps = lo < other.start + other.size and other.start < hi
            assert not overlaps or (not write and not other.writable), 'Overlapping active loan'

    def read(self, offset, count):
        self.check(offset, count)
        return bytes(self.storage.data[self.start + offset:self.start + offset + count])

    def write(self, offset, raw):
        self.check(offset, len(raw), True)
        self.storage.data[self.start + offset:self.start + offset + len(raw)] = raw

    def borrow(self, offset, size, writable):
        self.check(offset, size, writable)
        self.storage.next_loan += 1
        ident = self.storage.next_loan
        view = View(self.storage, self.start + offset, size, writable, ident)
        self.storage.loans[ident] = view
        return view

    def end(self):
        assert self.loan is not None and self.storage.loans.pop(self.loan) is self


def root(data, writable):
    return View(Storage(bytearray(data)), 0, len(data), writable)


def parameters(text):
    return [p.split(':')[0] for p in text.split(',') if p]


class SourceEvaluator:
    """Closed instruction subset; unknown syntax or operations always fail."""
    def __init__(self, source, capture_result=0, prepare_result=None):
        self.source = source
        self.capture_result, self.prepare_result = capture_result, prepare_result
        self.events, self.instructions = [], 0
        self.snapshot = None

    def function(self, name, args):
        lines = author.function(self.source, name).decode().splitlines()
        blocks, current = {}, None
        for line in lines[1:-1]:
            if line.startswith('block '):
                match = re.fullmatch(r'block (\w+)\(([^)]*)\)', line)
                assert match and match[1] not in blocks
                current = (parameters(match[2]), [])
                blocks[match[1]] = current
            else:
                assert current is not None
                current[1].append(line.strip())
        label, values = 'start', args
        while True:
            names, body = blocks[label]
            assert len(names) == len(values)
            values_by_name = dict(zip(names, values, strict=True))
            for line in body:
                self.instructions += 1
                assert self.instructions <= 20000, 'Unexpected source control-flow expansion'
                ret = re.fullmatch(r'ret\((\w+)\)', line)
                if ret:
                    return values_by_name[ret[1]]
                jump = re.fullmatch(r'jump (\w+)\(([^)]*)\)', line)
                branch = re.fullmatch(r'branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
                if jump or branch:
                    if jump:
                        label, text = jump[1], jump[2]
                    else:
                        label, text = (branch[2], branch[3]) if values_by_name[branch[1]] else (branch[4], branch[5])
                    values = [values_by_name[a] for a in text.split(',') if a]
                    break
                match = re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
                assert match, 'Unknown HIA source syntax: ' + line
                target, kind, unused, operation, operands, metadata = match.groups()
                args = [values_by_name[a] for a in operands.split(',') if a]
                meta = json.loads(metadata) if metadata else {}
                result = self.operation(operation, args, kind, meta)
                if not unused:
                    assert target not in values_by_name, 'Duplicate SSA value'
                    if kind in ('u8', 'u32', 'u64', 'usize'):
                        assert type(result) is int and 0 <= result < 1 << {'u8': 8, 'u32': 32, 'u64': 64, 'usize': 64}[kind]
                    values_by_name[target] = result
            else:
                raise AssertionError('Block has no terminator')

    def operation(self, operation, args, kind, metadata):
        if operation == 'const':
            return metadata['value']
        if operation == 'buffer.len':
            return args[0].size
        if operation in ('compare.eq', 'compare.ge', 'compare.lt'):
            a, b = args
            return {'compare.eq': a == b, 'compare.ge': a >= b, 'compare.lt': a < b}[operation]
        if operation == 'select':
            return args[1] if args[0] else args[2]
        if operation in ('int.add.wrap', 'int.mul.wrap'):
            a, b = args
            return ((a + b) if operation == 'int.add.wrap' else (a * b)) & U64
        if operation == 'int.cast':
            assert metadata == {'mode': 'wrap'}
            return args[0] & ((1 << {'u8': 8, 'u32': 32, 'u64': 64, 'usize': 64}[kind]) - 1)
        if operation == 'int.shr.checked':
            assert 0 <= args[1] < 64
            return args[0] >> args[1]
        if operation == 'buffer.store':
            view, offset, octet = args
            view.write(offset, bytes([octet]))
            self.events.append(['write', view.start + offset, octet])
            return None
        if operation in ('borrow.read_range', 'borrow.mut_range'):
            view = args[0].borrow(args[1], args[2], operation == 'borrow.mut_range')
            self.events.append(['borrow', view.loan, view.start, view.size, view.writable])
            return view
        if operation == 'loan.end':
            view = args[0]
            self.events.append(['end', view.loan])
            view.end()
            return None
        if operation == 'call':
            name = metadata['function']
            if name == author.PRIVATE['epc_owned_put']:
                return self.function(name, args)
            if name == author.PRIVATE[author.NAMES[0]]:
                return self.capture(*args)
            if name == author.PROVIDER:
                return self.prepare(*args)
        raise AssertionError('Unsupported source instruction: ' + operation)

    def capture(self, raw, context, output):
        self.events.append(['capture', self.capture_result, raw.size, context.size, output.size])
        assert not raw.writable and not context.writable
        assert output.start == 0 and output.size == author.CAPTURE_BYTES and output.writable
        assert len(output.storage.loans) == 1
        assert all(output.storage.data[p:p + 8] == bytes(8) for p in author.READY_WORDS)
        if raw.size != author.RAW_BYTES or context.size != author.CONTEXT_BYTES:
            self.capture_result = NEG(22)
        if self.capture_result == 0:
            output.write(0, raw.read(0, raw.size))
            output.write(160, context.read(0, context.size))
            output.write(123040, b'HKXAC001')
            output.write(131912, b'HKXPC001')
            output.write(131840, (0xfedcba9876543210).to_bytes(8, 'little'))
        self.snapshot = output.read(0, author.BINDING_BYTES)
        return self.capture_result

    def prepare(self, status, binding, packet):
        self.events.append(['prepare', status, binding.start, binding.size, packet.start, packet.size])
        assert type(status) is int and status == self.capture_result
        assert binding.storage is packet.storage and not binding.writable and packet.writable
        assert (binding.start, binding.size) == (0, author.BINDING_BYTES)
        assert (packet.start, packet.size) == (author.PACKET_AT, author.PACKET_BYTES)
        assert len(binding.storage.loans) == 2
        assert binding.start + binding.size <= packet.start
        assert binding.read(0, binding.size) == self.snapshot
        assert packet.read(0, 8) == bytes(8)
        result = self.prepare_result
        if result is None:
            result = status if status >= 1 << 63 else (0 if status == 0 else NEG(5))
        # A boundary model may leave a ready-looking packet on failure. The real
        # pinned provider already clears it; the wrapper must clear all three too.
        packet.write(0, b'HKXKP001')
        packet.write(256, b'PREPARED')
        self.events.append(['prepare_return', result])
        return result


class HandoffSourceTests(unittest.TestCase):
    def execute(self, label, capture_result=0, prepare_result=None,
                workspace_bytes=author.WORK_BYTES, raw_bytes=160, context_bytes=122880):
        raw = root(bytes(i % 251 for i in range(raw_bytes)), False)
        context = root(bytes((i * 7) % 251 for i in range(context_bytes)), False)
        workspace = root(bytes([0xa5]) * workspace_bytes, True)
        before = bytes(workspace.storage.data)
        raw_before, context_before = bytes(raw.storage.data), bytes(context.storage.data)
        vm = SourceEvaluator(RAW_SOURCE, capture_result, prepare_result)
        result = vm.function(author.EXPORT, [raw, context, workspace])
        self.assertFalse(workspace.storage.loans)
        self.assertEqual(bytes(raw.storage.data), raw_before)
        self.assertEqual(bytes(context.storage.data), context_before)
        trace = dict(label=label, result=result, instruction_count=vm.instructions, events=vm.events,
                     final_workspace_sha256=hashlib.sha256(workspace.storage.data).hexdigest(),
                     raw_unchanged=True, context_unchanged=True, active_loans_after_return=0)
        TRACES.append(trace)
        return result, workspace.storage.data, before, vm

    def test_01_complete_source_inverse(self):
        source, contract = author.compose()
        self.assertEqual(RAW_SOURCE, source)
        self.assertEqual(author.ABI.read_bytes(), author.encoded(contract))
        self.assertEqual(len(contract['source_lineage']['retained_functions']), 19)
        self.assertEqual(contract['shape']['functions'], 20)

    def test_02_inverse_detects_changed_private_body(self):
        entry = author.function(RAW_SOURCE, author.PRIVATE[author.NAMES[0]])
        changed = entry.replace(b'"value":132096', b'"value":132095', 1)
        self.assertNotEqual(changed, entry)
        altered = RAW_SOURCE.replace(entry, changed, 1)
        with self.assertRaisesRegex(ValueError, 'source inverse differs'):
            author.verify_inverse(altered, (ROOT / author.CAPTURE).read_bytes())

    def test_03_header_authority_is_exact(self):
        original = (ROOT / author.CAPTURE).read_bytes()
        changed = original.replace(b'effects(privilege,read,write,trap)', b'effects(read,write,trap)', 1)
        with self.assertRaisesRegex(ValueError, 'header or import authority'):
            author.verify_inverse(RAW_SOURCE, changed)
        imports = re.findall(rb'^import .*$', RAW_SOURCE, re.M)
        self.assertEqual(imports, [line.encode() for line in author.ORIGINAL_IMPORTS + (author.NEW_IMPORT,)])

    def test_04_invalid_workspace_preserves_every_byte(self):
        for size in (0, 7, 123040, 132096, author.WORK_BYTES - 1, author.WORK_BYTES + 1):
            with self.subTest(size=size):
                result, data, before, vm = self.execute('invalid-workspace-' + str(size), workspace_bytes=size)
                self.assertEqual(result, NEG(22))
                self.assertEqual(bytes(data), before)
                self.assertEqual(vm.events, [])

    def test_05_success_direct_same_call_readonly_binding(self):
        result, data, _, vm = self.execute('success')
        self.assertEqual(result, 0)
        self.assertEqual(bytes(data[123040:123048]), b'HKXAC001')
        self.assertEqual(bytes(data[131912:131920]), b'HKXPC001')
        self.assertEqual(bytes(data[author.PACKET_AT:author.PACKET_AT + 8]), b'HKXKP001')
        self.assertEqual([e[0] for e in vm.events if e[0] in ('capture', 'prepare')], ['capture', 'prepare'])
        end = max(i for i, event in enumerate(vm.events) if event[0] == 'prepare_return')
        self.assertEqual([e[0] for e in vm.events[end + 1:]], ['end', 'end'])

    def test_06_capture_status_keeps_all_64_bits(self):
        for status in (NEG(2), NEG(5), NEG(7), NEG(13), NEG(14), NEG(22), NEG(36), NEG(95),
                       1, 1 << 32, (1 << 32) + 1, (1 << 63) - 1, 1 << 63, U64):
            with self.subTest(status=status):
                result, data, _, vm = self.execute('capture-status-' + str(status), capture_result=status)
                self.assertEqual(next(e[1] for e in vm.events if e[0] == 'prepare'), status)
                self.assertEqual(result, status if status >= 1 << 63 else NEG(5))
                self.assertTrue(all(data[p:p + 8] == bytes(8) for p in author.READY_WORDS))

    def test_07_prepare_failure_clears_all_three_ready_words(self):
        for status in (NEG(5), NEG(16), NEG(22), 1, 1 << 32, (1 << 63) - 1, 1 << 63, U64):
            with self.subTest(status=status):
                result, data, _, vm = self.execute('prepare-status-' + str(status), prepare_result=status)
                self.assertEqual(result, status if status >= 1 << 63 else NEG(5))
                self.assertTrue(all(data[p:p + 8] == bytes(8) for p in author.READY_WORDS))
                done = next(i for i, e in enumerate(vm.events) if e[0] == 'prepare_return')
                tail = vm.events[done + 1:]
                self.assertEqual([e[0] for e in tail[:2]], ['end', 'end'])
                self.assertEqual([e[1] for e in tail[2:]], [p + n for p in author.READY_WORDS for n in range(8)])

    def test_08_bad_input_shapes_still_clear_stale_packet(self):
        for raw_size, context_size in ((0, 122880), (159, 122880), (161, 122880),
                                       (160, 0), (160, 122879), (160, 122881)):
            with self.subTest(raw_size=raw_size, context_size=context_size):
                result, data, _, vm = self.execute('input-shape-' + str(raw_size) + '-' + str(context_size),
                                                  raw_bytes=raw_size, context_bytes=context_size)
                self.assertEqual(result, NEG(22))
                self.assertTrue(all(data[p:p + 8] == bytes(8) for p in author.READY_WORDS))
                self.assertEqual(next(e[1] for e in vm.events if e[0] == 'prepare'), NEG(22))

    def test_09_no_new_hardware_or_address_instruction(self):
        entry = author.function(RAW_SOURCE, author.EXPORT)
        self.assertNotIn(b'int.cast', entry)
        self.assertNotIn(b'buffer.load', entry)
        self.assertTrue(all(token not in RAW_SOURCE for token in (b'x86.', b'borrow.address', b'atomic')))
        contract = json.loads(author.ABI.read_bytes())
        self.assertEqual(contract['scope']['combined_graph_stack_bound'], 'NOT_EXECUTED')
        self.assertFalse(contract['scope']['default_runtime_adopted'])
        self.assertFalse(contract['scope']['runtime_qualified'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HandoffSourceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(schema='heptakernel.exec-path-prepare-source-checks.v1',
        status='SOURCE_DATA_FLOW_PASS' if result.wasSuccessful() else 'FAIL',
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        source_sha256=hashlib.sha256(RAW_SOURCE).hexdigest(),
        author_sha256=hashlib.sha256(AUTHOR_PATH.read_bytes()).hexdigest(),
        checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        execution_scope='Python evaluator of actual wrapper and word writer; capture/prepare boundary models',
        interpreted_hia_functions=[author.EXPORT, author.PRIVATE['epc_owned_put']],
        model_substitutions=[author.PRIVATE[author.NAMES[0]], author.PROVIDER],
        behavioral_cases=len(TRACES), cases=TRACES, compiler_invocations=0,
        generated_library_loads=0, native_subject_calls=0, physical_copy_calls=0,
        guest_executions=0, combined_graph_stack_bound='NOT_EXECUTED',
        runtime_qualified=False, full_linux_acceptance='HOLD')
    if args.output:
        with args.output.open('x') as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write('\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'cases'}, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
