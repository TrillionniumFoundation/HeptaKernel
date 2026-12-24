#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the five new HIA dispatcher functions against scripted providers.

This is a source-control-flow and borrowed-view test.  The retained directory
providers are scripted here; this suite does not claim their native behavior,
physical usercopy, a compiler run or a guest boot.
"""
from __future__ import annotations

from collections import deque
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_ext2_dir_whole_call_dispatch_v1 as author

MASK = (1 << 64) - 1
EXPORT = 'native_ext2_dir_whole_call_dispatch_v1'
BEGIN = 'native_ext2_dir_whole_call_begin'
PROBE = 'native_ext2_dir_owned_probe'
COPY = 'native_ext2_dir_whole_call_copy'
REPLAY = 'native_ext2_dir_owned_replay'
NAMES = {EXPORT, *(f'whole_dispatch_v1_{name}' for name in ('begin', 'copy', 'probe', 'replay'))}
CONTEXT_BYTES, SYSTEM_BYTES, RAW_BYTES, OWNER_BYTES = 123040, 122880, 160, 1336192


class View:
    def __init__(self, root, start=0, length=None, readonly=False, parent=None):
        self.root = root
        self.start = start
        self.length = len(root) - start if length is None else length
        self.readonly = readonly
        self.parent = parent
        self.active = True
        if not 0 <= start <= start + self.length <= len(root):
            raise ValueError('View outside root')

    def bytes(self):
        return bytes(self.root[self.start:self.start + self.length])

    def write_word(self, offset, value):
        if self.readonly or not self.active or not 0 <= offset <= self.length - 8:
            raise ValueError('Invalid model-provider store')
        struct.pack_into('<Q', self.root, self.start + offset, value & MASK)


class SourceVM:
    """Bounded walker for the operations in the actual five new HIA functions.

    No Python function implements the dispatch decision.  Branches and calls
    below are read from the generated HIA source; scripts independently state
    the expected provider order and return values.
    """
    def __init__(self, source, provider, fuel=400000):
        self.provider = provider
        self.fuel = fuel
        self.functions = {}
        self.active_loans = []
        self.loan_events = []
        for match in re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', source, re.M | re.S):
            name = match.group(1)
            if name not in NAMES:
                continue
            body = match.group(0).splitlines()
            header = re.fullmatch(r'fn \w+\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\((\w+)\)', body[0])
            if not header or name in self.functions:
                raise ValueError('Malformed or duplicate new function')
            blocks, current, ssa = {}, None, set()
            for line in body[1:-1]:
                block = re.fullmatch(r'block (\w+)\(([^)]*)\)', line)
                if block:
                    current = block.group(1)
                    if current in blocks:
                        raise ValueError('Duplicate block')
                    fields = block.group(2).split(',') if block.group(2) else []
                    parameters = [field.split(':')[0] for field in fields]
                    for value in parameters:
                        if value in ssa:
                            raise ValueError('Duplicate function-wide SSA value')
                        ssa.add(value)
                    blocks[current] = (parameters, [])
                else:
                    if current is None:
                        raise ValueError('Instruction before block')
                    assigned = re.match(r'  (\w+):\w+ = ', line)
                    if assigned:
                        if assigned.group(1) in ssa:
                            raise ValueError('Duplicate function-wide SSA value')
                        ssa.add(assigned.group(1))
                    blocks[current][1].append(line.strip())
            entry = header.group(3)
            params = [field.split(':')[0] for field in header.group(1).split(',')]
            if entry not in blocks or params != blocks[entry][0]:
                raise ValueError('Entry signature mismatch')
            self.functions[name] = (entry, blocks)
        if set(self.functions) != NAMES:
            raise ValueError('New function inventory differs')

    @staticmethod
    def arguments(text, environment):
        return [environment[name] for name in text.split(',')] if text else []

    def borrow(self, root, offset, length):
        if root.readonly or not root.active or offset < 0 or length < 0 or offset + length > root.length:
            raise ValueError('Bad mutable loan')
        start, end = root.start + offset, root.start + offset + length
        for loan in self.active_loans:
            if loan.root is root.root and max(start, loan.start) < min(end, loan.start + loan.length):
                raise ValueError('Overlapping mutable loans')
        loan = View(root.root, start, length, False, root)
        self.active_loans.append(loan)
        self.loan_events.append(('borrow', offset, length))
        return loan

    def run(self, name, arguments):
        if name not in self.functions:
            return self.provider(name, arguments) & MASK
        entry, blocks = self.functions[name]
        label, passed = entry, arguments
        initial_loans = list(self.active_loans)
        while True:
            parameters, instructions = blocks[label]
            if len(passed) != len(parameters):
                raise ValueError('Block arity mismatch')
            environment = dict(zip(parameters, passed))
            jumped = False
            for line in instructions:
                self.fuel -= 1
                if self.fuel < 0:
                    raise ValueError('Source-walker fuel exhausted')
                assigned = re.fullmatch(r'(\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
                if assigned:
                    value, kind, operation, operands, attributes = assigned.groups()
                    args = self.arguments(operands, environment)
                    attributes = json.loads(attributes) if attributes else {}
                    if operation == 'const':
                        result = attributes['value']
                    elif operation == 'buffer.len':
                        result = args[0].length
                    elif operation == 'borrow.mut_range':
                        result = self.borrow(*args)
                    elif operation == 'call':
                        result = self.run(attributes['function'], args)
                    elif operation == 'int.add.wrap':
                        result = (args[0] + args[1]) & MASK
                    elif operation == 'bool.and':
                        result = bool(args[0] and args[1])
                    elif operation.startswith('compare.'):
                        op = operation.split('.')[1]
                        result = {'eq': lambda a, b: a == b, 'le': lambda a, b: a <= b,
                                  'lt': lambda a, b: a < b, 'ge': lambda a, b: a >= b}[op](*args)
                    else:
                        raise ValueError('Unexpected source operation: ' + operation)
                    environment[value] = result
                    continue
                ended = re.fullmatch(r'_ = loan.end\((\w+)\)', line)
                if ended:
                    loan = environment[ended.group(1)]
                    if loan not in self.active_loans or not loan.active:
                        raise ValueError('Invalid loan end')
                    self.active_loans.remove(loan)
                    loan.active = False
                    self.loan_events.append(('end', loan.start - loan.parent.start, loan.length))
                    continue
                branch = re.fullmatch(r'branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
                jump = re.fullmatch(r'jump (\w+)\(([^)]*)\)', line)
                returned = re.fullmatch(r'ret\((\w+)\)', line)
                if branch:
                    choice = 2 if environment[branch.group(1)] else 4
                    label = branch.group(choice)
                    passed = self.arguments(branch.group(choice + 1), environment)
                    jumped = True
                    break
                if jump:
                    label = jump.group(1)
                    passed = self.arguments(jump.group(2), environment)
                    jumped = True
                    break
                if returned:
                    if self.active_loans != initial_loans:
                        raise ValueError('Borrowed view escaped function')
                    return environment[returned.group(1)]
                raise ValueError('Unexpected source line: ' + line)
            if not jumped:
                raise ValueError('Block without terminator')


class Script:
    def __init__(self, rows, image, context, owner):
        self.rows = deque(rows)
        self.image, self.context, self.owner = image, context, owner
        self.calls = []
        self.original_raw = context.root[context.start + SYSTEM_BYTES:context.start + CONTEXT_BYTES]

    def __call__(self, name, arguments):
        if not self.rows:
            raise AssertionError('Unexpected extra provider call: ' + name)
        expected, status, effect = self.rows.popleft()
        if name != expected:
            raise AssertionError(('Provider order', name, expected))
        if name in (BEGIN, COPY):
            raw, system, owner = arguments
            if (raw.root is not self.context.root or raw.start != self.context.start + SYSTEM_BYTES or
                    raw.length != RAW_BYTES or raw.readonly):
                raise AssertionError('Raw sibling is not exactly the captured frame')
        elif name in (PROBE, REPLAY):
            image, owner, system = arguments
            if image is not self.image or not image.readonly:
                raise AssertionError('Immutable image binding differs')
            raw = View(self.context.root, self.context.start + SYSTEM_BYTES, RAW_BYTES)
        else:
            raise AssertionError('Unscripted retained function: ' + name)
        if (system.root is not self.context.root or system.start != self.context.start or
                system.length != SYSTEM_BYTES or system.readonly or owner is not self.owner):
            raise AssertionError('Original system or owner roots differ')
        self.calls.append((name, status & MASK, raw.bytes()))
        if effect:
            effect(raw, system, owner)
        return status


def row(name, status, effect=None):
    return (name, status, effect)


def run_script(source, rows, *, context_bytes=CONTEXT_BYTES, owner_bytes=OWNER_BYTES):
    image_backing = bytearray(b'unchanged exact immutable directory image')
    context_backing = bytearray(b'C' * (32 + context_bytes + 32))
    owner_backing = bytearray(b'O' * (32 + owner_bytes + 32))
    image = View(image_backing, readonly=True)
    context = View(context_backing, 32, context_bytes)
    owner = View(owner_backing, 32, owner_bytes)
    if context_bytes >= CONTEXT_BYTES:
        raw = View(context_backing, 32 + SYSTEM_BYTES, RAW_BYTES)
        for offset in range(0, RAW_BYTES, 8):
            raw.write_word(offset, 0xFEDCBA9800000000 + offset)
    before = (bytes(image_backing), bytes(context_backing), bytes(owner_backing))
    script = Script(rows, image, context, owner)
    vm = SourceVM(source, script)
    result = vm.run(EXPORT, [image, context, owner])
    if script.rows:
        raise AssertionError(('Expected calls were skipped', len(script.rows)))
    if vm.active_loans:
        raise AssertionError('Live loan after dispatcher return')
    if bytes(image_backing) != before[0]:
        raise AssertionError('Readonly image changed')
    for data, old in ((context_backing, before[1]), (owner_backing, before[2])):
        if data[:32] != old[:32] or data[-32:] != old[-32:]:
            raise AssertionError('Root canary changed')
    return result, script, vm, before, (bytes(image_backing), bytes(context_backing), bytes(owner_backing))


class DispatcherSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = author.SOURCE.read_text()

    def run_case(self, rows, expected, **kwargs):
        result = run_script(self.source, rows, **kwargs)
        self.assertEqual(result[0], expected & MASK)
        return result

    def test_generated_source_abi_and_all_original_bodies_are_exact(self):
        source, abi = author.author()
        self.assertEqual(source, author.SOURCE.read_bytes())
        self.assertEqual(abi, json.loads(author.ABI.read_bytes()))
        extract = lambda text: {m.group(1): m.group(0) for m in re.finditer(
            r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', text, re.M | re.S)}
        original, complete = extract(author.BASE.read_text()), extract(source.decode())
        self.assertEqual((len(original), len(complete)), (44, 49))
        self.assertEqual({name: complete[name] for name in original}, original)
        self.assertEqual(set(complete) - set(original), NAMES)
        self.assertEqual(abi['root_bytes'], [None, 123040, 1336192])
        self.assertEqual((abi['metadata_records'], abi['external_call_sites']), (6, 5))
        self.assertFalse(abi['native_behavior_qualified'])
        self.assertFalse(abi['guest_execution_qualified'])

    def test_all_pinned_input_mutations_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative in author.PINS:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / relative).read_bytes())
            with mock.patch.multiple(author, ROOT=root, BASE=root / author.BASE.relative_to(ROOT),
                    BASE_ABI=root / author.BASE_ABI.relative_to(ROOT),
                    ENUMERATION=root / author.ENUMERATION.relative_to(ROOT)):
                for relative in author.PINS:
                    path = root / relative
                    original = path.read_bytes()
                    path.write_bytes(original + b'\n')
                    with self.subTest(path=relative), self.assertRaisesRegex(ValueError, 'Pinned dispatcher input'):
                        author.author()
                    path.write_bytes(original)

    def test_shape_refusal_precedes_all_provider_calls_and_writes(self):
        for context, owner in ((123039, 1336192), (123041, 1336192),
                               (123040, 1336191), (123040, 1336193), (0, 0)):
            with self.subTest(context=context, owner=owner):
                result = self.run_case([], -22, context_bytes=context, owner_bytes=owner)
                self.assertEqual(result[3], result[4])
                self.assertEqual(result[2].loan_events, [])

    def test_begin_negative_errors_preserve_full_width(self):
        for status in (-22, -16, -75, -5, -1, 1 << 63, MASK - 1000):
            with self.subTest(status=status):
                result = self.run_case([row(BEGIN, status)], status)
                self.assertEqual(result[3], result[4])

    def test_begin_nonnegative_nonready_is_never_completion(self):
        for status in (0, 2, 3, 4, (1 << 63) - 1):
            with self.subTest(status=status):
                result = self.run_case([row(BEGIN, status)], -5)
                self.assertEqual(result[3], result[4])

    def test_probe_zero_and_one_both_reach_copy(self):
        for status in (0, 1):
            result = self.run_case([row(BEGIN, 1), row(PROBE, status), row(COPY, 0)], 0)
            self.assertEqual(result[3], result[4])

    def test_unexpected_probe_never_runs_copy(self):
        for status in (2, 3, 4, -1, -22, 1 << 63):
            with self.subTest(status=status):
                result = self.run_case([row(BEGIN, 1), row(PROBE, status)], -5)
                self.assertEqual(result[3], result[4])

    def test_copy_fatal_stops_and_retains_effects(self):
        def diagnostic(raw, system, owner):
            system.write_word(80656, 3)
            owner.write_word(18816, MASK - 4)
        result = self.run_case([row(BEGIN, 1), row(PROBE, 1), row(COPY, 3, diagnostic)], 3)
        self.assertEqual(result[4][1][32 + SYSTEM_BYTES:32 + CONTEXT_BYTES],
                         result[3][1][32 + SYSTEM_BYTES:32 + CONTEXT_BYTES])
        self.assertEqual(struct.unpack_from('<Q', result[4][1], 32 + 80656)[0], 3)
        self.assertEqual(struct.unpack_from('<Q', result[4][2], 32 + 18816)[0], MASK - 4)

    def test_copy_unexpected_actions_never_replay(self):
        for status in (1, 4, -1, -22, 1 << 63):
            with self.subTest(status=status):
                self.run_case([row(BEGIN, 1), row(PROBE, 1), row(COPY, status)], -5)

    def test_replay_requires_exact_zero_before_finalize(self):
        for status in (1, 2, 3, 4, -1, -5, 1 << 63):
            with self.subTest(status=status):
                result = self.run_case([row(BEGIN, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, status)], -5)
                self.assertEqual(result[3], result[4])

    def test_finalize_fatal_and_unexpected_statuses(self):
        for status, expected in ((3, 3), (2, -5), (4, -5), (-1, -5), (-22, -5), (1 << 63, -5)):
            with self.subTest(status=status):
                result = self.run_case([row(BEGIN, 1), row(PROBE, 1), row(COPY, 2),
                                        row(REPLAY, 0), row(COPY, status)], expected)
                self.assertEqual(result[3], result[4])

    def test_multiple_stages_keep_one_raw_frame_and_final_publication(self):
        def scratch(raw, system, owner):
            system.write_word(80672, 4096)
            owner.write_word(18896, 1036)
        def publish(raw, system, owner):
            raw.write_word(112, 6720)
        rows = [row(BEGIN, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, 0, scratch),
                row(COPY, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, 0), row(COPY, 0, publish)]
        result = self.run_case(rows, 0)
        original_raw = result[3][1][32 + SYSTEM_BYTES:32 + CONTEXT_BYTES]
        self.assertTrue(all(call[2] == original_raw for call in result[1].calls))
        final_raw = bytearray(original_raw)
        struct.pack_into('<Q', final_raw, 112, 6720)
        self.assertEqual(result[4][1][32 + SYSTEM_BYTES:32 + CONTEXT_BYTES], final_raw)
        self.assertEqual(struct.unpack_from('<Q', result[4][1], 32 + 80672)[0], 4096)
        self.assertEqual(struct.unpack_from('<Q', result[4][2], 32 + 18896)[0], 1036)

    def test_exact_original_1024_probe_bound(self):
        for completes in (False, True):
            rows = [row(BEGIN, 1)]
            for index in range(1024):
                rows.extend((row(PROBE, 1), row(COPY, 2), row(REPLAY, 0),
                             row(COPY, 0 if completes and index == 1023 else 1)))
            result = self.run_case(rows, 0 if completes else -75)
            self.assertEqual(sum(name == PROBE for name, _, _ in result[1].calls), 1024)
            self.assertEqual(len(result[1].calls), 4097)
            self.assertEqual(result[3], result[4])

    def test_static_sibling_loans_are_exact_and_all_end(self):
        result = self.run_case([row(BEGIN, 1), row(PROBE, 1), row(COPY, 2),
                                row(REPLAY, 0), row(COPY, 0)], 0)
        events = result[2].loan_events
        self.assertEqual(sum(event == ('borrow', 0, 122880) for event in events), 5)
        self.assertEqual(sum(event == ('borrow', 122880, 160) for event in events), 3)
        for offset, size in ((0, 122880), (122880, 160)):
            self.assertEqual(events.count(('borrow', offset, size)), events.count(('end', offset, size)))

    def test_real_source_mutants_are_detected(self):
        # All replacements occur only in the new five functions.  The original
        # 44 complete bodies remain frozen even in these local control inputs.
        before, added = self.source.split('fn whole_dispatch_v1_begin(', 1)
        added = 'fn whole_dispatch_v1_begin(' + added
        mutants = [
            ('overlapping raw sibling', added.replace('v3:usize = const() {"value":122880}',
                                                       'v3:usize = const() {"value":122879}', 1)),
            ('short raw sibling', added.replace('{"value":160}', '{"value":159}', 1)),
            ('wrong probe provider', added.replace('"function":"native_ext2_dir_owned_probe"',
                                                    '"function":"native_ext2_dir_owned_replay"', 1)),
        ]
        rows = [row(BEGIN, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, 0), row(COPY, 0)]
        for name, source in mutants:
            with self.subTest(mutant=name), self.assertRaises((ValueError, AssertionError)):
                run_script(before + source, rows)

        # Changing the exact retained probe cap must be caught by the independent
        # 1024-row script: it never authorizes a 1025th provider invocation.
        cap = added.replace('{"value":1024}', '{"value":1025}', 1)
        rows = [row(BEGIN, 1)] + [entry for _ in range(1024) for entry in
                (row(PROBE, 1), row(COPY, 2), row(REPLAY, 0), row(COPY, 1))]
        with self.assertRaisesRegex(AssertionError, 'Unexpected extra provider call'):
            run_script(before + cap, rows)

        def altered_block(source, name, old, new):
            pattern = r'^block ' + name + r'\(.*?(?=^block |^end$)'
            match = re.search(pattern, source, re.M | re.S)
            self.assertIsNotNone(match)
            self.assertEqual(match.group(0).count(old), 1)
            return source[:match.start()] + match.group(0).replace(old, new) + source[match.end():]

        # These incorrect actors accept a response forbidden at that phase.
        # The independent script ends at the refused response, so no extra
        # replay, finalize or next-probe call is authorized.
        bad_copy = altered_block(added, 'copy_replay', '{"value":2}', '{"value":1}')
        with self.assertRaisesRegex(AssertionError, 'Unexpected extra provider call'):
            run_script(before + bad_copy, [row(BEGIN, 1), row(PROBE, 1), row(COPY, 1)])
        bad_replay = altered_block(added, 'replay', '{"value":0}', '{"value":1}')
        with self.assertRaisesRegex(AssertionError, 'Unexpected extra provider call'):
            run_script(before + bad_replay,
                       [row(BEGIN, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, 1)])
        bad_finalize = altered_block(added, 'finalize', '{"value":1}', '{"value":0}')
        with self.assertRaisesRegex(AssertionError, 'Unexpected extra provider call'):
            run_script(before + bad_finalize,
                       [row(BEGIN, 1), row(PROBE, 1), row(COPY, 2), row(REPLAY, 0), row(COPY, 0)])


if __name__ == '__main__':
    unittest.main()
