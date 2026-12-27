#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-level fault controls for the bounded HIA generation recycler.

These controls do not earn native or guest execution credit. The separate
QEMU runner executes the compiled HIA with an independent physical observer.
"""
import json
import contextlib
import io
import tempfile
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import normalize_x86_owner_current_frame_v1 as alpha

SOURCE = ROOT / 'src/x86_native_page_recycle_v1.hepta'
LAST = (1 << 54) - 1
MASK = (1 << 64) - 1
PATTERN = 0x12345678a5a5f00d


class Hardware:
    def __init__(self, generation=5, state=513, owner=1, page_index=0):
        self.base = 0x100000
        self.pool = self.base + 45056
        self.page = self.pool + page_index * 4096
        self.ptr = self.base + 3584 + page_index * 8
        self.flags = 2
        self.apic = 0xfee00900
        self.cpu = owner - 1
        self.fs = self.base
        self.gs = self.base + self.cpu * 32
        self.memory = {self.base + 3584 + i * 8: 5 << 10 for i in range(64)}
        self.memory.update({self.page + i * 8: PATTERN for i in range(512)})
        self.memory[self.ptr] = generation << 10 | state
        self.accesses = []
        self.hook = None

    def operation(self, op, args):
        self.accesses.append((op, tuple(args)))
        if op == 'x86.rflags.read': return self.flags
        if op == 'x86.msr.read':
            return {27: self.apic, 0xc0000100: self.fs, 0xc0000101: self.gs}[args[0]]
        if op == 'x86.mmio.read32':
            if args != [0xfee00020]: raise AssertionError('unexpected MMIO read')
            return self.cpu << 24
        if op == 'x86.fence.mfence': return None
        if op == 'x86.atomic.cmpxchg64':
            ptr, expected, replacement = args
            if ptr not in self.memory: raise AssertionError('native source escaped admitted memory')
            if self.hook: self.hook(self, ptr, expected, replacement)
            observed = self.memory[ptr]
            if observed == expected:
                self.memory[ptr] = replacement
            return observed
        raise AssertionError('unsupported hardware operation: ' + op)


def execute(hardware, page=None, generation=5, operation=2):
    # Closed source interpreter: control flow and scalar operations follow the
    # authored program; expected page/ledger states in tests are independent.
    program = alpha.parse(SOURCE.read_text())
    alpha.semantics(program)
    function = program['functions'][0]
    blocks = {block['name']: block for block in function['blocks']}
    label, values = function['entry'], [hardware.page if page is None else page, generation, operation]
    steps = 0
    while True:
        block = blocks[label]
        env = dict(zip((p[0] for p in block['parameters']), values, strict=True))
        for ins in block['instructions']:
            steps += 1
            if steps > 20000: raise AssertionError('bounded source did not terminate')
            args = [env[key] for key in ins['args']]
            op = ins['op']
            if op == 'const': value = json.loads(ins['attributes'])['value']
            elif op.startswith('x86.'): value = hardware.operation(op, args)
            else:
                a, b = args
                if op == 'int.add.wrap': value = (a + b) & MASK
                elif op == 'int.sub.wrap': value = (a - b) & MASK
                elif op == 'int.mul.wrap': value = (a * b) & MASK
                elif op == 'int.shr.checked':
                    if b >= 64: raise AssertionError('invalid shift')
                    value = a >> b
                elif op == 'bit.and': value = a & b
                elif op == 'bit.or': value = a | b
                elif op == 'bool.and': value = a and b
                elif op == 'compare.eq': value = a == b
                elif op == 'compare.ne': value = a != b
                elif op == 'compare.lt': value = a < b
                elif op == 'compare.le': value = a <= b
                elif op == 'compare.ge': value = a >= b
                else: raise AssertionError('unsupported scalar operation: ' + op)
            if ins['name'] != '_': env[ins['name']] = value
        term = block['term']
        if term['kind'] == 'ret': return env[term['args'][0]]
        edge = term['edges'][0 if term['kind'] == 'jump' or env[term['condition']] else 1]
        label, operands = edge
        values = [env[key] for key in operands]


class Recycling(unittest.TestCase):
    def test_original_claim_retire_and_cpu_binding_blocks_are_preserved(self):
        old = alpha.parse((ROOT / 'src/x86_native_page_owner.hepta').read_text())['functions'][0]
        new = alpha.parse(SOURCE.read_text())['functions'][0]
        previous = {b['name']: b for b in old['blocks']}
        candidate = {b['name']: b for b in new['blocks']}
        for name in set(previous) - {'start', 'slot'}:
            self.assertEqual(candidate[name], previous[name], name)
        self.assertEqual(old['parameters'], new['parameters'])

    def assert_unchanged_refusal(self, hardware, expected, **kwargs):
        before = dict(hardware.memory)
        self.assertEqual(execute(hardware, **kwargs), expected)
        self.assertEqual(hardware.memory, before)

    def test_full_page_scrub_precedes_next_generation_publication(self):
        for generation in (1, 5, LAST - 1):
            for owner in (1, 2):
                for index in (0, 63):
                    hw = Hardware(generation, 512 | owner, owner, index)
                    self.assertEqual(execute(hw, generation=generation), 0)
                    self.assertEqual(hw.memory[hw.ptr], (generation + 1) << 10)
                    self.assertEqual([hw.memory[hw.page + i * 8] for i in range(512)], [0] * 512)
                    writes = [args for op, args in hw.accesses if op == 'x86.atomic.cmpxchg64' and args[1] != args[2]]
                    self.assertEqual(writes[0], (hw.ptr, generation << 10 | 512 | owner,
                                                generation << 10 | 768 | owner))
                    self.assertEqual(writes[-1], (hw.ptr, generation << 10 | 768 | owner,
                                                 (generation + 1) << 10))
                    self.assertEqual(len(writes), 514)

    def test_stale_double_foreign_free_owned_and_busy_refusals(self):
        for state in (0, 1, 2, 514, 769, 770):
            self.assert_unchanged_refusal(Hardware(state=state), 9)
        hw = Hardware()
        self.assertEqual(execute(hw), 0)
        for operation in (0, 1, 2):
            self.assert_unchanged_refusal(hw, 9, generation=5, operation=operation)
        self.assert_unchanged_refusal(hw, 9, generation=6)
        self.assertEqual(execute(hw, generation=6, operation=0), 0)
        self.assertEqual(hw.memory[hw.ptr], 6145)

    def test_generation_exhaustion_is_never_published_as_zero(self):
        for generation in (0, LAST, LAST + 1, MASK):
            self.assert_unchanged_refusal(Hardware(generation=min(generation, LAST)), 6,
                                          generation=generation)

    def test_invalid_geometry_aliases_refuse_before_atomic_memory(self):
        for page in (0, 0x100000, 0x100000 + 3584, 0x100000 + 4096,
                     0x100000 + 45056 - 1, 0x100000 + 45056 + 1,
                     0x100000 + 45056 + 262144, MASK):
            hw = Hardware()
            self.assert_unchanged_refusal(hw, 6, page=page)
            self.assertFalse(any(op == 'x86.atomic.cmpxchg64' for op, _ in hw.accesses))

    def test_hardware_context_refusals_do_not_touch_page_or_ledger(self):
        for attribute, value in (('flags', 514), ('apic', 0xfee00d00), ('cpu', 2),
                                 ('fs', 0), ('fs', 0x100001), ('fs', 1789953), ('gs', 0x100008)):
            hw = Hardware()
            setattr(hw, attribute, value)
            self.assert_unchanged_refusal(hw, 6)
            self.assertFalse(any(op == 'x86.atomic.cmpxchg64' for op, _ in hw.accesses))

    def test_every_scrub_word_conflict_leaves_quarantined_ownership(self):
        for index in range(512):
            hw = Hardware()
            address = hw.page + index * 8
            def conflict(hardware, ptr, expected, replacement):
                if ptr == address and expected == PATTERN and replacement == 0:
                    hardware.memory[ptr] ^= 1
                    hardware.hook = None
            hw.hook = conflict
            self.assertEqual(execute(hw), 10)
            self.assertEqual(hw.memory[hw.ptr], 5889)
            self.assertEqual(hw.memory[address], PATTERN ^ 1)
            self.assertFalse(any(op == 'x86.atomic.cmpxchg64' and args == (hw.ptr, 5889, 6144)
                                 for op, args in hw.accesses))

    def test_post_scrub_validation_and_publication_conflicts_quarantine(self):
        hw = Hardware()
        def corrupt_after_scrub(hardware, ptr, expected, replacement):
            if ptr == hardware.page + 4096 - 8 and expected == PATTERN:
                hardware.memory[hardware.page] = 9
                hardware.hook = None
        hw.hook = corrupt_after_scrub
        self.assertEqual(execute(hw), 10)
        self.assertEqual(hw.memory[hw.ptr], 5889)
        hw = Hardware()
        def corrupt_publication(hardware, ptr, expected, replacement):
            if ptr == hardware.ptr and expected == 5889 and replacement == 6144:
                hardware.memory[ptr] = 5890
                hardware.hook = None
        hw.hook = corrupt_publication
        self.assertEqual(execute(hw), 10)
        self.assertEqual(hw.memory[hw.ptr], 5890)


class ReportFailureControls(unittest.TestCase):
    def test_failed_final_verification_cannot_leave_a_pass_report(self):
        import test_x86_native_page_recycle_qemu_v1 as runner

        class Guest:
            def __init__(self, argv, **kwargs):
                self.native = Path(argv[-1]).parent.name == 'native'
                self.returncode = 33 if self.native else 35
            def communicate(self, timeout):
                return (b'P' if self.native else b'F'), b''

        def fake_case(name, compiler, output, report):
            output.mkdir()
            result = {'name': name, 'image': {'path': str(output / 'guest32.elf')}}
            report['cases'].append(result)
            return result

        def fake_identity(path):
            return {'path': str(Path(path).resolve()), 'bytes': 0, 'sha256': '0' * 64}

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            argv = ['runner', '--compiler-dir', temporary, '--qemu-runtime', temporary,
                    '--output', str(output)]
            with mock.patch.object(sys, 'argv', argv), \
                 mock.patch.object(runner, 'inputs', return_value={}), \
                 mock.patch.object(runner.bootstrap, 'validate_compiler', return_value={}), \
                 mock.patch.object(runner, 'identity', side_effect=fake_identity), \
                 mock.patch.object(runner, 'qemu_runtime', return_value={'wrapper': {'path': '/fake/qemu'}}), \
                 mock.patch.object(runner, 'build_case', side_effect=fake_case), \
                 mock.patch.object(runner.subprocess, 'Popen', Guest), \
                 mock.patch.object(runner, 'verify', side_effect=ValueError('injected final verification failure')), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'injected final verification failure'):
                    runner.main()
            report = json.loads((output / 'report.json').read_bytes())
            self.assertEqual(report['status'], 'FAIL')
            self.assertIn('injected final verification failure', report['error'])
            self.assertEqual(len(report['cases']), 4)
            self.assertEqual(report['actual_guest_boots'], 8)

    def test_retained_absolute_tool_path_is_used(self):
        import test_x86_native_page_recycle_qemu_v1 as runner
        old = dict(runner.ACTIVE_TOOLS)
        try:
            runner.ACTIVE_TOOLS.clear()
            runner.ACTIVE_TOOLS['nm'] = '/retained/bin/nm'
            with mock.patch.object(runner.subprocess, 'run') as process:
                process.return_value.stdout = b'bound'
                self.assertEqual(runner.run(['nm', '-n', '/input.o']), b'bound')
                self.assertEqual(process.call_args.args[0], ['/retained/bin/nm', '-n', '/input.o'])
            with self.assertRaisesRegex(ValueError, 'Unbound verification tool'):
                runner.run(['objcopy', '/input.o'])
        finally:
            runner.ACTIVE_TOOLS.clear()
            runner.ACTIVE_TOOLS.update(old)


if __name__ == '__main__':
    unittest.main()
