#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent finite source checks for the terminal quiet HIA helper.

A bounded reader executes the actual source operations against injected
hardware values. The separate reference predicate uses architectural fields,
not source constants. This is source/model evidence, not native execution.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_owner_terminal_quiet_v1.hepta"
MASK64 = (1 << 64) - 1
APIC = 0xFEE00000
ID, TPR, SVR, LVT, INITIAL, CURRENT = (APIC + n for n in (0x20, 0x80, 0xF0, 0x320, 0x380, 0x390))
ISR = tuple(APIC + 0x100 + 16 * bank for bank in range(8))
IRR = tuple(APIC + 0x200 + 16 * bank for bank in range(8))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def names(raw):
    if not raw:
        return []
    result = raw.split(",")
    require(all(re.fullmatch(r"v[0-9]+", name) for name in result), "Unsupported value argument")
    return result


def parameters(raw):
    if not raw:
        return []
    result = []
    for item in raw.split(","):
        match = re.fullmatch(r"(v[0-9]+):(u16|u32|u64|bool)", item)
        require(match is not None, "Unsupported typed parameter")
        result.append((match[1], match[2]))
    require(len(result) == len({name for name, _ in result}), "Duplicate parameter")
    return result


def typed(value, kind):
    if kind == "bool":
        require(type(value) is bool, "Expected a Boolean source value")
    else:
        require(type(value) is int and 0 <= value < 1 << int(kind[1:]), "Value outside source integer width")
    return value


class Program:
    """Closed, bounded reader for the operations used in this specific source."""
    def __init__(self, source):
        self.functions = {}
        lines = [line.strip() for line in source.splitlines() if line.strip()]
        require(lines[:2] == ["hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf", "exports(f0)"],
                "Unexpected HIA header or exports")
        function = block = None
        for line in lines[2:]:
            if line.startswith("fn "):
                require(function is None, "Nested function")
                match = re.fullmatch(r"fn (f[0-9]+)\(([^)]*)\) -> \((u32|u64)\) "
                                     r"effects\(privilege,read,trap\) entry\(([a-z][a-z0-9]*)\)", line)
                require(match is not None and match[1] not in self.functions, "Unsupported or duplicate function")
                function = dict(parameters=parameters(match[2]), result=match[3], entry=match[4], blocks={})
                self.functions[match[1]] = function
            elif line.startswith("block "):
                require(function is not None, "Block outside function")
                match = re.fullmatch(r"block ([a-z][a-z0-9]*)\(([^)]*)\)", line)
                require(match is not None and match[1] not in function["blocks"], "Invalid block")
                block = dict(parameters=parameters(match[2]), statements=[])
                function["blocks"][match[1]] = block
            elif line == "end":
                require(function is not None, "Unexpected function end")
                require(function["entry"] in function["blocks"], "Missing entry block")
                function = block = None
            else:
                require(block is not None, "Instruction outside block")
                block["statements"].append(line)
        require(function is None and set(self.functions) == {"f0", "f1"}, "Unexpected function inventory")
        self.steps = 0

    def call(self, name, arguments, hardware, depth=0):
        require(depth < 4, "Source call depth exceeded")
        fn = self.functions[name]
        require(len(arguments) == len(fn["parameters"]), "Wrong function argument count")
        values = [typed(value, kind) for value, (_, kind) in zip(arguments, fn["parameters"], strict=True)]
        label = fn["entry"]
        while True:
            require(label in fn["blocks"], "Unknown target block")
            block = fn["blocks"][label]
            require(len(values) == len(block["parameters"]), "Wrong block argument count")
            env = {name: typed(value, kind) for (name, kind), value in zip(block["parameters"], values, strict=True)}
            transferred = False
            for line in block["statements"]:
                self.steps += 1
                require(self.steps <= 4096, "Source instruction bound exceeded")
                assignment = re.fullmatch(r"(v[0-9]+):(u16|u32|u64|bool) = ([a-z0-9.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if assignment:
                    destination, kind, op, args, raw_attrs = assignment.groups()
                    require(destination not in env, "Repeated block-local value")
                    operands = [env[key] for key in names(args)]
                    attrs = json.loads(raw_attrs) if raw_attrs else {}
                    value = self.operation(op, operands, attrs, kind, hardware, depth)
                    env[destination] = typed(value, kind)
                    continue
                returned = re.fullmatch(r"ret\((v[0-9]+)\)", line)
                if returned:
                    require(line == block["statements"][-1], "Instructions after return")
                    return typed(env[returned[1]], fn["result"])
                jump = re.fullmatch(r"jump ([a-z][a-z0-9]*)\(([^)]*)\)", line)
                branch = re.fullmatch(r"branch (v[0-9]+) ([a-z][a-z0-9]*)\(([^)]*)\) ([a-z][a-z0-9]*)\(([^)]*)\)", line)
                if jump:
                    label, args = jump.groups()
                elif branch:
                    condition = typed(env[branch[1]], "bool")
                    label, args = (branch[2], branch[3]) if condition else (branch[4], branch[5])
                else:
                    raise ValueError("Unsupported source statement: " + line)
                require(line == block["statements"][-1], "Instructions after transfer")
                values = [env[key] for key in names(args)]
                transferred = True
                break
            require(transferred, "Block did not terminate")

    def operation(self, op, args, attrs, kind, hardware, depth):
        if op == "const":
            require(not args and set(attrs) == {"value"}, "Malformed constant")
            return attrs["value"]
        if op == "call":
            require(set(attrs) == {"function"} and attrs["function"] in self.functions, "Unknown source call")
            return self.call(attrs["function"], args, hardware, depth + 1)
        require(not attrs, "Unexpected source operation attributes")
        if op == "x86.rflags.read":
            require(not args, "Unexpected RFLAGS argument")
            return hardware.flags()
        if op == "x86.msr.read":
            require(len(args) == 1, "Wrong MSR arity")
            return hardware.msr(args[0])
        if op == "x86.mmio.read32":
            require(len(args) == 1, "Wrong MMIO arity")
            return hardware.mmio(args[0])
        if op == "x86.io.in8":
            require(len(args) == 1, "Wrong port arity")
            return hardware.port(args[0])
        require(len(args) == 2, "Wrong scalar operation arity")
        left, right = args
        if op == "bit.and": return left & right
        if op == "bit.or": return left | right
        if op == "int.add.wrap": return (left + right) & ((1 << int(kind[1:])) - 1)
        if op == "compare.eq": return left == right
        if op == "compare.lt": return left < right
        if op == "bool.and": return typed(left, "bool") and typed(right, "bool")
        raise ValueError("Unmodeled source operation: " + op)


class Hardware:
    def __init__(self, *, flags=(2, 2), msr=0xFEE00900, registers=None, masks=(255, 255)):
        self.flag_values = tuple(flags)
        self.msr_value = msr
        self.registers = {ID: 0, SVR: 0x1FF, TPR: 0, LVT: 0x10051, INITIAL: 0, CURRENT: 0,
                          **{address: 0 for address in (*ISR, *IRR)}}
        if registers:
            self.registers.update(registers)
        self.masks = dict(zip((0x21, 0xA1), masks, strict=True))
        self.accesses = []
        self.flag_reads = 0

    def flags(self):
        require(self.flag_reads < len(self.flag_values), "Undeclared RFLAGS observation")
        value = typed(self.flag_values[self.flag_reads], "u64")
        self.flag_reads += 1
        self.accesses.append(("rflags", value))
        return value

    def msr(self, number):
        require(number == 0x1B, "Undeclared MSR read")
        value = typed(self.msr_value, "u64")
        self.accesses.append(("msr", number, value))
        return value

    def mmio(self, address):
        require(address in self.registers, "Undeclared MMIO address")
        value = typed(self.registers[address], "u32")
        self.accesses.append(("mmio", address, value))
        return value

    def port(self, number):
        require(number in self.masks and type(self.masks[number]) is int and 0 <= self.masks[number] <= 255,
                "Undeclared port or input width")
        value = self.masks[number]
        self.accesses.append(("port", number, value))
        return value


def reference(hardware):
    """Independent predicate over the injected architectural state."""
    values = hardware.registers
    if hardware.flag_values[0] & (1 << 9): return 1
    if hardware.msr_value != 0xFEE00900: return 2
    if values[ID] >> 24: return 3
    if values[SVR] != 0x1FF or values[TPR] != 0: return 4
    if values[LVT] not in (0x10051, 0x30051): return 5
    if values[INITIAL] or values[CURRENT]: return 6
    if any(values[address] for address in ISR): return 7
    if any(values[address] for address in IRR): return 8
    if hardware.masks[0x21] != 255 or hardware.masks[0xA1] != 255: return 9
    if hardware.flag_values[1] & (1 << 9): return 1
    return 0


class QuietSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text()

    def run_hardware(self, hardware, expected=None):
        predicted = reference(hardware)
        if expected is not None:
            self.assertEqual(predicted, expected)
        result = Program(self.source).call("f0", [], hardware)
        self.assertEqual(result, predicted)
        return hardware.accesses

    def test_quiet_reads_complete_hardware_state_in_order(self):
        hardware = Hardware()
        accesses = self.run_hardware(hardware, 0)
        self.assertEqual([row[1] for row in accesses if row[0] == "mmio"],
                         [ID, SVR, TPR, LVT, INITIAL, CURRENT, *ISR, *IRR])
        self.assertEqual([row[1] for row in accesses if row[0] == "port"], [0x21, 0xA1])
        self.assertEqual(accesses[0], ("rflags", 2))
        self.assertEqual(accesses[-1], ("rflags", 2))
        self.assertEqual(len(accesses), 27)

    def test_every_isr_and_irr_bit_in_every_bank_refuses(self):
        for banks, refusal in ((ISR, 7), (IRR, 8)):
            for bank, address in enumerate(banks):
                for bit in range(32):
                    with self.subTest(refusal=refusal, bank=bank, bit=bit):
                        accesses = self.run_hardware(Hardware(registers={address: 1 << bit}), refusal)
                        mmio = [row[1] for row in accesses if row[0] == "mmio"]
                        self.assertEqual(mmio[-8:], list(banks))
                        self.assertFalse(any(row[0] == "port" for row in accesses))
                        if banks == ISR:
                            self.assertFalse(set(IRR) & set(mmio))

    def test_entry_if_refuses_before_msr_mmio_or_port(self):
        for flags in (0x202, (1 << 63) | 0x202, MASK64):
            with self.subTest(flags=flags):
                accesses = self.run_hardware(Hardware(flags=(flags,)), 1)
                self.assertEqual(accesses, [("rflags", flags)])

    def test_each_msr_bit_and_full_high_words_are_checked_before_mmio(self):
        for bit in range(64):
            with self.subTest(bit=bit):
                hardware = Hardware(msr=0xFEE00900 ^ (1 << bit))
                accesses = self.run_hardware(hardware, 2)
                self.assertEqual([row[0] for row in accesses], ["rflags", "msr"])

    def test_id_guard_uses_the_architectural_upper_byte(self):
        for bit in range(24, 32):
            accesses = self.run_hardware(Hardware(registers={ID: 1 << bit}), 3)
            self.assertEqual([row[1] for row in accesses if row[0] == "mmio"], [ID])
        for reserved in (1, 0xFFFF, 0xFFFFFF):
            self.run_hardware(Hardware(registers={ID: reserved}), 0)

    def test_svr_and_tpr_require_the_complete_32bit_value(self):
        for address, value in ((SVR, 0x1FF), (TPR, 0)):
            for bit in range(32):
                with self.subTest(address=address, bit=bit):
                    accesses = self.run_hardware(Hardware(registers={address: value ^ (1 << bit)}), 4)
                    self.assertEqual([row[1] for row in accesses if row[0] == "mmio"], [ID, SVR, TPR])

    def test_lvt_accepts_masked_stopped_periodic_or_oneshot_only(self):
        self.run_hardware(Hardware(registers={LVT: 0x10051}), 0)
        self.run_hardware(Hardware(registers={LVT: 0x30051}), 0)
        for bit in range(32):
            if bit == 17:
                continue
            with self.subTest(bit=bit):
                accesses = self.run_hardware(Hardware(registers={LVT: 0x10051 ^ (1 << bit)}), 5)
                self.assertEqual([row[1] for row in accesses if row[0] == "mmio"], [ID, SVR, TPR, LVT])

    def test_both_timer_count_words_must_be_zero_even_with_masked_lvt(self):
        for address in (INITIAL, CURRENT):
            for bit in range(32):
                with self.subTest(address=address, bit=bit):
                    accesses = self.run_hardware(Hardware(registers={address: 1 << bit}), 6)
                    self.assertEqual([row[1] for row in accesses if row[0] == "mmio"],
                                     [ID, SVR, TPR, LVT, INITIAL, CURRENT])

    def test_any_unmasked_legacy_pic_bit_refuses_before_final_flags(self):
        for controller in (0, 1):
            for bit in range(8):
                masks = [255, 255]
                masks[controller] ^= 1 << bit
                hardware = Hardware(masks=masks)
                self.run_hardware(hardware, 9)
                self.assertEqual(hardware.flag_reads, 1)
                self.assertEqual(hardware.accesses[-2:], [("port", 0x21, masks[0]), ("port", 0xA1, masks[1])])

    def test_final_if_is_reread_after_pic_and_checks_wide_flags(self):
        for flags in (0x202, (1 << 63) | 0x202, MASK64):
            hardware = Hardware(flags=(2, flags))
            self.run_hardware(hardware, 1)
            self.assertEqual(hardware.flag_reads, 2)
            self.assertEqual(hardware.accesses[-1], ("rflags", flags))
        self.run_hardware(Hardware(flags=((1 << 63) | 2, (1 << 32) | 2)), 0)

    def test_fault_precedence_is_independent_of_later_input_corruption(self):
        self.run_hardware(Hardware(flags=(0x202,), msr=0, registers={ID: 0xFF000000, LVT: 0}), 1)
        self.run_hardware(Hardware(msr=0, registers={ID: 0xFF000000, LVT: 0}), 2)
        self.run_hardware(Hardware(registers={ID: 0xFF000000, LVT: 0, ISR[0]: 1}), 3)
        self.run_hardware(Hardware(registers={SVR: 0, LVT: 0, ISR[0]: 1}), 4)
        self.run_hardware(Hardware(registers={LVT: 0, INITIAL: 1, ISR[0]: 1}), 5)
        self.run_hardware(Hardware(registers={INITIAL: 1, ISR[0]: 1, IRR[0]: 1}), 6)
        self.run_hardware(Hardware(registers={ISR[0]: 1, IRR[0]: 1}, masks=(0, 0)), 7)
        self.run_hardware(Hardware(registers={IRR[0]: 1}, masks=(0, 0)), 8)

    def test_bank_loop_retains_64bit_addresses_and_all_eight_values(self):
        for start in (0x100000000, 0x8000000000000100, MASK64 - 47):
            locations = [(start + index * 16) & MASK64 for index in range(8)]
            hardware = Hardware(registers={address: 1 << index for index, address in enumerate(locations)})
            value = Program(self.source).call("f1", [start], hardware)
            self.assertEqual(value, 255)
            self.assertEqual([row[1] for row in hardware.accesses], locations)

    def test_reader_fails_closed_on_unmodeled_operation_or_bad_width(self):
        for changed in (self.source.replace("x86.rflags.read()", "x86.unknown.read()", 1),
                        self.source.replace('{"value":512}', '{"value":18446744073709551616}', 1)):
            with self.subTest(changed=changed[:40]), self.assertRaises(ValueError):
                Program(changed).call("f0", [], Hardware())

    def test_real_source_changes_are_observed_not_replaced_by_the_reference(self):
        # A broken bank-count limit misses an actual pending bit in bank seven.
        changed = self.source.replace('const() {"value":8}', 'const() {"value":7}', 1)
        self.assertNotEqual(changed, self.source)
        hardware = Hardware(registers={ISR[-1]: 1 << 31})
        self.assertEqual(reference(hardware), 7)
        self.assertEqual(Program(changed).call("f0", [], hardware), 0)
        # A compiler/reader that truncated u64 equality would miss this MSR word.
        hardware = Hardware(msr=0x100000000 | 0xFEE00900)
        self.assertEqual(Program(self.source).call("f0", [], hardware), 2)


def parser_fixture(export, *, text=b"\xc3", extra_sections=(), extra_symbols=()):
    """Construct ELF64 parser input, never a compiled or executed HIA artifact."""
    symbol_rows = [(export, 18, 1, 0, len(text)), *extra_symbols]
    strings = b"\0"
    symbol_bytes = bytes(24)
    for name, info, section, value, size in symbol_rows:
        at = len(strings)
        strings += name.encode("ascii") + b"\0"
        symbol_bytes += struct.pack("<IBBHQQ", at, info, 0, section, value, size)
    sections = [("", 0, 0, b"", 0, 0, 0, 0),
                (".text", 1, 6, text, 0, 0, 16, 0),
                (".symtab", 2, 0, symbol_bytes, 3, 1, 8, 24),
                (".strtab", 3, 0, strings, 0, 0, 1, 0),
                (".shstrtab", 3, 0, b"", 0, 0, 1, 0), *extra_sections]
    names = b""
    offsets = {}
    for name, *_ in sections:
        offsets[name] = len(names)
        names += name.encode("ascii") + b"\0"
    sections[4] = (".shstrtab", 3, 0, names, 0, 0, 1, 0)
    payload = bytearray(64)
    headers = []
    for name, kind, flags, data, link, info, alignment, stride in sections:
        payload.extend(bytes((-len(payload)) % max(alignment, 1)))
        offset = len(payload) if name else 0
        payload.extend(data)
        headers.append(struct.pack("<IIQQQQIIQQ", offsets[name], kind, flags, 0,
                                   offset, len(data), link, info, alignment, stride))
    payload.extend(bytes((-len(payload)) % 8))
    table = len(payload)
    payload.extend(b"".join(headers))
    payload[:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9),
                               1, 62, 1, 0, 0, table, 0, 64, 0, 0, 64, len(headers), 4)
    return bytes(payload)


class QuietBuilderControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "tools"))
        import build_x86_owner_terminal_quiet_v1
        cls.builder = build_x86_owner_terminal_quiet_v1

    def test_receipt_returns_the_same_bytes_it_verified_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "receipt.bin"
            path.write_bytes(b"verified bytes")
            row = self.builder.identity(path)
            with mock.patch.object(Path, "read_bytes", side_effect=(b"verified bytes", b"unchecked replacement")) as reads:
                self.assertEqual(self.builder.read(row), b"verified bytes")
                self.assertEqual(reads.call_count, 1)

    def test_receipt_refuses_malformed_identity_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "receipt.bin"
            path.write_bytes(b"x")
            row = self.builder.identity(path)
            invalid = [None, [], {}, {**row, "extra": 0},
                       {k: v for k, v in row.items() if k != "sha256"},
                       {**row, "bytes": "1"}, {**row, "bytes": -1},
                       {**row, "sha256": "0" * 64}, {**row, "path": path}]
            for malformed in invalid:
                with self.subTest(row=malformed), self.assertRaises((ValueError, TypeError)):
                    self.builder.read(malformed)
            path.write_bytes(b"y")
            with self.assertRaises(ValueError):
                self.builder.read(row)

    def test_alias_must_preserve_text_and_the_one_export(self):
        raw = parser_fixture("f0")
        aliased = parser_fixture(self.builder.ALIAS)
        binding = self.builder.object_binding(raw, aliased)
        self.assertEqual((binding["text_bytes"], binding["export"]), (1, self.builder.ALIAS))
        for changed in (parser_fixture(self.builder.ALIAS, text=b"\x90"),
                        parser_fixture("wrong_export"),
                        parser_fixture(self.builder.ALIAS, text=b"\xc3\xc3")):
            with self.subTest(changed=changed[-64:].hex()), self.assertRaises(ValueError):
                self.builder.object_binding(raw, changed)

    def test_metadata_is_refused_even_without_payload_or_allocation(self):
        ordinary = (parser_fixture("f0"), parser_fixture(self.builder.ALIAS))
        for side in (0, 1):
            for data in (b"", b"metadata"):
                changed = list(ordinary)
                changed[side] = parser_fixture("f0" if side == 0 else self.builder.ALIAS,
                    extra_sections=((".hia.unexpected", 1, 0, data, 0, 0, 1, 0),))
                with self.subTest(side=side, data=data), self.assertRaisesRegex(ValueError, "metadata"):
                    self.builder.object_binding(*changed)

    def test_relocations_and_allocated_state_are_refused(self):
        for section in ((".rela.text", 4, 0, bytes(24), 2, 1, 8, 24),
                        (".data", 1, 3, b"x", 0, 0, 1, 0),
                        (".bss", 8, 3, bytes(8), 0, 0, 8, 0)):
            raw = parser_fixture("f0", extra_sections=(section,))
            with self.subTest(section=section[0]), self.assertRaises(ValueError):
                self.builder.object_binding(raw, parser_fixture(self.builder.ALIAS))

    def test_imports_and_additional_public_exports_are_refused(self):
        for symbol in (("undefined_local", 0, 0, 0, 0), ("other_global", 18, 1, 0, 1),
                       ("other_weak", 34, 1, 0, 1)):
            raw = parser_fixture("f0", extra_symbols=(symbol,))
            with self.subTest(symbol=symbol[0]), self.assertRaises(ValueError):
                self.builder.object_binding(raw, parser_fixture(self.builder.ALIAS))


if __name__ == "__main__":
    unittest.main(verbosity=2)
