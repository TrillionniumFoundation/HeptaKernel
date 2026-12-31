#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent synthetic hand-observation contracts; prepared without execution.
No target, leaf/model, allocator, compiler or native call constructs expectations.
emit_gate only supplies deterministic code identity; trace/owners/maps/returns
are hand vectors. Critical opcodes and branch destinations get separate checks.
"""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import struct
import unittest
from unittest.mock import patch
import x86_vfs_poll_zero_v1_host_stack_gate as gate

TARGET = 0x400100
ARGV = [0x600040, 224, 0x610040, 4192, 0x620040, 9024]
OWNERS = [[0x600000, 0x600160], [0x610000, 0x6110E0], [0x620000, 0x6223C0],
          [0x400000, 0x402000], [0x410000, 0x412000]]
TRACE, CODE, ATTR = 0x700000, 0x800000, 0x900000
OUTPUTS = [0x900100, 0x900108, 0x900110]
PTHREAD, TID = 0x910000, 54321
LOW, HIGH, RSP, HEADROOM = 0x1001000, 0x1100000, 0x10FEFF8, 0xFDFF8
REQUIRED = 90640
PREFIX, SUFFIX = bytes([0x4B]) * 64, bytes([0xD3]) * 64
HOSTS = {
    "/usr/include/x86_64-linux-gnu/bits/pthreadtypes.h":
        (3072, "c47d28c26504ebda1e15d82b9ae74d288c9d68e757c7f37456dc39b131131035", 1001),
    "/usr/include/x86_64-linux-gnu/bits/pthreadtypes-arch.h":
        (1838, "adf5a36ccf71cf7252c97627b133285f53d3d66b499838bb717845dcd8d93571", 1002),
    "/usr/include/x86_64-linux-gnu/bits/wordsize.h":
        (442, "716d8459074e2a082d65a28192b32eddbfd7587348372395b1c283a723ae4c18", 1003),
    "/usr/lib/x86_64-linux-gnu/libc.so.6":
        (2125328, "18840a43bdeaf17ca5ff5d8f05c1faf72eba59697d0f272594fd35aa6d3a8e8a", 2000),
}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def mapping(low, high, permissions, *, inode, major=0, minor=1, path="", offset=0):
    line = (f"{low:x}-{high:x} {permissions} {offset:08x} "
            f"{major:02x}:{minor:02x} {inode}" + (" " + path if path else ""))
    return dict(low=low, high=high, permissions=permissions, offset=offset,
                major=major, minor=minor, inode=inode, path=path, raw_line=line)

def hand_trace(receipt, *, initial=RSP, entry=RSP, tid=TID, available=HEADROOM,
               target=TARGET, decision=2, words=None):
    arguments = ARGV if words is None else words
    values = [initial, entry, tid, available, target, decision, *arguments]
    names = ("initial_rsp", "entry_rsp", "actual_tid", "available_bytes",
             "target_address", "decision", "rdi", "rsi", "rdx", "rcx", "r8", "r9")
    payload = struct.pack("<12Q", *values)
    receipt["trace"] = dict(owner_base=TRACE, owner_bytes=224, address=TRACE + 64,
        before_hex=(PREFIX + bytes(96) + SUFFIX).hex(),
        after_hex=(PREFIX + payload + SUFFIX).hex(), words=dict(zip(names, values, strict=True)))

def code_record(constants, *, base=CODE, descriptor=7, inode=99):
    raw, listing = gate.emit_gate(**constants)
    page = raw + bytes([0xCC]) * (4096 - len(raw))
    mapped = mapping(base, base + 4096, "r-xs", inode=inode,
        path="/memfd:heptakernel-poll0-host-stack-gate (deleted)")
    return dict(span=[base, base + 4096], gate_bytes=len(raw), gate_hex=raw.hex(),
        listing=listing, page_sha256=digest(page), mapping_protection=5, mapping_flags=1,
        writable_executable_mapping_ever_requested=False,
        mapping_before=deepcopy(mapped), mapping_after=deepcopy(mapped),
        file=dict(bytes=4096, inode=inode, descriptor=descriptor, device=[0, 1]),
        seals_before=15, seals_after=15, file_before_sha256=digest(page),
        file_after_sha256=digest(page), loaded_before_sha256=digest(page),
        loaded_after_sha256=digest(page))

def host_context():
    libc_map = mapping(0x2000000, 0x2200000, "r-xp", inode=2000, major=8, minor=1,
        path="/usr/lib/x86_64-linux-gnu/libc.so.6")
    sources = {path: dict(path=path, bytes=size, sha256=sha256, inode=inode,
        device=[8, 1], mode=0o755 if path.endswith("libc.so.6") else 0o644,
        version="hand-version-" + str(inode)) for path, (size, sha256, inode) in HOSTS.items()}
    names = ("pthread_self", "pthread_getattr_np", "pthread_attr_getstack",
             "pthread_attr_getguardsize", "pthread_attr_destroy", "gettid", "mmap", "munmap")
    return dict(host_sources=sources,
        libc_bindings={name: dict(address=0x2000100 + index * 32, mapping=deepcopy(libc_map))
                       for index, name in enumerate(names)},
        host_platform=dict(system="Linux", machine="x86_64",
                           pointer_bytes=8, long_bytes=8, page_bytes=4096))

def stack_record():
    mapped = mapping(LOW, HIGH, "rw-p", inode=0, minor=0, path="[stack]")
    return dict(pthread=dict(tid_before=TID, tid_after=TID, handle=PTHREAD,
        low=0x1000000, bytes=0x100000, guard_bytes=4096,
        attribute_bytes=56, attribute_alignment=8), mapping_before=deepcopy(mapped),
        mapping_after=deepcopy(mapped), effective_span=[LOW, HIGH],
        attribute_address=ATTR, output_addresses=list(OUTPUTS))

def events(*, pages=None):
    actual_pages = [(7, CODE)] if pages is None else pages
    names = ["gettid", "pthread_self", "pthread_getattr_np", "pthread_attr_getstack",
             "pthread_attr_getguardsize", "pthread_attr_destroy", "gettid"]
    arguments = [[], [], [PTHREAD, ATTR], [ATTR, OUTPUTS[0], OUTPUTS[1]],
                 [ATTR, OUTPUTS[2]], [ATTR], []]
    values = [TID, PTHREAD, 0, 0, 0, 0, TID]
    names += ["mmap"] * len(actual_pages) + ["munmap"] * len(actual_pages)
    arguments += [[0, 4096, 5, 1, fd, 0] for fd, _ in actual_pages]
    arguments += [[base, 4096] for _, base in actual_pages]
    values += [base for _, base in actual_pages] + [0] * len(actual_pages)
    return [dict(name=name, arguments=argv, attempted=True, returned=True, value=value)
            for name, argv, value in zip(names, arguments, values, strict=True)]

def fixture(*, value=0, required=REQUIRED, owners=None, argv=None):
    arguments = list(ARGV if argv is None else argv)
    receipt = dict(schema="heptakernel.poll-zero-host-stack-gate.v1",
        status="ADMITTED_AND_RETURNED", target_address=TARGET, argv=arguments,
        owner_spans=deepcopy(OWNERS if owners is None else owners), required_bytes=required,
        value=value, gate_attempted=True, gate_returned=True, target_entered=True,
        target_returned=True, cleanup_complete=True, cancelled=False, primary_error=None,
        cleanup_errors=[], stack=stack_record(), **host_context())
    hand_trace(receipt, words=arguments)
    mapped = mapping(0x400000, 0x402000, "r-xp", inode=88,
        path="/memfd:heptakernel-poll0-dispatch (deleted)")
    receipt["target_mapping"] = dict(before=deepcopy(mapped), after=deepcopy(mapped))
    receipt["code"] = code_record(dict(target_address=TARGET, trace_address=TRACE + 64,
        expected_tid=TID, low=LOW, high=HIGH, required_bytes=required))
    receipt["system_calls"] = dict(kind="bound-libc-return-observations-and-machine-gettid",
        helper_returns=events(), gate_gettid=dict(number=186, returned_tid=TID))
    return receipt

def expected(receipt=None):
    if receipt is None:
        return dict(target_address=TARGET, argv=list(ARGV), owner_spans=deepcopy(OWNERS),
                    required_bytes=REQUIRED)
    return dict(target_address=TARGET, argv=list(receipt["argv"]),
                owner_spans=deepcopy(receipt["owner_spans"]), required_bytes=receipt["required_bytes"])

def changed(receipt, path, value):
    cursor = receipt
    for part in path[:-1]:
        cursor = cursor[part]
    cursor[path[-1]] = value

def negative_fixture():
    words = [0, 1, 0x100000001, 0xFEDCBA9876543210, 0x8000000000000000, (1 << 64) - 1]
    names = ("initial_rsp", "entry_rsp", "actual_tid", "available_bytes",
             "target_address", "decision", "rdi", "rsi", "rdx", "rcx", "r8", "r9")
    rows = []
    for index, (label, decision) in enumerate((
        ("A-wrong-tid", 3), ("B-impossible-aligned-span", 5), ("C-insufficient-margin", 6))):
        base, code = TRACE + index * 4096, CODE + index * 4096
        constants = dict(target_address=1, trace_address=base + 64,
            expected_tid=TID + 1 if index == 0 else TID,
            low=1 if index == 1 else LOW, high=10 if index == 1 else HIGH,
            required_bytes=(0xFF001 if index == 2 else 90640))
        values = [RSP, RSP, TID, HEADROOM if index == 2 else 0, 0, decision, *words]
        trace = dict(owner_base=base, owner_bytes=224, address=base + 64,
            before_hex=(PREFIX + bytes(96) + SUFFIX).hex(),
            after_hex=(PREFIX + struct.pack("<12Q", *values) + SUFFIX).hex(),
            words=dict(zip(names, values, strict=True)))
        rows.append(dict(constants=constants, trace=trace,
            code=code_record(constants, base=code, descriptor=7 + index, inode=99 + index),
            label=label, argv=list(words), value=0xE11FFF00BAD00001,
            gate_attempted=True, gate_returned=True, target_entered=False, target_returned=False,
            expected_decision=decision, syscall_observation="this-entry"))
    retained = deepcopy(rows[0])
    retained.update(label="D-retained-machine-reuse", expected_decision=7,
                    syscall_observation="retained-from-A-no-new-gettid")
    retained["trace"]["before_hex"] = rows[0]["trace"]["after_hex"]
    values = [RSP, RSP - 16, TID, 0, 0, 7, *words]
    retained["trace"]["after_hex"] = (PREFIX + struct.pack("<12Q", *values) + SUFFIX).hex()
    retained["trace"]["words"] = dict(zip(names, values, strict=True))
    rows.append(retained)
    first = mapping(0x400000, 0x402000, "r-xp", inode=88, path="/hand/program")
    host = host_context()
    host["system_calls"] = dict(kind="bound-libc-return-observations-and-machine-gettid",
        helper_returns=events(pages=[(7, CODE), (8, CODE + 4096), (9, CODE + 8192)]),
        gate_gettid=None)
    path = "/hand/tests/x86_vfs_poll_zero_v1_host_stack_gate.py"
    return dict(schema="heptakernel.poll-zero-host-stack-preflight.v1",
        status="HOST_GATE_PREFLIGHT_PASS", rows=rows, context=host, actual_stack=stack_record(),
        poison_address=1,
        poison_maps_before=dict(first_mapping=deepcopy(first), address=1, check="no-mapping-contains-poison"),
        poison_maps_after=dict(first_mapping=deepcopy(first), address=1, check="no-mapping-contains-poison"),
        source_inputs={path: dict(path=path, bytes=7, sha256="12" * 32)},
        cancelled=False, primary_error=None, cleanup_errors=[], cleanup_complete=True,
        counts=dict(gate_attempts=4, gate_returns=4, machine_gettid_returns=3,
                    unique_rx_pages=3, hia_entries=0, hia_returns=0))

class PureContracts(unittest.TestCase):
    def setUp(self):
        self.blocked = ExitStack()
        self.addCleanup(self.blocked.close)
        for name in ("CDLL", "CFUNCTYPE", "string_at", "memmove"):
            self.blocked.enter_context(patch.object(gate.C, name,
                side_effect=AssertionError("forbidden native operation: " + name)))
        for name in ("open", "memfd_create", "uname", "sysconf", "read", "write", "pread"):
            self.blocked.enter_context(patch.object(gate.os, name,
                side_effect=AssertionError("forbidden host operation: " + name)))
        self.blocked.enter_context(patch.object(gate.fcntl, "fcntl",
            side_effect=AssertionError("forbidden fcntl")))
        self.blocked.enter_context(patch.object(gate.Path, "read_bytes",
            side_effect=AssertionError("forbidden real file read")))
        self.blocked.enter_context(patch.object(gate.Path, "read_text",
            side_effect=AssertionError("forbidden real proc/file read")))
        self.blocked.enter_context(patch.object(gate, "_load_host",
            side_effect=AssertionError("forbidden host load")))
        self.blocked.enter_context(patch.object(gate, "_read_maps",
            side_effect=AssertionError("forbidden maps read")))

    def reject(self, path, value):
        row = fixture()
        changed(row, path, value)
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())

    def reject_negative(self, path, value):
        row = negative_fixture()
        changed(row, path, value)
        with self.assertRaises(ValueError):
            gate.verify_preflight_saved(row)

    def test_hand_zero_return_requires_actual_marker_and_trace(self):
        result = gate.verify_saved(fixture(), **expected())
        self.assertEqual(result, dict(status="SAVED_GATE_OBSERVATION_CONSISTENT",
            target_entered=True, target_returned=True, entry_rsp=RSP,
            mapped_headroom=HEADROOM, required_bytes=90640, value=0))
        row = fixture()
        row["trace"]["after_hex"] = row["trace"]["before_hex"]
        row["trace"]["words"] = {key: 0 for key in row["trace"]["words"]}
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())

    def test_full_u64_return_and_all_six_words(self):
        for value in (0, 0x100000001, 1 << 63, (1 << 64) - 1):
            row = fixture(value=value)
            self.assertEqual(gate.verify_saved(row, **expected())["value"], value)
        words = [0xFEDCBA9876543210, (1 << 64) - 1, 0x8000000000000000,
                 0x100000001, 0, 0xFFFFFFFF00000000]
        row = fixture(argv=words)
        self.assertEqual(gate.verify_saved(row, **expected(row))["value"], 0)
        for invalid in (True, False, 0.0, -1, 1 << 64):
            self.reject(("value",), invalid)

    def test_separate_gate_entry_and_return_flags(self):
        for key in ("gate_attempted", "gate_returned", "target_entered", "target_returned"):
            for value in (False, None, 1):
                self.reject((key,), value)

    def test_fixed_original_and_candidate_bounds(self):
        for required in (89824, 90640):
            row = fixture(required=required)
            self.assertEqual(gate.verify_saved(row, **expected(row))["required_bytes"], required)
        for invalid in (65536, 262144, 173488, 90640.0, True):
            with self.assertRaises(ValueError):
                gate.inputs(TARGET, ARGV, OWNERS, invalid)

    def test_aligned_margin_boundary_and_return_span(self):
        for rsp, available in ((LOW + 90648, 90648), (HIGH - 8, HIGH - 8 - LOW)):
            row = fixture()
            hand_trace(row, initial=rsp, entry=rsp, available=available)
            self.assertEqual(gate.verify_saved(row, **expected())["mapped_headroom"], available)
        for rsp, available in ((LOW + 90632, 90632), (LOW - 8, (1 << 64) - 8),
                               (HIGH, HIGH - LOW), (RSP + 1, HEADROOM + 1)):
            row = fixture()
            hand_trace(row, initial=rsp, entry=rsp, available=available)
            with self.assertRaises(ValueError):
                gate.verify_saved(row, **expected())

    def test_no_rsp_change_or_false_tid_or_rewritten_argument(self):
        for change in (dict(initial=RSP - 16), dict(tid=TID + 1),
                       dict(target=TARGET + 1), dict(available=HEADROOM + 1),
                       dict(words=ARGV[:3] + [4193] + ARGV[4:])):
            row = fixture()
            hand_trace(row, **change)
            with self.assertRaises(ValueError):
                gate.verify_saved(row, **expected())

    def test_every_saved_numeric_leaf_rejects_bool_and_float_aliases(self):
        def integers(value, path=()):
            if type(value) is int:
                yield path, value
            elif type(value) is dict:
                for key, item in value.items():
                    yield from integers(item, path + (key,))
            elif type(value) is list:
                for index, item in enumerate(value):
                    yield from integers(item, path + (index,))
        good = fixture()
        for path, value in integers(good):
            for bad in (float(value), bool(value)):
                with self.subTest(path=path, replacement=type(bad).__name__):
                    row = deepcopy(good)
                    changed(row, path, bad)
                    with self.assertRaises(ValueError):
                        gate.verify_saved(row, **expected())

    def test_trace_complete_owner_and_projection(self):
        for index in (0, 63, 160, 223):
            row = fixture()
            raw = bytearray.fromhex(row["trace"]["after_hex"])
            raw[index] ^= 1
            row["trace"]["after_hex"] = raw.hex()
            with self.assertRaises(ValueError):
                gate.verify_saved(row, **expected())
        self.reject(("trace", "words", "rcx"), 0)
        self.reject(("trace", "owner_bytes"), 96)
        self.reject(("trace", "address"), TRACE)
        self.reject(("trace", "before_hex"), "00" * 224)
        self.reject(("trace", "after_hex"), fixture()["trace"]["after_hex"][:-2])

    def test_actual_mapping_intersection_not_pthread_potential_extent(self):
        row = fixture()
        row["stack"]["effective_span"] = [0x1000000, HIGH]
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())
        self.reject(("stack", "pthread", "tid_after"), TID + 1)
        self.reject(("stack", "pthread", "attribute_bytes"), 64)
        self.reject(("stack", "pthread", "attribute_alignment"), 4)
        self.reject(("stack", "pthread", "guard_bytes"), 0x100000)
        self.reject(("stack", "mapping_after"), mapping(LOW - 4096, HIGH, "rw-p",
                    inode=0, minor=0, path="[stack]"))
        self.reject(("stack", "mapping_before"), mapping(LOW, HIGH, "rwxp",
                    inode=0, minor=0, path="[stack]"))

    def test_exact_owner_spans_and_code_trace_nonalias(self):
        row = fixture(owners=OWNERS[:3])
        self.assertEqual(gate.verify_saved(row, **expected(row))["value"], 0)
        for owners in (OWNERS[:2], OWNERS + [[0x500000, 0x501000]],
                       [OWNERS[0], OWNERS[0], OWNERS[2]],
                       [[TRACE, TRACE + 224], OWNERS[1], OWNERS[2]],
                       [[CODE, CODE + 4096], OWNERS[1], OWNERS[2]]):
            with self.subTest(owners=owners):
                row = fixture(owners=owners)
                with self.assertRaises(ValueError):
                    gate.verify_saved(row, **expected(row))
        row = fixture()
        other = deepcopy(OWNERS)
        other[0][1] += 1
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **dict(expected(), owner_spans=other))
        with self.assertRaises(ValueError):
            gate.inputs(ARGV[0], ARGV, OWNERS, REQUIRED)

    def test_target_mapping_is_exact_production_memfd(self):
        for name in ("/memfd:heptakernel-ucs2-sealed (deleted)",
                     "/memfd:heptakernel-poll0-dispatch-foreign (deleted)", "/tmp/foreign.so"):
            row = fixture()
            mapped = mapping(0x400000, 0x402000, "r-xp", inode=88, path=name)
            row["target_mapping"] = dict(before=mapped, after=deepcopy(mapped))
            with self.assertRaises(ValueError):
                gate.verify_saved(row, **expected())
        self.reject(("target_mapping", "after"), mapping(0x400000, 0x403000, "r-xp",
                    inode=88, path="/memfd:heptakernel-poll0-dispatch (deleted)"))

    def test_seals_code_page_hash_and_loaded_bytes_are_all_bound(self):
        for path, bad in (
            (("code", "seals_before"), 7), (("code", "seals_after"), 7),
            (("code", "mapping_protection"), 7), (("code", "mapping_flags"), 2),
            (("code", "writable_executable_mapping_ever_requested"), True),
            (("code", "file", "bytes"), 4095), (("code", "file", "inode"), 100),
            (("code", "file", "device"), [0, 2]), (("code", "gate_bytes"), 1),
            (("code", "gate_hex"), "c3"), (("code", "page_sha256"), "00" * 32),
            (("code", "loaded_before_sha256"), "00" * 32),
            (("code", "loaded_after_sha256"), "00" * 32),
            (("code", "file_before_sha256"), "00" * 32),
            (("code", "file_after_sha256"), "00" * 32),
            (("code", "listing", 0, "assembly"), "ret")):
            with self.subTest(path=path):
                self.reject(path, bad)
        row = fixture()
        mapped = mapping(CODE, CODE + 4096, "rwxs", inode=99,
                         path="/memfd:heptakernel-poll0-host-stack-gate (deleted)")
        row["code"].update(mapping_before=mapped, mapping_after=deepcopy(mapped))
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())

    def test_exact_host_files_and_actual_libc_symbol_binding(self):
        self.reject(("host_sources", gate.LIBC_PATH, "sha256"), "ff" * 32)
        self.reject(("host_sources", gate.LIBC_PATH, "inode"), 1000)
        self.reject(("host_sources", gate.LIBC_PATH, "device"), [8, 2])
        self.reject(("libc_bindings", "pthread_getattr_np", "address"), 0x3000000)
        row = fixture()
        mapped = mapping(0x2000000, 0x2200000, "rwxp", inode=2000, major=8, minor=1,
                         path=gate.LIBC_PATH)
        row["libc_bindings"]["gettid"]["mapping"] = mapped
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())

    def test_actual_helper_sequence_arguments_and_returns(self):
        for path, value in (
            (("system_calls", "helper_returns", 0, "value"), TID + 1),
            (("system_calls", "helper_returns", 2, "value"), 1),
            (("system_calls", "helper_returns", 7, "arguments", 2), 7),
            (("system_calls", "helper_returns", 7, "arguments", 3), 2),
            (("system_calls", "helper_returns", 7, "arguments", 4), 8),
            (("system_calls", "helper_returns", 8, "arguments", 0), CODE + 4096),
            (("system_calls", "helper_returns", 8, "value"), -1),
            (("system_calls", "helper_returns", 0, "returned"), False),
            (("system_calls", "gate_gettid", "number"), 39),
            (("system_calls", "gate_gettid", "returned_tid"), TID + 1)):
            with self.subTest(path=path):
                self.reject(path, value)
        self.reject(("system_calls", "helper_returns"), events()[:-1])

    def test_cleanup_and_cancellation_never_pass_as_success(self):
        self.reject(("cleanup_complete",), False)
        self.reject(("cancelled",), True)
        self.reject(("primary_error",), dict(type="KeyboardInterrupt", message="cancelled"))
        self.reject(("cleanup_errors",), [dict(phase="munmap", type="ValueError", message="refused")])

    def test_error_classes_preserve_known_and_unknown_entry(self):
        for flag in (None, True, 0):
            with self.assertRaises(ValueError):
                gate.GateRefusal("not a proven refusal", dict(target_entered=flag))
        original = dict(target_entered=None, gate_attempted=True, target_returned=None,
                        trace={"after_hex": "partial"}, primary_error={"type": "KeyboardInterrupt"},
                        cleanup_errors=[{"phase": "munmap"}])
        error = gate.GateVerificationError("unknown entry", original)
        self.assertIs(error.receipt, original)
        refused = dict(target_entered=False)
        self.assertIs(gate.GateRefusal("known refusal", refused).receipt, refused)

    def test_python_one_shot_rejects_repeat_without_calling_python_fake_twice(self):
        calls, receipt = [], dict(target_entered=False, target_returned=False,
                                  gate_attempted=False, gate_returned=False)
        def ordinary_python_fake(*words):
            calls.append(list(words))
            return 0x100000001
        one = gate._OneShot(ordinary_python_fake, receipt)
        self.assertEqual(one.call(ARGV), 0x100000001)
        self.assertEqual(calls, [ARGV])
        self.assertIsNone(receipt["target_entered"])
        with self.assertRaises(gate.GateRefusal) as caught:
            one.call(ARGV)
        self.assertEqual(calls, [ARGV])
        self.assertIs(caught.exception.receipt["gate_attempted"], False)
        self.assertEqual(caught.exception.receipt["trace_origin"], "prior-attempt-not-a-new-observation")

    def test_exact_schema_rejects_additional_or_missing_evidence(self):
        row = fixture()
        row["invented"] = 0
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())
        row = fixture()
        del row["trace"]["before_hex"]
        with self.assertRaises(ValueError):
            gate.verify_saved(row, **expected())

    def test_fixed_machine_opcodes_preserve_rcx_and_six_words(self):
        raw, listing = gate.emit_gate(target_address=TARGET, trace_address=TRACE + 64,
            expected_tid=TID, low=LOW, high=HIGH, required_bytes=90640)
        by_name = {row["assembly"]: row["bytes_hex"] for row in listing}
        for assembly, hex_bytes in {
            "mov r10, rcx": "4989ca", "mov rcx, r10": "4c89d1",
            "syscall": "0f05", "mov eax, 186": "b8ba000000",
            "mov [r11+48], rdi": "49897b30", "mov [r11+56], rsi": "49897338",
            "mov [r11+64], rdx": "49895340", "mov [r11+72], rcx": "49894b48",
            "mov [r11+80], r8": "4d894350", "mov [r11+88], r9": "4d894b58",
            "and eax, 15": "83e00f", "cmp eax, 8": "83f808", "jmp r10": "41ffe2",
            "cmp rsp, r10": "4c39d4", "cmp rsp, rax": "4839c4",
            "sub rax, r10": "4c29d0", "ret": "c3"}.items():
            self.assertEqual(by_name[assembly], hex_bytes)
        self.assertEqual(sum(row["assembly"] == "syscall" for row in listing), 1)
        assemblies = [row["assembly"] for row in listing]
        self.assertLess(assemblies.index("mov r10, rcx"), assemblies.index("syscall"))
        self.assertLess(assemblies.index("syscall"), assemblies.index("mov rcx, r10"))
        self.assertLess(assemblies.index("cmp rsp, r10"), assemblies.index("sub rax, r10"))
        self.assertLess(assemblies.index("cmp rsp, rax"), assemblies.index("sub rax, r10"))
        self.assertLess(assemblies.index("mov [r11+8], rsp"), assemblies.index("jmp r10"))
        self.assertFalse(any(text.startswith(("call ", "push ", "pop ", "mov rsp,",
                                             "add rsp,", "sub rsp,")) for text in assemblies))
        self.assertEqual(bytes.fromhex("".join(row["bytes_hex"] for row in listing)), raw)

    def test_all_failure_branches_reach_refusal_ret_only(self):
        raw, listing = gate.emit_gate(target_address=TARGET, trace_address=TRACE + 64,
            expected_tid=TID, low=LOW, high=HIGH, required_bytes=90640)
        labels = {}
        for name, decision in (("fail_tid", 3), ("fail_alignment", 4), ("fail_range", 5),
                               ("fail_margin", 6), ("fail_reused", 7)):
            choices = [row for row in listing if row["assembly"] == f"mov qword [r11+40], {decision}"]
            self.assertEqual(len(choices), 1)
            labels[name] = choices[0]["offset"]
            at = listing.index(choices[0])
            self.assertEqual(listing[at + 1]["assembly"], "jmp fail_return")
        labels["fail_return"] = [row["offset"] for row in listing
                                if row["assembly"] == "mov [r11+8], rsp"][-1]
        for row in listing:
            tokens = row["assembly"].split()
            if len(tokens) == 2 and tokens[1] in labels:
                actual = raw[row["offset"]:row["offset"] + row["bytes"]]
                delta = int.from_bytes(actual[-4:], "little", signed=True)
                self.assertEqual(row["offset"] + row["bytes"] + delta, labels[tokens[1]])
                self.assertTrue(actual.startswith(bytes.fromhex(
                    {"jne": "0f85", "jb": "0f82", "ja": "0f87", "jmp": "e9"}[tokens[0]])))
        self.assertEqual(listing[-1]["assembly"], "ret")
        self.assertEqual(listing[-2]["bytes_hex"][:4], "48b8")
        self.assertEqual(int.from_bytes(bytes.fromhex(listing[-2]["bytes_hex"])[2:], "little"),
                         0xE11FFF00BAD00001)

    def test_margin_immediate_rejects_nonpositive_or_unrepresentable_values(self):
        common = dict(target_address=TARGET, trace_address=TRACE + 64,
                      expected_tid=TID, low=LOW, high=HIGH)
        for bad in (0, -1, 1 << 31, (1 << 64) - 1, True, 90640.0):
            with self.assertRaises(ValueError):
                gate.emit_gate(**common, required_bytes=bad)

    def test_embedded_host_originals_match_literal_identities(self):
        for path, (size, sha256, _) in HOSTS.items():
            if path == gate.LIBC_PATH:
                continue
            raw = gate.HOST_HEADERS[path]["text"].encode()
            self.assertEqual((len(raw), digest(raw)), (size, sha256))
        types = gate.HOST_HEADERS["/usr/include/x86_64-linux-gnu/bits/pthreadtypes.h"]["text"]
        arch = gate.HOST_HEADERS["/usr/include/x86_64-linux-gnu/bits/pthreadtypes-arch.h"]["text"]
        self.assertIn("typedef unsigned long int pthread_t;", types)
        self.assertIn("char __size[__SIZEOF_PTHREAD_ATTR_T];", types)
        self.assertIn("long int __align;", types)
        self.assertIn("#  define __SIZEOF_PTHREAD_ATTR_T 56", arch)

    def test_preflight_four_hand_refusals_and_three_new_gettid_observations(self):
        row = negative_fixture()
        self.assertIs(gate.verify_preflight_saved(row), row)
        self.assertEqual(row["counts"], dict(gate_attempts=4, gate_returns=4,
            machine_gettid_returns=3, unique_rx_pages=3, hia_entries=0, hia_returns=0))
        self.assertEqual(row["rows"][3]["trace"]["before_hex"], row["rows"][0]["trace"]["after_hex"])
        self.assertEqual(row["rows"][3]["trace"]["words"]["actual_tid"], TID)

    def test_preflight_admitted_unknown_or_incomplete_never_counts_zero_success(self):
        for index in range(4):
            for field, value in (("target_entered", None), ("target_entered", True),
                                 ("target_returned", None), ("gate_attempted", False),
                                 ("gate_returned", False), ("value", 0)):
                self.reject_negative(("rows", index, field), value)
        self.reject_negative(("counts", "machine_gettid_returns"), 4)
        self.reject_negative(("counts", "gate_attempts"), 3)
        self.reject_negative(("counts", "hia_entries"), False)
        row = negative_fixture()
        row["rows"].pop()
        with self.assertRaises(ValueError):
            gate.verify_preflight_saved(row)

    def test_preflight_retained_owner_is_not_reset_or_resynthesized(self):
        row = negative_fixture()
        row["rows"][3]["trace"]["before_hex"] = (PREFIX + bytes(96) + SUFFIX).hex()
        with self.assertRaises(ValueError):
            gate.verify_preflight_saved(row)
        self.reject_negative(("rows", 3, "syscall_observation"), "this-entry")
        self.reject_negative(("rows", 3, "constants", "expected_tid"), TID)
        self.reject_negative(("rows", 3, "code", "span"), [CODE + 4096, CODE + 8192])
        self.reject_negative(("rows", 3, "trace", "words", "actual_tid"), TID + 1)

    def test_preflight_exact_branch_order_and_actual_poison_unmapped_evidence(self):
        self.reject_negative(("rows", 0, "constants", "expected_tid"), TID)
        self.reject_negative(("rows", 1, "constants", "high"), HIGH)
        self.reject_negative(("rows", 2, "constants", "required_bytes"), 90640)
        self.reject_negative(("poison_address",), TARGET)
        self.reject_negative(("poison_maps_before", "first_mapping"),
            mapping(1, 4096, "rw-p", inode=0, minor=0))
        self.reject_negative(("context", "system_calls", "gate_gettid"),
                             dict(number=186, returned_tid=TID))
        self.reject_negative(("context", "system_calls", "helper_returns", 8, "arguments", 2), 7)
        self.reject_negative(("context", "system_calls", "helper_returns", 11, "value"), -1)
        for path, value in ((("rows", 1, "expected_decision"), 5.0),
                            (("counts", "unique_rx_pages"), True),
                            (("actual_stack", "pthread", "attribute_bytes"), 56.0),
                            (("rows", 2, "code", "mapping_flags"), True)):
            self.reject_negative(path, value)

    def test_strict_json_rejects_duplicate_float_and_nonfinite_numbers(self):
        for raw in ('{"a":1,"a":1}', '{"a":1.0}', '{"a":NaN}', '{"a":Infinity}'):
            with self.assertRaises(ValueError):
                gate._strict_json(raw)
        self.assertEqual(gate._strict_json('{"a":18446744073709551615}'),
                         {"a": (1 << 64) - 1})

    def test_preflight_file_verifier_reads_only_report_and_bound_source(self):
        import json
        row = negative_fixture()
        helper_path = "/hand/tests/x86_vfs_poll_zero_v1_host_stack_gate.py"
        source = b"hand-source\n"
        row["source_inputs"] = {helper_path: dict(path=helper_path, bytes=len(source),
                                                 sha256=digest(source))}
        report_raw = json.dumps(row, sort_keys=True).encode()
        reads = []
        def read(path):
            name = str(path)
            reads.append(name)
            if name == "/hand/preflight.json":
                return report_raw
            if name == helper_path:
                return source
            raise AssertionError("unexpected file: " + name)
        with patch.object(gate.Path, "read_bytes", read), patch.object(
                gate.Path, "resolve", return_value=gate.Path(helper_path)):
            self.assertEqual(gate.verify_preflight("/hand/preflight.json"), row)
        self.assertEqual(reads, ["/hand/preflight.json", helper_path])

if __name__ == "__main__":
    unittest.main()
