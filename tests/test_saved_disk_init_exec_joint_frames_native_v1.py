#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only tests of saved joint-frame parsing and identity-refreshed controls."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import check_saved_disk_init_exec_joint_frames_native_v1 as saved
import disk_init_exec_joint_frames_native_reference_v1 as ref
OUTPUT = None


def emit_fixture(directory, row, index=0):
    """Synthetic unit-test metadata; never a native campaign execution claim."""
    directory.mkdir(parents=True)
    before, after = row.roots, ref.synthetic_expected(row)
    for role, old, new in zip(("pool", "metadata", "work"), before, after, strict=True):
        (directory / (role + ".before.bin")).write_bytes(old)
        (directory / (role + ".after.bin")).write_bytes(new)
    (directory / "metadata.expected.bin").write_bytes(row.metadata_after)
    for offset, raw in row.work_regions:
        (directory / f"work-{offset}.expected.bin").write_bytes(raw)
    receipt = dict(name=row.name, group=row.group, action=row.action,
                   export=ref.EXPORTS[row.action], status="PASS",
                   subject_call_started=True, subject_call_returned=True,
                   expected=ref.describe(row), continues_previous=row.continues_previous,
                   actual_status=row.expected_status, memory=saved.memory_receipts(before, after, row.action),
                   checks=ref.check(row, row.expected_status, after),
                   before=[saved.identity(directory / (role + ".before.bin"))
                           for role in ("pool", "metadata", "work")],
                   after=[saved.identity(directory / (role + ".after.bin"))
                          for role in ("pool", "metadata", "work")],
                   observed_receipt_hex=after[2][:256].hex(),
                   test_fixture_only="SYNTHETIC_UNIT_TEST_DATA_NO_NATIVE_EXECUTION")
    saved.write_json(directory / "receipt.json", receipt)
    return dict(index=index, name=row.name, group=row.group, action=row.action,
                status="PASS", actual_status=row.expected_status,
                receipt=saved.identity(directory / "receipt.json"))


def fake_elf(text, symbol_rows, relocations=b"", *, address=0, kind=1):
    """Inert ELF fixtures; no fixture is loaded or executed."""
    strings, symbols = bytearray(b"\0"), bytearray(bytes(24))
    for name, section, value, size in symbol_rows:
        at = len(strings)
        strings.extend(name.encode() + b"\0")
        symbols.extend(struct.pack("<IBBHQQ", at, 18, 0, section, value, size))
    names = ["", ".text", ".rela.text", ".symtab", ".strtab", ".shstrtab"]
    names_raw, name_offsets = bytearray(), {}
    for name in names:
        name_offsets[name] = len(names_raw)
        names_raw.extend(name.encode() + b"\0")
    payloads = [b"", bytes(text), bytes(relocations), bytes(symbols), bytes(strings), bytes(names_raw)]
    cursor, offsets, body = 64, [], bytearray()
    for payload in payloads:
        offsets.append(cursor)
        body.extend(payload)
        cursor += len(payload)
    padding = (-cursor) % 8
    body.extend(bytes(padding))
    cursor += padding
    headers = [bytes(64)]
    for index, name in enumerate(names[1:], 1):
        typ = {1: 1, 2: 4, 3: 2, 4: 3, 5: 3}[index]
        link = 3 if index == 2 else 4 if index == 3 else 0
        headers.append(struct.pack("<IIQQQQIIQQ", name_offsets[name], typ,
                                   6 if index == 1 else 0, address if index == 1 else 0,
                                   offsets[index], len(payloads[index]), link,
                                   1 if index in (2, 3) else 0, 1, 24 if index in (2, 3) else 0))
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, kind, 62, 1, 0, 0, cursor, 0,
                         64, 0, 0, 64, 6, 5)
    return header + bytes(body) + b"".join(headers)


class SavedTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="saved-metadata-", dir=OUTPUT)
        self.path = Path(self.temporary.name)
        saved.READS.clear()

    def tearDown(self):
        self.temporary.cleanup()
        saved.READS.clear()

    def sample(self, name="lifecycle-occupied-six-reserve"):
        previous = None
        for template in ref.matrix():
            row = ref.resolve_inputs(template, previous)
            previous = ref.synthetic_expected(row)
            if row.name == name:
                return row
        self.fail(name)

    def test_json_duplicate_and_nonfinite_values_are_refused(self):
        for raw in (b'{"a":1,"a":2}', b'{"nested":{"x":1,"x":1}}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(AssertionError):
                saved.checked_json(raw)
        self.assertEqual(saved.checked_json(b'{"value":18446744073709551600}')["value"], ref.neg(16))

    def test_strict_json_distinguishes_bool_float_and_integer(self):
        for value in (True, 1.0):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                saved.same_json({"x": value}, {"x": 1}, "shape")
        saved.same_json({"x": [1, 2]}, {"x": (1, 2)}, "JSON arrays")

    def test_paths_reject_escapes_and_noncanonical_forms(self):
        for path in ("/tmp/x", "../x", "a/../x", "a//b", "./x", "a\\b", "", "a/\0"):
            with self.subTest(path=path), self.assertRaises(AssertionError):
                saved.relative(path)
        self.assertEqual(saved.relative("tools/example.py"), "tools/example.py")

    def test_file_identity_refuses_symlinks_and_changed_bytes(self):
        path = self.path / "original"
        path.write_bytes(b"complete original")
        expected = saved.identity(path)
        link = self.path / "link"
        link.symlink_to(path)
        with self.assertRaises(AssertionError):
            saved.read_file(link)
        path.write_bytes(b"complete altered!")
        with self.assertRaises(AssertionError):
            saved.checked_file(path, expected)

    def test_catalog_member_mode_is_distinct_from_checkout_transport_mode(self):
        path = self.path / "catalog-source.json"
        raw = b'{"frozen":true}\n'
        path.write_bytes(raw)
        path.chmod(0o600)
        expected = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=0o644)
        self.assertEqual(saved.catalog_file(path, expected), raw)
        with self.assertRaises(AssertionError):
            saved.checked_file(path, expected, bind_path=False)
        path.write_bytes(raw + b"\n")
        with self.assertRaises(AssertionError):
            saved.catalog_file(path, expected)

    def test_complete_case_roundtrip_is_data_only(self):
        row = self.sample()
        directory = self.path / "positive"
        summary = emit_fixture(directory, row)
        actual, receipt = saved.inspect_case(row, directory, summary)
        self.assertEqual(actual, ref.synthetic_expected(row))
        self.assertTrue(receipt["checks"]["complete_receipt_matches"])
        self.assertEqual(len(actual[1]), 4096)
        self.assertEqual(receipt["observed_receipt_hex"], actual[2][:256].hex())

    def test_stale_identity_failure_does_not_count_as_semantic_control(self):
        row = self.sample()
        directory = self.path / "positive"
        summary = emit_fixture(directory, row)
        path = directory / "metadata.after.bin"
        path.write_bytes(ref.flipped(path.read_bytes(), 4095))
        with self.assertRaises(AssertionError) as caught:
            saved.inspect_case(row, directory, summary)
        self.assertNotIsInstance(caught.exception, saved.SemanticFailure)
        self.assertIn("artifact identity", str(caught.exception))

    def test_nine_controls_refresh_identities_then_fail_semantics(self):
        for name, target in saved.CONTROL_SPECS:
            with self.subTest(control=name):
                row = self.sample(target)
                source = self.path / (name + "-source")
                summary = emit_fixture(source, row)
                destination = self.path / name / "case"
                envelope = saved.prepare_control(name, row, source, summary, destination)
                with self.assertRaises(saved.SemanticFailure):
                    saved.inspect_case(row, destination, envelope)
                self.assertEqual(saved.identity(source / "receipt.json"), summary["receipt"])
                receipt = saved.file_json(destination / "receipt.json")
                self.assertEqual(saved.identity(destination / "receipt.json"), envelope["receipt"])
                for index, role in enumerate(("pool", "metadata", "work")):
                    self.assertEqual(saved.identity(destination / (role + ".after.bin")), receipt["after"][index])

    def test_pool_tail_control_reaches_full_pool_semantics(self):
        row = self.sample()
        source = self.path / "positive"
        summary = emit_fixture(source, row)
        target = self.path / "control" / "case"
        envelope = saved.prepare_control("pool-tail", row, source, summary, target)
        with self.assertRaises(saved.SemanticFailure) as caught:
            saved.inspect_case(row, target, envelope)
        self.assertIn(":pool", str(caught.exception))
        self.assertTrue(saved.file_json(target / "receipt.json")["memory"][0]["readonly_mapping"])

    def test_high32_control_updates_both_u64_observation_envelopes(self):
        row = self.sample("lifecycle-occupied-six-abort-owned")
        source = self.path / "positive"
        summary = emit_fixture(source, row)
        target = self.path / "control" / "case"
        envelope = saved.prepare_control("high32-status", row, source, summary, target)
        receipt = saved.file_json(target / "receipt.json")
        self.assertEqual(receipt["actual_status"], 4294967280)
        self.assertEqual(receipt["actual_status"], envelope["actual_status"])
        with self.assertRaises(saved.SemanticFailure) as caught:
            saved.inspect_case(row, target, envelope)
        self.assertIn("u64 status", str(caught.exception))

    def test_expected_file_cannot_redefine_independent_oracle(self):
        row = self.sample()
        directory = self.path / "positive"
        summary = emit_fixture(directory, row)
        path = directory / "work-0.expected.bin"
        path.write_bytes(ref.flipped(path.read_bytes(), 255))
        with self.assertRaises(AssertionError) as caught:
            saved.inspect_case(row, directory, summary)
        self.assertIn("independent work expectation", str(caught.exception))

    def test_missing_snapshot_tail_and_extra_files_are_refused(self):
        row = self.sample()
        directory = self.path / "positive"
        summary = emit_fixture(directory, row)
        (directory / "extra").write_bytes(b"unexpected")
        with self.assertRaises(AssertionError):
            saved.inspect_case(row, directory, summary)
        (directory / "extra").unlink()
        path = directory / "work-16384.expected.bin"
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaises(AssertionError):
            saved.inspect_case(row, directory, summary)

    def test_memory_receipts_cover_full_accessible_mapping(self):
        before = (b"A" * 12288, b"B" * 4096, b"C" * 20480)
        after = (before[0], before[1], ref.flipped(before[2], 20479))
        rows = saved.memory_receipts(before, after, "handoff")
        self.assertEqual([row["readonly_mapping"] for row in rows], [True, True, False])
        self.assertEqual([row["mapped_bytes"] for row in rows], [16384, 8192, 24576])
        self.assertNotEqual(rows[2]["initial_complete_mapping_sha256"], rows[2]["observed_complete_mapping_sha256"])
        self.assertEqual(rows[2]["observed_complete_mapping_sha256"], rows[2]["expected_complete_mapping_sha256"])

    def test_full_text_binding_allows_only_original_rel32(self):
        caller = fake_elf(b"\xE8\0\0\0\0\xC3",
                          [("caller", 1, 0, 6), ("target", 0, 0, 0)],
                          struct.pack("<QQq", 1, (2 << 32) | 4, -4))
        provider = fake_elf(b"\xC3", [("target", 1, 0, 1)])
        final = fake_elf(b"\xE8\x01\0\0\0\xC3\xC3",
                         [("caller", 1, 0x1000, 6), ("target", 1, 0x1006, 1)], address=0x1000, kind=3)
        inputs = [(caller, saved.elf(caller)), (provider, saved.elf(provider))]
        bound = saved.bind_text(inputs, saved.elf(final))
        self.assertEqual(len(bound), 2)
        self.assertEqual(bound[0]["relocations"], [dict(offset=1, symbol="target", displacement=1)])
        self.assertTrue(all(row["only_declared_rel32_changed"] for row in bound))
        changed = bytearray(final)
        changed[saved.elf(final)["sections"][".text"]["offset"] + 5] ^= 1
        with self.assertRaises(AssertionError):
            saved.bind_text(inputs, saved.elf(bytes(changed)))

    def test_wrong_call_relocations_and_nonzero_placeholders_are_refused(self):
        final = fake_elf(b"\xE8\x01\0\0\0\xC3\xC3",
                         [("caller", 1, 0x1000, 6), ("target", 1, 0x1006, 1)], address=0x1000, kind=3)
        for opcode, placeholder, typ, addend in ((0x90, 0, 4, -4), (0xE8, 1, 4, -4),
                                                (0xE8, 0, 2, -4), (0xE8, 0, 4, -5)):
            caller = fake_elf(bytes((opcode, placeholder, 0, 0, 0, 0xC3)),
                              [("caller", 1, 0, 6), ("target", 0, 0, 0)],
                              struct.pack("<QQq", 1, (2 << 32) | typ, addend))
            with self.subTest(type=typ, addend=addend), self.assertRaises(AssertionError):
                saved.bind_text([(caller, saved.elf(caller))], saved.elf(final))

    def test_elf_parser_refuses_bad_header_and_out_of_bounds_sections(self):
        valid = fake_elf(b"\xC3", [("entry", 1, 0, 1)])
        for raw in (b"", valid[:63], b"BAD!" + valid[4:]):
            with self.subTest(length=len(raw)), self.assertRaises(AssertionError):
                saved.elf(raw)
        changed = bytearray(valid)
        struct.pack_into("<Q", changed, 40, (1 << 64) - 1)
        with self.assertRaises(AssertionError):
            saved.elf(bytes(changed))

    def test_frozen_original_candidate_and_matrix(self):
        self.assertEqual(len(ref.matrix()), 373)
        for name, (size, digest) in saved.PINS.items():
            raw = (ROOT / name).read_bytes()
            self.assertEqual(len(raw), size)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_checker_has_no_native_ffi_compiler_or_loader_calls(self):
        tree = ast.parse(Path(saved.__file__).read_bytes())
        imports, calls = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
            elif isinstance(node, ast.Call):
                calls.add(ast.unparse(node.func))
        self.assertNotIn("ctypes", imports)
        self.assertNotIn("subprocess", imports)
        self.assertFalse(any(name.endswith(("compile_twice", "admit_and_link", "load_gate", "CDLL")) for name in calls))
        self.assertNotIn("ctypes", sys.modules)
        self.assertNotIn("native.qualify", calls)


def main():
    global OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use python3 -I -S -B")
    OUTPUT = args.output.resolve()
    if not args.output.is_absolute() or OUTPUT.exists() or ROOT in OUTPUT.parents:
        raise SystemExit("Fresh absolute output outside checkout required")
    OUTPUT.mkdir(parents=True)
    files = [Path(__file__).resolve(), Path(saved.__file__).resolve()]
    before = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    for path in files:
        ast.parse(path.read_bytes(), filename=str(path))
    with saved.data_only() as events:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SavedTests))
    unchanged = before == {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    report = dict(schema="heptakernel.disk-init-exec-joint-frames-saved-metadata-tests.v1",
                  status="PASS" if result.wasSuccessful() and unchanged and not events else "FAIL",
                  tests=result.testsRun, ast_checked_files=len(files), source_inputs=before,
                  source_inputs_unchanged=unchanged, test_fixtures="synthetic inert bytes only",
                  semantic_controls=9, compiler_invocations=0, native_subject_calls=0, guest_executions=0,
                  prohibited_execution_events=events,
                  failures=[dict(test=str(test), traceback=trace) for test, trace in result.errors + result.failures])
    (OUTPUT / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key not in ("source_inputs", "failures")}))
    raise SystemExit(0 if report["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
