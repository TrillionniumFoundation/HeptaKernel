#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic/source controls only: no compiler, decoder, gate or subject execution."""
from __future__ import annotations
import ast, contextlib, copy, io, json, os, struct, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_clocksource_elapsed_v1_build_support as build
import linux_clocksource_elapsed_v1_native as native

MASK = (1 << 64) - 1
ENTRY = build.ENTRY

def synthetic_case(sample_length=48, output_length=8, words=None):
    values = (5, 2, MASK, MASK, 3, 1) if words is None else words
    encoded = b"".join(value.to_bytes(8, "little") for value in values)
    sample = (encoded + bytes(range(64)))[:sample_length]
    return native.cases.row("synthetic", sample, b"\xa5" * output_length, "synthetic-control")

def synthetic_observation(case, alignment):
    status, expected = native.reference.expected(case)
    roots = []
    for index, value in enumerate(case["args"]):
        prefix, suffix = native.guard(index, 0, 32 + alignment), native.guard(index, 1, 32)
        base = 0x100000 + index * 0x10000
        roots.append(dict(index=index, allocation_address=base, address=base + len(prefix),
            before_hex=(prefix + bytes(value) + suffix).hex(),
            after_hex=(prefix + bytes(expected[index]) + suffix).hex()))
    return dict(id=case["id"], entry=ENTRY, alignment=alignment, result=status,
        arguments=native.encoded_arguments(case["args"]), origin=case["origin"],
        parent_id=case.get("parent_id"), roots=roots,
        flat_arguments=[roots[0]["address"], len(case["args"][0]), roots[1]["address"], len(case["args"][1])])

def synthetic_gate(order=(0, 1, 2)):
    result = bytearray(256)
    result[:8] = b"HIALVO01"
    struct.pack_into("<6Q", result, 8, 3, 5, 2, *order)
    return bytes(result)

@contextlib.contextmanager
def decoder_fixture():
    with tempfile.TemporaryDirectory(prefix="elapsed-pure-decoder-") as directory:
        root = Path(directory)
        files = {"stdin": b"", "stdout": b"1000: 90  nop\n1001: c3  ret\n",
                 "stderr": b"", "decoder_input": b"\x90\xc3"}
        for name, raw in files.items():
            (root / name).write_bytes(raw)
        decoder = dict(path="/synthetic/objdump", bytes=0, sha256="synthetic-not-a-tool")
        record = dict(process_started=True, returncode=0, timed_out=False, output_capture_complete=True,
            requested_check=True, requested_text=True, actual_check=False, actual_text=False,
            byte_stream_capture=True, stdin_kind="explicit-empty-decoder", timeout_seconds=60,
            argv=[decoder["path"], "-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64",
                  "-M", "intel", "--insn-width=16", "--adjust-vma=4096", "/synthetic/text.bin"],
            original_decoder_input=dict(path="/synthetic/text.bin", bytes=2, sha256=build.sha(b"\x90\xc3")))
        record.update({name: build.identity(root / name) for name in files})
        yield root, record, decoder

class ElapsedNativeSourceTests(unittest.TestCase):
    def test_fixed_three_object_contract_and_all_signatures(self):
        result = build.source_binding()
        self.assertEqual(result["composition"], dict(roles=["delta", "cyc2ns", "elapsed"],
            exports=[ENTRY, build.DELTA, build.CYC], objects=3, records=5, relocations=2,
            export_count=3, metadata_bytes=1696))
        self.assertEqual(build.ROLE_RECORDS["elapsed"], [
            [ENTRY, 2, [6, 7], 1, 14, 4, 0, 1],
            [build.DELTA, 1, [1, 1, 1, 1], 1, 0, 4, 1, 1],
            [build.CYC, 1, [1, 1, 1, 7], 1, 12, 5, 1, 1]])

    def test_whole_ancestor_functions_and_loader_guard_class_preserved(self):
        binding = build.source_binding()
        self.assertEqual(set(binding["original_helpers"]), set(build.COPIED_FUNCTIONS))
        self.assertEqual(len(binding["original_helpers"]), 18)
        self.assertTrue(binding["static_admission_inverse"]["complete_equal"])
        self.assertTrue(binding["saved_stack_inverse"]["complete_equal"])
        self.assertEqual(set(native.native_source_binding()), set(native.COPIED_FUNCTIONS) | {"GuardedRoot"})

    def test_original_source_counts_and_shared_files_are_data_only(self):
        self.assertEqual(len(build.SOURCE_PINS), 31)
        self.assertTrue(build.NATIVE_PARENT.endswith(".py.txt"))
        self.assertTrue(build.STATIC_PARENT.endswith(".py.txt"))
        tree = ast.parse(Path(build.__file__).read_text())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertNotIn("linux_time64_native", imported)
        self.assertNotIn("linux_time64_native_static", imported)
        self.assertFalse(any("openat" in name or "lease" in name for name in imported))

    def test_all_cases_retained_with_two_alignment_plan(self):
        rows = native.validate_cases(native.subject())
        fingerprint = native.corpus_fingerprint(rows)
        self.assertEqual(fingerprint["cases"], 25059)
        self.assertEqual(fingerprint["expected_public_calls"], 50118)
        self.assertEqual(fingerprint["alignments"], [0, 1])
        self.assertEqual(len({row["id"] for row in rows}), 25059)
        self.assertEqual(rows[19900]["origin"], "complete-cyc2ns-parent")

    def test_complete_synthetic_roots_and_flat_arguments(self):
        for alignment in (0, 1):
            case = synthetic_case()
            observed = synthetic_observation(case, alignment)
            compared = native.validate_complete_observation(case, alignment, observed, native.subject())
            self.assertEqual(compared, 48 + 8 + 128 + 2 * alignment)
            self.assertEqual(observed["result"], 0)
            self.assertEqual(observed["flat_arguments"][1::2], [48, 8])

    def test_invalid_shapes_preserve_entire_synthetic_roots(self):
        for lengths in ((0, 0), (47, 8), (48, 0), (49, 9), (64, 64)):
            case = synthetic_case(*lengths)
            observed = synthetic_observation(case, 1)
            self.assertEqual(observed["result"], (1 << 64) - 22)
            self.assertTrue(all(row["before_hex"] == row["after_hex"] for row in observed["roots"]))
            native.validate_complete_observation(case, 1, observed, native.subject())

    def test_input_guard_and_output_guard_mutations_rejected(self):
        case = synthetic_case()
        for root_index in (0, 1):
            for position in (0, -1):
                observed = synthetic_observation(case, 0)
                raw = bytearray.fromhex(observed["roots"][root_index]["after_hex"])
                raw[position] ^= 1
                observed["roots"][root_index]["after_hex"] = raw.hex()
                with self.assertRaises(AssertionError):
                    native.validate_complete_observation(case, 0, observed, native.subject())

    def test_readonly_input_and_output_payload_mutations_rejected(self):
        case = synthetic_case()
        for root_index in (0, 1):
            observed = synthetic_observation(case, 0)
            raw = bytearray.fromhex(observed["roots"][root_index]["after_hex"])
            raw[32] ^= 1
            observed["roots"][root_index]["after_hex"] = raw.hex()
            with self.assertRaises(AssertionError):
                native.validate_complete_observation(case, 0, observed, native.subject())

    def test_bad_full_raw_status_and_alias_geometry_rejected(self):
        case = synthetic_case()
        for bad in (True, -22, 1 << 64, 1, (1 << 64) - 22):
            observed = synthetic_observation(case, 0)
            observed["result"] = bad
            with self.assertRaises(AssertionError):
                native.validate_complete_observation(case, 0, observed, native.subject())
        observed = synthetic_observation(case, 0)
        observed["roots"][1]["allocation_address"] = observed["roots"][0]["allocation_address"]
        observed["roots"][1]["address"] = observed["roots"][0]["address"]
        observed["flat_arguments"][2] = observed["roots"][1]["address"]
        with self.assertRaises(AssertionError):
            native.validate_complete_observation(case, 0, observed, native.subject())

    def test_alignment_each_view_and_complete_four_words_bound(self):
        case = synthetic_case()
        for mutate in ("address", "length", "origin", "parent"):
            observed = synthetic_observation(case, 1)
            if mutate == "address":
                observed["roots"][1]["address"] += 7
            elif mutate == "length":
                observed["flat_arguments"][3] += 1
            elif mutate == "origin":
                observed["origin"] = "changed"
            else:
                observed["parent_id"] = "invented-parent"
            with self.assertRaises(AssertionError):
                native.validate_complete_observation(case, 1, observed, native.subject())

    def test_both_topological_provider_orders_accepted(self):
        for order in ([0, 1, 2], [1, 0, 2]):
            proof = build.gate_topology(synthetic_gate(order), order)
            self.assertTrue(proof["both_providers_precede_caller"])

    def test_wrong_topology_and_old_single_object_header_rejected(self):
        for order in ([2, 0, 1], [0, 2, 1], [0, 0, 2]):
            with self.assertRaises(AssertionError):
                build.gate_topology(synthetic_gate(order), order)
        for offset, value in ((8, 1), (16, 3), (24, 0), (56, 1)):
            answer = bytearray(synthetic_gate())
            struct.pack_into("<Q", answer, offset, value)
            with self.assertRaises(AssertionError):
                build.gate_topology(bytes(answer), [0, 1, 2])

    def test_exact_alignment_nops_only(self):
        self.assertEqual(build.nop_padding(b""), "")
        for raw in build.NOP_ENCODINGS:
            self.assertEqual(build.nop_padding(raw), raw.hex())
        self.assertEqual(build.nop_padding(b"\x90" * 15), "90" * 15)
        for raw in (b"\x00", b"\xc3", b"\xe8\0\0\0\0", b"\xcc", b"\x90" * 16):
            with self.assertRaises(AssertionError):
                build.nop_padding(raw)

    def test_saved_decoder_complete_bytes_without_execution(self):
        with decoder_fixture() as (_, record, decoder):
            parsed = build.read_saved_decoder(record, b"\x90\xc3", 4096, decoder)
            self.assertEqual(set(parsed), {4096, 4097})
            self.assertEqual(parsed[4097].operation, "ret")

    def test_saved_decoder_wrong_input_stream_or_status_rejected(self):
        with decoder_fixture() as (directory, record, decoder):
            for field, value in (("returncode", 1), ("process_started", None),
                                 ("timed_out", True), ("output_capture_complete", False),
                                 ("requested_text", False)):
                wrong = copy.deepcopy(record)
                wrong[field] = value
                with self.assertRaises(AssertionError):
                    build.read_saved_decoder(wrong, b"\x90\xc3", 4096, decoder)
            for name, raw in (("decoder_input", b"\x90\x90"), ("stderr", b"warning\n"),
                              ("stdout", b"1000: 90  nop\n"), ("stdin", b"x")):
                target = directory / name
                prior = target.read_bytes()
                target.write_bytes(raw)
                wrong = copy.deepcopy(record)
                wrong[name] = build.identity(target)
                with self.assertRaises(AssertionError):
                    build.read_saved_decoder(wrong, b"\x90\xc3", 4096, decoder)
                target.write_bytes(prior)

    def test_decoder_address_byte_and_coverage_refusals(self):
        candidates = (
            "1001: 90  nop\n1002: c3  ret\n",
            "1000: 90  nop\n1000: c3  ret\n",
            "1000: cc  int3\n1001: c3  ret\n",
            "1000: 90  nop\n",
        )
        for rendered in candidates:
            with self.assertRaises(AssertionError):
                build.decode_saved(b"\x90\xc3", 4096, rendered)

    def test_original_stack_policy_has_no_capacity_adjustment(self):
        original = (ROOT / build.PARENT).read_bytes()
        current = Path(build.__file__).read_bytes()
        self.assertEqual(build.python_function_bytes(original, "measure_stack"),
                         build.python_function_bytes(current, "measure_stack"))
        text = build.python_function_bytes(current, "measure_stack").decode()
        self.assertIn("required=3*complete+4096", text)
        self.assertIn("policy_passed=required<=65536", text)
        self.assertIn("complete=bound['bytes']+8", text)

    def test_journal_exact_pair_and_raw_json_retention(self):
        case = synthetic_case(47, 8)
        observed = synthetic_observation(case, 0)
        entry = dict(id=case["id"], entry=ENTRY, alignment=0)
        started = dict(entry, event="started", flat_arguments=observed["flat_arguments"])
        returned = dict(entry, event="returned", result=observed["result"])
        stream = io.StringIO()
        native.append_json(stream, observed)
        self.assertEqual(json.loads(stream.getvalue()), observed)
        native.validate_journal_pair(entry, observed, started, returned)
        for wrong in (dict(returned, result=-22), dict(returned, result=True),
                      dict(returned, event="raised"), dict(returned, alignment=1)):
            with self.assertRaises(AssertionError):
                native.validate_journal_pair(entry, observed, started, wrong)

    def test_failure_phase_is_persisted_and_refusal_stays_fatal(self):
        with tempfile.TemporaryDirectory(prefix="elapsed-pure-phase-") as directory:
            boundary = native.PhaseBoundary(directory)
            with self.assertRaises(AssertionError):
                with boundary.enter("preflight"):
                    try:
                        boundary.audit("subprocess.Popen", ("synthetic", [], None, None))
                    except AssertionError:
                        pass
            saved = json.loads(boundary.path.read_bytes())
            self.assertEqual(saved["status"], "FAIL")
            self.assertEqual(saved["phases"][0]["status"], "FAIL")
            self.assertEqual(len(saved["forbidden_events"]), 1)
            self.assertEqual(saved["attempted_calls"], 0)

    def test_phase_hook_installed_only_once_and_exception_preserved(self):
        with tempfile.TemporaryDirectory(prefix="elapsed-pure-phase-") as directory:
            hooks = []
            with mock.patch.object(sys, "addaudithook", hooks.append):
                boundary = native.PhaseBoundary(directory)
                with boundary.enter("preflight"):
                    pass
                with boundary.enter("native"):
                    pass
                with self.assertRaisesRegex(ValueError, "synthetic-error"):
                    with boundary.enter("readback"):
                        raise ValueError("synthetic-error")
            self.assertEqual(len(hooks), 1)
            saved = json.loads(boundary.path.read_bytes())
            self.assertEqual([row["status"] for row in saved["phases"]], ["PASS", "PASS", "FAIL"])
            self.assertIn("synthetic-error", saved["phases"][-1]["error"])

    def test_saved_boundary_rejects_caught_load_event(self):
        state = {}
        callbacks = []
        with mock.patch.object(sys, "addaudithook", callbacks.append), self.assertRaises(AssertionError):
            with build.readonly_execution_boundary(state):
                try:
                    callbacks[0]("ctypes.dlopen", ("/synthetic/never-loaded",))
                except AssertionError:
                    pass
        self.assertEqual(len(state["refused_events"]), 1)
        self.assertEqual(state["new_subject_loads"], 0)

    def test_cli_wires_build_host_and_saved_to_exact_functions(self):
        choices = (
            (build, ["build", "--output", "/tmp/draft-output", "--core-compiler", "/tmp/core",
                     "--disjoint-compiler-dir", "/tmp/disjoint"], "build"),
            (build, ["verify", "--output", "/tmp/draft-output", "--report", "/tmp/report"], "verify"),
            (native, ["run", "--output", "/tmp/draft-output", "--build-report", "/tmp/report"], "run_host"),
            (native, ["verify", "--output", "/tmp/draft-output", "--report", "/tmp/report"], "verify_saved"),
        )
        for module, arguments, target in choices:
            calls = []
            def stub(*args, **kwargs):
                calls.append((args, kwargs))
                return {"status": "SYNTHETIC", "returned_calls": 0}
            with mock.patch.object(module, target, stub), mock.patch.object(sys, "argv", ["candidate", *arguments]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    module.main()
            self.assertEqual(len(calls), 1)
            self.assertEqual(json.loads(out.getvalue())["status"], "SYNTHETIC")

    def test_new_file_closure_and_original_provider_pins(self):
        paths = build.source_paths()
        self.assertEqual(len(paths), len(set(paths)))
        self.assertTrue(all(path.resolve() == path and path.is_relative_to(ROOT) for path in paths))
        required = {ROOT / name for name in build.NEW_FILES} | {ROOT / name for name in build.SOURCE_PINS}
        self.assertTrue(required <= set(paths))
        for role in ("delta", "cyc2ns"):
            pin = build.SOURCE_PINS[str(build.ROLE_SOURCES[role].relative_to(ROOT))]
            self.assertEqual(build.exact_file(build.ROLE_SOURCES[role]), pin)
        self.assertEqual(set(build.ROLE_IMPORT_SITES["elapsed"]), {build.DELTA, build.CYC})

if __name__ == "__main__":
    unittest.main()
