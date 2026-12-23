#!/usr/bin/env python3
"""Negative host-evidence controls; synthetic observations get no native credit."""
from __future__ import annotations

import argparse
import copy
import io
import json
import lzma
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_host_support as host

GRAPH_REPORT = None
GRAPH_DECODERS = 0


def flip(raw, offset):
    changed = bytearray(raw)
    changed[offset] ^= 1
    return bytes(changed)


class Controls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="openat-host-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.store = host.Store(self.output, create=True)
        self.row = host.cases.row("synthetic-control", host.cases.fixture(), b"/dir")
        self.result, self.after = host.independent_case(self.row)
        self.guards = [host.guard_for(self.row["name"] + "/" + name).hex() for name in host.ROOT_NAMES]
        self.allocations = [dict(root=name, address=hex(0x10000000 * (index + 1)),
                                 bytes=len(raw), guard_bytes=host.GUARD_BYTES)
                            for index, (name, raw) in enumerate(zip(host.ROOT_NAMES,
                                (self.row["image"], self.row["context"], self.row["path"]), strict=True))]

    def observation(self):
        return host.make_observation(self.row, 1, self.result, self.after, self.allocations,
                                     self.guards, self.guards, self.store)

    def synthetic_report(self):
        observed = self.observation()
        (self.output / "observations.jsonl").write_text(json.dumps(observed) + "\n")
        events = [host.call_event("begin", self.row, 1), host.call_event("return", self.row, 1, self.result)]
        (self.output / "calls.jsonl").write_text("".join(json.dumps(event) + "\n" for event in events))
        report = dict(output=str(self.output), calls=dict(attempted=1, returned=1, entries={host.EXPORT: 1}))
        host.save(self.output / "call-progress.json", dict(status="RETURNED", calls=report["calls"]))
        return report

    def replay_one(self, report):
        with mock.patch.object(host.cases, "selected_cases", return_value=iter([self.row])), \
                mock.patch.object(host, "EXPECTED_CASES", 1), \
                mock.patch.object(host.ctypes, "CDLL", side_effect=AssertionError("Forbidden native load")), \
                mock.patch.object(host.ctypes, "string_at", side_effect=AssertionError("Forbidden native read")), \
                mock.patch.object(host, "Buffer", side_effect=AssertionError("Forbidden native allocation")):
            return host.replay_observations(report)

    def test_complete_independent_matrix_and_exact_abi(self):
        summary = host.model_summary()
        self.assertEqual((summary["cases"], summary["positive"], summary["negative"],
                          summary["directory_query_refusals"]), (225, 103, 122, 7))
        self.assertEqual(host.ABI_ARGUMENTS, [host.ctypes.c_void_p, host.ctypes.c_size_t] * 3)
        self.assertEqual(host.qualification()["parameter_codes"], [6, 7, 6])
        self.assertEqual(host.qualification()["context_bytes"], 1336192)
        self.assertEqual(host.qualification()["captured_path_bytes"], 4096)
        self.assertFalse(host.qualification()["default_runtime_adopted"])

    def test_correct_full_observation(self):
        host.verify_observation(self.row, self.result, self.after, self.guards, self.guards)
        observed = self.observation()
        self.assertEqual(host.verify_saved_observation(observed, self.row, 1, self.store), self.result)

    def test_wrong_return_and_outside_u64_rejected(self):
        for wrong in (self.result + 1, -1, 1 << 64, True, str(self.result)):
            with self.subTest(wrong=wrong), self.assertRaises(AssertionError):
                host.verify_observation(self.row, wrong, self.after, self.guards, self.guards)

    def test_all_complete_roots_and_suffixes_compared(self):
        for index, offset in ((0, 0), (0, len(self.after[0]) - 1), (1, 0), (1, 32),
                              (1, 127), (1, 128), (1, len(self.after[1]) - 1),
                              (2, 0), (2, len(self.after[2]) - 1)):
            changed = list(self.after)
            changed[index] = flip(changed[index], offset)
            with self.subTest(root=index, offset=offset), self.assertRaises(AssertionError):
                host.verify_observation(self.row, self.result, changed, self.guards, self.guards)

    def test_every_guard_and_forged_equal_guards_rejected(self):
        for root_index in range(3):
            for offset in (0, 31, 32, 63):
                changed = list(self.guards)
                changed[root_index] = flip(bytes.fromhex(changed[root_index]), offset).hex()
                with self.subTest(root=root_index, offset=offset), self.assertRaises(AssertionError):
                    host.verify_observation(self.row, self.result, self.after, self.guards, changed)
                with self.assertRaises(AssertionError):
                    host.verify_observation(self.row, self.result, self.after, changed, changed)

    def test_directory_error_allows_only_exact_query(self):
        fixture = host.cases.fixture()
        image = host.cases.changed_image(fixture, fixture["inode_sites"][3] + 40, 0)
        row = host.cases.row("query-control", fixture, b"/dir", image=image, errno=5, adapter_query=3)
        result, after = host.independent_case(row)
        guards = [host.guard_for(row["name"] + "/" + name).hex() for name in host.ROOT_NAMES]
        host.verify_observation(row, result, after, guards, guards)
        for offset in (32, host.reference.QUERY - 1, host.reference.QUERY,
                       host.reference.QUERY + 8, host.reference.DIRECTORY, len(after[1]) - 1):
            changed = (after[0], flip(after[1], offset), after[2])
            with self.subTest(offset=offset), self.assertRaises(AssertionError):
                host.verify_observation(row, result, changed, guards, guards)

    def test_preparation_error_preserves_query_too(self):
        row = host.cases.row("prepare-error", host.cases.fixture(), b"/absent", errno=2)
        result, after = host.independent_case(row)
        guards = [host.guard_for(row["name"] + "/" + name).hex() for name in host.ROOT_NAMES]
        host.verify_observation(row, result, after, guards, guards)
        with self.assertRaises(AssertionError):
            host.verify_observation(row, result, (after[0], flip(after[1], host.reference.QUERY), after[2]),
                                    guards, guards)

    def test_real_allocations_disjoint_including_empty_roots(self):
        row = dict(self.row, image=b"", context=b"", path=b"")
        buffers = [host.Buffer(row["name"] + "/" + name, b"") for name in host.ROOT_NAMES]
        allocations = host.allocations_for(row, buffers)
        self.assertEqual([item["bytes"] for item in allocations], [0, 0, 0])
        for buffer in buffers:
            self.assertEqual(buffer.guards(), host.guard_for(buffer.name))

    def test_unknown_pointer_or_extent_refused_before_call(self):
        buffers = [host.Buffer(self.row["name"] + "/" + name, self.row[key])
                   for name, key in zip(host.ROOT_NAMES, ("image", "context", "path"), strict=True)]
        host.allocations_for(self.row, buffers)
        buffers[0].address += 1
        with self.assertRaises(AssertionError):
            host.allocations_for(self.row, buffers)
        buffers[0].address -= 1
        buffers[1].size += 1
        with self.assertRaises(AssertionError):
            host.allocations_for(self.row, buffers)

    def test_overlap_guard_overlap_and_wraparound_refused(self):
        before = (self.row["image"], self.row["context"], self.row["path"])
        host.verify_allocations(self.allocations, before)
        for address in (int(self.allocations[0]["address"], 16),
                        int(self.allocations[0]["address"], 16) + len(before[0]) + 63,
                        0, (1 << 64) - 1):
            allocations = copy.deepcopy(self.allocations)
            allocations[1]["address"] = hex(address)
            with self.subTest(address=address), self.assertRaises(AssertionError):
                host.verify_allocations(allocations, before)

    def test_saved_wrong_allocation_metadata_rejected(self):
        original = self.observation()
        for field, value in (("root", "captured_path"), ("bytes", 1), ("guard_bytes", 16)):
            observed = copy.deepcopy(original)
            observed["allocations"][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_saved_observation(observed, self.row, 1, self.store)

    def test_saved_order_result_origin_and_roots_rejected(self):
        original = self.observation()
        for field, value in (("sequence", 2), ("name", "other"), ("exported", "other"),
                             ("origin", "native-setup"), ("state_origin", "actual native init"),
                             ("actual_result", "00"), ("expected_result", "999")):
            observed = dict(original, **{field: value})
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_saved_observation(observed, self.row, 1, self.store)
        observed = copy.deepcopy(original)
        observed["before"][0] = observed["before"][2]
        with self.assertRaises(AssertionError):
            host.verify_saved_observation(observed, self.row, 1, self.store)

    def test_store_empty_roundtrip_and_corruption(self):
        for raw in (b"", b"non-utf8\xff\0", bytes(4096)):
            row = self.store.put(raw)
            self.assertEqual(self.store.get(row), raw)
        row = self.store.put(b"unique corruption payload")
        path = Path(row["compressed"]["path"])
        path.write_bytes(flip(path.read_bytes(), 0))
        with self.assertRaises(AssertionError):
            self.store.get(row)

    def test_store_refuses_traversal_and_oversized_claims(self):
        original = self.store.put(b"payload")
        for field, value in (("path", "../outside.xz"), ("sha256", "../outside"),
                             ("bytes", -1), ("bytes", host.MAX_BUFFER + 1), ("bytes", True)):
            row = dict(original, **{field: value})
            with self.subTest(field=field, value=value), self.assertRaises(AssertionError):
                self.store.get(row)

    def test_store_refuses_truncated_trailing_and_overexpanded_streams(self):
        row = self.store.put(b"bounded-stream")
        path = Path(row["compressed"]["path"])
        original = path.read_bytes()
        for payload in (original[:-1], original + b"extra", original + original,
                        lzma.compress(b"bounded-stream-extra", preset=1)):
            path.write_bytes(payload)
            mutated = dict(row, compressed=host.identity(path))
            with self.subTest(payload_bytes=len(payload)), self.assertRaises(AssertionError):
                self.store.get(mutated)

    def test_zero_native_replay_of_explicitly_synthetic_evidence(self):
        report = self.synthetic_report()
        with host.ExecutionAudit() as audit:
            result = self.replay_one(report)
        self.assertEqual(result["new_native_calls"], 0)
        self.assertEqual(result["new_library_loads"], 0)
        self.assertEqual(audit.loads, [])
        self.assertEqual(audit.processes, [])

    def test_replay_rejects_truncation_extras_and_false_counts(self):
        for mutation in ("missing-observation", "extra-observation", "missing-return", "extra-return",
                         "wrong-return", "wrong-count", "wrong-progress"):
            report = self.synthetic_report()
            observed = self.output / "observations.jsonl"
            journal = self.output / "calls.jsonl"
            if mutation == "missing-observation":
                observed.write_text("")
            elif mutation == "extra-observation":
                observed.write_text(observed.read_text() * 2)
            elif mutation == "missing-return":
                journal.write_text(journal.read_text().splitlines()[0] + "\n")
            elif mutation == "extra-return":
                journal.write_text(journal.read_text() * 2)
            elif mutation == "wrong-return":
                rows = journal.read_text().splitlines()
                returned = json.loads(rows[1])
                returned["result"] = "999"
                journal.write_text(rows[0] + "\n" + json.dumps(returned) + "\n")
            elif mutation == "wrong-count":
                report["calls"]["returned"] = 2
            else:
                host.save(self.output / "call-progress.json", dict(status="AT_CALL_BOUNDARY", calls=report["calls"]))
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                self.replay_one(report)

    def test_evidence_lines_are_bounded_and_terminated(self):
        for raw in ("", "{}", " " * host.MAX_LINE + "\n"):
            with self.subTest(length=len(raw)), self.assertRaises(AssertionError):
                host.read_line(io.StringIO(raw))
        self.assertEqual(host.read_line(io.StringIO("{}\n")), {})

    def test_execution_barrier_rejects_replay_load_and_process_events(self):
        audit = host.ExecutionAudit()
        audit.active = True
        audit.phase = "saved"
        for event, arguments in (("ctypes.dlopen", (None,)), ("ctypes.dlopen", ("subject.so",)),
                                 ("ctypes.string_at", (1, 1)), ("ctypes.call_function", ()),
                                 ("subprocess.Popen", ("cc", ["cc"])), ("os.system", ("true",)),
                                 ("os.fork", ()), ("os.exec", ()), ("os.posix_spawn", ())):
            with self.subTest(event=event), self.assertRaises(AssertionError):
                audit.event(event, arguments)

    def test_execution_barrier_allows_only_exact_named_native_library(self):
        audit = host.ExecutionAudit()
        audit.active = True
        audit.phase = "native"
        audit.allowed_library = "/proc/self/fd/123"
        audit.event("ctypes.dlopen", (audit.allowed_library,))
        for path in (None, "/proc/self/fd/124", "subject.so"):
            with self.subTest(path=path), self.assertRaises(AssertionError):
                audit.event("ctypes.dlopen", (path,))

    def test_actual_memfd_sealing_uses_existing_python_compatibility_values(self):
        descriptor = host.os.memfd_create("openat-sealing-control",
                                          host.os.MFD_ALLOW_SEALING | host.os.MFD_CLOEXEC)
        try:
            seals, write_errno = host.seal_descriptor(descriptor, b"sealing-control")
            self.assertEqual(seals, 15)
            self.assertEqual(write_errno, host.errno.EPERM)
            self.assertEqual(host.os.pread(descriptor, 16, 0), b"sealing-control")
            with self.assertRaises(OSError):
                host.os.ftruncate(descriptor, 0)
        finally:
            host.os.close(descriptor)

    def test_original_report_requires_exact_counts_and_scope(self):
        decoder = host.ExecutionAudit().decoder
        original = dict(schema=host.SCHEMA, status="PASS", mode="native", calls_finalized=True,
                        qualification=host.qualification(),
                        calls=dict(attempted=225, returned=225, entries={host.EXPORT: 225}),
                        new_native_calls=225, library_load_attempts=1, new_library_loads=1,
                        native_call_count_bounds=[225, 225],
                        admitted_library_loads=1, new_hia_compiles=0, new_gate_calls=0,
                        privileged_calls=0, guest_executions=0, default_runtime_adopted=False,
                        full_linux_acceptance="HOLD", source_inputs={},
                        source_audit=dict(decoder=decoder, new_decoder_processes=2, project_reads=[],
                            processes=[dict(phase="graph-verification", executable=decoder["path"])] * 2,
                            library_events=[dict(phase="native", path="/proc/self/fd/123")]))
        host.verify_original_report(original)
        for field, value in (("status", "RUNNING"), ("mode", "saved"), ("calls_finalized", False),
                             ("new_native_calls", 224), ("new_library_loads", 2), ("new_gate_calls", 1),
                             ("guest_executions", 1), ("default_runtime_adopted", True),
                             ("full_linux_acceptance", "PASS")):
            changed = dict(original, **{field: value})
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_original_report(changed)
        changed = copy.deepcopy(original)
        changed["calls"]["attempted"] += 1
        with self.assertRaises(AssertionError):
            host.verify_original_report(changed)
        changed = copy.deepcopy(original)
        changed["source_audit"]["library_events"] = []
        with self.assertRaises(AssertionError):
            host.verify_original_report(changed)

    def test_fresh_outputs_refuse_existing_or_overlapping_roots(self):
        with self.assertRaises(FileExistsError):
            host.fresh_output(self.output)
        with self.assertRaises(AssertionError):
            host.fresh_output(host.ROOT / "forbidden-output")
        with self.assertRaises(AssertionError):
            host.fresh_output(self.output / "nested", self.output)
        with self.assertRaises(AssertionError):
            host.fresh_output(self.output, self.output / "nested")

    def test_graph_and_link_tampering_rejected_before_any_load(self):
        if GRAPH_REPORT is None:
            self.skipTest("Pass --graph-report for actual graph binding controls")
        global GRAPH_DECODERS
        with host.ExecutionAudit() as audit:
            graph, _identity = host.verify_graph(GRAPH_REPORT, audit)
            raw, parsed = host.admitted_library_bytes(graph)
            GRAPH_DECODERS += len(audit.processes)
            with mock.patch.object(host.ctypes, "CDLL", side_effect=AssertionError("No loader allowed")):
                bad = copy.deepcopy(graph)
                bad["graph"]["linked"]["shared_sha256"] = "0" * 64
                with self.assertRaises(AssertionError):
                    host.admitted_library_bytes(bad)
                bad = copy.deepcopy(graph)
                bad["objects"]["openat"]["source_sha256"] = "0" * 64
                with self.assertRaises(AssertionError):
                    host.admitted_library_bytes(bad)
                bad = copy.deepcopy(graph)
                bad["objects"]["openat"]["abi"][0]["parameters"] = [6, 7, 7]
                with self.assertRaises(AssertionError):
                    host.admitted_library_bytes(bad)
                changed = self.output / "mutated-linked.so"
                changed.write_bytes(flip(raw, raw.index(parsed["sections"][".text"]["data"])))
                bad = copy.deepcopy(graph)
                bad["graph"]["linked"].update(path=str(changed), shared_sha256=host.sha(changed.read_bytes()))
                with self.assertRaises(AssertionError):
                    host.admitted_library_bytes(bad)
            self.assertEqual(audit.loads, [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph-report")
    args = parser.parse_args()
    global GRAPH_REPORT
    GRAPH_REPORT = args.graph_report
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    print(json.dumps(dict(schema="heptakernel.ext2-typed-openat-v1-host-controls.v1",
                          status="PASS" if result.wasSuccessful() else "FAIL", tests=result.testsRun,
                          failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
                          new_hia_compiles=0, new_gate_calls=0, new_native_calls=0,
                          new_library_loads=0, new_decoder_processes=GRAPH_DECODERS,
                          guest_executions=0, synthetic_observations_have_no_native_credit=True), sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
