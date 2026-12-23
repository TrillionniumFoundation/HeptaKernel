#!/usr/bin/env python3
"""Pure-data controls; synthetic journals never count as protected native evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_predicates_protected_native as probe


def mapping(address, permissions):
    return {"start": address, "end": address + 4096, "permissions": permissions,
            "offset": 0, "device": "00:00", "inode": 0, "path": ""}


def add(rows, event, **details):
    rows.append({"sequence": len(rows), "event": event, "details": details})


def protect(rows, root, phase):
    protection = 0 if phase == "protect" else 3
    details = {"index": root["index"], "address": root["address"], "bytes": 4096,
               "protection": protection, "phase": phase}
    add(rows, "mprotect_started", **details)
    add(rows, "mprotect_returned", **details, result=0, errno=0,
        mapping=mapping(root["address"], "---p" if phase == "protect" else "rw-p"))


def synthetic(index=0, fault=False):
    case = None if fault else probe.selected_cases()[index]
    kind = "fault_fixture" if fault else "subject"
    name = "actual-prot-none-read" if fault else case["id"]
    start = {"kind": kind, "id": name, "page_size": 4096, "core_limit": [0, 0],
             "library": {"synthetic": "pure-data control only"}}
    rows = []
    add(rows, "worker_started", **start)
    add(rows, "library_load_started", name=None)
    add(rows, "library_load_returned", name=None)
    loaded = {"synthetic": "no actual native library loaded"}
    if not fault:
        add(rows, "library_load_started", name="/proc/self/fd/123")
        add(rows, "library_load_returned", name="/proc/self/fd/123")
        add(rows, "subject_library_ready", loaded=loaded, library=start["library"])
    roots = []
    for position in range(1 if fault else len(case["lengths"])):
        root = {"index": position, "address": 0x400000 + position * 0x10000,
                "allocation_bytes": 4096, "allocation": "anonymous-private-mmap",
                "before_hex": probe.initial_bytes(9 if fault else index, position, 4096).hex()}
        roots.append(root)
        add(rows, "page_created", root=copy.deepcopy(root), mapping=mapping(root["address"], "rw-p"))
    for root in roots:
        protect(rows, root, "protect")
    if fault:
        add(rows, "fault_read_started", address=roots[0]["address"], read_bytes=1,
            primitive="ctypes.c_ubyte.from_address(address).value")
        return rows
    arguments = [word for root, length in zip(roots, case["lengths"]) for word in (root["address"], length)]
    prestate = {"case_index": index, "case": case, "scalar_arguments": arguments,
                "roots": copy.deepcopy(roots), "loaded": loaded}
    add(rows, "subject_started", **copy.deepcopy(prestate))
    add(rows, "subject_returned", return_u64=probe.EINVAL)
    for root in roots:
        protect(rows, root, "restore")
    for root in roots:
        root["after_hex"] = root["before_hex"]
        add(rows, "root_restored", index=root["index"], after_hex=root["after_hex"])
    add(rows, "worker_completed", subject_calls_started=1, subject_calls_returned=1)
    report = {"schema": probe.SCHEMA + ".worker", "status": "PASS", "start": start,
              "observation": {**prestate, "roots": roots, "return_u64": probe.EINVAL},
              "execution": probe.execution_counts(rows)}
    return case, rows, report


class ProtectedPredicateControls(unittest.TestCase):
    def setUp(self):
        self.barrier = probe.no_execution()
        self.barrier.__enter__()
        self.addCleanup(self.barrier.__exit__, None, None, None)

    def reject(self, rows, report, index=0, returncode=0):
        with self.assertRaises((AssertionError, ValueError, KeyError)):
            probe.validate_records(probe.selected_cases()[index], index, rows, report, returncode)

    def test_nine_unique_cases_cover_all_readonly_positions_and_lengths(self):
        rows = probe.selected_cases()
        self.assertEqual(len(rows), 9)
        self.assertEqual({(row["entry"], row["invalid_argument"], row["invalid_length"]) for row in rows},
                         {(entry, position, length) for entry, arity in ((probe.EQUAL, 2), (probe.IS_EPOCH, 1))
                          for position in range(arity) for length in (0, 15, 17)})
        for row in rows:
            self.assertEqual(sum(length != 16 for length in row["lengths"]), 1)

    def test_complete_synthetic_records_pass_without_any_execution(self):
        compared = 0
        for index in range(9):
            case, rows, report = synthetic(index)
            result = probe.validate_records(case, index, rows, report, 0)
            self.assertEqual(result["counts"]["subject_calls_returned"], 1)
            compared += result["root_bytes_compared"]
        self.assertEqual(compared, 122880)
        result = probe.validate_fault(synthetic(fault=True), -int(signal.SIGSEGV), False)
        self.assertEqual(result["subject_calls_started"], 0)
        self.assertEqual(result["fault_reads_started"], 1)

    def test_fault_control_rejects_wrong_exit_normal_return_and_fake_read(self):
        for code in (0, 1, 11, -9, -15, True):
            with self.subTest(code=code), self.assertRaises(AssertionError):
                probe.validate_fault(synthetic(fault=True), code, False)
        with self.assertRaises(AssertionError):
            probe.validate_fault(synthetic(fault=True), -int(signal.SIGSEGV), True)
        for mutate in (
            lambda rows: rows[-1]["details"].update(primitive="os.kill(self, SIGSEGV)"),
            lambda rows: rows[-1]["details"].update(address=0x500000),
            lambda rows: rows[0]["details"].update(core_limit=[0, 1]),
            lambda rows: rows.pop(),
            lambda rows: add(rows, "fault_read_returned", value=0),
            lambda rows: add(rows, "subject_started", scalar_arguments=[]),
        ):
            rows = synthetic(fault=True)
            mutate(rows)
            with self.assertRaises((AssertionError, KeyError)):
                probe.validate_fault(rows, -int(signal.SIGSEGV), False)

    def test_claimed_native_counters_cannot_replace_actual_events(self):
        for key in ("subject_calls_started", "subject_calls_returned", "subject_library_loads",
                    "library_loads_started", "library_loads_returned", "mprotect_started", "mprotect_returned",
                    "fault_reads_started", "fault_reads_returned"):
            _, rows, report = synthetic()
            report["execution"][key] += 1
            with self.subTest(key=key):
                self.reject(rows, report)
        _, rows, report = synthetic()
        report["execution"]["subject_calls_returned"] = True
        self.reject(rows, report)

    def test_every_argument_word_and_fixed_shape_stimulus_is_bound(self):
        for position in range(4):
            _, rows, report = synthetic()
            report["observation"]["scalar_arguments"][position] += 1
            with self.subTest(position=position):
                self.reject(rows, report)
        _, rows, report = synthetic()
        report["observation"]["case"]["lengths"] = [15, 16]
        report["observation"]["scalar_arguments"][1] = 15
        started = next(row for row in rows if row["event"] == "subject_started")
        started["details"]["case"]["lengths"] = [15, 16]
        started["details"]["scalar_arguments"][1] = 15
        self.reject(rows, report)

    def test_all_mprotect_results_permissions_and_order_are_required(self):
        for phase in ("protect", "restore"):
            for field, value in (("result", -1), ("errno", 1), ("protection", 7), ("bytes", 16),
                                 ("address", 0), ("index", True)):
                _, rows, report = synthetic()
                changed = next(row for row in rows if row["event"] == "mprotect_returned"
                               and row["details"]["phase"] == phase)
                changed["details"][field] = value
                with self.subTest(phase=phase, field=field):
                    self.reject(rows, report)
        _, rows, report = synthetic()
        changed = next(row for row in rows if row["event"] == "mprotect_returned")
        changed["details"]["mapping"]["permissions"] = "rw-p"
        self.reject(rows, report)
        _, rows, report = synthetic()
        start = next(index for index, row in enumerate(rows) if row["event"] == "subject_started")
        rows[start], rows[start - 1] = rows[start - 1], rows[start]
        self.reject(rows, report)

    def test_complete_backing_bytes_restore_without_truncation_or_mutation(self):
        for field in ("before_hex", "after_hex"):
            for offset in (0, 15, 16, 31, 2048, 4095):
                _, rows, report = synthetic()
                raw = bytearray.fromhex(report["observation"]["roots"][0][field])
                raw[offset] ^= 1
                report["observation"]["roots"][0][field] = raw.hex()
                with self.subTest(field=field, offset=offset):
                    self.reject(rows, report)
        _, rows, report = synthetic()
        report["observation"]["roots"][0]["after_hex"] = report["observation"]["roots"][0]["after_hex"][:-2]
        self.reject(rows, report)

    def test_partial_calls_faulted_workers_and_missing_returns_fail(self):
        for code in (-int(signal.SIGSEGV), -9, 1, True):
            _, rows, report = synthetic()
            self.reject(rows, report, returncode=code)
        for event in ("subject_started", "subject_returned", "worker_completed", "root_restored"):
            _, rows, report = synthetic()
            rows.pop(next(index for index, row in enumerate(rows) if row["event"] == event))
            self.reject(rows, report)
        _, rows, report = synthetic()
        report["observation"]["return_u64"] = 0
        self.reject(rows, report)

    def test_fault_and_subject_libraries_are_kept_separate(self):
        _, rows, report = synthetic()
        ready = next(row for row in rows if row["event"] == "subject_library_ready")
        ready["details"]["library"] = {"different": "library"}
        self.reject(rows, report)
        _, rows, report = synthetic()
        events = [row for row in rows if row["event"] == "library_load_started"]
        events[1]["details"]["name"] = "/tmp/unsealed.so"
        self.reject(rows, report)

    def test_replay_barrier_disables_execution_entry_points(self):
        for function, args in ((probe.subprocess.Popen, (["never-execute"],)),
                               (probe.ctypes.CDLL, (None,)), (probe.mmap.mmap, (-1, 4096)),
                               (probe.native.loaded_exports, ({}, {}))):
            with self.assertRaisesRegex(AssertionError, "attempted native/process execution"):
                function(*args)

    def tool_fixture(self):
        temporary = tempfile.TemporaryDirectory(prefix="protected-tools-synthetic-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        output = root / "build"
        admission = output / "admission"
        admission.mkdir(parents=True)
        qualification = root / "qualification"
        qualification.mkdir()
        paths = {}
        for name in ("core", "disjoint", "decoder", "ld", "nm"):
            path = root / name
            path.write_bytes(("synthetic non-executable tool " + name + "\n").encode())
            path.chmod(0o600)
            paths[name] = path
        build = {"schema": "heptakernel.linux-time64-native-build.v2",
                 "output": str(output),
                 "compilers": {name: probe.native.identity(paths[name]) for name in ("core", "disjoint")},
                 "decoder": probe.native.identity(paths["decoder"]),
                 "compiler_qualification": {"directory": str(qualification)}}
        tools = {name: {key: value for key, value in probe.native.identity(paths[name]).items()
                        if key in ("path", "bytes", "sha256")} for name in ("ld", "nm")}
        receipt = {"schema": "heptakernel.linux-time64-native-static-link.v1",
                   "status": "STATIC_LINKED", "tools": tools}
        receipt_path = admission / "static-link-report.json"
        receipt_path.write_text(json.dumps(receipt, sort_keys=True) + "\n")
        return root, build, receipt_path, receipt, paths

    def test_static_v2_adds_exact_ld_nm_paths_and_complete_mode_snapshots(self):
        root, build, _, _, paths = self.tool_fixture()
        legacy = {**build, "schema": "heptakernel.linux-time64-native-build.v1"}
        old = set(probe.tool_paths(legacy))
        current = set(probe.tool_paths(build))
        self.assertEqual(current, old | {paths["ld"], paths["nm"]})
        output = root / "snapshot"
        output.mkdir()
        rows = probe.snapshot(output, [paths["ld"], paths["nm"]], "tools")
        self.assertEqual(set(rows), {str(paths["ld"]), str(paths["nm"])})
        for path in (paths["ld"], paths["nm"]):
            row = rows[str(path)]
            self.assertEqual(row["identity"], probe.native.identity(path))
            self.assertEqual(row["identity"]["mode"], 0o600)
            self.assertEqual((output / row["saved"]).read_bytes(), path.read_bytes())
        probe.verify_snapshot(output, rows, [paths["ld"], paths["nm"]], "tools")

    def test_static_v2_missing_receipt_or_either_tool_is_rejected(self):
        _, build, path, receipt, _ = self.tool_fixture()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            probe.tool_paths(build)
        for name in ("ld", "nm"):
            changed = copy.deepcopy(receipt)
            del changed["tools"][name]
            path.write_text(json.dumps(changed) + "\n")
            with self.subTest(name=name), self.assertRaises(AssertionError):
                probe.tool_paths(build)

    def test_static_v2_changed_tool_bytes_and_retained_mode_are_rejected(self):
        root, build, _, _, paths = self.tool_fixture()
        output = root / "snapshot"
        output.mkdir()
        selected = [paths["ld"], paths["nm"]]
        rows = probe.snapshot(output, selected, "tools")
        for name in ("ld", "nm"):
            original = paths[name].read_bytes()
            paths[name].write_bytes(original + b"changed")
            with self.subTest(name=name, field="bytes"), self.assertRaises(AssertionError):
                probe.tool_paths(build)
            paths[name].write_bytes(original)
            paths[name].chmod(0o640)
            # The static-link receipt has path/bytes/SHA; the existing snapshot
            # adds mode and saved readback must retain that stronger boundary.
            self.assertIn(paths[name], probe.tool_paths(build))
            with self.subTest(name=name, field="mode"), self.assertRaises(AssertionError):
                probe.verify_snapshot(output, rows, selected, "tools")
            paths[name].chmod(0o600)
        probe.verify_snapshot(output, rows, selected, "tools")

    def test_static_v2_declared_tool_fields_and_values_are_exact(self):
        _, build, path, receipt, paths = self.tool_fixture()
        for name in ("ld", "nm"):
            for field, value in (("bytes", 0), ("sha256", "0" * 64),
                                 ("path", str(paths["core"]))):
                changed = copy.deepcopy(receipt)
                changed["tools"][name][field] = value
                path.write_text(json.dumps(changed) + "\n")
                with self.subTest(name=name, field=field), self.assertRaises(AssertionError):
                    probe.tool_paths(build)
            for field in ("path", "bytes", "sha256"):
                changed = copy.deepcopy(receipt)
                del changed["tools"][name][field]
                path.write_text(json.dumps(changed) + "\n")
                with self.subTest(name=name, missing=field), self.assertRaises(AssertionError):
                    probe.tool_paths(build)
            changed = copy.deepcopy(receipt)
            changed["tools"][name]["mode"] = 0o600
            path.write_text(json.dumps(changed) + "\n")
            with self.subTest(name=name, extra="mode"), self.assertRaises(AssertionError):
                probe.tool_paths(build)

    def test_static_v2_unknown_tool_receipt_schema_and_status_are_rejected(self):
        _, build, path, receipt, _ = self.tool_fixture()
        changes = [
            {**receipt, "tools": {**receipt["tools"], "other": receipt["tools"]["ld"]}},
            {**receipt, "schema": "unknown-static-link"},
            {**receipt, "status": "FAIL"},
        ]
        for index, changed in enumerate(changes):
            path.write_text(json.dumps(changed) + "\n")
            with self.subTest(index=index), self.assertRaises(AssertionError):
                probe.tool_paths(build)

    def test_legacy_v1_does_not_require_or_read_a_static_link_receipt(self):
        _, build, path, _, _ = self.tool_fixture()
        legacy = {**build, "schema": "heptakernel.linux-time64-native-build.v1"}
        before = probe.tool_paths(legacy)
        path.write_bytes(b"not JSON; old report has no static-link receipt")
        self.assertEqual(probe.tool_paths(legacy), before)
        path.unlink()
        self.assertEqual(probe.tool_paths(legacy), before)

    def test_unknown_build_schema_cannot_silently_drop_static_tools(self):
        _, build, _, _, _ = self.tool_fixture()
        for schema in ("unknown", "", "heptakernel.linux-time64-native-build.v3"):
            with self.subTest(schema=schema), self.assertRaises(AssertionError):
                probe.tool_paths({**build, "schema": schema})


if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode) or sys.flags.optimize:
        raise SystemExit("run with python3 -I -S -B, without optimization")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ProtectedPredicateControls))
    print(json.dumps({"scope": "pure-data controls; zero native evidence", "status": "PASS" if result.wasSuccessful() else "FAIL",
                      "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors)}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
