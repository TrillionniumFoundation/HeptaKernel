#!/usr/bin/env python3
"""Pure-data rejection controls. Synthetic addresses are never native evidence."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import tempfile
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native_alias as alias


def synthetic(case, index):
    expected = alias.reference.expected(case)
    return alias.observation(case, index, (0x100000, 0x200000), expected["groups_before"],
                             expected["groups_after"], expected["return_u64"])


def journal_for(observations):
    rows = []
    for index, observed in enumerate(observations):
        base = {"token": index, "kind": "subject", "phase": "run:" + observed["family"]}
        rows.append({**base, "event": "attempted", "details": alias.prestate(observed)})
        rows.append({**base, "event": "returned", "details": {"return_u64": observed["return_u64"]}})
    return rows


class NativeReadonlyAliasControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with alias.native.no_execution():
            cls.rows = alias.selected_cases()
            cls.observations = [synthetic(case, index) for index, case in enumerate(cls.rows)]
            cls.models = [alias.reference.wire_record(case) for case in cls.rows]
            cls.journal = journal_for(cls.observations)

    def setUp(self):
        self.barriers = contextlib.ExitStack()
        self.addCleanup(self.barriers.close)
        self.barriers.enter_context(alias.native.no_execution())
        for module, attribute in ((alias.native, "build"), (alias.native, "loaded_exports"),
                                  (alias.native, "run_command"), (alias.native.linking, "gate_call"),
                                  (alias.gate_support, "gate_call"),
                                  (alias.native.static_admission, "admit_and_link_static"),
                                  (alias.ctypes, "CDLL"), (alias.ctypes, "create_string_buffer"),
                                  (alias.subprocess, "run"), (alias.subprocess, "Popen")):
            self.barriers.enter_context(mock.patch.object(module, attribute,
                side_effect=AssertionError("pure-data control attempted execution: " + attribute)))

    def index(self, predicate):
        return next(index for index, case in enumerate(self.rows) if predicate(case, self.observations[index]))

    def reject(self, observed, index=0):
        with self.assertRaises((AssertionError, ValueError)):
            alias.validate_observation(self.rows[index], index, observed)

    def check_set(self, observations=None, journal=None, models=None):
        return alias.validate_observations(self.rows, self.observations if observations is None else observations,
                                          self.journal if journal is None else journal,
                                          self.models if models is None else models)

    def test_all_1728_complete_oracle_observations_pass_without_execution(self):
        result = self.check_set()
        self.assertEqual(result["verified_subject_calls"], 1728)
        self.assertEqual(result["complete_before_after_root_bytes_compared"], 898560)
        self.assertEqual([row["calls"] for row in result["calls_by_export"].values()], [432] * 4)
        self.assertEqual(sum(row["successes"] for row in result["calls_by_export"].values()), 524)
        self.assertEqual(sum(row["EINVAL"] for row in result["calls_by_export"].values()), 1114)
        self.assertEqual(sum(row["EOVERFLOW"] for row in result["calls_by_export"].values()), 90)

    def test_json_roundtrip_preserves_exact_observation_data(self):
        for index in (0, 431, 863, 864, 1295, 1727):
            alias.validate_observation(self.rows[index], index,
                                       json.loads(json.dumps(self.observations[index])))

    def test_exact_and_partial_aliases_have_one_input_root(self):
        relations = set()
        for case, observed in zip(self.rows, self.observations):
            left, right, output = observed["views"]
            self.assertEqual((left["group"], right["group"], output["group"]), (0, 0, 1))
            self.assertEqual(right["address"] - left["address"], case["nominal_delta"])
            relations.add((left["address_mod8"], right["address_mod8"], case["nominal_delta"]))
        self.assertIn((1, 0, 7), relations)
        self.assertIn((0, 0, 8), relations)
        self.assertIn((2, 1, -1), relations)

    def test_wrong_identity_result_and_scalar_type_are_rejected(self):
        for key, value in (("id", "invented"), ("entry", "invented"), ("family", "timeval"),
                           ("case_index", 1), ("case_index", False), ("tag", "invented"),
                           ("return_u64", 17), ("return_u64", False), ("return_u64", -1),
                           ("return_u64", 1 << 64), ("nominal_delta", 1)):
            observed = copy.deepcopy(self.observations[0])
            observed[key] = value
            with self.subTest(key=key, value=value):
                self.reject(observed)

    def test_every_pointer_and_length_word_is_bound(self):
        for argument in range(6):
            for value in (-1, True, 1 << 64, self.observations[0]["scalar_arguments"][argument] + 1):
                observed = copy.deepcopy(self.observations[0])
                observed["scalar_arguments"][argument] = value
                with self.subTest(argument=argument, value=value):
                    self.reject(observed)

    def test_wrong_view_mapping_length_access_and_alignment_are_rejected(self):
        for index in range(3):
            for key, value in (("group", 1 if index < 2 else 0), ("group_id", "invented"),
                               ("length", 999), ("payload_offset", 63), ("allocation_offset", 0),
                               ("argument_index", 9), ("access", "write" if index < 2 else "read"),
                               ("address", 0), ("address_mod8", 7),
                               ("address_mod8_if_allocation_aligned8", 7)):
                observed = copy.deepcopy(self.observations[0])
                observed["views"][index][key] = value
                with self.subTest(index=index, key=key):
                    self.reject(observed)

    def test_consistently_changed_shape_still_differs_from_published_case(self):
        observed = copy.deepcopy(self.observations[0])
        observed["views"][0]["length"] = 15
        observed["scalar_arguments"][1] = 15
        self.reject(observed)

    def test_reversed_partial_alias_mapping_cannot_keep_the_case_identity(self):
        index = self.index(lambda case, _: case["nominal_delta"] == 7)
        observed = copy.deepcopy(self.observations[index])
        observed["scalar_arguments"][0], observed["scalar_arguments"][2] = (
            observed["scalar_arguments"][2], observed["scalar_arguments"][0])
        observed["views"][0], observed["views"][1] = observed["views"][1], observed["views"][0]
        self.reject(observed, index)

    def test_missing_extra_duplicate_and_reordered_roots_are_rejected(self):
        for action in (lambda roots: roots.pop(), lambda roots: roots.pop(0),
                       lambda roots: roots.append(copy.deepcopy(roots[0])),
                       lambda roots: roots.__setitem__(1, copy.deepcopy(roots[0])),
                       lambda roots: roots.reverse()):
            observed = copy.deepcopy(self.observations[0])
            action(observed["roots"])
            self.reject(observed)

    def test_shared_or_partially_overlapping_output_allocation_is_rejected(self):
        for displacement in (0, 8, 120, -8):
            observed = copy.deepcopy(self.observations[0])
            observed["roots"][1]["allocation_address"] = observed["roots"][0]["allocation_address"] + displacement
            self.reject(observed)

    def test_zero_unaligned_overflow_and_boolean_root_bases_are_rejected(self):
        for index in range(2):
            for address in (0, True, -8, 0x100001, (1 << 64) - 8, 1 << 64):
                observed = copy.deepcopy(self.observations[0])
                observed["roots"][index]["allocation_address"] = address
                with self.subTest(index=index, address=address):
                    self.reject(observed)

    def test_root_lengths_ownership_alignment_and_payload_base_are_bound(self):
        for index in range(2):
            for key in ("allocation_bytes", "payload_address", "base_alignment", "prefix_bytes",
                        "payload_bytes", "suffix_bytes", "index"):
                observed = copy.deepcopy(self.observations[0])
                observed["roots"][index][key] += 1
                with self.subTest(index=index, key=key):
                    self.reject(observed)
            observed = copy.deepcopy(self.observations[0])
            observed["roots"][index]["mutable"] = not observed["roots"][index]["mutable"]
            self.reject(observed)

    def test_every_physical_byte_before_and_after_is_compared(self):
        original = self.observations[0]
        for root_index in range(2):
            for field in ("before_hex", "after_hex"):
                raw = bytes.fromhex(original["roots"][root_index][field])
                for offset in range(len(raw)):
                    observed = copy.deepcopy(original)
                    altered = bytearray(raw)
                    altered[offset] ^= 1
                    observed["roots"][root_index][field] = altered.hex()
                    with self.subTest(root=root_index, field=field, offset=offset):
                        self.reject(observed)

    def test_truncated_or_extra_physical_bytes_are_rejected(self):
        for root_index in range(2):
            for field in ("before_hex", "after_hex"):
                for extend in (False, True):
                    observed = copy.deepcopy(self.observations[0])
                    raw = observed["roots"][root_index][field]
                    observed["roots"][root_index][field] = raw + "00" if extend else raw[:-2]
                    self.reject(observed)

    def test_einval_and_eoverflow_preserve_both_whole_roots(self):
        for result in (alias.reference.values.EINVAL, alias.reference.arithmetic.EOVERFLOW):
            index = self.index(lambda case, observed: observed["return_u64"] == result)
            for root in self.observations[index]["roots"]:
                self.assertEqual(root["before_hex"], root["after_hex"])
            for root_index in range(2):
                observed = copy.deepcopy(self.observations[index])
                altered = bytearray.fromhex(observed["roots"][root_index]["after_hex"])
                altered[observed["views"][2 if root_index else 0]["allocation_offset"]] ^= 1
                observed["roots"][root_index]["after_hex"] = altered.hex()
                self.reject(observed, index)

    def test_bad_shape_views_are_resident_and_zero_lengths_are_retained(self):
        seen = set()
        for case, observed in zip(self.rows, self.observations):
            if case["tag"] != "shape":
                continue
            for index, view in enumerate(observed["views"]):
                root = observed["roots"][view["group"]]
                self.assertLessEqual(view["payload_offset"] + view["length"], root["payload_bytes"])
                self.assertEqual(observed["scalar_arguments"][2 * index + 1], view["length"])
                seen.add(view["length"])
        self.assertTrue({0, 15, 17, 32}.issubset(seen))

    def test_negative_comparison_output_data_is_separate_from_return_status(self):
        index = self.index(lambda case, observed: case["entry"] == alias.reference.values.COMPARE and
                           case["tag"] == "data-minus-errno" and observed["return_u64"] == 0 and
                           int.from_bytes(bytes.fromhex(observed["roots"][1]["after_hex"])
                               [observed["views"][2]["allocation_offset"]:observed["views"][2]["allocation_offset"] + 8],
                               "little", signed=True) == -1)
        observed = copy.deepcopy(self.observations[index])
        observed["return_u64"] = alias.reference.values.EINVAL
        self.reject(observed, index)

    def test_omitted_duplicated_and_reordered_observations_are_rejected(self):
        for changed in (self.observations[:-1], self.observations + self.observations[:1],
                        [self.observations[1], self.observations[1], *self.observations[2:]],
                        [self.observations[1], self.observations[0], *self.observations[2:]]):
            with self.assertRaises(AssertionError):
                self.check_set(observations=changed)

    def test_omitted_duplicated_and_altered_frozen_cases_are_rejected(self):
        for changed in (self.models[:-1], self.models + self.models[:1],
                        [self.models[1], self.models[1], *self.models[2:]]):
            with self.assertRaises(AssertionError):
                self.check_set(models=changed)
        changed = copy.deepcopy(self.models)
        changed[0]["views"][0]["length"] = 15
        with self.assertRaises(AssertionError):
            self.check_set(models=changed)

    def test_attempt_and_return_journal_omissions_duplicates_and_reordering_are_rejected(self):
        for changed in (self.journal[:-1], self.journal[:-2], self.journal + self.journal[:2],
                        [self.journal[1], self.journal[0], *self.journal[2:]],
                        [*self.journal[:2], *self.journal[:2], *self.journal[4:]]):
            with self.assertRaises(AssertionError):
                self.check_set(journal=changed)

    def test_journal_binds_complete_before_state_and_return(self):
        mutations = ((0, lambda row: row["details"]["scalar_arguments"].__setitem__(1, 15)),
                     (0, lambda row: row["details"]["roots"][0].__setitem__("before_hex", "00")),
                     (1, lambda row: row["details"].__setitem__("return_u64", 17)),
                     (0, lambda row: row.__setitem__("phase", "run:timeval")),
                     (1, lambda row: row.__setitem__("event", "raised")))
        for index, mutate in mutations:
            changed = copy.deepcopy(self.journal)
            mutate(changed[index])
            with self.subTest(index=index), self.assertRaises(AssertionError):
                self.check_set(journal=changed)

    def test_published_case_corpus_omissions_duplicates_and_empty_are_rejected(self):
        original = list(alias.cases.selected_cases())
        for changed in ([], original[:-1], original + original[:1],
                        [original[1], original[1], *original[2:]]):
            with mock.patch.object(alias.cases, "selected_cases", return_value=iter(changed)):
                with self.assertRaises(AssertionError):
                    alias.selected_cases()

    def test_saved_replay_uses_execution_barrier(self):
        for event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
                      "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.spawn"):
            with self.subTest(event=event), self.assertRaises(AssertionError):
                sys.audit(event)

    def test_event_counts_distinguish_attempted_returned_and_raised(self):
        rows = [{"kind": "subject", "event": "attempted"}, {"kind": "subject", "event": "returned"},
                {"kind": "subject", "event": "attempted"}, {"kind": "subject", "event": "raised"}]
        count = alias.event_counts(rows)
        self.assertEqual((count["subject_attempted"], count["subject_returned"], count["subject_raised"]), (2, 1, 1))
        self.assertEqual(count["library_load_attempted"], 0)
        self.assertEqual(count["subject_compiler_attempted"], 0)


    def test_complete_real_abis_keep_five_values_and_three_arithmetic_exports(self):
        contracts = alias.complete_contracts()
        self.assertEqual([len(contracts[name]["exports"]) for name in alias.FAMILIES], [5, 3])
        names = [row["name"] for row in contracts["arithmetic"]["exports"]]
        self.assertIn("native_linux_set_normalized_timespec64_v1", names)
        self.assertNotIn("native_linux_set_normalized_timespec64_v1", alias.reference.ENTRIES)
        for count in (2, True):
            changed = dict(contracts["arithmetic"])
            changed["contract"] = copy.deepcopy(changed["contract"])
            changed["contract"]["export_count"] = count
            with mock.patch.object(alias.native, "component",
                    side_effect=lambda name: changed if name == "arithmetic" else contracts[name]):
                with self.assertRaises(AssertionError):
                    alias.complete_contracts()

    def test_static_r5_census_has_no_subject_build_load(self):
        census = alias.expected_execution_census()
        for family in alias.FAMILIES:
            phase = "build:" + family
            self.assertEqual(census[(phase, "subject_compiler")], 2)
            self.assertEqual(census[(phase, "gate_compiler")], 1)
            self.assertEqual(census[(phase, "admission_gate")], 1)
            self.assertEqual(census[(phase, "library_load")], 2)
            self.assertEqual(sum(census[(phase, name)] for name in alias.PROCESS_KINDS), 9)
            self.assertEqual(census[("run:" + family, "library_load")], 1)
        self.assertEqual(sum(value for (_, kind), value in census.items() if kind == "subject"), 1728)

    def test_redirected_stream_arguments_and_objects_are_forwarded_unchanged(self):
        output = Path(tempfile.mkdtemp(prefix="alias-transparent-"))
        tracer = alias.ExecutionJournal(output, sys.executable, output / "compiler")
        source = output / "input.o"
        source.write_bytes(b"synthetic object bytes")
        outpath, errpath = output / "helper.stdout", output / "helper.stderr"
        with source.open("rb") as source_stream, outpath.open("wb") as out, errpath.open("wb") as err:
            options = {"stdout": out, "stderr": err, "timeout": 60,
                       "pass_fds": (source_stream.fileno(),)}
            argv = [str(Path(alias.shutil.which("ld")).resolve()), "-shared", "synthetic"]
            calls = []
            def fake_run(actual, *arguments, **received):
                self.assertIs(actual, argv)
                self.assertEqual(arguments, ())
                self.assertEqual(set(received), set(options))
                for key in ("stdout", "stderr", "pass_fds"):
                    self.assertIs(received[key], options[key])
                self.assertNotIn("capture_output", received)
                os.write(out.fileno(), b"full redirected stdout\x00")
                os.write(err.fileno(), b"full redirected stderr\xff")
                calls.append(True)
                return alias.subprocess.CompletedProcess(actual, 0, None, None)
            with mock.patch.object(alias.subprocess, "run", side_effect=fake_run):
                with tracer.instrument():
                    result = alias.subprocess.run(argv, **options)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual((out.tell(), err.tell()), (23, 23))
        self.assertEqual(alias.event_counts(tracer.rows)["linker_returned"], 1)
        start, finish = tracer.rows
        self.assertEqual(start["details"]["stream_transport"]["mode"], "files")
        self.assertEqual(Path(finish["details"]["stdout"]["path"]).read_bytes(), outpath.read_bytes())
        self.assertEqual(Path(finish["details"]["stderr"]["path"]).read_bytes(), errpath.read_bytes())
        self.assertEqual(Path(start["details"]["passed_inputs"][0]["snapshot"]["path"]).read_bytes(),
                         source.read_bytes())

    def test_captured_stream_timeout_and_nonzero_return_are_retained(self):
        for failure in ("timeout", "nonzero", "called-process-error"):
            with self.subTest(failure=failure):
                output = Path(tempfile.mkdtemp(prefix="alias-capture-failure-"))
                tracer = alias.ExecutionJournal(output, sys.executable, output / "compiler")
                argv = [sys.executable]
                options = {"input": b"whole stdin\x00", "capture_output": True,
                           "env": {"PATH": ""}, "timeout": 31}
                def fake_run(actual, *arguments, **received):
                    self.assertIs(actual, argv)
                    self.assertEqual(arguments, ())
                    self.assertIs(received["input"], options["input"])
                    self.assertIs(received["env"], options["env"])
                    self.assertIs(received["capture_output"], True)
                    if failure == "timeout":
                        raise alias.subprocess.TimeoutExpired(actual, 31, output=b"partial out\x00", stderr=b"partial err\xff")
                    if failure == "called-process-error":
                        raise alias.subprocess.CalledProcessError(7, actual, output=b"partial out\x00", stderr=b"partial err\xff")
                    return alias.subprocess.CompletedProcess(actual, 7, b"partial out\x00", b"partial err\xff")
                with mock.patch.object(alias.subprocess, "run", side_effect=fake_run):
                    with tracer.instrument():
                        if failure == "nonzero":
                            self.assertEqual(alias.subprocess.run(argv, **options).returncode, 7)
                        else:
                            error = alias.subprocess.TimeoutExpired if failure == "timeout" else alias.subprocess.CalledProcessError
                            with self.assertRaises(error):
                                alias.subprocess.run(argv, **options)
                start, finish = tracer.rows
                self.assertEqual(Path(start["details"]["stdin"]["path"]).read_bytes(), options["input"])
                self.assertEqual(Path(finish["details"]["stdout"]["path"]).read_bytes(), b"partial out\x00")
                self.assertEqual(Path(finish["details"]["stderr"]["path"]).read_bytes(), b"partial err\xff")
                self.assertEqual(finish["event"], "raised" if failure == "timeout" else "returned")
                if failure == "timeout":
                    self.assertIs(finish["details"]["timed_out"], True)
                    self.assertIsNone(finish["details"]["returncode"])

    def test_redirected_timeout_retains_partial_original_streams(self):
        output = Path(tempfile.mkdtemp(prefix="alias-file-timeout-"))
        tracer = alias.ExecutionJournal(output, sys.executable, output / "compiler")
        stdout, stderr = output / "helper.stdout", output / "helper.stderr"
        with stdout.open("wb") as out, stderr.open("wb") as err:
            def fake_run(argv, **options):
                self.assertIs(options["stdout"], out)
                self.assertIs(options["stderr"], err)
                os.write(out.fileno(), b"partial file stdout")
                os.write(err.fileno(), b"partial file stderr")
                raise alias.subprocess.TimeoutExpired(argv, 60)
            with mock.patch.object(alias.subprocess, "run", side_effect=fake_run):
                with tracer.instrument(), self.assertRaises(alias.subprocess.TimeoutExpired):
                    alias.subprocess.run([alias.shutil.which("nm"), "-u", "synthetic"],
                                         stdout=out, stderr=err, timeout=60, pass_fds=())
        start, finish = tracer.rows
        self.assertEqual((start["event"], finish["event"]), ("attempted", "raised"))
        self.assertEqual(Path(finish["details"]["stdout"]["path"]).read_bytes(), stdout.read_bytes())
        self.assertEqual(Path(finish["details"]["stderr"]["path"]).read_bytes(), stderr.read_bytes())
        self.assertIs(finish["details"]["timed_out"], True)
        self.assertEqual(alias.event_counts(tracer.rows)["symbol_inspector_returned"], 0)


    def test_gate_census_wraps_the_actual_static_dependency(self):
        output = Path(tempfile.mkdtemp(prefix="alias-gate-adapter-"))
        tracer = alias.ExecutionJournal(output, sys.executable, output / "compiler")
        reached = []
        def fake_transport(function, raw):
            reached.append(raw)
            result = function(1, len(raw), 2, 256, 3, 65536)
            return result, bytes(256), bytes(65536)
        with mock.patch.object(alias.gate_support, "gate_call", side_effect=fake_transport):
            with tracer.instrument():
                actual = alias.native.static_admission.original_dependencies()
                result = actual.gate_call(lambda *arguments: 0, b"synthetic bundle")
        self.assertEqual(result[0], 0)
        self.assertEqual(reached, [b"synthetic bundle"])
        counts = alias.event_counts(tracer.rows)
        self.assertEqual((counts["admission_gate_attempted"], counts["admission_gate_returned"]), (1, 1))
        self.assertEqual(counts["library_load_attempted"], 0)
        self.assertEqual(counts["subject_attempted"], 0)

    def test_failure_phases_persist_allowed_refused_and_actual_journal_counts(self):
        for mode, direct_event, gate in (("readonly", None, None),
                ("readonly", ("subprocess.Popen", ("synthetic",)), None),
                ("readonly", ("ctypes.dlopen", (b"/synthetic/never-loaded.so",)), None),
                ("build", ("ctypes.dlopen", (None,)), "/synthetic/gate.so"),
                ("native", ("ctypes.dlopen", ("/proc/self/fd/987654",)), None)):
            with self.subTest(mode=mode, event=direct_event):
                output = Path(tempfile.mkdtemp(prefix="alias-phase-failure-"))
                report = {"status": "RUNNING", "evidence_origin": "synthetic-control"}
                journal = []
                counts = lambda: alias.event_counts(journal)
                with self.assertRaises((AssertionError, RuntimeError)):
                    with alias.recorded_phase(report, output, "probe", mode, counts, gate_path=gate) as boundary:
                        if direct_event is not None:
                            boundary.observe(*direct_event)
                        journal.append({"kind": "subject", "event": "attempted"})
                        raise RuntimeError("synthetic failure after one attempted callback")
                saved = json.loads((output / "phase-probe.json").read_bytes())
                full = json.loads((output / "report.json").read_bytes())
                self.assertEqual(saved["status"], "FAIL")
                self.assertEqual(full["status"], "FAIL")
                self.assertEqual(saved, full["phases"]["probe"])
                self.assertEqual(saved["counts_before"]["subject_attempted"], 0)
                self.assertEqual(saved["counts_after"], counts())
                self.assertEqual(saved["counts_after"]["subject_returned"], 0)
                events = saved["execution"]
                if direct_event is None:
                    self.assertEqual(events["events"], [])
                elif mode == "readonly":
                    self.assertEqual(len(events["refusals"]), 1)
                    self.assertEqual(events["allowed"], [])
                else:
                    self.assertEqual(len(events["allowed"]), 1)
                    self.assertEqual(events["refusals"], [])

    def test_caught_phase_refusal_remains_fatal_and_is_saved(self):
        output = Path(tempfile.mkdtemp(prefix="alias-caught-refusal-"))
        report = {"status": "RUNNING", "evidence_origin": "synthetic-control"}
        with self.assertRaises(AssertionError):
            with alias.recorded_phase(report, output, "readback", "readonly",
                                      lambda: alias.event_counts([])) as boundary:
                try:
                    boundary.observe("ctypes.dlopen", ("/synthetic/never-loaded.so",))
                except AssertionError:
                    pass
        saved = json.loads((output / "phase-readback.json").read_bytes())
        self.assertEqual(saved["status"], "FAIL")
        self.assertEqual(len(saved["execution"]["refusals"]), 1)
        self.assertEqual(saved["counts_after"]["library_load_attempted"], 0)

    def test_saved_readback_exception_keeps_a_fresh_failure_report(self):
        parent = Path(tempfile.mkdtemp(prefix="alias-saved-failure-"))
        original = parent / "original"
        original.mkdir()
        report_path = original / "report.json"
        report_path.write_bytes(b'{"status":"synthetic original"}\n')
        before = report_path.read_bytes()
        output = parent / "fresh-readback"
        with mock.patch.object(alias, "verify_saved", side_effect=RuntimeError("synthetic original reader failure")):
            with self.assertRaises(RuntimeError):
                alias.run_saved_verification(output, report_path)
        saved = json.loads((output / "report.json").read_bytes())
        phase = json.loads((output / "phase-readback.json").read_bytes())
        self.assertEqual(saved["status"], "FAIL")
        self.assertEqual(phase["status"], "FAIL")
        self.assertIn("synthetic original reader failure", saved["error"])
        self.assertEqual(saved["counts"], alias.event_counts([]))
        self.assertEqual(saved["phases"]["readback"], phase)
        self.assertEqual(report_path.read_bytes(), before)

    def test_saved_phase_binding_rejects_changed_counts_events_and_files(self):
        output = Path(tempfile.mkdtemp(prefix="alias-phase-binding-"))
        report = {"status": "RUNNING", "evidence_origin": "synthetic-control"}
        journal = []
        counts = lambda: alias.event_counts(journal)
        def add(kind, phase, details):
            token = len(journal) // 2
            base = {"token": token, "kind": kind, "phase": phase}
            journal.append({**base, "event": "attempted", "details": details})
            journal.append({**base, "event": "returned", "details": {}})
        with alias.recorded_phase(report, output, "preflight", "readonly", counts):
            pass
        for family in alias.FAMILIES:
            gate = output / ("build-" + family) / "admission/gate.so"
            with alias.recorded_phase(report, output, "build-" + family, "build", counts, gate_path=gate) as boundary:
                for kind in alias.PROCESS_KINDS:
                    for _ in range(alias.expected_execution_census()[("build:" + family, kind)]):
                        boundary.observe("subprocess.Popen", ("synthetic",))
                        add(kind, "build:" + family, {})
                for path in (str(gate), None):
                    boundary.observe("ctypes.dlopen", (path,))
                    add("library_load", "build:" + family, {"path": path})
                add("admission_gate", "build:" + family, {})
        with alias.recorded_phase(report, output, "native", "native", counts) as boundary:
            for index, family in enumerate(alias.FAMILIES):
                path = "/proc/self/fd/" + str(900000 + index)
                boundary.observe("ctypes.dlopen", (path,))
                add("library_load", "run:" + family, {"path": path})
            for family in alias.FAMILIES:
                for _ in range(alias.CASE_COUNT // 2):
                    add("subject", "run:" + family, {})
        with alias.recorded_phase(report, output, "readback", "readonly", counts):
            pass
        alias.verify_phases(report, output, journal)
        altered = copy.deepcopy(report)
        altered["phases"]["readback"]["counts_after"]["subject_returned"] -= 1
        with self.assertRaises(AssertionError):
            alias.verify_phases(altered, output, journal)
        altered = copy.deepcopy(report)
        altered["phases"]["native"]["execution"]["events"].pop()
        with self.assertRaises(AssertionError):
            alias.verify_phases(altered, output, journal)
        phase = output / "phase-preflight.json"
        phase.write_bytes(b"{}\n")
        with self.assertRaises(AssertionError):
            alias.verify_phases(report, output, journal)



    def test_public_cli_delegates_verify_and_qualify_without_execution(self):
        scenarios = [
            (["qualify", "--core-compiler", "/synthetic/core",
              "--disjoint-compiler-dir", "/synthetic/disjoint", "--output", "/synthetic/native"],
             {"status": "SYNTHETIC_QUALIFY", "verified_subject_calls": 0}),
            (["verify", "--report", "/synthetic/original/report.json", "--output", "/synthetic/saved"],
             {"status": "SYNTHETIC_VERIFY", "rechecked_calls": 0, "new_subject_calls": 0}),
        ]
        for arguments, expected in scenarios:
            with self.subTest(command=arguments[0]):
                captured = io.StringIO()
                with mock.patch.object(alias, "qualify", return_value=expected) as qualify, \
                        mock.patch.object(alias, "run_saved_verification", return_value=expected) as verify, \
                        mock.patch.object(sys, "argv", ["linux_time64_native_alias.py", *arguments]), \
                        contextlib.redirect_stdout(captured):
                    alias.main()
                self.assertEqual(json.loads(captured.getvalue()), expected)
                if arguments[0] == "qualify":
                    qualify.assert_called_once_with(Path("/synthetic/native"), Path("/synthetic/core"),
                                                    Path("/synthetic/disjoint"))
                    verify.assert_not_called()
                else:
                    verify.assert_called_once_with(Path("/synthetic/saved"), Path("/synthetic/original/report.json"))
                    qualify.assert_not_called()



if __name__ == "__main__":
    unittest.main(verbosity=2)
