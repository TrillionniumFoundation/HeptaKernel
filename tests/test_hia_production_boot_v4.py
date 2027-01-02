#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure data rejection tests for the v4 entry; never execute a child tool."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
ATTEMPTS = []
def deny_execution(event, args):
    if event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
                 "os.forkpty", "os.spawn", "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"}:
        ATTEMPTS.append(event)
        raise AssertionError("Pure entry tests cannot execute: " + event)
sys.addaudithook(deny_execution)
SOURCE = ROOT / "tools" / "ensure_hia_production_boot_v4.py"
raw = SOURCE.read_bytes()
E = types.ModuleType("production_v4_data_tests_subject")
E.__file__ = str(SOURCE)
sys.modules[E.__name__] = E
exec(compile(raw, str(SOURCE), "exec", dont_inherit=True, optimize=0), E.__dict__)
require = E.require


def artifact(path, tag="unchanged"):
    return dict(path=str(path), bytes=1, sha256=hashlib.sha256(tag.encode()).hexdigest())


def journal(metadata, guests=0):
    roles = {"metadata-data-worker": metadata}
    if guests:
        roles.update({"fresh120-guest": guests, "qemu-loader": 1, "qemu-version": 1})
    events = [dict(role=role, argv=["/python", role], executable="/python", cwd="/source")
              for role, count in roles.items() for _ in range(count)]
    return dict(events=events, processes_by_role=roles, observed_process_launch_requests=len(events),
        hia_compiler_launches=0, native_subject_libraries_loaded=0, repository_source_writes_allowed=False)


def fixture():
    """Metadata fixture only; it can never authorize execute() without child readers."""
    identities = {key: artifact("/evidence/" + key + "/report.json", key) for key in E.KEYS}
    exe = dict(native_inventory=dict(selected_object_count=120,
        object_paths=["/fixture/object-" + str(i) for i in range(120)],
        object_sha256=[hashlib.sha256(str(i).encode()).hexdigest() for i in range(120)]),
        executable_binding=dict(all_native_bytes_bound=True, actual_pt_load_bytes_checked=True),
        image=artifact("/evidence/build/guest32.elf"), linked=artifact("/evidence/build/guest.elf"))
    build = dict(schema=E.BUILD_SCHEMA, status="BUILT", **E.BUILD_COUNTS,
        native_linked_object_count=120, ordinary_objects=93, closed_terminal_objects=19, special_objects=8,
        ordinary_native_gate_calls=4, privileged_objects_in_ordinary_gates=0,
        all_inputs_reread=True, whole_original_text_bound=True, original_outer_stack_budgets_unchanged=True,
        ordinary_admission_completed=True, default_runtime_adopted=False, runtime_qualified=False,
        historical_full_build_reader_reexecuted=False, old_images_used_as_compile_inputs=False,
        executable=copy.deepcopy(exe), full_linux_acceptance="HOLD",
        image_proofs={key: {"fixture_only": True} for key in (
            "prepared_boot_binding", "prepared_memory_binding", "user_entry_binding",
            "observer_allocated_bytes_binding", "outer_stack_proof")})
    admission = dict(schema=E.ADMISSION_SCHEMA, status="PASS", original_build_report=identities["build"],
        execution_counts=copy.deepcopy(E.ADMISSION_COUNTS), executable=copy.deepcopy(exe),
        source_based_recompilation=True, actual_native_gate_reexecution=True,
        complete_original_commands_and_artifacts_read=True, complete_original_strong_proofs_reexecuted=True,
        default_runtime_adopted=False, runtime_qualified=False, original_build_reports_rewritten=False,
        original_source_files_modified=False, historical_full_build_reader_reexecuted=False,
        physical_binding={"fixture_only": "complete comparison operand"}, full_linux_acceptance="HOLD")
    view = dict(fresh_build_report=identities["build"], fresh_saved_admission=identities["admission"],
        executable=copy.deepcopy(exe), physical_binding=copy.deepcopy(admission["physical_binding"]),
        recorded_build_counts=copy.deepcopy(E.BUILD_COUNTS),
        recorded_saved_admission_counts=copy.deepcopy(E.ADMISSION_COUNTS),
        current_admission_readback_counts={key: 0 for key in E.ZERO_FIELDS},
        fresh_build_images_used=True, historical_build_report_used=False,
        original_report_bytes_unchanged=True, old_prepared_guest_credit_inherited=False)
    bundle = {key: dict(identity=identities[key], report=value)
              for key, value in (("build", build), ("admission", admission))}
    for name, spec in E.MATRICES.items():
        row = dict(schema=spec["schema"], status="PASS", mode="full", guest_executions=spec["guests"],
            completed_returns=spec["returns"], controller_hia_compiler_invocations=0,
            controller_native_subject_calls=0, cases=[{"fixture": i} for i in range(spec["guests"])],
            results=[{"fixture": i} for i in range(spec["guests"])], default_runtime_integrated=False,
            old_prepared_guest_credit_inherited=False, old_runtime109_qualification_inherited=False,
            historical_runtime120_full_build_replay_claimed=False,
            remote_original_build_reader_reexecuted=False, build_report=identities["build"],
            saved_admission=identities["admission"], view=copy.deepcopy(view),
            controller_execution=journal(2, spec["guests"]), metadata_python_launch_requests=2,
            full_admission_data_readbacks=2, qemu_qualification=dict(runtime="/evidence/qemu/runtime",
                runtime_files={"all": artifact("/evidence/qemu/runtime/run-qemu")}),
            full_linux_acceptance="HOLD")
        row[spec["qualified"]] = True
        if name == "heap":
            row.update(scenario_count=17, board_count=2, complete_heap_page_bytes_compared=196608,
                heap_cpl3_load_store_qualified=True, heap_backed_scalar_usercopy_qualified=True,
                original_complete_observer_used=True)
        else:
            positive, refusal = (27, 8) if name == "shared_vm" else (16, 8)
            row.update(positive_guests=positive, refusal_guests=refusal, guest_launch_requests=spec["guests"],
                completed_guest_observations=spec["guests"], prepared_campaign_complete=True)
            if name == "default":
                row.update(inverse_checked_complete_default_observers_used=True,
                    complete_linux_rewrite_qualified=False, old_runtime105_guest_credit_inherited=False)
        bundle[name] = dict(identity=identities[name], report=row)
    return bundle


def saved_fixture(name, original):
    spec = E.MATRICES[name]
    replay = dict(status="SAVED_REPLAY_PASS", original_report=original,
        replayed_guests=spec["guests"], completed_returns=spec["returns"],
        controller_execution=journal(2), metadata_python_launch_requests=2,
        full_admission_data_readbacks=2, full_linux_acceptance="HOLD",
        **{key: 0 for key in E.ZERO_FIELDS})
    result = dict(schema=spec["saved_schema"], status="SAVED_REPLAY_PASS",
        original_report=original, replayed_guests=spec["guests"], completed_returns=spec["returns"],
        rejected_controls=spec["rejected"], original_report_unchanged=True,
        default_runtime_integrated=False, old_prepared_guest_credit_inherited=False,
        remote_original_build_reader_reexecuted=False, historical_runtime120_full_build_replay_claimed=False,
        controller_execution=journal(3), metadata_python_launch_requests=3,
        full_admission_data_readbacks=3, saved_replay=replay, full_linux_acceptance="HOLD",
        **{key: 0 for key in E.ZERO_FIELDS})
    result[spec["qualified"]] = True
    if name == "heap":
        result.update(complete_heap_page_bytes_compared=196608, semantic_comparisons_reached=12,
            all_original_dumps_unchanged=True, original_complete_observer_used=True,
            heap_cpl3_load_store_qualified=True, heap_backed_scalar_usercopy_qualified=True,
            controls=[dict(name="control-" + str(i), status="REJECTED",
                semantic_comparison_reached=i < 12, original_observer_entries=int(i < 12),
                new_guest_executions=0) for i in range(16)])
    else:
        rows = [dict(name="control-" + str(i), accepted=i < spec["allowed_ad"],
            expected_accepted=i < spec["allowed_ad"], complete_observer_entries=["control-" + str(i)])
            for i in range(spec["controls"])]
        controls = dict(status="CONTROLS_PASS", rejected_controls=spec["rejected"],
            accepted_hardware_ad_controls=spec["allowed_ad"], semantic_controls=spec["controls"],
            new_guest_executions=0, controls=rows)
        if name == "default":
            controls.update(every_control_entered_its_complete_observer_once=True,
                            original_functions_and_globals_replaced=False)
        else:
            controls.update(original_control_function_used=True, original_function_objects_replaced=False,
                original_module_globals_replaced=False, original_observer_entries=[r["name"] for r in rows])
        result.update(control_observations=controls, accepted_hardware_ad_controls=spec["allowed_ad"],
            semantic_controls=spec["controls"], all_original_case_evidence_unchanged=True,
            prepared_campaign_complete=True)
    return result


class BundleRejections(unittest.TestCase):
    def setUp(self):
        self.bundle = fixture()

    def reject(self):
        with self.assertRaises((AssertionError, KeyError)):
            E.validate_bundle(self.bundle)

    def test_metadata_contract_alone_is_not_execution(self):
        value = E.validate_bundle(self.bundle)
        self.assertEqual((value["observed_guests"], value["completed_returns"]), (93, 1240))
        self.assertEqual(ATTEMPTS, [])

    def test_missing_third_matrix(self):
        del self.bundle["default"]
        self.reject()

    def test_same_digest_different_build_path(self):
        self.bundle["default"]["report"]["build_report"] = dict(
            self.bundle["build"]["identity"], path="/different/report.json")
        self.reject()

    def test_same_elf_different_saved_admission(self):
        self.bundle["heap"]["report"]["saved_admission"] = dict(
            self.bundle["admission"]["identity"], path="/other-admission/report.json")
        self.reject()

    def test_complete_physical_binding_must_match(self):
        self.bundle["shared_vm"]["report"]["view"]["physical_binding"]["unbound-last-page"] = 4096
        self.reject()

    def test_complete_executable_cannot_change_with_refreshed_report_identity(self):
        self.bundle["default"]["report"]["view"]["executable"]["image"]["sha256"] = "0" * 64
        self.bundle["default"]["identity"] = artifact("/evidence/default/report.json", "refreshed")
        self.reject()

    def test_full_text_and_stack_are_required(self):
        self.bundle["build"]["report"]["executable"]["executable_binding"]["all_native_bytes_bound"] = False
        self.reject()
        self.bundle = fixture()
        del self.bundle["build"]["report"]["image_proofs"]["outer_stack_proof"]
        self.reject()

    def test_saved_admission_is_not_zero_compilation(self):
        self.bundle["admission"]["report"]["execution_counts"]["hia_compiler_invocations"] = 0
        self.reject()

    def test_partial_case_count_and_smoke_mode(self):
        self.bundle["heap"]["report"]["cases"].pop()
        self.reject()
        self.bundle = fixture()
        self.bundle["shared_vm"]["report"]["mode"] = "smoke"
        self.reject()

    def test_fail_report_cannot_inherit_pass_credit(self):
        self.bundle["default"]["report"]["status"] = "FAIL"
        self.reject()

    def test_complete_return_count_is_strict_integer(self):
        self.bundle["default"]["report"]["completed_returns"] = 695
        self.reject()
        self.bundle = fixture()
        self.bundle["heap"]["report"]["controller_hia_compiler_invocations"] = False
        self.reject()

    def test_unknown_native_or_metadata_counter(self):
        self.bundle["heap"]["report"]["controller_execution"]["hia_compiler_launches"] = None
        self.reject()
        self.bundle = fixture()
        del self.bundle["default"]["report"]["metadata_python_launch_requests"]
        self.reject()

    def test_actual_journal_cannot_be_shortened(self):
        self.bundle["default"]["report"]["controller_execution"]["events"].pop()
        self.reject()

    def test_extra_native_role_even_with_refreshed_counts(self):
        j = self.bundle["shared_vm"]["report"]["controller_execution"]
        j["events"].append(dict(role="native-untracked", argv=["/native"], executable="/native", cwd="/source"))
        j["observed_process_launch_requests"] += 1
        j["processes_by_role"]["native-untracked"] = 1
        self.reject()

    def test_qemu_complete_runtime_cannot_be_mixed(self):
        self.bundle["default"]["report"]["qemu_qualification"]["runtime_files"]["other"] = {}
        self.reject()

    def test_no_legacy_or_complete_linux_credit(self):
        self.bundle["heap"]["report"]["old_runtime109_qualification_inherited"] = True
        self.reject()
        self.bundle = fixture()
        self.bundle["default"]["report"]["complete_linux_rewrite_qualified"] = True
        self.reject()

class SavedRejections(unittest.TestCase):
    def setUp(self):
        self.bundle = fixture()

    def test_all_original_control_totals(self):
        for name, spec in E.MATRICES.items():
            saved = saved_fixture(name, self.bundle[name]["identity"])
            summary = E.validate_saved(name, saved, self.bundle[name]["identity"])
            self.assertEqual(summary["controls"], spec["controls"])

    def test_no_zero_for_unknown_or_false_inner_counts(self):
        for name in E.MATRICES:
            for bad in (None, False):
                for key in E.ZERO_FIELDS:
                    saved = saved_fixture(name, self.bundle[name]["identity"])
                    saved[key] = bad
                    with self.assertRaises(AssertionError):
                        E.validate_saved(name, saved, self.bundle[name]["identity"])

    def test_nested_replay_must_pass_for_same_original(self):
        for key, value in (("status", "FAIL"), ("original_report", artifact("/other/report.json"))):
            saved = saved_fixture("default", self.bundle["default"]["identity"])
            saved["saved_replay"][key] = value
            with self.assertRaises(AssertionError):
                E.validate_saved("default", saved, self.bundle["default"]["identity"])

    def test_heap_semantic_rejection_not_a_preflight_failure(self):
        saved = saved_fixture("heap", self.bundle["heap"]["identity"])
        saved["controls"][0]["original_observer_entries"] = 0
        with self.assertRaises(AssertionError):
            E.validate_saved("heap", saved, self.bundle["heap"]["identity"])

    def test_default_every_control_reaches_observer(self):
        saved = saved_fixture("default", self.bundle["default"]["identity"])
        saved["control_observations"]["controls"][-1]["complete_observer_entries"] = []
        with self.assertRaises(AssertionError):
            E.validate_saved("default", saved, self.bundle["default"]["identity"])

    def test_shared_legal_ad_not_replaced_by_arbitrary_acceptance(self):
        saved = saved_fixture("shared_vm", self.bundle["shared_vm"]["identity"])
        saved["control_observations"]["controls"][2].update(accepted=True, expected_accepted=True)
        with self.assertRaises(AssertionError):
            E.validate_saved("shared_vm", saved, self.bundle["shared_vm"]["identity"])

    def test_saved_metadata_count_uses_complete_events(self):
        saved = saved_fixture("heap", self.bundle["heap"]["identity"])
        saved["controller_execution"]["events"].pop()
        with self.assertRaises(AssertionError):
            E.validate_saved("heap", saved, self.bundle["heap"]["identity"])

    def test_recorded_and_new_counts_are_distinct(self):
        saved = {name: saved_fixture(name, self.bundle[name]["identity"]) for name in E.MATRICES}
        adopt = E.execution_counts("ADOPT", self.bundle, saved, range(4))
        fresh = E.execution_counts("FRESH", self.bundle, saved, range(15))
        self.assertIsNone(adopt["metadata_interpreter_library_initializations"])
        self.assertIs(adopt["metadata_interpreter_library_initializations_measured"], False)
        self.assertEqual((adopt["new_hia_compiler_invocations"], adopt["new_guest_executions"],
                          adopt["metadata_python_launch_requests"]), (0, 0, 10))
        self.assertEqual((fresh["new_hia_compiler_invocations"], fresh["new_native_gate_calls"],
                          fresh["new_guest_executions"], fresh["new_completed_guest_returns"],
                          fresh["metadata_python_launch_requests"]), (368, 8, 93, 1240, 16))
        self.assertEqual((adopt["new_saved_controls"], adopt["new_rejected_controls"],
                          adopt["new_allowed_hardware_ad_controls"],
                          adopt["saved_controls_reaching_semantic_comparison"]), (71, 68, 3, 67))

    def test_admission_readback_does_not_erase_historical_124(self):
        report = dict(schema=E.ADMISSION_SCHEMA + ".readback", status="PASS",
            admission_report=self.bundle["admission"]["identity"],
            original_build_report=self.bundle["build"]["identity"],
            recorded_execution_counts=copy.deepcopy(E.ADMISSION_COUNTS),
            **{key: 0 for key in E.ZERO_FIELDS})
        E.admission_readback(report, self.bundle)
        report["recorded_execution_counts"]["hia_compiler_invocations"] = 0
        with self.assertRaises(AssertionError):
            E.admission_readback(report, self.bundle)

    def test_admission_current_count_cannot_be_missing_or_boolean(self):
        report = dict(schema=E.ADMISSION_SCHEMA + ".readback", status="PASS",
            admission_report=self.bundle["admission"]["identity"],
            original_build_report=self.bundle["build"]["identity"],
            recorded_execution_counts=copy.deepcopy(E.ADMISSION_COUNTS),
            **{key: 0 for key in E.ZERO_FIELDS})
        report["new_guest_executions"] = False
        with self.assertRaises(AssertionError):
            E.admission_readback(report, self.bundle)


class EntryBoundaryTests(unittest.TestCase):
    def test_selected_image_summary_cannot_switch_either_elf(self):
        summary = E.validate_bundle(fixture())
        row = dict(selected_image=summary["selected_image"], selected_linked_image=summary["selected_linked_image"])
        E.selected_images(row, summary)
        for key in ("selected_image", "selected_linked_image"):
            changed = copy.deepcopy(row)
            changed[key] = artifact("/other/guest.elf", "recomputed-identity")
            with self.assertRaises(AssertionError):
                E.selected_images(changed, summary)


    def test_fresh_argv_preserves_separate_panoncall_and_full_matrices(self):
        plan = E.stage_plan(Path("/fresh-output"))
        self.assertEqual(len(plan["stages"]), 15)
        self.assertEqual([s["name"] for s in plan["stages"] if s["role"] in ("compile", "admit")],
                         ["build-fresh120", "saved-admission"])
        build = next(s for s in plan["stages"] if s["name"] == "build-fresh120")
        self.assertIn("/fresh-output/panoncall/released", build["arguments"])
        live = [s for s in plan["stages"] if s["role"] == "guest"]
        self.assertEqual(len(live), 3)
        self.assertTrue(all(s["arguments"][:2] == ["--mode", "full"] for s in live))
        self.assertEqual(ATTEMPTS, [])

    def test_adopt_uses_only_four_existing_isolated_readers(self):
        inputs = {key: Path("/existing") / key / "report.json" for key in E.KEYS}
        plan = E.stage_plan(Path("/new-output"), inputs)
        self.assertEqual([s["role"] for s in plan["stages"]], ["data", "replay", "replay", "replay"])
        self.assertEqual([s["script"] for s in plan["stages"]],
                         [E.ADMISSION, *(spec["checker"] for spec in E.MATRICES.values())])
        self.assertTrue(all(s["script"] in E.OWN for s in plan["stages"]))
        del inputs["default"]
        with self.assertRaises(AssertionError):
            E.stage_plan(Path("/new-output"), inputs)

    def test_partial_cli_adoption_rejected(self):
        with self.assertRaises(AssertionError):
            E.arguments(["--output", "/new-output", "--adopt-build-report", "/old/report.json"])

    def test_no_repository_imports_in_entry(self):
        tree = ast.parse(SOURCE.read_text())
        names = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        names += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        self.assertTrue(set(names) <= {"__future__", "argparse", "collections", "hashlib", "json",
            "os", "pathlib", "re", "stat", "subprocess", "sys", "time", "traceback", "uuid"})

    def test_json_preserves_full_u64_and_rejects_duplicate_keys(self):
        self.assertEqual(E.loads(b'{"offset":9223372036854775807}')["offset"], (1 << 63) - 1)
        for raw in (b'{"status":"PASS","status":"FAIL"}', b'{"count":NaN}'):
            with self.assertRaises(AssertionError):
                E.loads(raw)

    def test_unsafe_relative_and_partial_paths_rejected(self):
        for name in ("../old", "/absolute", "./file", "a//b", ".", ""):
            with self.assertRaises(AssertionError):
                E.safe_relative(name)

    def test_output_cannot_cover_or_descend_from_inputs(self):
        with tempfile.TemporaryDirectory(prefix="v4-boundary-") as folder:
            base = Path(folder).resolve()
            source = base / "protected"
            source.mkdir()
            with self.assertRaises(AssertionError):
                E.safe_output(source / "new-output", (source,))
            with self.assertRaises(AssertionError):
                E.safe_output(base, (source,))
            self.assertEqual(E.safe_output(base / "new-output", (source,)), base / "new-output")

    def test_links_and_mode_changes_rejected(self):
        with tempfile.TemporaryDirectory(prefix="v4-identity-") as folder:
            base = Path(folder).resolve()
            p = base / "data"
            p.write_bytes(b"one complete input")
            p.chmod(0o600)
            row = E.identity(p, mode=True)
            p.chmod(0o644)
            with self.assertRaises(AssertionError):
                E.checked(row)
            link = base / "symbolic"
            link.symlink_to(p)
            with self.assertRaises(AssertionError):
                E.identity(link)
            link.unlink()
            os.link(p, base / "hard")
            with self.assertRaises(AssertionError):
                E.identity(p)

    def test_archive_inventory_binds_complete_tail_and_extra_files(self):
        with tempfile.TemporaryDirectory(prefix="v4-tree-") as folder:
            base = Path(folder).resolve()
            p = base / "raw.bin"
            p.write_bytes(bytes(4096))
            before = E.tree(base)
            changed = bytearray(p.read_bytes())
            changed[-1] = 1
            p.write_bytes(changed)
            self.assertNotEqual(E.tree(base), before)
            p.write_bytes(bytes(4096))
            self.assertEqual(E.tree(base), before)
            (base / "extra").write_bytes(b"x")
            self.assertNotEqual(E.tree(base), before)



class SavedSourceClosureRejections(unittest.TestCase):
    def setUp(self):
        self.bundle = fixture()
        names = {
            "build": "src/fs_umask_owner_v1.hepta",
            "admission": E.ADMISSION,
            **{name: spec["runner"] for name, spec in E.MATRICES.items()},
        }
        for key, name in names.items():
            self.bundle[key]["report"]["source_inputs"] = {name: E.identity(ROOT / name, mode=True)}
        self.record = dict(mode="ADOPT", output="/pure-entry-source-fixture",
            source_inputs=E.complete_source_inputs(self.bundle, "ADOPT", Path("/pure-entry-source-fixture")))

    def rejected_saved_sources(self, changed):
        # The previous declared-only check accepts these valid surviving rows.
        E.check_sources(changed["source_inputs"])
        with self.assertRaises(AssertionError):
            E.verify_source_closure(changed, self.bundle)

    def omit(self, name):
        changed = copy.deepcopy(self.record)
        del changed["source_inputs"][name]
        self.rejected_saved_sources(changed)

    def test_complete_saved_union_is_recomputed(self):
        self.assertEqual(E.verify_source_closure(self.record, self.bundle), self.record["source_inputs"])
        changed = copy.deepcopy(self.record)
        changed["mode"] = "READBACK"
        self.assertEqual(E.verify_source_closure(changed, self.bundle), self.record["source_inputs"])

    def test_saved_cannot_omit_entry_reader(self):
        self.omit("tools/ensure_hia_production_boot_v4.py")

    def test_saved_cannot_omit_make_fragment(self):
        self.omit("tools/hia_production_boot_v4.mk")

    def test_saved_cannot_omit_entry_tests(self):
        self.omit("tests/test_hia_production_boot_v4.py")

    def test_saved_cannot_omit_default_makefile(self):
        self.omit("Makefile")

    def test_saved_cannot_omit_component_source(self):
        self.omit("src/fs_umask_owner_v1.hepta")

    def test_fresh_saved_cannot_omit_each_restoration_source(self):
        extras = {
            "toolchains": "compatibility/hia-link-disjoint-toolchain-lock.json",
            "panoncall": "compatibility/hia-panoncall/toolchain-lock.json",
            "qemu": "compatibility/qemu-pf-rsvd-toolchain-lock.json",
        }
        with tempfile.TemporaryDirectory(prefix="v4-fresh-source-fixture-") as folder:
            output = Path(folder).resolve()
            for name, source in extras.items():
                target = output / name
                target.mkdir()
                E.save_new(target / "report.json", dict(
                    schema="pure-test-restoration-source-fixture",
                    source_inputs={source: E.identity(ROOT / source, mode=True)}))
            record = dict(mode="FRESH", output=str(output),
                source_inputs=E.complete_source_inputs(self.bundle, "FRESH", output))
            E.verify_source_closure(record, self.bundle)
            for name, source in extras.items():
                with self.subTest(restorer=name):
                    changed = copy.deepcopy(record)
                    del changed["source_inputs"][source]
                    self.rejected_saved_sources(changed)

    def test_saved_cannot_add_an_unrequired_valid_source(self):
        changed = copy.deepcopy(self.record)
        name = "src/disk_init_usercopy_plan.hepta"
        self.assertNotIn(name, changed["source_inputs"])
        changed["source_inputs"][name] = E.identity(ROOT / name, mode=True)
        self.rejected_saved_sources(changed)

    def test_saved_cannot_drop_source_mode(self):
        changed = copy.deepcopy(self.record)
        del changed["source_inputs"]["tools/ensure_hia_production_boot_v4.py"]["mode"]
        self.rejected_saved_sources(changed)

    def test_source_union_mode_cannot_silently_fall_back(self):
        changed = copy.deepcopy(self.record)
        changed["mode"] = "UNKNOWN"
        with self.assertRaises(AssertionError):
            E.verify_source_closure(changed, self.bundle)

    def test_saved_default_selection_rejects_bool_integer_alias(self):
        wanted = E.selected_target()
        E.verify_default_selection(wanted)
        changed = copy.deepcopy(wanted)
        changed["v4_is_repository_default"] = int(wanted["v4_is_repository_default"])
        self.assertEqual(changed, wanted)  # Demonstrate the old Python == ambiguity.
        with self.assertRaises(AssertionError):
            E.verify_default_selection(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    for name in E.KEYS:
        parser.add_argument("--" + name.replace("_", "-") + "-report", type=Path)
    for name in E.MATRICES:
        parser.add_argument("--" + name.replace("_", "-") + "-saved-report", type=Path)
    args, remaining = parser.parse_known_args()
    paths = {name: getattr(args, name + "_report") for name in E.KEYS}
    saved_paths = {name: getattr(args, name + "_saved_report") for name in E.MATRICES}
    require(not any(paths.values()) or all(paths.values()), "Actual check needs all five report paths")
    require(not any(saved_paths.values()) or (all(saved_paths.values()) and all(paths.values())),
            "Actual saved metadata check needs all reports")
    actual = {}
    if all(paths.values()):
        bundle = E.load_bundle({name: path.absolute() for name, path in paths.items()})
        before = {name: value["identity"] for name, value in bundle.items()}
        source_rows = E.complete_source_inputs(bundle, "ADOPT", Path("/actual-entry-source-preflight"))
        E.verify_source_closure(dict(mode="ADOPT", output="/actual-entry-source-preflight",
            source_inputs=source_rows), bundle)
        class ActualMetadataTests(unittest.TestCase):
            def test_real_complete_reports_same_build_admission_and_qemu(self):
                actual["recorded_qualification"] = E.validate_bundle(bundle)
                actual["component_reports"] = before
            def test_real_source_closure_is_unchanged_and_entry_files_are_separate(self):
                frozen = bundle["default"]["report"]["source_inputs"]
                self.assertNotIn("tools/ensure_hia_production_boot_v4.py", frozen)
                self.assertNotIn("tools/hia_production_boot_v4.mk", frozen)
                self.assertNotIn("tests/test_hia_production_boot_v4.py", frozen)
                E.check_sources(source_rows)
                actual["source_inputs"] = source_rows
            def test_real_readback_inputs_unchanged(self):
                for row in before.values():
                    E.checked(row)
        globals()["ActualMetadataTests"] = ActualMetadataTests
        if all(saved_paths.values()):
            class ActualSavedMetadataTests(unittest.TestCase):
                def test_real_original_control_and_process_journals(self):
                    summaries = {}
                    for name, path in saved_paths.items():
                        report = E.read(path.absolute())
                        summaries[name] = E.validate_saved(name, report, before[name])
                    actual["original_saved_summaries"] = summaries
            globals()["ActualSavedMetadataTests"] = ActualSavedMetadataTests
    program = unittest.main(argv=[sys.argv[0], *remaining], exit=False)
    require(not ATTEMPTS, "Pure tests attempted execution")
    result = dict(schema="heptakernel.production-kernel-entry-v4-pure-tests.v1",
        status="PASS" if program.result.wasSuccessful() else "FAIL",
        tests_run=program.result.testsRun, skipped=len(program.result.skipped),
        errors=len(program.result.errors), failures=len(program.result.failures),
        actual_metadata_inputs_supplied=bool(actual), actual=actual,
        new_child_processes=0, new_hia_compiler_invocations=0,
        new_native_gate_calls=0, new_guest_executions=0, denied_execution_attempts=ATTEMPTS,
        sources={name: E.identity(ROOT / name, mode=True) for name in (
            "tools/ensure_hia_production_boot_v4.py", "tests/test_hia_production_boot_v4.py",
            "tools/hia_production_boot_v4.mk")})
    if args.output is not None:
        output = E.safe_output(args.output.absolute())
        output.mkdir(mode=0o700)
        E.save_new(output / "report.json", result)
    require(result["status"] == "PASS" and result["skipped"] == 0, "Pure tests failed or skipped")
    print(json.dumps({k: result[k] for k in ("schema", "status", "tests_run", "skipped",
        "actual_metadata_inputs_supplied", "new_child_processes", "new_hia_compiler_invocations",
        "new_native_gate_calls", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
