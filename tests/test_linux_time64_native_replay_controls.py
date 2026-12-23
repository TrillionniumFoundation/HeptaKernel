#!/usr/bin/env python3
"""Replay rejection controls using retained bytes, without native execution."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native

VIRTUAL_ROOT = Path("/__heptakernel_time64_replay_controls__")
CAPSULE_DIRECTORY = native.ROOT / "validation/linux-time64-native-20261223"


def rebased(value, original):
    if isinstance(value, dict):
        return {key: rebased(item, original) for key, item in value.items()}
    if isinstance(value, list):
        return [rebased(item, original) for item in value]
    if isinstance(value, str) and (value == original or value.startswith(original + "/")):
        return str(VIRTUAL_ROOT) + value[len(original):]
    return value


class ReplayFixture:
    """A virtual read-only subset of the first capsule, never extracted to disk."""

    def __init__(self):
        manifest = json.loads((CAPSULE_DIRECTORY / "manifest.json").read_bytes())
        archive_record = manifest["archive"]
        archive_bytes = (CAPSULE_DIRECTORY / archive_record["path"]).read_bytes()
        if len(archive_bytes) != archive_record["bytes"] or native.sha(archive_bytes) != archive_record["sha256"]:
            raise AssertionError("retained capsule identity changed")
        self.payloads = {}
        self.modes = {}
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:xz") as archive:
            report_name = manifest["values"]["build_report"]
            report_member = archive.getmember(report_name)
            if not report_member.isfile():
                raise AssertionError("build fixture must be a regular capsule member")
            with archive.extractfile(report_member) as stream:
                report = json.loads(stream.read())
            original = str(Path(report["output"]).parent)
            self.report = rebased(report, original)
            build_prefix = str(Path(report_name).parent)
            selected_prefixes = (
                build_prefix + "/admission/",
                build_prefix + "/objects/",
                "restored-tools/qualified-tools/core/",
                "restored-tools/qualified-tools/disjoint/",
            )
            for member in archive.getmembers():
                if not member.name.startswith(selected_prefixes):
                    continue
                if member.isdir():
                    continue
                relative = Path(member.name)
                if not member.isfile() or relative.is_absolute() or ".." in relative.parts:
                    raise AssertionError("unexpected selected capsule member")
                with archive.extractfile(member) as stream:
                    raw = stream.read()
                if len(raw) != member.size:
                    raise AssertionError("truncated capsule member")
                if member.name in (build_prefix + "/objects/compile-0.json", build_prefix + "/objects/compile-1.json"):
                    raw = json.dumps(rebased(json.loads(raw), original), sort_keys=True).encode("utf-8")
                path = VIRTUAL_ROOT / relative
                self.payloads[path] = raw
                self.modes[path] = member.mode
        self.output = Path(self.report["output"])
        self.compiler = Path(self.report["compilers"]["disjoint"]["path"])

    @contextmanager
    def reading(self, overrides=None):
        payloads = {**self.payloads, **(overrides or {})}
        original_read_bytes = Path.read_bytes
        original_stat = Path.stat

        def read_bytes(path):
            if path in payloads:
                return payloads[path]
            if path.is_relative_to(VIRTUAL_ROOT):
                raise FileNotFoundError("no retained fixture member: " + str(path))
            return original_read_bytes(path)

        def file_stat(path, *args, **kwargs):
            if path in payloads:
                return os.stat_result((stat.S_IFREG | self.modes.get(path, 0o600), 0, 0, 1, 0, 0,
                                       len(payloads[path]), 0, 0, 0))
            if path.is_relative_to(VIRTUAL_ROOT):
                raise FileNotFoundError("no retained fixture member: " + str(path))
            return original_stat(path, *args, **kwargs)

        with mock.patch.object(Path, "read_bytes", read_bytes), mock.patch.object(Path, "stat", file_stat):
            with native.no_execution():
                yield

    def command_override(self, index, key, value):
        path = self.output / "objects" / f"compile-{index}.json"
        command = json.loads(self.payloads[path])
        command[key] = value
        return {path: json.dumps(command, sort_keys=True).encode("utf-8")}


class NativeTime64ReplayControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = ReplayFixture()
        cls.subjects = {name: native.component(name) for name in ("values", "arithmetic")}

    def corpus(self, subject):
        selected = {}
        for case in subject["cases"].selected_cases():
            selected.setdefault(case["entry"], case)
        return [copy.deepcopy(selected[row["name"]]) for row in subject["exports"]]

    def assert_cases_refused(self, subject, rows):
        with mock.patch.object(subject["cases"], "selected_cases", return_value=iter(rows)):
            with self.assertRaises(AssertionError):
                native.validate_cases(subject)

    def test_actual_corpora_validate_for_both_components(self):
        for name, subject in self.subjects.items():
            with self.subTest(component=name), native.no_execution():
                rows = native.validate_cases(subject)
                self.assertIsInstance(rows, list)
                self.assertGreater(len(rows), 0)
                self.assertEqual({row["entry"] for row in rows}, {row["name"] for row in subject["exports"]})
                self.assertEqual(len(rows), len({row["id"] for row in rows}))

    def test_empty_corpus_is_refused(self):
        for name, subject in self.subjects.items():
            with self.subTest(component=name):
                self.assert_cases_refused(subject, [])

    def test_each_missing_export_is_refused(self):
        for name, subject in self.subjects.items():
            rows = self.corpus(subject)
            for omitted in subject["exports"]:
                with self.subTest(component=name, omitted=omitted["name"]):
                    self.assert_cases_refused(subject, [row for row in rows if row["entry"] != omitted["name"]])

    def test_duplicate_empty_and_nonstring_case_ids_are_refused(self):
        for name, subject in self.subjects.items():
            baseline = self.corpus(subject)
            for label, value in (("duplicate", baseline[1]["id"]), ("empty", ""), ("nonstring", 1)):
                rows = copy.deepcopy(baseline)
                rows[0]["id"] = value
                with self.subTest(component=name, mutation=label):
                    self.assert_cases_refused(subject, rows)

    def test_unknown_export_and_argument_arity_are_refused(self):
        for name, subject in self.subjects.items():
            baseline = self.corpus(subject)
            for mutation in ("unknown-export", "missing-argument", "extra-argument"):
                rows = copy.deepcopy(baseline)
                if mutation == "unknown-export":
                    rows[0]["entry"] = "not_an_export"
                elif mutation == "missing-argument":
                    rows[0]["args"] = rows[0]["args"][:-1]
                else:
                    rows[0]["args"] = (*rows[0]["args"], 0)
                with self.subTest(component=name, mutation=mutation):
                    self.assert_cases_refused(subject, rows)

    def test_output_binding_and_scalar_word_domain_are_enforced(self):
        for name, subject in self.subjects.items():
            baseline = self.corpus(subject)
            rows = copy.deepcopy(baseline)
            rows[0]["output_index"] = None
            with self.subTest(component=name, mutation="missing-output-binding"):
                self.assert_cases_refused(subject, rows)
            scalar_index = subject["exports"][0]["parameter_codes"].index(1)
            for value in (-1, 1 << 64, True, bytearray(8)):
                rows = copy.deepcopy(baseline)
                arguments = list(rows[0]["args"])
                arguments[scalar_index] = value
                rows[0]["args"] = tuple(arguments)
                with self.subTest(component=name, scalar=repr(value)):
                    self.assert_cases_refused(subject, rows)
            rows = copy.deepcopy(baseline)
            arguments = list(rows[0]["args"])
            arguments[rows[0]["output_index"]] = 0
            rows[0]["args"] = tuple(arguments)
            with self.subTest(component=name, mutation="integer-instead-of-view"):
                self.assert_cases_refused(subject, rows)

    def test_retained_compiler_and_command_fixtures_pass(self):
        with self.fixture.reading():
            native.verify_compiler_commands(self.fixture.output, self.fixture.compiler)
            native.verify_compilers(copy.deepcopy(self.fixture.report))

    def test_both_compile_commands_bind_argv_environment_and_status(self):
        mutations = (
            ("argv", []),
            ("argv", [str(self.fixture.compiler.parent / "report.json")]),
            ("argv", [str(self.fixture.compiler), "--unexpected"]),
            ("empty_PATH", False),
            ("empty_PATH", 1),
            ("returncode", 1),
            ("returncode", False),
        )
        for index in range(2):
            for key, value in mutations:
                overrides = self.fixture.command_override(index, key, value)
                with self.subTest(command=index, field=key, value=value), self.fixture.reading(overrides):
                    with self.assertRaises(AssertionError):
                        native.verify_compiler_commands(self.fixture.output, self.fixture.compiler)

    def test_compile_command_required_fields_cannot_be_omitted(self):
        for index in range(2):
            path = self.fixture.output / "objects" / f"compile-{index}.json"
            for key in ("argv", "empty_PATH", "returncode"):
                command = json.loads(self.fixture.payloads[path])
                del command[key]
                with self.subTest(command=index, missing=key), self.fixture.reading({path: json.dumps(command).encode()}):
                    with self.assertRaises((AssertionError, KeyError)):
                        native.verify_compiler_commands(self.fixture.output, self.fixture.compiler)

    def test_bootstrap_json_cannot_be_reported_as_subject_compiler(self):
        report = copy.deepcopy(self.fixture.report)
        with self.fixture.reading():
            report["compilers"]["disjoint"] = native.identity(self.fixture.compiler.parent / "report.json")
            with self.assertRaises(AssertionError):
                native.verify_compilers(report)

    def test_compiler_identity_mutations_are_refused(self):
        for kind in ("core", "disjoint"):
            baseline = self.fixture.report["compilers"][kind]
            changes = {"bytes": baseline["bytes"] + 1, "sha256": "0" * 64, "mode": 0o600}
            for field, value in changes.items():
                report = copy.deepcopy(self.fixture.report)
                report["compilers"][kind][field] = value
                with self.subTest(compiler=kind, field=field), self.fixture.reading():
                    with self.assertRaises(AssertionError):
                        native.verify_compilers(report)

    def test_compiler_role_set_is_exact(self):
        for mutation in ("missing-core", "missing-disjoint", "extra-compiler"):
            report = copy.deepcopy(self.fixture.report)
            if mutation == "extra-compiler":
                report["compilers"]["other"] = report["compilers"]["core"]
            else:
                del report["compilers"][mutation.removeprefix("missing-")]
            with self.subTest(mutation=mutation), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_compilers(report)

    def test_qualification_identity_is_rechecked(self):
        for field, value in (("compiler_sha256", "0" * 64), ("report_sha256", "0" * 64),
                             ("native_successor_rebuilds", 0), ("directory", "relative-compiler-directory")):
            report = copy.deepcopy(self.fixture.report)
            report["compiler_qualification"][field] = value
            with self.subTest(field=field), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_compilers(report)

    def test_compiler_verification_invokes_command_verification(self):
        overrides = self.fixture.command_override(1, "argv", ["not-the-qualified-compiler"])
        with self.fixture.reading(overrides), self.assertRaises(AssertionError):
            native.verify_compilers(copy.deepcopy(self.fixture.report))

    def test_retained_admission_fixture_passes(self):
        with self.fixture.reading():
            native.verify_admission(copy.deepcopy(self.fixture.report), self.subjects["values"])

    def test_missing_admission_receipts_are_refused(self):
        for missing in (("graph",), ("graph", "prelink"), ("graph", "linked"),
                        ("graph", "prelink", "native_gate")):
            report = copy.deepcopy(self.fixture.report)
            target = report
            for key in missing[:-1]:
                target = target[key]
            del target[missing[-1]]
            with self.subTest(missing=missing), self.fixture.reading():
                with self.assertRaises((AssertionError, KeyError)):
                    native.verify_admission(report, self.subjects["values"])

    def test_prelink_receipt_mutations_are_refused(self):
        changes = {
            "code": 1, "objects": 0, "records": 0, "order": [1], "relocations": 1,
            "complete_readonly_input_unchanged": False, "immutable_link_inputs": False,
            "selected_by_object_count": False, "linux_memfd_seals": 0,
            "input_sha256": "0" * 64, "output_sha256": "0" * 64, "workspace_sha256": "0" * 64,
            "admitted_object_sha256": ["0" * 64], "profile": "not-the-qualified-gate",
            "object_capacity": 16, "output_bytes": 128, "unexpected_field": True,
        }
        for field, value in changes.items():
            report = copy.deepcopy(self.fixture.report)
            report["graph"]["prelink"][field] = value
            with self.subTest(field=field), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_admission(report, self.subjects["values"])

    def test_native_gate_receipt_is_bound_to_pinned_artifacts(self):
        changes = {
            "compiler_sha256": "0" * 64, "source_sha256": "0" * 64, "object_sha256": "0" * 64,
            "lock_sha256": "0" * 64, "loaded_complete_text_sha256": "0" * 64,
            "loaded_complete_text_unchanged": False, "original_16_object_gate_and_locks_unchanged": False,
            "undefined_symbols": ["foreign_provider"], "profile": "other-profile",
            "object_capacity": 16, "abi_record_capacity": 0, "workspace_bytes": 1, "output_bytes": 128,
        }
        for field, value in changes.items():
            report = copy.deepcopy(self.fixture.report)
            report["graph"]["prelink"]["native_gate"][field] = value
            with self.subTest(field=field), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_admission(report, self.subjects["values"])

    def test_link_receipt_mutations_are_refused(self):
        changes = {
            "path": str(VIRTUAL_ROOT / "other-library.so"), "shared_sha256": "0" * 64,
            "admitted_objects_match_linked_objects": False, "complete_loaded_text_unchanged": False,
            "ctypes_result_bits": 32, "native_observations": [{}],
            "undefined_symbols": ["foreign_provider"], "bindings": [],
        }
        for field, value in changes.items():
            report = copy.deepcopy(self.fixture.report)
            report["graph"]["linked"][field] = value
            with self.subTest(field=field), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_admission(report, self.subjects["values"])
        for field, value in (("object_sha256", "0" * 64), ("original_text_sha256", "0" * 64),
                             ("linked_text_sha256", "0" * 64), ("only_declared_rel32_changed", False),
                             ("relocations", [{}])):
            report = copy.deepcopy(self.fixture.report)
            report["graph"]["linked"]["bindings"][0][field] = value
            with self.subTest(binding_field=field), self.fixture.reading():
                with self.assertRaises(AssertionError):
                    native.verify_admission(report, self.subjects["values"])

    def test_gate_artifact_byte_mutations_are_refused(self):
        directory = self.fixture.output / "admission"
        for name in ("gate.hepta", "gate.o", "gate.stdout", "bundle.bin", "gate-output.bin", "gate-workspace.bin"):
            path = directory / name
            original = self.fixture.payloads[path]
            changed = original[:-1] + bytes([original[-1] ^ 1])
            with self.subTest(artifact=name), self.fixture.reading({path: changed}):
                with self.assertRaises(AssertionError):
                    native.verify_admission(copy.deepcopy(self.fixture.report), self.subjects["values"])
        path = directory / "gate.so"
        changed = bytearray(self.fixture.payloads[path])
        text_offset = native.elf(bytes(changed))["sections"][".text"]["offset"]
        changed[text_offset] ^= 1
        with self.subTest(artifact="gate.so-text"), self.fixture.reading({path: bytes(changed)}):
            with self.assertRaises(AssertionError):
                native.verify_admission(copy.deepcopy(self.fixture.report), self.subjects["values"])

    def test_gate_stderr_and_truncated_workspace_are_refused(self):
        directory = self.fixture.output / "admission"
        for path, changed in ((directory / "gate.stderr", b"unexpected diagnostic"),
                              (directory / "gate-workspace.bin", self.fixture.payloads[directory / "gate-workspace.bin"][:-1])):
            with self.subTest(artifact=path.name), self.fixture.reading({path: changed}):
                with self.assertRaises(AssertionError):
                    native.verify_admission(copy.deepcopy(self.fixture.report), self.subjects["values"])

    def test_gate_answer_export_count_is_bound_to_subject(self):
        subject = {**self.subjects["values"], "exports": self.subjects["values"]["exports"][:-1]}
        with self.fixture.reading(), self.assertRaises(AssertionError):
            native.verify_admission(copy.deepcopy(self.fixture.report), subject)

    def test_preserved_gate_input_change_is_refused(self):
        source = native.ROOT / "src/hia_view_prelink.hepta"
        changed = source.read_bytes() + b"\n"
        with self.fixture.reading({source: changed}), self.assertRaises(AssertionError):
            native.verify_admission(copy.deepcopy(self.fixture.report), self.subjects["values"])

    def test_provenance_inputs_include_component_lock_and_storage_helper(self):
        for name, subject in self.subjects.items():
            with self.subTest(component=name), native.no_execution():
                paths = set(native.source_paths(subject))
                self.assertIn(native.ROOT / "src/linux_dirent64_batch.hepta", paths)
                self.assertIn(native.ROOT / f"compatibility/native-linux-time64-{name}-v1-linux-source-lock.json", paths)

    def test_replay_barrier_rejects_native_call_audit_event(self):
        with native.no_execution(), self.assertRaises(AssertionError):
            sys.audit("ctypes.call_function")


if __name__ == "__main__":
    unittest.main(verbosity=2)
