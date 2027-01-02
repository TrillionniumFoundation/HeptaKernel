#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python boundary tests for the new fresh120 heap consumer."""
from __future__ import annotations
import argparse
import copy
import ctypes
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def no_native_or_process(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.spawn", "os.fork", "os.forkpty", "ctypes.dlopen",
                 "ctypes.dlsym", "ctypes.call_function"):
        raise AssertionError("Pure consumer tests cannot execute: " + event)
sys.addaudithook(no_native_or_process)
def _load_source_provider():
    """Bootstrap the new provider from .py, without consulting import caches."""
    import hashlib as _hashlib
    import stat as _stat
    import types as _types
    name = "disk_init_prepared_runtime120_heap_provider_v1"
    path = ROOT / "tools" / (name + ".py")
    existing = sys.modules.get(name)
    if existing is not None:
        assert Path(existing.__file__) == path
        existing.SOURCE_IMPORTS.verify_loaded()
        assert name in existing.SOURCE_IMPORTS.loaded
        return existing
    assert path == path.resolve(strict=True)
    before = path.stat()
    assert _stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    row = dict(path=str(path), bytes=len(raw), sha256=_hashlib.sha256(raw).hexdigest(),
               mode=_stat.S_IMODE(before.st_mode))
    after = path.stat()
    assert len(raw) == before.st_size
    assert all(getattr(before, key) == getattr(after, key) for key in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    module = _types.ModuleType(name)
    module.__file__, module.__package__, module.__cached__ = str(path), "", None
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
        assert module.identity(path, mode=True) == row
        module.SOURCE_IMPORTS.record(name, row)
    except BaseException:
        del sys.modules[name]
        raise
    return module

provider = _load_source_provider()
import run_disk_init_prepared_runtime120_heap_guest_v1 as campaign
import check_saved_disk_init_prepared_runtime120_heap_v1 as saved

ACTUAL_BUILD = None
ACTUAL_QEMU = None
ACTUAL_QEMU_REPORT = None
COLD_SOURCE_PREFLIGHT = None

def identity_data(label):
    raw = label.encode()
    return dict(path="/isolated/" + label, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def fixture():
    executable = {key: identity_data(key) for key in ("observer", "linked", "image", "linker")}
    native = [dict(index=i, text_sha256=hashlib.sha256(str(i).encode()).hexdigest()) for i in range(120)]
    executable["executable_binding"] = dict(native_object_count=120, native_relocations=183,
        complete_native_text_bytes=2777211, complete_metadata=[dict(index=i) for i in range(14)],
        all_native_bytes_bound=True, actual_pt_load_bytes_checked=True,
        input_metadata_rewritten=False, old_images_used_as_compile_inputs=False,
        images=[dict(bits=64, native=copy.deepcopy(native)), dict(bits=32, native=copy.deepcopy(native))])
    built = dict(schema=provider.BUILD_SCHEMA, status="BUILT", output="/isolated/build",
        native_linked_object_count=120, ordinary_objects=93, closed_terminal_objects=19,
        special_objects=8, subject_compiler_invocations=240, hia_compiler_invocations=244,
        ordinary_gate_compiler_invocations=4, actual_native_gate_calls=4,
        runtime_subject_calls=0, guest_executions=0, privileged_objects_in_ordinary_gates=0,
        executable=executable, full_linux_acceptance="HOLD")
    for key in ("runtime_qualified", "default_runtime_adopted", "historical_builders_restored",
                "historical_build_reports_rewritten", "historical_full_build_reader_reexecuted",
                "historical_source_equivalence_claimed", "old_images_used_as_compile_inputs",
                "static_component_execution_guards_modified", "mixed_profile_native_gate"):
        built[key] = False
    for key in ("all_inputs_reread", "whole_original_text_bound",
                "original_outer_stack_budgets_unchanged", "ordinary_admission_completed"):
        built[key] = True
    built["image_proofs"] = dict(status="PASS", original_checkers_modified=False,
        **{key: {} for key in ("prepared_boot_binding", "prepared_memory_binding", "user_entry_binding",
                              "observer_allocated_bytes_binding", "outer_stack_proof")})
    build_id, saved_id, reader_id = (identity_data(name) for name in ("build.json", "saved.json", "reader.py"))
    admission = dict(schema=provider.ADMISSION_SCHEMA + ".readback", status="PASS",
        admission_report=saved_id, original_build_report=build_id, executable=copy.deepcopy(executable),
        physical_binding=dict(symbols=dict(__kernel_start=0x100000, __kernel_end=0x800000,
                                          system_context=0x200000, pml4=0x300000, anon_context=0x400000)),
        recorded_execution_counts=dict(subject_compiler_invocations=120,
            ordinary_gate_compiler_invocations=4, hia_compiler_invocations=124, native_gate_calls=4,
            runtime_subject_calls=0, guest_executions=0, privileged_objects_in_ordinary_gates=0),
        runtime_qualified=False, full_linux_acceptance="HOLD",
        **{key: 0 for key in provider.READBACK_ZERO_FIELDS})
    built["image_proofs"]["outer_stack_proof"] = dict(status="PASS", native_object_count=120,
        all_inputs_reread=True, complete_outer_runtime_stack_proved=True,
        actual_capture_and_assembly_caller_debt_included=True, original_budgets_and_margin_unchanged=True,
        original_checkers_modified=False, physical_binding=copy.deepcopy(admission["physical_binding"]),
        **{name: dict(status="PASS", return_addresses_included=True,
                     required_stack_bytes=128, configured_stack_bytes=256)
           for name in ("boot_stack_proof", "callback_stack_proof", "fault_stack_proof", "syscall_stack_proof")})
    return built, build_id, admission, saved_id, reader_id

class ProviderTests(unittest.TestCase):
    def test_fresh_view_preserves_both_build_identities_and_prior_counts(self):
        args = fixture()
        view = provider.view_from_admitted(*args)
        self.assertEqual(view["fresh_build_report"], args[1])
        self.assertEqual(view["fresh_saved_admission"], args[3])
        self.assertEqual(view["recorded_build_counts"]["hia_compiler_invocations"], 244)
        self.assertEqual(view["recorded_saved_admission_counts"]["hia_compiler_invocations"], 124)
        self.assertEqual(view["current_admission_readback_counts"]["new_hia_compiler_invocations"], 0)
        self.assertIs(view["historical_build_report_used"], False)
        self.assertEqual(view["executable"], args[0]["executable"])

    def test_old_report_is_not_promoted_by_object_count(self):
        args = fixture()
        args[0]["schema"] = "heptakernel.prepared-shared-vm-runtime-build.v1"
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_old_saved_receipt_schema_is_rejected(self):
        args = fixture()
        args[2]["schema"] = "heptakernel.prepared-heap-saved-replay.v1"
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_swapped_fresh_build_identity_is_rejected(self):
        args = fixture()
        args[2]["original_build_report"] = identity_data("other-build.json")
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_swapped_saved_identity_is_rejected(self):
        args = fixture()
        args[2]["admission_report"] = identity_data("other-admission.json")
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_changed_elf_or_loaded_text_is_rejected(self):
        for field in ("image", "linked"):
            with self.subTest(field=field):
                args = fixture()
                args[2]["executable"][field] = identity_data("different-" + field)
                with self.assertRaises(AssertionError):
                    provider.view_from_admitted(*args)
        args = fixture()
        args[0]["executable"]["executable_binding"]["images"][1]["native"][-1]["text_sha256"] = "f" * 64
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_incomplete_physical_binding_is_rejected(self):
        args = fixture()
        del args[2]["physical_binding"]["symbols"]["pml4"]
        with self.assertRaises((AssertionError, KeyError)):
            provider.view_from_admitted(*args)

    def test_readback_zero_counts_reject_boolean_and_nonzero(self):
        for key in provider.READBACK_ZERO_FIELDS:
            for value in (False, 1, None):
                with self.subTest(key=key, value=value):
                    args = fixture()
                    args[2][key] = value
                    with self.assertRaises(AssertionError):
                        provider.view_from_admitted(*args)

    def test_saved_actual_recompilation_cannot_be_erased(self):
        for key, value in (("hia_compiler_invocations", 0),
                           ("subject_compiler_invocations", 0),
                           ("native_gate_calls", 0), ("guest_executions", False)):
            with self.subTest(key=key):
                args = fixture()
                args[2]["recorded_execution_counts"][key] = value
                with self.assertRaises(AssertionError):
                    provider.view_from_admitted(*args)

    def test_unexecuted_runtime_or_default_credits_are_rejected(self):
        for key in ("runtime_qualified", "default_runtime_adopted",
                    "historical_full_build_reader_reexecuted"):
            with self.subTest(key=key):
                args = fixture()
                args[0][key] = True
                with self.assertRaises(AssertionError):
                    provider.view_from_admitted(*args)

    def test_missing_stack_or_unbound_metadata_is_rejected(self):
        args = fixture()
        args[0]["image_proofs"]["outer_stack_proof"] = None
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)
        args = fixture()
        args[0]["executable"]["executable_binding"]["complete_metadata"].pop()
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_each_strong_stack_gate_and_original_budget_are_required(self):
        for name in ("boot_stack_proof", "callback_stack_proof", "fault_stack_proof", "syscall_stack_proof"):
            for field, value in (("status", "FAIL"), ("return_addresses_included", False),
                                 ("required_stack_bytes", 257)):
                with self.subTest(name=name, field=field):
                    args = fixture()
                    args[0]["image_proofs"]["outer_stack_proof"][name][field] = value
                    with self.assertRaises(AssertionError):
                        provider.view_from_admitted(*args)

    def test_physical_binding_cannot_be_swapped_after_stack_admission(self):
        args = fixture()
        args[2]["physical_binding"]["symbols"]["system_context"] += 4096
        with self.assertRaises(AssertionError):
            provider.view_from_admitted(*args)

    def test_strict_json_rejects_duplicate_and_nonfinite_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e9999}'):
                path.write_bytes(raw)
                with self.assertRaises((AssertionError, ValueError)):
                    provider.read_json(path)

    def test_identity_rejects_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "original"
            original.write_bytes(b"same bytes do not authorize a link")
            link = root / "link"
            link.symlink_to(original)
            with self.assertRaises(AssertionError):
                provider.identity(link)
            link.unlink()
            os.link(original, link)
            with self.assertRaises(AssertionError):
                provider.identity(original)

class MatrixTests(unittest.TestCase):
    def test_original_full_matrix_has_34_guests_172_returns_and_196608_heap_bytes(self):
        cases = campaign.cases()
        self.assertEqual([row["board"] for row in cases], ["pc"] * 17 + ["q35"] * 17)
        self.assertEqual(sum(len(campaign.original_heap.oracle.stimulus(row)[0]) for row in cases), 172)
        definitions = {row["label"]: row for row in campaign.original_heap.oracle.definitions()}
        self.assertEqual(sum(definitions[row["scenario"]]["pages"] * 4096 for row in cases), 196608)
        self.assertEqual([row["block_size"] for row in cases], [1024] * 17 + [4096] * 17)
        self.assertEqual([row["ram_mib"] for row in cases], [64] * 17 + [32] * 17)

    def test_original_source_and_function_derivation_are_unmodified(self):
        result = campaign.function_binding()
        self.assertEqual(len(result["original_heap_sources"]), 10)
        self.assertIs(result["original_function_objects_replaced"], False)
        self.assertIs(result["original_module_globals_replaced"], False)

    def test_scope_refusals_do_not_depend_on_old_schema_reader(self):
        report = dict(old_prepared_guest_credit_inherited=False, old_runtime109_qualification_inherited=False,
            remote_original_build_reader_reexecuted=False, default_runtime_integrated=False,
            historical_runtime120_full_build_replay_claimed=False, full_linux_acceptance="HOLD")
        campaign.authority_scope(report)
        for key in tuple(report):
            bad = dict(report)
            bad[key] = "PASS" if key == "full_linux_acceptance" else True
            with self.subTest(key=key), self.assertRaises(AssertionError):
                campaign.verify_inputs(bad)

    def test_controls_retain_tail_full_return_prefix_and_refusal_offsets(self):
        view = provider.view_from_admitted(*fixture())
        rows = saved.specifications(dict(view=view))
        self.assertEqual(len(rows), 12)
        indexes = {row[0]: row for row in rows}
        self.assertEqual(indexes["heap-page-tail-guard"][3], 4095)
        self.assertEqual(indexes["full-syscall-return-record"][3], 512 + 3 * 160 + 112)
        self.assertEqual(indexes["copy-plan-prefix"][3], 0x100000 + 79512 + 40)
        self.assertEqual(indexes["refusal-preserved-cursor"][3], 0x100000 + 70112 + 400)

class ExecutionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.executable = self.root / "fixed-interpreter"
        self.executable.write_bytes(b"ordinary test bytes; never executed")
        self.reader = self.root / "reader.py"
        self.reader.write_text("data worker only")
        self.command = dict(executable=provider.identity(self.executable),
            reader=provider.identity(self.reader),
            argv=[str(self.executable), "-I", "-S", "-B", "-c", "fixed data worker"],
            cwd=str(ROOT))

    def event(self, guard, argv=None, cwd=None, env=None):
        guard.audit("subprocess.Popen", (str(self.executable), argv or self.command["argv"],
                                       cwd or self.command["cwd"], env))

    def test_no_unapproved_compiler_process_or_subject_library(self):
        guard = campaign.ExecutionGuard()
        with self.assertRaises(AssertionError):
            self.event(guard)
        for event, args in (("ctypes.dlopen", ("/tmp/subject.so",)),
                            ("ctypes.dlsym", (0, "native_subject")), ("os.system", ("cc x",))):
            with self.subTest(event=event), self.assertRaises(AssertionError):
                guard.audit(event, args)

    def test_one_exact_metadata_worker_is_counted_separately(self):
        guard = campaign.ExecutionGuard()
        marker = object()
        def call():
            self.event(guard)
            return marker
        self.assertIs(guard.call_data_reader(call, self.command), marker)
        self.assertEqual(guard.snapshot()["processes_by_role"], {"metadata-data-worker": 1})
        self.assertEqual(guard.snapshot()["hia_compiler_launches"], 0)
        self.assertEqual(guard.allowed, {})

    def test_metadata_worker_refuses_full_mode_changed_cwd_and_environment(self):
        for variant in ("script", "cwd", "environment"):
            guard = campaign.ExecutionGuard()
            def call():
                argv = list(self.command["argv"])
                if variant == "script":
                    argv[-1] += "\nworker_entry('full')"
                self.event(guard, argv=argv,
                    cwd="/other" if variant == "cwd" else None,
                    env={} if variant == "environment" else None)
            with self.subTest(variant=variant), self.assertRaises(AssertionError):
                guard.call_data_reader(call, self.command)
            self.assertEqual(guard.allowed, {})

    def test_zero_or_duplicate_metadata_launch_is_rejected(self):
        for count in (0, 2):
            guard = campaign.ExecutionGuard()
            def call():
                for _ in range(count):
                    self.event(guard)
            with self.subTest(count=count), self.assertRaises(AssertionError):
                guard.call_data_reader(call, self.command)

    def test_changed_interpreter_or_reader_is_rejected(self):
        for changed in (self.executable, self.reader):
            guard = campaign.ExecutionGuard()
            original = changed.read_bytes()
            changed.write_bytes(original + b"!")
            try:
                with self.subTest(path=changed.name), self.assertRaises(AssertionError):
                    guard.call_data_reader(lambda: self.event(guard), self.command)
            finally:
                changed.write_bytes(original)

    def test_repository_write_and_unbound_read_refused(self):
        guard = campaign.ExecutionGuard()
        source = ROOT / "tools/disk_init_prepared_runtime120_heap_provider_v1.py"
        with self.assertRaises(AssertionError):
            guard.audit("open", (str(source), "w", os.O_WRONLY | os.O_TRUNC))
        guard.configure({})
        with self.assertRaises(AssertionError):
            guard.audit("open", (str(source), "r", os.O_RDONLY))
        guard.configure({"provider": dict(path=str(source))})
        guard.audit("open", (str(source), "r", os.O_RDONLY))

    def test_source_alias_is_not_a_captured_path(self):
        guard = campaign.ExecutionGuard()
        source = ROOT / "tools/disk_init_prepared_runtime120_heap_provider_v1.py"
        link = self.root / "source-alias"
        link.symlink_to(source)
        guard.configure({"provider": dict(path=str(source))})
        with self.assertRaises(AssertionError):
            guard.audit("open", (str(link), "r", os.O_RDONLY))

    def test_direct_posix_spawn_has_no_general_escape(self):
        guard = campaign.ExecutionGuard()
        with self.assertRaises(AssertionError):
            guard.audit("os.posix_spawn", (str(self.executable), self.command["argv"], {}))
        def call():
            self.event(guard)
            with self.assertRaises(AssertionError):
                guard.audit("os.posix_spawn", (str(self.executable), self.command["argv"], {}))
            with self.assertRaises(AssertionError):
                guard.audit("os.posix_spawn", (str(self.executable), self.command["argv"], {}))
        guard.call_data_reader(call, self.command)

    def test_saved_replay_cannot_hide_fixture_or_guest_launch(self):
        guard = campaign.ExecutionGuard()
        for _ in range(2):
            guard.call_data_reader(lambda: self.event(guard), self.command)
        campaign.verify_replay_controller(guard, expected_metadata=2)
        guard.events.append(dict(role="fresh120-guest"))
        with self.assertRaises(AssertionError):
            campaign.verify_replay_controller(guard, expected_metadata=2)



class RepositorySourceImportTests(unittest.TestCase):
    def module(self, authority, root, name="source_only_probe"):
        spec = authority.find_spec(name, [str(root)])
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, spec.loader

    def fixture(self, root, text="VALUE = 731\n"):
        path = root / "source_only_probe.py"
        path.write_text(text)
        authority = provider.RepositorySourceImports(root)
        authority.bind({"source_only_probe.py": provider.identity(path, mode=True)})
        return path, authority

    def test_source_loader_ignores_corrupt_cache_and_leaves_it_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            cache = Path(importlib.util.cache_from_source(str(path)))
            cache.parent.mkdir()
            cache.write_bytes(b"not Python bytecode\x00" * 29)
            before = cache.read_bytes()
            module, loader = self.module(authority, root)
            self.assertEqual(module.VALUE, 731)
            self.assertIsNone(module.__cached__)
            self.assertEqual(cache.read_bytes(), before)
            self.assertEqual(authority.loaded[module.__name__], provider.identity(path, mode=True))

    def test_valid_forged_timestamp_cache_cannot_override_bound_source(self):
        import marshal
        import struct
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            cache = Path(importlib.util.cache_from_source(str(path)))
            cache.parent.mkdir()
            forged = compile("raise RuntimeError('FORGED CACHE EXECUTED')\n", str(path), "exec")
            header = importlib.util.MAGIC_NUMBER + struct.pack("<III", 0,
                int(path.stat().st_mtime) & 0xffffffff, path.stat().st_size & 0xffffffff)
            cache.write_bytes(header + marshal.dumps(forged))
            before = provider.identity(cache)
            module, loader = self.module(authority, root)
            self.assertEqual(module.VALUE, 731)
            self.assertEqual(provider.identity(cache), before)
            self.assertEqual(loader.get_code("source_only_probe").co_filename, str(path))

    def test_get_data_refuses_cache_path_without_reading_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            module, loader = self.module(authority, root)
            cache = Path(importlib.util.cache_from_source(str(path)))
            with self.assertRaisesRegex(AssertionError, "cache/data path"):
                loader.get_data(str(cache))
            self.assertEqual(loader.get_data(str(path)), path.read_bytes())

    def test_bytecode_only_module_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "source_only_probe.pyc").write_bytes(b"malformed-cache")
            authority = provider.RepositorySourceImports(root)
            authority.bind({})
            with self.assertRaisesRegex(AssertionError, "canonical .py"):
                authority.find_spec("source_only_probe", [str(root)])

    def test_unknown_source_is_rejected_before_module_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            unknown = root / "unbound_source_probe.py"
            unknown.write_text("raise RuntimeError('UNBOUND MODULE EXECUTED')\n")
            with self.assertRaisesRegex(AssertionError, "unbound repository Python"):
                authority.find_spec("unbound_source_probe", [str(root)])
            self.assertEqual(authority.loaded, {})

    def test_bound_source_sha_and_mode_changes_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            original = path.read_bytes()
            path.write_bytes(b"VALUE = 732\n")
            with self.assertRaisesRegex(AssertionError, "source identity changed"):
                self.module(authority, root)
            path.write_bytes(original)
            mode = path.stat().st_mode & 0o777
            path.chmod(mode ^ 0o100)
            with self.assertRaisesRegex(AssertionError, "source identity changed"):
                self.module(authority, root)
            path.chmod(mode)
            self.assertEqual(self.module(authority, root)[0].VALUE, 731)

    def test_source_mutation_during_execution_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root,
                "from pathlib import Path\nPath(__file__).write_text('VALUE = 0\\n')\n")
            with self.assertRaisesRegex(AssertionError, "changed during execution"):
                self.module(authority, root)
            self.assertEqual(authority.loaded, {})

    def test_source_authority_cannot_be_rebound_or_escape_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, authority = self.fixture(root)
            with self.assertRaisesRegex(AssertionError, "cannot change after freeze"):
                authority.bind({})
            with self.assertRaises(AssertionError):
                authority.source(ROOT / "tools/disk_init_prepared_runtime120_heap_provider_v1.py")
            self.assertEqual(self.module(authority, root)[0].VALUE, 731)

    def test_repository_cache_rejection_does_not_exempt_unknown_sources(self):
        cache = ROOT / "tests/__pycache__/test_disk_boot_memory.cpython-forged.pyc"
        with self.assertRaisesRegex(AssertionError, "bytecode caches"):
            provider.SOURCE_IMPORTS.reject_bytecode("open", (str(cache), "rb", os.O_RDONLY))
        guard = campaign.ExecutionGuard()
        guard.configure({})
        with self.assertRaisesRegex(AssertionError, "unbound repository source"):
            guard.audit("open", (str(ROOT / "tests/unknown-source.py"), "rb", os.O_RDONLY))

    def test_recorded_import_receipt_rejects_bytecode_authority(self):
        receipt = dict(policy=provider.RepositorySourceImports.POLICY, bound=True,
                       repository_bytecode_cache_authoritative=True, modules={})
        with self.assertRaises(AssertionError):
            provider.verify_import_receipt(receipt, {})


class ColdSavedSourceTests(unittest.TestCase):
    def test_complete_saved_preflight_from_unwarmed_import_state(self):
        if COLD_SOURCE_PREFLIGHT is None:
            self.skipTest("--cold-source-preflight runs this check in a separate cold interpreter")
        for name in ("check_saved_disk_init_prepared_runtime120_v1",
                     "test_disk_boot_memory", "test_x86_ext2_dir_emit"):
            self.assertNotIn(name, sys.modules, name + " was already warmed outside the saved entry")
        snapshot = provider.read_json(COLD_SOURCE_PREFLIGHT)
        self.assertEqual(snapshot["schema"], "heptakernel.fresh120-heap-source-preflight.v1")
        before = provider.identity(COLD_SOURCE_PREFLIGHT)
        guard = campaign.ExecutionGuard().install()
        guard.configure(snapshot["source_inputs"])
        campaign.verify_source_inputs(snapshot)
        self.assertEqual(provider.identity(COLD_SOURCE_PREFLIGHT), before)
        self.assertEqual(guard.events, [])
        for name in ("check_saved_disk_init_prepared_runtime120_v1",
                     "test_disk_boot_memory", "test_x86_ext2_dir_emit"):
            module = sys.modules[name]
            self.assertIsInstance(module.__loader__, provider.RepositorySourceLoader)
            self.assertIsNone(module.__cached__)
            self.assertEqual(provider.SOURCE_IMPORTS.loaded[name],
                snapshot["source_inputs"][Path(module.__file__).relative_to(ROOT).as_posix()])
        self.assertTrue(provider.SOURCE_IMPORTS.receipt()["bound"])


class ZQualificationLoadingTests(unittest.TestCase):
    # The audit hook is permanent; install it after synthetic tempfile cleanup.
    @classmethod
    def setUpClass(cls):
        if ACTUAL_BUILD is None or ACTUAL_QEMU is None:
            raise unittest.SkipTest("--build-report and --qemu-runtime enable actual loading-order checks")
        importlib.import_module("check_saved_disk_init_prepared_runtime120_v1")
        campaign.function_binding()
        cls.before = provider.source_inputs(ACTUAL_BUILD)
        cls.after = campaign.prepare_source_inputs(ACTUAL_BUILD, ACTUAL_QEMU)
        cls.required_data = set([
        "compatibility/native-ext2-dir-linear-abi.json",
        "compatibility/native-ext2-dir-linear-fixture-lock.json",
        "compatibility/native-ext2-dir-snapshot-abi.json",
        "compatibility/native-ext2-dir-snapshot-fixture-lock.json",
        "compatibility/native-ext2-dir-snapshot-linux-lock.json",
        "compatibility/native-linux-dirent64-batch-abi.json",
        "compatibility/native-linux-dirent64-batch-linux-source-lock.json",
        "src/ext2_dir_linear.hepta",
        "src/ext2_dir_snapshot.hepta",
        "src/linux_dirent64_batch.hepta",
        "tests/fixtures/ext2_dir_linear_images.tar.xz",
        "tests/fixtures/ext2_dir_snapshot_reference.tar.xz",
        "tests/fixtures/x86_ext2_dir_emit.S",
        "tests/fixtures/x86_ext2_dir_emit.ld"
])

    def test_pre_freeze_qemu_qualification_adds_the_complete_data_closure(self):
        self.assertEqual(set(self.after) - set(self.before), self.required_data)
        self.assertEqual(set(self.before) - set(self.after), set())
        for name in self.before:
            self.assertEqual(self.before[name], self.after[name])
        for name in self.required_data:
            self.assertEqual(provider.identity(ROOT / name, mode=True), self.after[name])

    def test_original_unknown_read_guard_refuses_each_missing_input(self):
        guard = campaign.ExecutionGuard()
        guard.configure(self.before)
        for name in sorted(self.required_data):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                guard.audit("open", (str(ROOT / name), "r", os.O_RDONLY))
        self.assertEqual(guard.sources, {row["path"] for row in self.before.values()})

    def test_warm_qemu_readback_and_source_discovery_stay_closed_under_guard(self):
        guard = campaign.ExecutionGuard().install()
        guard.configure(self.after)
        for _ in range(2):
            campaign.original_heap.retained.qemu_inputs(ACTUAL_QEMU)
            self.assertEqual(provider.source_inputs(ACTUAL_BUILD), self.after)
        if ACTUAL_QEMU_REPORT is not None:
            report = provider.read_json(ACTUAL_QEMU_REPORT)
            self.assertEqual(Path(report["qemu_qualification"]["runtime"]), ACTUAL_QEMU)
            campaign.original_heap.retained.verify_qemu(report["qemu_qualification"])
            self.assertEqual(provider.source_inputs(ACTUAL_BUILD), self.after)
        self.assertEqual(guard.events, [])
        self.assertEqual(guard.sources, {row["path"] for row in self.after.values()})

class SavedBoundaryTests(unittest.TestCase):
    def test_semantic_refusal_proves_original_observer_entry(self):
        def observer():
            raise AssertionError("semantic byte mismatch")
        result = saved.rejection_with_entry_probe(observer, observer, 1)
        self.assertTrue(result["semantic_comparison_reached"])
        self.assertEqual(result["original_observer_entries"], 1)

    def test_preflight_refusal_cannot_count_as_semantic_control(self):
        def observer():
            raise AssertionError("never reached")
        def preflight():
            raise AssertionError("bad schema")
        with self.assertRaises(AssertionError):
            saved.rejection_with_entry_probe(preflight, observer, 1)
        self.assertIsNone(sys.getprofile())

    def test_accepted_mutation_and_double_observer_call_are_refused(self):
        def accepts():
            return None
        with self.assertRaises(AssertionError):
            saved.rejection_with_entry_probe(accepts, accepts, 1)
        def rejects():
            raise AssertionError("semantic rejection")
        def twice():
            try:
                rejects()
            except AssertionError:
                pass
            rejects()
        with self.assertRaises(AssertionError):
            saved.rejection_with_entry_probe(twice, rejects, 1)
        self.assertIsNone(sys.getprofile())

    def test_transport_refusal_has_no_semantic_credit(self):
        def observer():
            raise AssertionError("observer")
        def transport():
            raise AssertionError("forbidden drive")
        result = saved.rejection_with_entry_probe(transport, observer, 0)
        self.assertIs(result["semantic_comparison_reached"], False)

    def test_mutation_changes_only_requested_last_byte_and_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "original.bin"
            raw = bytes((i * 37 + 11) & 255 for i in range(4096))
            original.write_bytes(raw)
            result = dict(machine=dict(dumps={"heap": dict(file=provider.identity(original), bytes=4096)}))
            output = root / "control"
            output.mkdir()
            receipt = saved.mutate_dump(result, "heap", 4095, output)
            mutated = (output / "heap.bin").read_bytes()
            self.assertEqual(original.read_bytes(), raw)
            self.assertEqual([i for i, (a, b) in enumerate(zip(raw, mutated)) if a != b], [4095])
            self.assertEqual(mutated[-1], raw[-1] ^ 1)
            self.assertTrue(receipt["artifact_identities_refreshed"])
            self.assertEqual(result["machine"]["dumps"]["heap"]["file"], provider.identity(output / "heap.bin"))
            with self.assertRaises(FileExistsError):
                saved.mutate_dump(result, "heap", 4095, output)

class ActualMetadataTests(unittest.TestCase):
    def test_actual_build_and_all_542_source_identities_remain_frozen(self):
        if ACTUAL_BUILD is None:
            self.skipTest("optional --build-report enables actual original metadata checks")
        built = provider.read_json(ACTUAL_BUILD)
        provider.validate_fresh_build(built)
        self.assertEqual(len(built["source_inputs"]), 542)
        for name, row in built["source_inputs"].items():
            self.assertEqual(provider.identity(ROOT / name), row)
        for key in ("observer", "image", "linked", "linker"):
            self.assertEqual(provider.identity(Path(built["executable"][key]["path"])),
                             built["executable"][key])
        selected = provider.source_inputs(ACTUAL_BUILD)
        self.assertTrue(set(built["source_inputs"]) <= set(selected))
        self.assertTrue(set(provider.CONTROL_FILES) <= set(selected))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--qemu-runtime", type=Path)
    parser.add_argument("--qemu-qualification-report", type=Path)
    parser.add_argument("--write-source-preflight", type=Path)
    parser.add_argument("--cold-source-preflight", type=Path)
    args, remaining = parser.parse_known_args()
    ACTUAL_BUILD = args.build_report.resolve(strict=True) if args.build_report else None
    ACTUAL_QEMU = args.qemu_runtime.resolve(strict=True) if args.qemu_runtime else None
    ACTUAL_QEMU_REPORT = args.qemu_qualification_report.resolve(strict=True) if args.qemu_qualification_report else None
    if ACTUAL_QEMU is not None:
        assert ACTUAL_BUILD is not None, "--qemu-runtime requires --build-report"
    if ACTUAL_QEMU_REPORT is not None:
        assert ACTUAL_QEMU is not None, "--qemu-qualification-report requires --qemu-runtime"
    COLD_SOURCE_PREFLIGHT = args.cold_source_preflight.resolve(strict=True) if args.cold_source_preflight else None
    if args.write_source_preflight:
        assert ACTUAL_BUILD and ACTUAL_QEMU and ACTUAL_QEMU_REPORT and not remaining
        output = args.write_source_preflight.absolute()
        assert not output.exists() and not output.is_relative_to(ROOT)
        output.mkdir(mode=0o700)
        original = provider.read_json(ACTUAL_QEMU_REPORT)
        original_identity = provider.identity(ACTUAL_QEMU_REPORT)
        sources = campaign.prepare_source_inputs(ACTUAL_BUILD, ACTUAL_QEMU)
        provider.freeze_sources(output, sources)
        guard = campaign.ExecutionGuard().install()
        guard.configure(sources)
        report = dict(schema="heptakernel.fresh120-heap-source-preflight.v1",
            output=str(output), build_report=provider.identity(ACTUAL_BUILD),
            qemu_qualification=original["qemu_qualification"], source_inputs=sources,
            repository_python_imports=provider.SOURCE_IMPORTS.receipt(),
            reference_qualification_report=original_identity,
            actual_guest_or_build_qualification=False,
            new_compiler_invocations=0, new_native_subject_calls=0, new_guest_executions=0)
        campaign.verify_source_inputs(report)
        assert guard.events == []
        assert provider.identity(ACTUAL_QEMU_REPORT) == original_identity
        campaign.save(output / "report.json", report)
        print(json.dumps(dict(status="SOURCE_PREFLIGHT_PASS", report=provider.identity(output / "report.json"),
            source_files=len(sources), new_processes=0), sort_keys=True))
        raise SystemExit(0)
    if COLD_SOURCE_PREFLIGHT is not None:
        assert remaining == ["ColdSavedSourceTests", "-v"], "cold check must run before unrelated tests"
    unittest.main(argv=[sys.argv[0], *remaining])
