#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a fresh120 saved admission to the unchanged prepared heap observers."""
from __future__ import annotations
import hashlib
import importlib
import importlib.machinery
import json
import math
import os
from pathlib import Path
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh prepared heap admission requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

SCHEMA = "heptakernel.prepared-runtime120-fresh-heap-provider.v1"
BUILD_SCHEMA = "heptakernel.prepared-runtime120-fresh-build.v1"
ADMISSION_SCHEMA = "heptakernel.prepared-runtime120-saved-admission.v1"
ORIGINAL_PINS = {
    "tests/disk_init_prepared_heap_reference_v1.py": [
        10353,
        "44f83cf4aa5088524c50aef508301a421f6d55970c39d53af9b74825b9b996c0"
    ],
    "tests/disk_init_prepared_heap_program_v1.py": [
        6634,
        "581dfc64e37c4d0aaf953534caeade7c1d9afa4df0cdbaa4df2ff0696b00c4c5"
    ],
    "tests/disk_init_prepared_heap_observer_helpers_v1.py": [
        9063,
        "5dcf5e9590c6d2f679feb5e4cf0e1e18df0b6c743b1f87cec93cc65315c016d0"
    ],
    "tests/disk_init_prepared_heap_observer_v1.py": [
        36544,
        "773f6d5db3d21431a21893783e3d5a4a5255891ac1f5877cef3854064b10edd9"
    ],
    "tests/test_disk_init_prepared_heap_reference_v1.py": [
        5869,
        "7b5815b367f47ed31bc2e1d4f9f6571a3a23a73cc095bcec9842f2a1f1b056da"
    ],
    "tests/test_disk_init_prepared_heap_replay_contract_v1.py": [
        7833,
        "109f0e36316f5e7734a973d4bacfe300c1d2f3209bfa65560174796e73deee4a"
    ],
    "tools/author_disk_init_prepared_heap_observer_v1.py": [
        3389,
        "dd41cd777d60b92eba5a6af172c3bb07021006d9cc233a411c8c38622571d64e"
    ],
    "tools/run_disk_init_prepared_heap_guest_v1.py": [
        9756,
        "f135aa861716de15185c843bb3196445fbc3085ed5c4bb97b0fab3cb75ef0102"
    ],
    "tools/check_disk_init_prepared_heap_saved_v1.py": [
        6272,
        "6f0c4c26c7dc635e9d93415078d4a2adbf4f04865d3f1fb1ecf985b8dd1abd89"
    ],
    "tools/disk_init_prepared_heap_replay_contract_v1.py": [
        5244,
        "7a639fad5f3ee69c0d70a41ee64aa53f3017447d55f5643e5c1452ec61d151fb"
    ]
}
CONTROL_FILES = (
    "tools/disk_init_prepared_runtime120_heap_provider_v1.py",
    "tools/run_disk_init_prepared_runtime120_heap_guest_v1.py",
    "tools/check_saved_disk_init_prepared_runtime120_heap_v1.py",
    "tests/test_disk_init_prepared_runtime120_heap_v1.py",
    "tools/check_saved_disk_init_prepared_runtime120_v1.py",
    "tests/disk_init_prepared_shared_vm_guest_observer_v1.py",
    "tests/disk_init_prepared_shared_vm_guest_observer_helpers_v1.py",
)
READBACK_ZERO_FIELDS = ("new_hia_compiler_invocations", "new_native_gate_calls",
                       "new_native_subject_calls", "new_guest_executions")

def identity(path, *, mode=False):
    path = Path(path)
    assert path.is_absolute() and path == path.resolve(strict=True)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        digest, count = hashlib.sha256(), 0
        while block := stream.read(1024**2):
            count += len(block)
            digest.update(block)
        after = os.fstat(stream.fileno())
    assert count == before.st_size
    assert all(getattr(before, field) == getattr(after, field) for field in
        ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    row = dict(path=str(path), bytes=count, sha256=digest.hexdigest())
    if mode:
        row["mode"] = stat.S_IMODE(before.st_mode)
    return row

class RepositorySourceLoader(importlib.machinery.SourceFileLoader):
    """Load one repository .py directly; bytecode paths never supply code."""
    def __init__(self, authority, fullname, path):
        super().__init__(fullname, str(path))
        self.authority = authority
        self.source_identity = None

    def get_data(self, path):
        assert Path(path) == Path(self.path), "repository cache/data path is not Python source"
        raw, row = self.authority.source(Path(self.path))
        return raw

    def get_code(self, fullname):
        assert fullname == self.name
        raw, self.source_identity = self.authority.source(Path(self.path))
        return compile(raw, self.path, "exec", dont_inherit=True, optimize=0)

    def exec_module(self, module):
        code = self.get_code(module.__name__)
        before = self.source_identity
        module.__cached__ = None
        try:
            exec(code, module.__dict__)
        finally:
            assert identity(Path(self.path), mode=True) == before, "Python source changed during execution"
        self.authority.record(module.__name__, before)


class RepositorySourceImports:
    """A repository-only finder with an immutable source authority after freeze."""
    POLICY = "repository .py only; exact source identity before and after execution"
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        self.bound = None
        self.loaded = {}
        self.installed = False

    def source(self, path):
        path = Path(path)
        assert path.is_absolute() and path == path.resolve(strict=True)
        assert path.is_relative_to(self.root) and path.suffix == ".py"
        if self.bound is not None:
            assert str(path) in self.bound, ("unbound repository Python module", str(path))
        before = identity(path, mode=True)
        if self.bound is not None:
            assert before == self.bound[str(path)], ("repository Python source identity changed", str(path))
        raw = path.read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == (before["bytes"], before["sha256"])
        assert identity(path, mode=True) == before
        return raw, before

    def record(self, name, row):
        if name in self.loaded:
            assert self.loaded[name] == row
        self.loaded[name] = dict(row)
        if self.bound is not None:
            assert self.bound.get(row["path"]) == row

    def bind(self, rows):
        bound = {}
        for row in rows.values():
            path = Path(row["path"])
            assert path.is_absolute() and path == path.resolve(strict=True)
            assert path.is_relative_to(self.root) and str(path) not in bound
            bound[str(path)] = dict(row)
        if self.bound is not None:
            assert bound == self.bound, "repository source authority cannot change after freeze"
        self.bound = bound
        self.verify_loaded()

    def verify_loaded(self):
        for row in self.loaded.values():
            assert identity(Path(row["path"]), mode=True) == row
            if self.bound is not None:
                assert self.bound.get(row["path"]) == row

    def find_spec(self, fullname, path=None, target=None):
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is None or spec.origin in (None, "built-in", "frozen"):
            return None
        source = Path(spec.origin).absolute()
        resolved = source.resolve(strict=False)
        if not (source.is_relative_to(self.root) or resolved.is_relative_to(self.root)):
            return None
        assert source == resolved and source.suffix == ".py", \
            ("repository import requires a canonical .py file", fullname, str(source))
        assert isinstance(spec.loader, importlib.machinery.SourceFileLoader)
        if self.bound is not None:
            assert str(source) in self.bound, ("unbound repository Python module", str(source))
        spec.loader = RepositorySourceLoader(self, fullname, source)
        return spec

    def reject_bytecode(self, event, args):
        if event != "open" or not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        path = Path(os.fsdecode(args[0])).absolute()
        if path.suffix in (".pyc", ".pyo"):
            resolved = path.resolve(strict=False)
            assert not (path.is_relative_to(self.root) or resolved.is_relative_to(self.root)), \
                ("repository bytecode caches are not authoritative inputs", str(path))

    def install(self):
        assert not self.installed
        assert self.root == ROOT, "only the explicit repository authority is installed"
        for name, module in tuple(sys.modules.items()):
            location = getattr(module, "__file__", None)
            if location and Path(location).resolve().is_relative_to(ROOT):
                assert name in ("__main__", __name__), \
                    ("repository module imported before source-only authority", name)
        sys.meta_path.insert(0, self)
        sys.addaudithook(self.reject_bytecode)
        self.installed = True
        return self

    def receipt(self):
        return dict(policy=self.POLICY, bound=self.bound is not None,
                    repository_bytecode_cache_authoritative=False,
                    modules={key: dict(value) for key, value in sorted(self.loaded.items())})


SOURCE_IMPORTS = RepositorySourceImports(ROOT).install()
from hia_python_imports import local_import_closure


def verify_import_receipt(receipt, rows):
    assert receipt["policy"] == RepositorySourceImports.POLICY
    assert receipt["bound"] is True and receipt["repository_bytecode_cache_authoritative"] is False
    modules = receipt["modules"]
    assert type(modules) is dict and "disk_init_prepared_runtime120_heap_provider_v1" in modules
    required = {"check_saved_disk_init_prepared_runtime120_v1", "test_disk_boot_memory",
                "run_disk_init_prepared_heap_guest_v1"}
    assert required <= set(modules)
    for name, row in modules.items():
        assert type(name) is str and name
        path = Path(row["path"])
        assert path.suffix == ".py" and path.is_relative_to(ROOT)
        assert rows[path.relative_to(ROOT).as_posix()] == row
    SOURCE_IMPORTS.verify_loaded()

def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, ("duplicate JSON field", key)
        result[key] = value
    return result

def finite(raw):
    value = float(raw)
    assert math.isfinite(value)
    return value

def reject_constant(raw):
    raise ValueError("Nonfinite JSON constant: " + raw)

def read_json(path):
    before = identity(path)
    raw = Path(path).read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == (before["bytes"], before["sha256"])
    value = json.loads(raw, object_pairs_hook=pairs, parse_float=finite, parse_constant=reject_constant)
    assert identity(path) == before
    return value

def validate_fresh_build(built):
    assert built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 120
    assert (built["ordinary_objects"], built["closed_terminal_objects"], built["special_objects"]) == (93, 19, 8)
    assert built["subject_compiler_invocations"] == 240 and built["hia_compiler_invocations"] == 244
    assert built["ordinary_gate_compiler_invocations"] == built["actual_native_gate_calls"] == 4
    assert built["runtime_subject_calls"] == built["guest_executions"] == 0
    for field in ("runtime_qualified", "default_runtime_adopted", "historical_builders_restored",
                  "historical_build_reports_rewritten", "historical_full_build_reader_reexecuted",
                  "historical_source_equivalence_claimed", "old_images_used_as_compile_inputs",
                  "static_component_execution_guards_modified", "mixed_profile_native_gate"):
        assert built[field] is False
    assert built["privileged_objects_in_ordinary_gates"] == 0
    for field in ("all_inputs_reread", "whole_original_text_bound",
                  "original_outer_stack_budgets_unchanged", "ordinary_admission_completed"):
        assert built[field] is True
    assert built["full_linux_acceptance"] == "HOLD"
    binding = built["executable"]["executable_binding"]
    assert binding["native_object_count"] == 120 and binding["native_relocations"] == 183
    assert binding["complete_native_text_bytes"] > 0 and len(binding["complete_metadata"]) == 14
    assert binding["all_native_bytes_bound"] is True and binding["actual_pt_load_bytes_checked"] is True
    assert binding["input_metadata_rewritten"] is False and binding["old_images_used_as_compile_inputs"] is False
    assert [row["bits"] for row in binding["images"]] == [64, 32]
    assert all(len(row["native"]) == 120 for row in binding["images"])
    assert binding["images"][0]["native"] == binding["images"][1]["native"]
    assert built["image_proofs"]["status"] == "PASS"
    for field in ("prepared_boot_binding", "prepared_memory_binding", "user_entry_binding",
                  "observer_allocated_bytes_binding", "outer_stack_proof"):
        assert type(built["image_proofs"][field]) is dict
    assert built["image_proofs"]["original_checkers_modified"] is False
    stack = built["image_proofs"]["outer_stack_proof"]
    assert stack["status"] == "PASS" and stack["native_object_count"] == 120
    for field in ("all_inputs_reread", "complete_outer_runtime_stack_proved",
                  "actual_capture_and_assembly_caller_debt_included",
                  "original_budgets_and_margin_unchanged"):
        assert stack[field] is True
    assert stack["original_checkers_modified"] is False
    for name in ("boot_stack_proof", "callback_stack_proof", "fault_stack_proof", "syscall_stack_proof"):
        gate = stack[name]
        assert gate["status"] == "PASS" and gate["return_addresses_included"] is True
        assert type(gate["required_stack_bytes"]) is int and gate["required_stack_bytes"] > 0
        assert type(gate["configured_stack_bytes"]) is int
        assert gate["required_stack_bytes"] <= gate["configured_stack_bytes"]

def view_from_admitted(built, build_identity, admission, saved_identity, reader_identity):
    """A new provider shape; no historical report or provider field is rewritten."""
    validate_fresh_build(built)
    assert admission["schema"] == ADMISSION_SCHEMA + ".readback" and admission["status"] == "PASS"
    assert admission["admission_report"] == saved_identity
    assert admission["original_build_report"] == build_identity
    assert admission["executable"] == built["executable"]
    for field in READBACK_ZERO_FIELDS:
        assert type(admission[field]) is int and admission[field] == 0
    physical = admission["physical_binding"]
    assert type(physical) is dict and type(physical["symbols"]) is dict
    symbols = physical["symbols"]
    for name in ("__kernel_start", "__kernel_end", "system_context", "pml4", "anon_context"):
        assert type(symbols[name]) is int and symbols[name] > 0
    assert symbols["__kernel_start"] < symbols["__kernel_end"]
    assert physical == built["image_proofs"]["outer_stack_proof"]["physical_binding"]
    counts = dict(subject_compiler_invocations=120, ordinary_gate_compiler_invocations=4,
        hia_compiler_invocations=124, native_gate_calls=4, runtime_subject_calls=0,
        guest_executions=0, privileged_objects_in_ordinary_gates=0)
    assert type(admission["recorded_execution_counts"]) is dict
    assert admission["recorded_execution_counts"] == counts
    assert all(type(admission["recorded_execution_counts"][key]) is int for key in counts)
    assert admission["runtime_qualified"] is False and admission["full_linux_acceptance"] == "HOLD"
    return dict(schema=SCHEMA, native_linked_object_count=120,
        executable=admission["executable"], physical_binding=physical,
        fresh_build_report=build_identity, fresh_saved_admission=saved_identity,
        admission_reader=reader_identity, admission_readback=admission,
        original_build_output=built["output"],
        recorded_build_counts={name: built[name] for name in (
            "subject_compiler_invocations", "ordinary_gate_compiler_invocations",
            "hia_compiler_invocations", "actual_native_gate_calls", "runtime_subject_calls", "guest_executions")},
        recorded_saved_admission_counts=admission["recorded_execution_counts"],
        current_admission_readback_counts={name: admission[name] for name in READBACK_ZERO_FIELDS},
        original_report_bytes_unchanged=True, fresh_build_images_used=True,
        historical_build_report_used=False, old_prepared_guest_credit_inherited=False,
        full_linux_acceptance="HOLD")

def build_view(build_path, saved_path, guard):
    build_path, saved_path = Path(build_path), Path(saved_path)
    before, saved_before = identity(build_path), identity(saved_path)
    built = read_json(build_path)
    assert Path(built["source_root"]) == ROOT
    assert Path(built["output"]) == build_path.parent
    reader = importlib.import_module("check_saved_disk_init_prepared_runtime120_v1")
    reader_path = Path(reader.__file__).resolve()
    assert reader_path == ROOT / "tools/check_saved_disk_init_prepared_runtime120_v1.py"
    reader_before = identity(reader_path)
    admitted = guard.call_data_reader(lambda: reader.read_admitted(saved_path),
        readback_command(build_path, saved_path))
    view = view_from_admitted(built, before, admitted, saved_before, reader_before)
    for field in ("observer", "linked", "image", "linker"):
        assert identity(Path(view["executable"][field]["path"])) == view["executable"][field]
    assert identity(build_path) == before and identity(saved_path) == saved_before
    assert identity(reader_path) == reader_before
    return view

def readback_command(build_path, saved_path):
    """The exact isolated Python data worker; full/gate mode is never allowed."""
    reader = importlib.import_module("check_saved_disk_init_prepared_runtime120_v1")
    reader_path = Path(reader.__file__).resolve()
    assert reader_path == ROOT / "tools/check_saved_disk_init_prepared_runtime120_v1.py"
    saved = read_json(saved_path)
    assert saved["schema"] == ADMISSION_SCHEMA and saved["status"] == "PASS"
    assert Path(saved["output"]) == Path(saved_path).parent
    script = reader.worker_source("data", Path(build_path), Path(saved_path).parent)
    python = identity(Path(sys.executable).resolve(strict=True))
    return dict(executable=python, argv=[python["path"], "-I", "-S", "-B", "-c", script],
                cwd=str(ROOT), reader=identity(reader_path))

def verify_view(view, build_path, saved_path):
    """Check unchanged admitted identities between the complete before/after reads."""
    assert identity(build_path) == view["fresh_build_report"]
    assert identity(saved_path) == view["fresh_saved_admission"]
    reader = ROOT / "tools/check_saved_disk_init_prepared_runtime120_v1.py"
    assert identity(reader) == view["admission_reader"]
    built, saved = read_json(build_path), read_json(saved_path)
    assert saved["schema"] == ADMISSION_SCHEMA and saved["status"] == "PASS"
    assert saved["original_build_report"] == view["fresh_build_report"]
    assert saved["executable"] == built["executable"] == view["executable"]
    assert saved["physical_binding"] == view["physical_binding"]
    assert saved["execution_counts"] == view["recorded_saved_admission_counts"]
    assert view_from_admitted(built, view["fresh_build_report"], view["admission_readback"],
        view["fresh_saved_admission"], view["admission_reader"]) == view
    for field in ("observer", "linked", "image", "linker"):
        assert identity(Path(view["executable"][field]["path"])) == view["executable"][field]

def protected_inputs(build_path, saved_path):
    built = read_json(build_path)
    return (Path(build_path).parent, Path(saved_path).parent,
            Path(built["profile_root"]).resolve(strict=True),
            Path(built["panoncall_compiler_dir"]).resolve(strict=True))

def original_source_binding():
    result = {}
    for name, wanted in ORIGINAL_PINS.items():
        row = identity(ROOT / name, mode=True)
        assert (row["bytes"], row["sha256"]) == tuple(wanted), ("original heap source changed", name)
        result[name] = row
    return result

def path_constants(value, seen=None):
    """Include immutable data paths held by the already imported original helpers."""
    if seen is None:
        seen = set()
    if isinstance(value, Path):
        if value.is_file():
            path = value.resolve(strict=True)
            if path.is_relative_to(ROOT):
                yield path
        return
    if type(value) not in (dict, list, tuple, set, frozenset):
        return
    if id(value) in seen:
        return
    seen.add(id(value))
    children = value.values() if type(value) is dict else value
    for child in children:
        yield from path_constants(child, seen)

def source_inputs(build_path):
    built = read_json(build_path)
    assert Path(built["source_root"]) == ROOT
    selected = {ROOT / name for name in (*CONTROL_FILES, *ORIGINAL_PINS)}
    for name, row in built["source_inputs"].items():
        path = ROOT / name
        assert path.resolve(strict=True).is_relative_to(ROOT)
        assert identity(path) == row
        selected.add(path)
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if not name:
            continue
        path = Path(name).resolve()
        if path.is_file() and path.is_relative_to(ROOT):
            selected.add(path)
            for value in tuple(vars(module).values()):
                selected.update(path_constants(value))
    selected |= local_import_closure(ROOT, [path for path in selected if path.suffix == ".py"])
    original_source_binding()
    return {path.relative_to(ROOT).as_posix(): identity(path, mode=True) for path in sorted(selected)}

def freeze_sources(output, rows):
    for name, row in rows.items():
        source = ROOT / name
        assert identity(source, mode=True) == row
        target = Path(output) / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as stream, target.open("xb") as sink:
            while block := stream.read(1024**2):
                sink.write(block)
            sink.flush()
            os.fchmod(sink.fileno(), row["mode"])
        copied = identity(target, mode=True)
        assert all(copied[key] == row[key] for key in ("bytes", "sha256", "mode"))
        assert identity(source, mode=True) == row

def verify_sources(output, rows):
    for name, row in rows.items():
        path = Path(name)
        assert not path.is_absolute() and path.as_posix() == name and ".." not in path.parts
        assert identity(ROOT / name, mode=True) == row
        copied = identity(Path(output) / "inputs" / name, mode=True)
        assert all(copied[key] == row[key] for key in ("bytes", "sha256", "mode"))
    original_source_binding()
