#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared compile-only binding for frozen read-only-input/u32 view components.

The supported signatures are (readbuf,mutbuf) and (readbuf,readbuf,mutbuf),
returning u32 with read/write/trap effects. No other result/effect contract is
qualified by this module. Only two locked compiler invocations and one system
linker invocation are implemented; subject images are never loaded or executed.
Component-specific ABI/source validation stays in the fixed entry wrapper.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
CORE = "tools/hia_linux_views_compile.py"
CORE_LOADED_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
PROFILE = "hepta.hia.program.link-views.v1"
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
COMPILER_BYTES = 810457
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
COMMON_FROZEN = {
    "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
    "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
    "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
    "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
    "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
}
SHARED_PATH = ROOT / "tools/hia_linux_scalar_compile.py"
SHARED_SHA = "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
if SHARED_PATH.is_symlink():
    raise SystemExit("frozen read-only scalar parser source is symbolic")
_SHARED_SOURCE_BYTES = SHARED_PATH.read_bytes()
if hashlib.sha256(_SHARED_SOURCE_BYTES).hexdigest() != SHARED_SHA:
    raise SystemExit("frozen read-only scalar parser source changed")
_shared_spec = importlib.util.spec_from_file_location(
    "_linux_views_readonly_helpers", SHARED_PATH)
if _shared_spec is None or _shared_spec.loader is None:
    raise SystemExit("read-only helper loader unavailable")
_helpers = importlib.util.module_from_spec(_shared_spec)
sys.modules[_shared_spec.name] = _helpers
# Execute only the already hashed Python tooling bytes; a .pyc is never consulted.
exec(compile(_SHARED_SOURCE_BYTES, str(SHARED_PATH), "exec",
             dont_inherit=True, optimize=0), _helpers.__dict__)
if _helpers.ROOT != ROOT:
    raise SystemExit("read-only helper root mismatch")
need = _helpers.need
sha = _helpers.sha
git_blob = _helpers.git_blob
file_bytes = _helpers.file_bytes
identity = _helpers.identity
inventory_tree = _helpers.inventory_tree
copy_snapshot = _helpers.copy_snapshot
json_write = _helpers.json_write
parse_elf = _helpers.parse_elf
ELF_HEADER = _helpers.ELF_HEADER
SECTION = _helpers.SECTION
SYMBOL = _helpers.SYMBOL
NAMES = _helpers.NAMES
NO_EXECUTION = dict(
    subject_entries_executed=0, native_prelink_entries_executed=0,
    native_libraries_loaded=0, guest_executions=0, privileged_executions=0,
    runtime_activation=False, shared_vm_integrated=False,
    physical_effects_qualified=False, native_prelink_admission_qualified=False,
    execution_semantics_qualified=False, full_runtime_stack_qualified=False,
    full_linux_acceptance="HOLD", full_hia_rewrite_complete=False,
)


def _relative_path(value):
    need(type(value) is str and value and "\\" not in value and "\x00" not in value,
         "component path type")
    path = Path(value)
    need(not path.is_absolute() and path.as_posix() == value
         and all(part not in ("", ".", "..") for part in path.parts),
         "component path must be canonical and relative")
    return path


@dataclass(frozen=True)
class FrozenViewsComponent:
    schema: str
    checker: str
    workflow: str
    source: str
    abi: str
    proof: str
    export: str
    source_bytes: int
    source_sha256: str
    parameters: tuple[int, ...]
    local_source_call_sites: int
    frozen_inputs: tuple[tuple[str, str], ...]
    checker_loaded_sha256: str

    def __post_init__(self):
        need(type(self.schema) is str and re.fullmatch(r"heptakernel\.[a-z0-9.-]+-compile\.v1", self.schema),
             "compile receipt schema")
        for value in (self.checker, self.workflow, self.source, self.abi, self.proof):
            _relative_path(value)
        need(self.checker.startswith("tools/") and self.checker.endswith("_compile.py")
             and self.workflow.startswith(".github/workflows/") and self.workflow.endswith(".yml"),
             "fixed checker/workflow paths")
        need(self.source.startswith("src/") and self.source.endswith(".hepta")
             and self.abi.startswith("compatibility/") and self.abi.endswith("-abi.json")
             and self.proof.startswith("compatibility/") and self.proof.endswith("-static-proof.json"),
             "fixed source/ABI/proof paths")
        need(type(self.export) is str and re.fullmatch(r"native_[A-Za-z0-9_]+", self.export)
             and len(self.export.encode("ascii")) <= 128, "one ordinary export name")
        need(type(self.source_bytes) is int and self.source_bytes > 0,
             "positive original source byte count")
        for value in (self.source_sha256, self.checker_loaded_sha256):
            need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value),
                 "complete source/checker SHA256")
        need(type(self.parameters) is tuple and self.parameters in ((6, 7), (6, 6, 7))
             and all(type(value) is int for value in self.parameters),
             "only retained read-only-input/single-mutable-output views are supported")
        need(type(self.local_source_call_sites) is int and 0 <= self.local_source_call_sites <= 8192,
             "bounded local source call count")
        need(type(self.frozen_inputs) is tuple, "immutable frozen input inventory")
        for row in self.frozen_inputs:
            need(type(row) is tuple and len(row) == 2, "frozen input row type")
            _relative_path(row[0])
            need(type(row[1]) is str and re.fullmatch(r"[0-9a-f]{40}", row[1]),
                 "frozen input git blob")
        frozen = dict(self.frozen_inputs)
        need(len(frozen) == len(self.frozen_inputs)
             and tuple(sorted(self.frozen_inputs)) == self.frozen_inputs,
             "unique sorted frozen input inventory")
        need(all(frozen.get(path) == expected for path, expected in COMMON_FROZEN.items()),
             "shared compiler/parser/lock dependencies cannot be replaced")
        need({self.source, self.abi, self.proof, CORE} <= set(frozen),
             "original source, ABI, proof, and shared views core must be frozen")
        need(self.checker not in frozen and self.workflow not in frozen,
             "entry/workflow use complete initial/final inventory, not self-referential hashes")


def _component(component):
    need(type(component) is FrozenViewsComponent, "exact frozen borrowed-view descriptor required")


def source_paths(component):
    _component(component)
    return tuple(ROOT / relative for relative in
                 sorted({*(path for path, _ in component.frozen_inputs),
                         component.checker, component.workflow}))


def frozen_source_binding(component):
    _component(component)
    frozen = dict(component.frozen_inputs)
    rows = {}
    for path in source_paths(component):
        relative = path.relative_to(ROOT).as_posix()
        row = identity(path)
        if relative in frozen:
            need(row["git_blob"] == frozen[relative], "reviewed input changed: " + relative)
        rows[relative] = row
    need(rows[component.checker]["sha256"] == component.checker_loaded_sha256,
         "entry source changed after its pre-import byte snapshot")
    need(rows[CORE]["sha256"] == CORE_LOADED_SHA256
         and rows[CORE]["path"] == str(Path(__file__).resolve()),
         "shared views core differs from the bytes loaded")
    need(rows["tools/hia_linux_scalar_compile.py"]["sha256"] == SHARED_SHA,
         "loaded read-only scalar parser changed")
    raw = file_bytes(ROOT / component.source)
    need(len(raw) == component.source_bytes and sha(raw) == component.source_sha256,
         "whole original HIA source identity")
    need(raw.startswith(("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports("
                         + component.export + ")\n").encode("ascii")),
         "one original borrowed-view export")
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-views-toolchain-lock.json"))
    need(lock["profile"] == PROFILE and lock["compiler_sha256"] == COMPILER_SHA
         and lock["compiler_bytes"] == COMPILER_BYTES
         and lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
         and lock["metadata_contract"] == 1, "unchanged released borrowed-view compiler lock")
    linux = json.loads(file_bytes(ROOT / "compatibility/linux-source-lock.json"))
    need(linux["linux"]["commit"] == LINUX_COMMIT, "unchanged pinned Linux source baseline")
    return rows, raw

def inspect_object(component, raw):
    """Check the complete closed-one-export layout of the locked producer."""
    _component(component)
    obj = parse_elf(raw)
    sections = obj["sections"]
    need(list(sections) == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                           ".note.GNU-stack", ".rela.text", ".hia.abi"], "canonical sections")
    text = sections[".text"]["data"]
    need(text, "empty text")
    symbols_at = (64 + len(text) + 7) & ~7
    strings = b"\0" + component.export.encode("ascii") + b"\0"
    strings_at = symbols_at + 72
    names_at = strings_at + len(strings)
    abi_at = (names_at + len(NAMES) + 7) & ~7
    headers_at = abi_at + 352
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + b"\0" * 9,
        1, 62, 1, 0, 0, headers_at, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header, "canonical ELF header")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, len(text), 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(NAMES), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, abi_at, 0, 2, 1, 8, 24),
        (60, 1, 0, 0, abi_at, 352, 0, 0, 8, 0),
    ]
    need(obj["rows"] == expected_rows, "canonical section fields")
    need(raw[64 + len(text):symbols_at] == b"\0" * (symbols_at - 64 - len(text)), "text padding")
    need(raw[names_at + len(NAMES):abi_at] == b"\0" * (abi_at - names_at - len(NAMES)), "metadata padding")
    need(sections[".strtab"]["data"] == strings and sections[".shstrtab"]["data"] == NAMES, "canonical string tables")
    symbols_raw = sections[".symtab"]["data"]
    need(symbols_raw[:48] == b"\0" * 24 + SYMBOL.pack(0, 3, 0, 1, 0, 0), "canonical local symbols")
    name, info, other, section, value, size = SYMBOL.unpack_from(symbols_raw, 48)
    need((name, info, other, section) == (1, 18, 0, 1), "single export symbol")
    need(size > 0 and value <= len(text) and size <= len(text) - value, "export text span")
    metadata = sections[".hia.abi"]["data"]
    record = struct.pack("<5Q", 2, len(component.export), len(component.parameters), 3, 14)
    record += struct.pack("<16Q", *(list(component.parameters) + [0] * (16 - len(component.parameters))))
    record += component.export.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 1)
    expected_metadata = b"HIALVW01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete borrowed-view ABI metadata")
    return obj, dict(magic="HIALVW01", version=1, records=1, metadata_bytes=352,
        export=component.export, kind=2, parameters=list(component.parameters), result=3, effects=14,
        register_words=2 * len(component.parameters), contract=1,
        symbol_index=2, metadata_call_sites=0, local_source_call_sites=component.local_source_call_sites,
        imports=0, external_relocations=0,
        complete_metadata_compared=True, complete_canonical_object_layout_checked=True,
        text_bytes=len(text), text_sha256=sha(text), metadata_sha256=sha(metadata),
        export_offset=value, export_bytes=size)

def inspect_link(component, original, raw):
    _component(component)
    linked = parse_elf(raw)
    h, sections = linked["header"], linked["sections"]
    need(h[1] == 3 and h[4] == 0 and h[7] == 0, "analysis ELF type/entry")
    need(h[10] > 0 and h[9] == 56 and h[5] + 56 * h[10] <= len(raw), "program headers")
    stacks = []
    for index in range(h[10]):
        segment = struct.unpack_from("<IIQQQQQQ", raw, h[5] + index * 56)
        need(segment[2] <= len(raw) and segment[5] <= len(raw) - segment[2], "segment file bounds")
        need(segment[5] <= segment[6], "segment file/memory sizes")
        if segment[0] == 0x6474e551:
            stacks.append(segment)
            need(segment[1] & 1 == 0, "executable GNU stack")
    need(len(stacks) == 1, "one GNU stack declaration")
    for name, section in sections.items():
        row = section["row"]
        if row[2] & 4:
            need(name == ".text", "unexpected executable section")
        if row[1] in (4, 9):
            need(row[5] == 0, "unexpected linked relocation")
        if row[1] == 6:
            need(row[5] % 16 == 0, "dynamic table stride")
            for at in range(0, row[5], 16):
                tag, value = struct.unpack_from("<qQ", section["data"], at)
                need(tag not in (1, 12, 13, 25, 26, 32), "dynamic dependency or hook")
    original_text = original["sections"][".text"]["data"]
    original_abi = original["sections"][".hia.abi"]["data"]
    need(sections[".text"]["data"] == original_text, "whole linked text differs")
    need(sections[".hia.abi"]["data"] == original_abi, "whole linked ABI differs")
    exports = []
    for table_name, symbols in linked["symbols"].items():
        for index, symbol in enumerate(symbols):
            if index:
                need(symbol["section"] != 0, "undefined linked symbol")
            if symbol["name"] == component.export:
                need(symbol["info"] == 18 and symbol["other"] == 0, "linked export binding")
                need(symbol["section"] == sections[".text"]["index"], "linked export section")
                original_symbol = original["symbols"][".symtab"][2]
                need(symbol["value"] == sections[".text"]["address"] + original_symbol["value"], "linked export address")
                need(symbol["size"] == original_symbol["size"], "linked export size")
                exports.append(table_name)
    need(sorted(exports) == [".dynsym", ".symtab"], "linked export tables")
    return dict(
        original_complete_text_bytes=len(original_text),
        original_complete_text_sha256=sha(original_text),
        linked_complete_text_sha256=sha(sections[".text"]["data"]),
        complete_text_identical=True, complete_abi_identical=True,
        complete_abi_bytes=len(original_abi), complete_abi_sha256=sha(original_abi),
        permitted_text_relocation_changes=0, undefined_symbols=[],
        external_runtime_dependencies=[], elf_type="ET_DYN",
        entry_address=0, exported_symbol=component.export,
        original_export_offset=original["symbols"][".symtab"][2]["value"],
        linked_export_address=sections[".text"]["address"] + original["symbols"][".symtab"][2]["value"],
        nonexecutable_stack=True, subject_image_loaded=False,
    )

def command(output, label, argv, report, *, stdin=None, env=None):
    """Run a compiler/linker tool, retaining its original output on failure."""
    row = dict(label=label, argv=list(map(str, argv)), cwd=str(output),
               environment=env, stdin_sha256=None if stdin is None else sha(stdin),
               stdin_bytes=0 if stdin is None else len(stdin), started=False)
    report.setdefault("commands", []).append(row)
    try:
        row["started"] = True
        done = subprocess.run(row["argv"], input=stdin, cwd=output, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        stdout, stderr = done.stdout, done.stderr
        row["exit_code"] = done.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
        row["timed_out"] = True
        row["exit_code"] = None
    except OSError:
        row["started"] = False
        raise
    (output / (label + ".stdout")).write_bytes(stdout)
    (output / (label + ".stderr")).write_bytes(stderr)
    row["stdout"] = identity(output / (label + ".stdout"))
    row["stderr"] = identity(output / (label + ".stderr"))
    need(row["exit_code"] == 0, label + " failed; original output retained")
    return stdout, row

def build(component, output, views_directory, report):
    _component(component)
    output = Path(output).resolve()
    views_directory = Path(views_directory).resolve(strict=True)
    need(not output.exists(), "output must be a fresh directory")
    need(not output.is_relative_to(views_directory) and not views_directory.is_relative_to(output),
         "output overlaps views compiler directory")
    output.mkdir(parents=True, exist_ok=False)
    report["output"] = str(output)
    sources, source = frozen_source_binding(component)
    report["source_inputs"] = sources
    report["source_input_paths"] = list(sources)
    report["compiler_profile"] = PROFILE
    report["readonly_helper_source"] = sources["tools/hia_linux_scalar_compile.py"]
    need(report["readonly_helper_source"]["sha256"] == SHARED_SHA, "loaded pure helper source")
    report["views_compile_core_source"] = sources[CORE]
    report["checker_source"] = sources[component.checker]
    need(sources[CORE]["path"] == str(Path(__file__).resolve()), "shared views core source path")
    compiler_inputs = inventory_tree(views_directory)
    need(compiler_inputs, "empty compiler inventory")
    report["compiler_inputs"] = compiler_inputs
    report["views_compiler_directory"] = str(views_directory)
    bootstrap_path = ROOT / "tools/bootstrap_hia_link_views.py"
    bootstrap_source = file_bytes(bootstrap_path)
    need(git_blob(bootstrap_source) == COMMON_FROZEN["tools/bootstrap_hia_link_views.py"],
         "bootstrap Python source before loading")
    spec = importlib.util.spec_from_file_location(
        "linux_bounded_views_locked_bootstrap", bootstrap_path)
    need(spec is not None and spec.loader is not None, "bootstrap loader")
    bootstrap = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bootstrap
    exec(compile(bootstrap_source, str(bootstrap_path), "exec",
                 dont_inherit=True, optimize=0), bootstrap.__dict__)
    report["compiler_qualification"] = bootstrap.validate_compiler(views_directory)
    report["verified_project_python_module_sources"] = {
        relative: sources[relative] for relative in
        (CORE, "tools/hia_linux_scalar_compile.py", "tools/bootstrap_hia_link_views.py")}
    report["project_dependency_modules_loaded_from_verified_bytes"] = True
    compiler = views_directory / "compiler-rebuilt-2"
    need(identity(compiler)["sha256"] == COMPILER_SHA and identity(compiler)["bytes"] == COMPILER_BYTES,
         "qualified views compiler")
    need(report["compiler_qualification"]["compiler_sha256"] == COMPILER_SHA, "bootstrap compiler identity")
    linker_name = shutil.which("ld")
    need(linker_name is not None, "ld unavailable")
    linker = Path(linker_name).resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    tools = dict(views_compiler=identity(compiler), linker=identity(linker), python=identity(python))
    report["tools"] = tools
    report["host_runtime"] = dict(python_version=sys.version,
        platform=sys.platform, compiler_environment=dict(PATH=""),
        tool_runtime_is_external_to_subject=True)
    report["source_snapshots"] = {}
    for relative, row in sources.items():
        saved = copy_snapshot(row["path"], output / "inputs/source" / relative)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "source snapshot identity")
        report["source_snapshots"][relative] = saved
    report["compiler_snapshots"] = {}
    for relative, row in compiler_inputs.items():
        saved = copy_snapshot(row["path"], output / "inputs/views-compiler" / relative)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "compiler snapshot identity")
        report["compiler_snapshots"][relative] = saved
    report["tool_snapshots"] = {}
    for name, row in tools.items():
        saved = copy_snapshot(row["path"], output / "inputs/tools" / name)
        need(saved["sha256"] == row["sha256"] and saved["bytes"] == row["bytes"], "tool snapshot identity")
        report["tool_snapshots"][name] = saved
    compiled = []
    report["compile_runs"] = []
    report["compiler_invocation_attempts"] = 0
    for index in (1, 2):
        report["compiler_invocation_attempts"] += 1
        raw, row = command(output, "compile-" + str(index), [compiler], report,
                           stdin=source, env={"PATH": ""})
        inspect_object(component, raw)
        compiled.append(raw)
        report["compile_runs"].append(row)
        report["native_compilations"] += 1
    need(compiled[0] == compiled[1], "two complete compiler outputs differ")
    object_path = output / "original.o"
    object_path.write_bytes(compiled[0])
    object_path.chmod(0o600)
    original, metadata = inspect_object(component, compiled[0])
    report["metadata"] = metadata
    report["identical_empty_PATH_compiles"] = 2
    report["original_object"] = identity(object_path)
    report["object_inventory"] = {"original.o": identity(object_path)}
    linked_path = output / "analysis.elf"
    _, link_command = command(output, "link", [
        linker, "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
        "-e", "0", "-o", linked_path, object_path], report, env={"PATH": "", "LC_ALL": "C"})
    linked_path.chmod(0o600)
    report["link_command"] = link_command
    report["text_binding"] = inspect_link(component, original, file_bytes(linked_path))
    report["analysis_elf"] = identity(linked_path)
    need(report["analysis_elf"]["mode"] & 0o111 == 0, "analysis artifact executable mode")
    need(file_bytes(object_path) == compiled[0], "original object changed during linking")
    need(frozen_source_binding(component)[0] == sources, "source inputs changed")
    need(inventory_tree(views_directory) == compiler_inputs, "compiler inventory changed")
    need(bootstrap.validate_compiler(views_directory) == report["compiler_qualification"],
         "compiler qualification changed")
    need({key: identity(row["path"]) for key, row in tools.items()} == tools, "tool inputs changed")
    for collection in ("source_snapshots", "compiler_snapshots", "tool_snapshots"):
        for row in report[collection].values():
            need(identity(row["path"]) == row, "retained input changed")
    need(identity(object_path) == report["original_object"], "object readback")
    need(identity(linked_path) == report["analysis_elf"], "linked analysis readback")
    need(inspect_link(component, inspect_object(component, file_bytes(object_path))[0], file_bytes(linked_path)) == report["text_binding"],
         "complete static binding readback")
    for row in report["commands"]:
        for stream in ("stdout", "stderr"):
            need(identity(row[stream]["path"]) == row[stream], "original command stream changed")
    report["command_streams_reread_unchanged"] = True
    report["complete_input_readback"] = True
    report["complete_source_inventory_rechecked"] = True
    report["complete_compiler_inventory_rechecked"] = True
    report["complete_artifact_inventory_rechecked"] = True
    report["artifact_inventory"] = inventory_tree(output, exclude=("report.json",))
    need(inventory_tree(output, exclude=("report.json",)) == report["artifact_inventory"], "artifact inventory changed")
    report["artifact_inventory_excludes"] = ["report.json"]
    report["status"] = "PASS"
    return report
