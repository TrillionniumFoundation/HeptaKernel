#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and inspect the unchanged scalar data-limit primitive without calling it.

Only the qualified compiler and system linker execute. No subject image is
loaded, no native prelink gate or subject entry is called, and no guest starts.
A PASS is compilation and static byte binding, not execution qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.linux-data-rlimit-compile.v1"
EXPORT = "native_linux_check_data_rlimit"
SOURCE = "src/linux_data_rlimit.hepta"
ABI = "compatibility/linux-data-rlimit-abi.json"
PROOF = "compatibility/linux-data-rlimit-static-proof.json"
COMPILER_SHA = "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"
SOURCE_SHA = "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
FROZEN = {
    SOURCE: "cf52520d9009ef40ffa6ebae8b4021a3a642f270",
    ABI: "fc6c86ad6656d093cadca9bbce75b5b03971b1d4",
    PROOF: "a773d247009bab0d0cc9129f7dfb80a7a1ff8145",
    "tools/author_linux_data_rlimit.py": "49712a0effe7d9109aa0a2d17bde2c52c1113634",
    "docs/linux-data-rlimit.md": "c20d167332e07a7569674203455d00f1c33fa484",
    "compatibility/hia-link-scalar-toolchain-lock.json": "2dc048e20e4c208c0eccb1bf280792bbc342ef08",
    "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
    "tools/bootstrap_hia_link_scalar.py": "40af5215a9a96202fe37c9ed48997266e6a50e5e",
    "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
    "docs/native-hia-scalar-link.md": "740b1343364c1261042d190feb98a0c408fc9d3f",
}
SOURCE_PATHS = tuple(sorted({
    *FROZEN, "tools/check_linux_data_rlimit_compile.py",
    ".github/workflows/native-hia-linux-data-rlimit.yml",
}))
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
NAMES = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
NO_EXECUTION = dict(
    subject_entries_executed=0, native_prelink_entries_executed=0,
    native_libraries_loaded=0, guest_executions=0, privileged_executions=0,
    runtime_activation=False, physical_effects_qualified=False,
    native_prelink_admission_qualified=False, execution_semantics_qualified=False,
    full_runtime_stack_qualified=False, full_linux_acceptance="HOLD",
    full_hia_rewrite_complete=False,
)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def source_paths():
    return tuple(ROOT / relative for relative in SOURCE_PATHS)


def file_bytes(path):
    path = Path(path)
    need(not path.is_symlink(), "symlink input: " + str(path))
    info = path.stat()
    need(stat.S_ISREG(info.st_mode), "nonregular input: " + str(path))
    return path.read_bytes()


def identity(path):
    path = Path(path).absolute()
    raw = file_bytes(path)
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                git_blob=git_blob(raw), mode=stat.S_IMODE(path.stat().st_mode))


def json_write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def inventory_tree(directory, *, exclude=()):
    directory = Path(directory).resolve()
    result = {}
    for path in sorted(directory.rglob("*")):
        need(not path.is_symlink(), "symlink inside inventory: " + str(path))
        if path.is_dir():
            continue
        relative = path.relative_to(directory).as_posix()
        if relative not in exclude:
            result[relative] = identity(path)
    return result


def copy_snapshot(path, destination):
    raw = file_bytes(path)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(raw)
    destination.chmod(0o600)
    need(file_bytes(destination) == raw, "snapshot mismatch")
    return identity(destination)


def source_binding():
    rows = {}
    for relative in SOURCE_PATHS:
        row = identity(ROOT / relative)
        if relative in FROZEN:
            need(row["git_blob"] == FROZEN[relative], "reviewed input changed: " + relative)
        rows[relative] = row
    raw = file_bytes(ROOT / SOURCE)
    need(len(raw) == 1020 and sha(raw) == SOURCE_SHA, "source identity")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    lock = json.loads(file_bytes(ROOT / "compatibility/hia-link-scalar-toolchain-lock.json"))
    linux = json.loads(file_bytes(ROOT / "compatibility/linux-source-lock.json"))
    need(abi["schema"] == "heptakernel.linux-data-rlimit-abi.v1", "ABI schema")
    need(abi["source"] == SOURCE and abi["source_sha256"] == SOURCE_SHA, "ABI source")
    need(abi["profile"] == lock["profile"] == "hepta.hia.program.link-scalar.v1", "profile")
    need(abi["exports"] == [EXPORT] and abi["imports"] == abi["effects"] == abi["memory_roots"] == [], "scalar closure")
    need([p["type"] for p in abi["parameters"]] == ["u64"] * 5 and abi["result"] == "u64", "types")
    need(abi["machine_argument_words"] == 5 and lock["public_parameters"].startswith("0..6"), "scalar arity")
    need(abi["compiler_contract"]["compiler_sha256"] == lock["compiler_sha256"] == COMPILER_SHA, "compiler lock")
    need(proof["source_sha256"] == SOURCE_SHA and proof["abi_sha256"] == sha(file_bytes(ROOT / ABI)), "proof binding")
    need(abi["linux_basis"]["commit"] == linux["linux"]["commit"] == LINUX_COMMIT, "Linux baseline")
    need(proof["source_structure"] == dict(functions=1, blocks=4, value_instructions=8,
        terminators=4, total_instructions=12, imports=0, calls=0, memory_operations=0,
        effects=[], maximum_source_path_instructions=10), "source structure")
    return rows, raw


def cstring(raw, offset):
    need(0 <= offset < len(raw), "string offset")
    end = raw.find(b"\0", offset)
    need(end >= 0, "unterminated string")
    return raw[offset:end].decode("ascii")


def parse_elf(raw):
    need(len(raw) >= 64, "short ELF header")
    h = ELF_HEADER.unpack_from(raw)
    need(h[0] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "ELF identity")
    need(h[2:4] == (62, 1) and h[8] == 64 and h[11] == 64, "ELF architecture/header")
    need(0 < h[12] < 65535 and 0 < h[13] < h[12], "section count")
    need(h[6] >= 64 and h[6] + 64 * h[12] == len(raw), "complete section table")
    rows = [SECTION.unpack_from(raw, h[6] + 64 * i) for i in range(h[12])]
    need(rows[0] == (0,) * 10, "null section")
    names_row = rows[h[13]]
    need(names_row[1] == 3 and names_row[4] + names_row[5] <= len(raw), "section string table")
    names = raw[names_row[4]:names_row[4] + names_row[5]]
    sections = {}
    for index, row in enumerate(rows):
        name = cstring(names, row[0])
        need(name not in sections, "duplicate section name")
        need(row[8] == 0 or row[8] & (row[8] - 1) == 0, "section alignment")
        if row[1] != 8:
            need(row[4] <= len(raw) and row[5] <= len(raw) - row[4], "section range")
        data = b"" if row[1] == 8 else raw[row[4]:row[4] + row[5]]
        sections[name] = dict(index=index, row=row, data=data, size=row[5],
                              address=row[3], offset=row[4])
    tables = {}
    for name, section in sections.items():
        row = section["row"]
        if row[1] not in (2, 11):
            continue
        need(row[9] == 24 and row[5] % 24 == 0 and row[6] < len(rows), "symbol table layout")
        strings_row = rows[row[6]]
        need(strings_row[1] == 3, "symbol names table type")
        need(strings_row[4] + strings_row[5] <= len(raw), "symbol names range")
        names = raw[strings_row[4]:strings_row[4] + strings_row[5]]
        symbols = []
        for at in range(0, row[5], 24):
            sym = SYMBOL.unpack_from(section["data"], at)
            symbols.append(dict(name=cstring(names, sym[0]), name_offset=sym[0],
                info=sym[1], other=sym[2], section=sym[3], value=sym[4], size=sym[5]))
        need(symbols and SYMBOL.unpack_from(section["data"]) == (0,) * 6, "null symbol")
        tables[name] = symbols
    return dict(header=h, rows=rows, sections=sections, symbols=tables)


def inspect_object(raw):
    """Check the complete closed-one-export layout of the locked producer."""
    obj = parse_elf(raw)
    sections = obj["sections"]
    need(list(sections) == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                           ".note.GNU-stack", ".rela.text", ".hia.abi"], "canonical sections")
    text = sections[".text"]["data"]
    need(text, "empty text")
    symbols_at = (64 + len(text) + 7) & ~7
    strings = b"\0" + EXPORT.encode("ascii") + b"\0"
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
    record = struct.pack("<5Q", 2, len(EXPORT), 5, 1, 0)
    record += struct.pack("<16Q", *([1] * 5 + [0] * 11))
    record += EXPORT.encode("ascii").ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 0)
    expected_metadata = b"HIALNK01" + struct.pack("<3Q", 1, 1, 320) + record
    need(metadata == expected_metadata, "complete scalar ABI metadata")
    return obj, dict(magic="HIALNK01", version=1, records=1, metadata_bytes=352,
        export=EXPORT, kind=2, parameters=[1] * 5, result=1, effects=0,
        symbol_index=2, source_call_sites=0, imports=0, external_relocations=0,
        complete_metadata_compared=True, complete_canonical_object_layout_checked=True,
        text_bytes=len(text), text_sha256=sha(text), metadata_sha256=sha(metadata),
        export_offset=value, export_bytes=size)


def inspect_link(original, raw):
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
            if symbol["name"] == EXPORT:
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
        entry_address=0, exported_symbol=EXPORT,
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


def build(output, scalar_directory, report):
    output = Path(output).resolve()
    scalar_directory = Path(scalar_directory).resolve(strict=True)
    need(not output.exists(), "output must be a fresh directory")
    need(not output.is_relative_to(scalar_directory) and not scalar_directory.is_relative_to(output),
         "output overlaps scalar compiler directory")
    output.mkdir(parents=True, exist_ok=False)
    report["output"] = str(output)
    sources, source = source_binding()
    report["source_inputs"] = sources
    report["source_input_paths"] = list(sources)
    need(sources["tools/check_linux_data_rlimit_compile.py"]["path"] == str(Path(__file__).resolve()), "checker source path")
    compiler_inputs = inventory_tree(scalar_directory)
    need(compiler_inputs, "empty compiler inventory")
    report["compiler_inputs"] = compiler_inputs
    report["scalar_compiler_directory"] = str(scalar_directory)
    spec = importlib.util.spec_from_file_location(
        "linux_data_rlimit_locked_bootstrap", ROOT / "tools/bootstrap_hia_link_scalar.py")
    need(spec is not None and spec.loader is not None, "bootstrap loader")
    bootstrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bootstrap)
    report["compiler_qualification"] = bootstrap.validate_compiler(scalar_directory)
    compiler = scalar_directory / "compiler-rebuilt-2"
    need(identity(compiler)["sha256"] == COMPILER_SHA and identity(compiler)["bytes"] == 762835,
         "qualified scalar compiler")
    need(report["compiler_qualification"]["compiler_sha256"] == COMPILER_SHA, "bootstrap compiler identity")
    linker_name = shutil.which("ld")
    need(linker_name is not None, "ld unavailable")
    linker = Path(linker_name).resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    tools = dict(scalar_compiler=identity(compiler), linker=identity(linker), python=identity(python))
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
        saved = copy_snapshot(row["path"], output / "inputs/scalar-compiler" / relative)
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
        inspect_object(raw)
        compiled.append(raw)
        report["compile_runs"].append(row)
        report["native_compilations"] += 1
    need(compiled[0] == compiled[1], "two complete compiler outputs differ")
    object_path = output / "original.o"
    object_path.write_bytes(compiled[0])
    object_path.chmod(0o600)
    original, metadata = inspect_object(compiled[0])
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
    report["text_binding"] = inspect_link(original, file_bytes(linked_path))
    report["analysis_elf"] = identity(linked_path)
    need(report["analysis_elf"]["mode"] & 0o111 == 0, "analysis artifact executable mode")
    need(file_bytes(object_path) == compiled[0], "original object changed during linking")
    need(source_binding()[0] == sources, "source inputs changed")
    need(inventory_tree(scalar_directory) == compiler_inputs, "compiler inventory changed")
    need(bootstrap.validate_compiler(scalar_directory) == report["compiler_qualification"],
         "compiler qualification changed")
    need({key: identity(row["path"]) for key, row in tools.items()} == tools, "tool inputs changed")
    for collection in ("source_snapshots", "compiler_snapshots", "tool_snapshots"):
        for row in report[collection].values():
            need(identity(row["path"]) == row, "retained input changed")
    need(identity(object_path) == report["original_object"], "object readback")
    need(identity(linked_path) == report["analysis_elf"], "linked analysis readback")
    need(inspect_link(inspect_object(file_bytes(object_path))[0], file_bytes(linked_path)) == report["text_binding"],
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scalar-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = dict(schema=SCHEMA, status="STARTED",
        scope="compile-only-original-scalar-and-static-complete-byte-binding",
        native_compilations=0, **NO_EXECUTION)
    try:
        build(args.output, args.scalar_compiler_dir, report)
        receipt = Path(report["output"]) / "report.json"
        json_write(receipt, report)
        need(json.loads(file_bytes(receipt)) == report, "receipt readback")
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error) as exc:
        report["status"] = "FAILED"
        report["error_type"] = type(exc).__name__
        report["error"] = str(exc)
        if "output" in report:
            receipt = Path(report["output"]) / "report.json"
            try:
                # Remove any unverified PASS before preserving the failure.
                receipt.unlink(missing_ok=True)
                report["artifact_inventory"] = inventory_tree(
                    Path(report["output"]), exclude=("report.json",))
                json_write(receipt, report)
                need(json.loads(file_bytes(receipt)) == report, "failed receipt readback")
            except (OSError, ValueError, AssertionError, KeyError, TypeError) as receipt_error:
                report["failure_receipt_error"] = str(receipt_error)
                try:
                    receipt.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    report["failure_receipt_cleanup_error"] = str(cleanup_error)
        result = 1
    else:
        result = 0
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
