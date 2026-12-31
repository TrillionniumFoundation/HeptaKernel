#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and admit the HIA initial-user-entry state owner."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("User-entry qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_user_entry_v1 as author
import disk_init_callback_observe_build_support as foundation
from hia_python_imports import local_import_closure
from hia_link_views_support import abi_records

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
SCHEMA = "heptakernel.disk-init-user-entry-native.v1"
sha, identity, elf = foundation.sha, foundation.identity, foundation.elf
unified, disjoint, stack = foundation.unified, foundation.disjoint, foundation.stack
write_json = foundation.write_json


def source_paths():
    own = {SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve(),
           ROOT / "tests/test_disk_init_user_entry_v1.py",
           ROOT / "docs/native-disk-init-user-entry-v1.md",
           ROOT / "compatibility/hia-toolchain-lock.json", *stack.source_paths()}
    return sorted(own | set(disjoint.input_paths()) | set(unified.prelink_input_paths()) |
                  local_import_closure(ROOT, [Path(__file__).resolve()]))


def source_binding():
    bound = author.check()
    raw = SOURCE.read_bytes()
    assert re.findall(rb"^exports\(([^)]+)\)$", raw, re.M) == [EXPORT.encode()]
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [
        EXPORT.encode(), b"user_entry_read_word", b"user_entry_write_word"]
    assert not re.findall(rb"^import ", raw, re.M)
    assert raw.count(b"buffer.load(") == raw.count(b"buffer.store(") == 1
    assert all(token not in raw for token in (b"x86.", b"buffer.address", b"borrow.address"))
    return dict(**bound, contract=author.contract(raw))


def text_binding(obj, library):
    original, linked = elf(Path(obj).read_bytes()), elf(Path(library).read_bytes())
    section = original["sections"][".text"]
    exports = {name: row for name, row in original["symbols"].items()
               if row["info"] == 18 and row["section"] == section["index"]}
    assert set(exports) == {EXPORT}
    assert all(row["size"] == 0 for row in original["sections"].values() if row["type"] in (4, 9))
    address = linked["symbols"][EXPORT]["value"] - exports[EXPORT]["value"]
    destination = linked["sections"][".text"]
    offset = address - destination["address"]
    assert 0 <= offset and offset + section["size"] <= destination["size"]
    actual = destination["data"][offset:offset + section["size"]]
    assert actual == section["data"]
    return dict(export=EXPORT, object=identity(obj), library=identity(library),
                text_base=address, text_bytes=len(actual), text_sha256=sha(actual),
                external_relocations=0, complete_original_text_preserved=True)


def measure_stack(library):
    before = identity(library)
    parsed = elf(Path(library).read_bytes())
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    decoder = Path(shutil.which("objdump") or "").resolve()
    assert decoder.is_file()
    decoder_identity = identity(decoder)
    instructions = stack.decode(section["data"], section["address"], decoder)
    analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                              symbols, -1, 65536)
    measured, policy = analyzer.function(symbols[EXPORT]), stack.load_policy()
    standalone = measured["bytes"] + 8
    required = standalone * policy["minimum_capacity_multiple"] + policy["additional_reserve_bytes"]
    assert required <= 65536
    assert identity(library) == before and identity(decoder) == decoder_identity
    return dict(library=before, policy=identity(stack.POLICY), checker=identity(Path(stack.__file__)),
                decoder=decoder_identity, export_stack_bytes=measured["bytes"],
                with_one_call_return_bytes=standalone, required_stack_bytes=required,
                fixed_stack_bytes=65536, reachable_functions=len(analyzer.functions),
                critical_chain=measured["chain"], standalone_only=True,
                final_runtime_stack_proof_required=True)


def build(output, *, core_compiler, disjoint_compiler_dir, raw=None, variant="production"):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), variant=variant,
                  guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        binding = source_binding()
        source = SOURCE.read_bytes() if raw is None else bytes(raw)
        if variant == "production": assert source == SOURCE.read_bytes()
        core, directory = Path(core_compiler).resolve(), Path(disjoint_compiler_dir).resolve()
        qualification = disjoint.validate_compiler(directory)
        compiler = directory / "compiler-rebuilt-2"
        lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core.read_bytes()) == lock["compiler_sha256"]
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            copied = output / "inputs" / name
            copied.parent.mkdir(parents=True, exist_ok=True)
            copied.write_bytes((ROOT / name).read_bytes())
            copied.chmod((ROOT / name).stat().st_mode & 0o777)
            assert sha(copied.read_bytes()) == row["sha256"]
        objects = output / "objects"; objects.mkdir()
        caller = unified.strict.compile_twice(compiler, objects, "user-entry", source)
        admission = output / "admission"; admission.mkdir()
        graph = unified.admit_and_link(core, admission, [Path(caller["path"])], exported=EXPORT,
                                       expected_object_sha256=[caller["object_sha256"]])
        result.update(status="COMPILED", binding=binding, source_inputs=inputs,
                      compilers=dict(core=identity(core), disjoint=identity(compiler)),
                      compiler_qualification=qualification, native=caller, graph=graph,
                      shared_library=identity(graph["linked"]["path"]),
                      native_text_binding=text_binding(caller["path"], graph["linked"]["path"]),
                      stack=measure_stack(graph["linked"]["path"]),
                      compile_files={p.name: identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
                      gate_files={name: identity(admission / name) for name in (
                          "bundle.bin", "gate-output.bin", "gate-workspace.bin")},
                      new_hia_compiler_invocations=3, subject_hia_compiler_invocations=2,
                      gate_hia_compiler_invocations=1, new_native_prelink_invocations=1,
                      new_native_subject_calls=0)
        verify(result)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error)); raise
    finally:
        write_json(output / "report.json", result)
    return result


def verify(value):
    assert value["schema"] == SCHEMA and value["status"] == "COMPILED"
    assert value["binding"] == source_binding()
    assert set(value["source_inputs"]) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in value["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (Path(value["output"]) / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for row in value["compilers"].values(): assert identity(row["path"]) == row
    assert value["compiler_qualification"] == disjoint.validate_compiler(
        Path(value["compilers"]["disjoint"]["path"]).parent)
    lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    assert value["compilers"]["core"]["sha256"] == lock["compiler_sha256"]
    native = value["native"]
    raw = Path(native["path"]).read_bytes()
    source = Path(native["path"]).with_suffix(".hepta").read_bytes()
    assert sha(raw) == native["object_sha256"] and sha(source) == native["source_sha256"]
    if value["variant"] == "production": assert source == SOURCE.read_bytes()
    assert native["empty_PATH_identical_compiles"] == 2
    assert native["compiler_sha256"] == value["compilers"]["disjoint"]["sha256"]
    assert abi_records(Path(native["path"])) == native["abi"]
    assert [(r["kind"], r["name"], r["parameters"], r["result"], r["effects"], r["contract"])
            for r in native["abi"]] == [(2, EXPORT, [7, 1], 1, 14, 1)]
    section = elf(raw)["sections"][".text"]
    assert (len(section["data"]), sha(section["data"])) == (native["text_bytes"], native["text_sha256"])
    for row in value["compile_files"].values(): assert identity(row["path"]) == row
    for generation in range(2):
        assert Path(value["compile_files"][f"user-entry.compile-{generation}.stdout"]["path"]).read_bytes() == raw
        assert value["compile_files"][f"user-entry.compile-{generation}.stderr"]["bytes"] == 0
    gate = value["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"], gate["code"]) == (1, 1, 0, 24, 0)
    assert gate["admitted_object_sha256"] == [native["object_sha256"]]
    for name, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"),
                        ("gate-workspace.bin", "workspace_sha256")):
        row = value["gate_files"][name]
        assert identity(row["path"]) == row and row["sha256"] == gate[field]
    assert value["shared_library"] == identity(value["graph"]["linked"]["path"])
    assert value["shared_library"]["sha256"] == value["graph"]["linked"]["shared_sha256"]
    assert value["native_text_binding"] == text_binding(native["path"], value["shared_library"]["path"])
    assert value["stack"] == measure_stack(value["shared_library"]["path"])
    assert value["new_hia_compiler_invocations"] == 3 and value["new_native_prelink_invocations"] == 1
    assert value["subject_hia_compiler_invocations"] == 2 and value["gate_hia_compiler_invocations"] == 1
    assert value["new_native_subject_calls"] == value["guest_executions"] == 0
    assert value["runtime_qualified"] is False and value["full_linux_acceptance"] == "HOLD"
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "core-compiler", "disjoint-compiler-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, core_compiler=args.core_compiler,
                   disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"], native_objects=1,
                          required_stack_bytes=result["stack"]["required_stack_bytes"]), sort_keys=True))


if __name__ == "__main__": main()
