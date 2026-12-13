#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the ELF preparation caller and preserve both original providers.

This three-object ordinary graph uses the existing admission capacity. It can
be qualified on the host without rebuilding or executing the complete kernel.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("ELF preparation qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import disk_init_exec_fetch_build_support as prior
from hia_link_views_support import abi_records

SOURCE = ROOT / "src/disk_init_exec_prepare.hepta"
ABI = ROOT / "compatibility/disk-init-exec-prepare-abi.json"
EXPORT = "native_disk_init_exec_prepare"
PROVIDERS = ("native_disk_exec_load", "native_disk_init_elf_layout")
SCHEMA = "heptakernel.disk-init-exec-prepare-native.v1"
sha, identity, elf = prior.sha, prior.identity, prior.object_elf
write_json, unified = prior.write_json, prior.unified


def own_source_paths():
    return {SOURCE, ABI, Path(__file__).resolve(),
            ROOT / "src/elf64_load_metadata.hepta",
            ROOT / "src/elf64_load_segments.hepta",
            ROOT / "compatibility/elf64-load-metadata-abi.json",
            ROOT / "src/disk_init_elf_layout.hepta",
            ROOT / "compatibility/disk-init-elf-layout-abi.json"}


def source_paths():
    # This component compiles three objects; it does not build the filesystem,
    # syscall or device predecessor. Freeze the loaded Python implementation,
    # both compiler qualification inputs and the actual native prelink inputs.
    paths = own_source_paths() | set(disjoint.input_paths()) | set(views.input_paths())
    paths.update(unified.prelink_input_paths())
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def source_binding():
    raw, contract_raw = SOURCE.read_bytes(), ABI.read_bytes()
    contract = json.loads(contract_raw)
    assert contract["schema"] == "heptakernel.disk-init-exec-prepare-abi.v1"
    assert contract["source"] == str(SOURCE.relative_to(ROOT))
    assert contract["source_sha256"] == sha(raw)
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["export"] == EXPORT
    assert contract["parameters"] == ["readbuf", "mutbuf", "mutbuf"]
    assert contract["result"] == "u64" and contract["effects"] == ["read", "write", "trap"]
    assert (contract["image_max_bytes"], contract["runtime_bytes"], contract["startup_bytes"]) == (65536, 512, 152)
    assert contract["startup_regions"] == dict(metadata=[0, 32], stack_request=[32, 40],
                                               stack_receipt=[72, 16], load_scratch=[88, 64])
    assert contract["runtime_fields"] == dict(phase=16, load_count=72, image_size=160, entry=168)
    assert contract["call_order"] == list(PROVIDERS) and contract["import_call_sites"] == 2
    assert contract["phase_before_load"] == 7 and contract["load_count_increment"] == "u64 wrap"
    assert contract["status"] == dict(success=0, shape_or_size_binding=-22,
        load_refusal="original u32 zero-extended to u64", layout_refusal=-8)
    for name in ("size_bound_to_runtime_record", "shape_refusal_before_any_write",
                 "load_refusal_zero_extends_complete_u32", "entry_published_only_after_both_success",
                 "stack_receipt_and_scratch_preserved", "image_immutable", "original_provider_bodies_unchanged"):
        assert contract[name] is True
    assert contract["layout_refusal_maps_to"] == -8
    assert contract["runtime_qualified"] is False and contract["full_linux_acceptance"] == "HOLD"
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [
        EXPORT.encode(), b"prepare_read_word", b"prepare_write_word"]
    assert all(raw.count(('"function":"' + name + '"').encode()) == 1 for name in PROVIDERS)
    assert all(token not in raw for token in (b"x86.", b"buffer.address", b"borrow.address"))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract)


def retained_providers(runtime_report):
    """Select the two complete original objects, including their source bytes."""
    runtime_report = Path(runtime_report).resolve()
    original = json.loads(runtime_report.read_bytes())
    assert original["status"] == "BUILT" and original["runtime_qualified"] is False
    return dict(runtime_report=identity(runtime_report), **retained_native_providers(original["native"]))


def retained_native_providers(native):
    """Bind providers to an already admitted predecessor object inventory."""
    assert len(native["object_paths"]) == len(native["object_sha256"]) == native["linked_object_count"]
    wanted_sources = {
        PROVIDERS[0]: prior.disk_exec.adapted_source("load", (ROOT / "src/elf64_load_metadata.hepta").read_bytes()),
        PROVIDERS[1]: (ROOT / "src/disk_init_elf_layout.hepta").read_bytes(),
    }
    rows = {}
    for path, digest in zip(native["object_paths"], native["object_sha256"], strict=True):
        path = Path(path)
        raw = path.read_bytes()
        assert sha(raw) == digest
        if ".hia.abi" not in elf(raw)["sections"]:
            continue
        records = abi_records(path)
        for name in PROVIDERS:
            if any(record["kind"] == 2 and record["name"] == name for record in records):
                assert name not in rows
                source = path.with_suffix(".hepta")
                assert source.read_bytes() == wanted_sources[name]
                assert len(records) == 1 and records[0]["kind"] == 2
                rows[name] = dict(object=identity(path), source=identity(source), records=records)
    assert set(rows) == set(PROVIDERS)
    return dict(native_object_count=native["linked_object_count"], providers=rows)


def build(output, *, runtime_report, core_compiler, views_compiler_dir, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_qualified=False,
                  guest_executions=0, full_linux_acceptance="HOLD")
    try:
        binding = source_binding()
        predecessor = retained_providers(runtime_report)
        inputs = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in inputs.items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row["sha256"]
            target.write_bytes(raw)
        core = Path(core_compiler).resolve()
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core.read_bytes()) == core_lock["compiler_sha256"]
        views_dir, disjoint_dir = Path(views_compiler_dir).resolve(), Path(disjoint_compiler_dir).resolve()
        qualifications = dict(views=views.validate_compiler(views_dir), disjoint=disjoint.validate_compiler(disjoint_dir))
        compilers = dict(core=identity(core), views=identity(views_dir / "compiler-rebuilt-2"),
                         disjoint=identity(disjoint_dir / "compiler-rebuilt-2"))
        objects = output / "objects"
        objects.mkdir()
        caller = unified.strict.compile_twice(Path(compilers["disjoint"]["path"]), objects, "exec-prepare", SOURCE.read_bytes())
        providers = {}
        for name in PROVIDERS:
            retained = predecessor["providers"][name]
            row = unified.strict.compile_twice(Path(compilers["views"]["path"]), objects,
                name, Path(retained["source"]["path"]).read_bytes())
            assert Path(row["path"]).read_bytes() == Path(retained["object"]["path"]).read_bytes()
            providers[name] = row
        paths = [caller["path"]] + [providers[name]["path"] for name in PROVIDERS]
        hashes = [caller["object_sha256"]] + [providers[name]["object_sha256"] for name in PROVIDERS]
        admission = output / "admission"
        admission.mkdir()
        graph = unified.admit_and_link(core, admission, list(map(Path, paths)),
            exported=EXPORT, expected_object_sha256=hashes)
        result.update(status="COMPILED", binding=binding, predecessor=predecessor,
            source_inputs=inputs, compilers=compilers, compiler_qualifications=qualifications,
            caller=caller, providers=providers,
            graph=dict(object_paths=paths, object_sha256=hashes, **graph),
            native_object_count=3, retained_provider_count=2, original_provider_objects_byte_identical=True,
            shared_library=identity(graph["linked"]["path"]),
            gate_files={name: identity(admission / name) for name in
                ("bundle.bin", "gate-output.bin", "gate-workspace.bin")},
            compile_files={p.name: identity(p) for p in sorted(objects.iterdir()) if p.is_file()})
        verify(result)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", result)
    return result


def verify(result):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    assert result["binding"] == source_binding()
    assert result["predecessor"] == retained_providers(result["predecessor"]["runtime_report"]["path"])
    assert {str(p.relative_to(ROOT)) for p in own_source_paths()} <= set(result["source_inputs"])
    for name, row in result["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert sha((Path(result["output"]) / "inputs" / name).read_bytes()) == row["sha256"]
    for row in result["compilers"].values():
        assert identity(row["path"]) == row
    assert result["compiler_qualifications"] == dict(
        views=views.validate_compiler(Path(result["compilers"]["views"]["path"]).parent),
        disjoint=disjoint.validate_compiler(Path(result["compilers"]["disjoint"]["path"]).parent))
    caller, graph = result["caller"], result["graph"]
    all_rows = [caller] + [result["providers"][name] for name in PROVIDERS]
    for row in all_rows:
        raw = Path(row["path"]).read_bytes()
        assert sha(raw) == row["object_sha256"]
        assert row["empty_PATH_identical_compiles"] == 2
        text = elf(raw)["sections"][".text"]["data"]
        assert (len(text), sha(text)) == (row["text_bytes"], row["text_sha256"])
        assert abi_records(Path(row["path"])) == row["abi"]
    assert caller["source_sha256"] == sha(SOURCE.read_bytes())
    assert caller["compiler_sha256"] == result["compilers"]["disjoint"]["sha256"]
    for name in PROVIDERS:
        row, old = result["providers"][name], result["predecessor"]["providers"][name]
        assert row["object_sha256"] == old["object"]["sha256"]
        assert row["source_sha256"] == old["source"]["sha256"]
        assert row["compiler_sha256"] == result["compilers"]["views"]["sha256"]
    assert graph["object_paths"] == [r["path"] for r in all_rows]
    assert graph["object_sha256"] == [r["object_sha256"] for r in all_rows]
    gate = graph["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"], gate["code"]) == (3, 5, 2, 24, 0)
    assert gate["admitted_object_sha256"] == graph["object_sha256"]
    for name, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"), ("gate-workspace.bin", "workspace_sha256")):
        row = result["gate_files"][name]
        assert identity(row["path"]) == row and row["sha256"] == gate[field]
    assert result["shared_library"] == identity(graph["linked"]["path"])
    assert result["shared_library"]["sha256"] == graph["linked"]["shared_sha256"]
    for row in result["compile_files"].values():
        assert identity(row["path"]) == row
    for name, row in (("exec-prepare", caller), *result["providers"].items()):
        for generation in range(2):
            assert Path(result["compile_files"][f"{name}.compile-{generation}.stdout"]["path"]).read_bytes() == Path(row["path"]).read_bytes()
            assert result["compile_files"][f"{name}.compile-{generation}.stderr"]["bytes"] == 0
    assert result["native_object_count"] == 3 and result["retained_provider_count"] == 2
    assert result["original_provider_objects_byte_identical"]
    assert result["runtime_qualified"] is False and result["guest_executions"] == 0
    assert result["full_linux_acceptance"] == "HOLD"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-report", "core-compiler", "views-compiler-dir", "disjoint-compiler-dir", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    built = build(args.output, runtime_report=args.runtime_report, core_compiler=args.core_compiler,
        views_compiler_dir=args.views_compiler_dir, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=built["status"], native_objects=3, preserved_provider_objects=2,
                         caller_text_bytes=built["caller"]["text_bytes"])))


if __name__ == "__main__":
    main()
