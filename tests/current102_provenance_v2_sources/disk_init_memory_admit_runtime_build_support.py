# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 80-object predecessor with one boot-memory admission caller."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-admit runtime qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_memory_start_runtime_build_support as base
import disk_init_memory_admit_build_support as component

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
EXPORTS = {**base.EXPORTS, "memory_admit": EXPORT}
SCHEMA = "heptakernel.disk-init-memory-admit-runtime-native-build.v1"


def own_source_paths():
    return component.own_source_paths() | {Path(__file__).resolve()}


def source_paths():
    return sorted(set(base.source_paths()) | own_source_paths())


def build_coordinator(output, args, original):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    binding = component.source_binding()
    retained = component.retained_native_providers(original)
    assert retained["native_object_count"] == 80
    sources = {str(path): identity(path) for path in own_source_paths()}
    directory = Path(args.disjoint_compiler_dir).resolve()
    qualification = component.disjoint.validate_compiler(directory)
    compiler = directory / "compiler-rebuilt-2"
    core = Path(args.core_compiler).resolve()
    core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    assert sha(core.read_bytes()) == core_lock["compiler_sha256"]
    objects = output / "objects"
    objects.mkdir()
    caller = unified.strict.compile_twice(compiler, objects, "memory-admit", SOURCE.read_bytes())
    paths = [caller["path"]] + [retained["providers"][name]["object"]["path"] for name in component.PROVIDERS]
    hashes = [caller["object_sha256"]] + [retained["providers"][name]["object"]["sha256"] for name in component.PROVIDERS]
    admission = output / "admission"
    admission.mkdir()
    graph = unified.admit_and_link(core, admission, list(map(Path, paths)),
                                  exported=EXPORT, expected_object_sha256=hashes)
    result = dict(schema="heptakernel.disk-init-memory-admit-runtime-caller.v1", status="COMPILED",
        binding=binding, native=caller, retained_providers=retained,
        graph=dict(object_paths=paths, object_sha256=hashes, **graph),
        compiler=identity(compiler), compiler_qualification=qualification, core_compiler=identity(core),
        source_inputs=sources, runtime_qualified=False, guest_executions=0, full_linux_acceptance="HOLD",
        compile_files={path.name: identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
        gate_files={name: identity(admission / name) for name in
                    ("bundle.bin", "gate-output.bin", "gate-workspace.bin")},
        shared_library=identity(graph["linked"]["path"]))
    verify_coordinator(result, original)
    write_json(output / "report.json", result)
    return result


def verify_coordinator(built, original):
    assert built["schema"] == "heptakernel.disk-init-memory-admit-runtime-caller.v1" and built["status"] == "COMPILED"
    assert built["binding"] == component.source_binding()
    assert built["retained_providers"] == component.retained_native_providers(original)
    assert built["retained_providers"]["native_object_count"] == 80
    assert set(built["source_inputs"]) == {str(path) for path in own_source_paths()}
    for name, receipt in built["source_inputs"].items():
        assert identity(name) == receipt
    for field in ("compiler", "core_compiler", "shared_library"):
        assert identity(built[field]["path"]) == built[field]
    assert component.disjoint.validate_compiler(Path(built["compiler"]["path"]).parent) == built["compiler_qualification"]
    row, graph = built["native"], built["graph"]
    raw = Path(row["path"]).read_bytes()
    assert sha(raw) == row["object_sha256"]
    assert row["source_sha256"] == sha(SOURCE.read_bytes()) and row["compiler_sha256"] == built["compiler"]["sha256"]
    assert row["empty_PATH_identical_compiles"] == 2
    section = object_elf(raw)["sections"][".text"]
    assert (len(section["data"]), sha(section["data"])) == (row["text_bytes"], row["text_sha256"])
    assert component.abi_records(Path(row["path"])) == row["abi"]
    assert [(r["kind"], r["name"], r["parameters"], r["result"], r["effects"], r["contract"], r["calls"])
            for r in row["abi"]] == [
        (2, EXPORT, [6, 6, 7], 1, 14, 1, 0),
        (1, component.memory.MEMORY_EXPORT, [6, 6, 7], 1, 14, 1, 1)]
    for receipt in built["compile_files"].values():
        assert identity(receipt["path"]) == receipt
    assert Path(built["compile_files"]["memory-admit.hepta"]["path"]).read_bytes() == SOURCE.read_bytes()
    for generation in range(2):
        assert Path(built["compile_files"][f"memory-admit.compile-{generation}.stdout"]["path"]).read_bytes() == raw
        assert built["compile_files"][f"memory-admit.compile-{generation}.stderr"]["bytes"] == 0
    providers = [built["retained_providers"]["providers"][name]["object"] for name in component.PROVIDERS]
    assert graph["object_paths"] == [row["path"]] + [provider["path"] for provider in providers]
    assert graph["object_sha256"] == [row["object_sha256"]] + [provider["sha256"] for provider in providers]
    gate = graph["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"], gate["code"]) == (5, 9, 4, 24, 0)
    assert gate["admitted_object_sha256"] == graph["object_sha256"]
    for name, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"),
                        ("gate-workspace.bin", "workspace_sha256")):
        receipt = built["gate_files"][name]
        assert identity(receipt["path"]) == receipt and receipt["sha256"] == gate[field]
    assert built["shared_library"]["path"] == graph["linked"]["path"]
    assert built["shared_library"]["sha256"] == graph["linked"]["shared_sha256"]
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0 and built["full_linux_acceptance"] == "HOLD"
    return built


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output))
    try:
        original = base.build(output / "memory-start-runtime", args)
        prepare = build_coordinator(output / "memory-admit", args, original)
        sources = dict(original["source_inputs"])
        for name, receipt in prepare["source_inputs"].items():
            assert name not in sources or sources[name] == receipt
            sources[name] = receipt
        report = dict(original)
        report.update(schema=SCHEMA, status="COMPILED", output=str(output),
            memory_admit_predecessor_storage="sha256-bound-json-report",
            preserved_memory_start_runtime_report=identity(output / "memory-start-runtime/report.json"),
            memory_admit=prepare, memory_admit_report=identity(output / "memory-admit/report.json"),
            source_inputs=sources, exports=EXPORTS,
            object_paths=original["object_paths"] + [prepare["native"]["path"]],
            object_sha256=original["object_sha256"] + [prepare["native"]["object_sha256"]],
            base_native_object_count=80, new_native_object_count=1, linked_object_count=81,
            new_object_paths=[prepare["native"]["path"]], new_object_sha256=[prepare["native"]["object_sha256"]],
            ordinary_graph_sizes=original["ordinary_graph_sizes"] + [5],
            memory_admit_added_object_count=1, memory_admit_existing_objects_unchanged=80,
            boot_memory_admission_coordination_owned_by_hia=True, assembly_boot_memory_provider_calls=0)
        for name, receipt in sources.items():
            target = output / "inputs" / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = Path(name).read_bytes()
            assert sha(raw) == receipt["sha256"]
            target.write_bytes(raw)
        verify_build(report)
        report["every_source_tool_and_object_reread"] = True
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    return report


def read_preserved_runtime(built):
    """Hash the exact byte buffer parsed as the immutable predecessor receipt."""
    assert built["memory_admit_predecessor_storage"] == "sha256-bound-json-report"
    assert "preserved_memory_start_runtime_native" not in built
    receipt = built["preserved_memory_start_runtime_report"]
    path = Path(receipt["path"]).resolve()
    assert path == (Path(built["output"]) / "memory-start-runtime/report.json").resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original["schema"] == base.SCHEMA and original["status"] == "COMPILED"
    assert Path(original["output"]).resolve() == path.parent
    assert len(original["object_paths"]) == len(original["object_sha256"]) == original["linked_object_count"] == 80
    return original


def verify_build(built, *, _v2):
    assert built["schema"] == SCHEMA and built["status"] == "COMPILED"
    original, prepare = _v2.predecessor('disk_init_memory_admit_runtime_build_support', built), built["memory_admit"]
    _v2.verify_child('disk_init_memory_start_runtime_build_support', original)
    verify_coordinator(prepare, original)
    for field, content in (("memory_admit_report", prepare),):
        assert identity(built[field]["path"]) == built[field]
        assert json.loads(Path(built[field]["path"]).read_bytes()) == content
    sources = {**original["source_inputs"], **prepare["source_inputs"]}
    assert built["source_inputs"] == sources
    for name, receipt in sources.items():
        assert identity(name) == receipt
        assert sha((Path(built["output"]) / "inputs" / Path(name).relative_to(ROOT)).read_bytes()) == receipt["sha256"]
    assert built["object_paths"] == original["object_paths"] + [prepare["native"]["path"]]
    assert built["object_sha256"] == original["object_sha256"] + [prepare["native"]["object_sha256"]]
    assert len(original["object_paths"]) == 80
    assert len(built["object_paths"]) == len(set(built["object_paths"])) == built["linked_object_count"] == 81
    assert built["exports"] == EXPORTS and built["ordinary_graph_sizes"] == original["ordinary_graph_sizes"] + [5]
    assert built["memory_admit_added_object_count"] == 1 and built["memory_admit_existing_objects_unchanged"] == 80
    assert (built["base_native_object_count"], built["new_native_object_count"]) == (80, 1)
    assert built["new_object_paths"] == [prepare["native"]["path"]]
    assert built["new_object_sha256"] == [prepare["native"]["object_sha256"]]
    assert built["boot_memory_admission_coordination_owned_by_hia"] is True and built["assembly_boot_memory_provider_calls"] == 0
    replaced = {"schema", "output", "source_inputs", "exports", "object_paths", "object_sha256",
        "linked_object_count", "ordinary_graph_sizes", "base_native_object_count", "new_native_object_count",
        "new_object_paths", "new_object_sha256"}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built["object_paths"], built["object_sha256"], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def memory_admit_text_binding(built, final):
    row = built["memory_admit"]["native"]
    raw = Path(row["path"]).read_bytes()
    assert sha(raw) == row["object_sha256"]
    parsed = object_elf(raw)
    section = parsed["sections"][".text"]
    exports = {name: value for name, value in parsed["symbols"].items()
               if value["info"] == 18 and value["section"] == section["index"]}
    assert set(exports) == {EXPORT}
    address = final["symbols"][EXPORT]["value"] - exports[EXPORT]["value"]
    wanted, relocations = bytearray(section["data"]), []
    relocation = parsed["sections"][".rela.text"]
    assert relocation["size"] == 24
    assert all(not value["size"] or name == ".rela.text" for name, value in parsed["sections"].items() if value["type"] in (4, 9))
    for at in range(0, relocation["size"], 24):
        offset, info, addend = struct.unpack_from("<QQq", relocation["data"], at)
        assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted)
        assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
        target_name = parsed["records"][info >> 32]["name"]
        assert target_name in component.PROVIDERS
        target = final["symbols"][target_name]["value"]
        displacement = target + addend - address - offset
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into("<i", wanted, offset, displacement)
        relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
    assert [row["target"] for row in relocations] == list(component.PROVIDERS[:1])
    assert disk.block.section_bytes_at(final, address, len(wanted)) == wanted
    return dict(path=row["path"], object_sha256=row["object_sha256"], text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(section["data"]), loaded_text_sha256=sha(wanted),
        exports={EXPORT: final["symbols"][EXPORT]["value"]}, relocations=relocations)


def linked_binding(built, linked, image, *, _v2):
    _v2.require_qualified('disk_init_memory_admit_runtime_build_support', built)
    previous = _v2.bind_child('disk_init_memory_start_runtime_build_support', _v2.predecessor('disk_init_memory_admit_runtime_build_support', built), linked, image)
    images, added = [], []
    for path, retained in zip((linked, image), previous["images"], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final["bits"] == retained["bits"]
        row = memory_admit_text_binding(built, final)
        added.append(row)
        images.append({**retained, "native": retained["native"] + [row]})
    assert added[0] == added[1] and all(len(row["native"]) == 81 for row in images)
    return dict(previous, images=images,
        base_native_object_count=80, new_native_object_count=1, total_native_object_count=81,
        memory_admit_existing_objects_unchanged=80, memory_admit_complete_added_native_text_bound=True,
        memory_admit_closed_graph_objects=5, memory_admit_provider_objects_preserved=True,
        memory_admit_binding=built["memory_admit"]["binding"])


def link_native(output, observer, linker, built):
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / "guest.elf", output / "guest32.elf"
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id["sha256"]]) as boot, \
         sealed_objects(built["object_paths"], built["object_sha256"]) as native:
        _run(output, "link", [built["tools"]["ld"]["path"], "-nostdlib", "-z", "noexecstack",
            "-z", "max-page-size=0x1000", "-T", linker, "-o", linked, *boot["paths"], *native["paths"]],
            pass_fds=boot["descriptors"] + native["descriptors"])
        verify_originals([observer], boot["payloads"])
        verify_originals(built["object_paths"], native["payloads"])
        sealing = dict(objects=81, object_sha256=native["sha256"], seals=native["seals"], observer_seals=boot["seals"])
    assert not _run(output, "undefined", [built["tools"]["nm"]["path"], "-u", linked]).strip()
    _run(output, "convert", [built["tools"]["objcopy"]["path"], "-O", "elf32-i386", linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / "link-report.json", result)
    return result
