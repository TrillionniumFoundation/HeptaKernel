#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh prepared-image construction and whole original object byte binding."""
from __future__ import annotations
from collections import Counter
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh prepared image verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_prepared_runtime120_plan_v1 as plan
import build_disk_init_runtime as original_runtime
import check_disk_init_fault_stack as fault
import check_disk_init_syscall_exit_stack as raw_objects
import check_disk_init_prepared_shared_vm_runtime_stack_v1 as stacks
import disk_init_prepared_shared_vm_boot_binding_v1 as prepared_boot
import disk_init_prepared_shared_vm_memory_binding_v1 as prepared_memory
import disk_init_umask_runtime109_observer_v1 as observer
import disk_init_umask_runtime109_entry_v1 as entry
from hia_link_scalar_support import elf as object_elf
from hia_python_imports import local_import_closure

sha, identity, require = plan.sha, plan.identity, plan.require
BOOT = ROOT / "arch/x86_64/disk_init_prepared_shared_vm_boot_v1.S"
LINKER = ROOT / "arch/x86_64/disk_init_boot.ld"
SCHEMA = "heptakernel.prepared-runtime120-image-binding.v1"


def source_paths():
    # Only physical_binding and ELF parsing are reused from the old runtime.
    # Its historical component/test build inventory is not a fresh120 input.
    # Actual original Python dependencies and every strong stack-reader input
    # remain in this independent closure.
    return (local_import_closure(ROOT, [Path(__file__).resolve()]) |
            set(stacks.source_paths()) |
            {ROOT / name for name in prepared_boot.source_binding()} | {BOOT, LINKER, Path(__file__).resolve()})


def source_derivation():
    outputs = prepared_boot.author.generated()
    for relative, raw in outputs.items():
        require((ROOT / relative).read_bytes() == raw, "Prepared boot source derivation differs")
    return dict(source=identity(BOOT), generated_files={
        str(relative): dict(bytes=len(raw), sha256=sha(raw)) for relative, raw in outputs.items()},
        historical_builder_reconstructed=False)


def linker_source(descriptors, rows):
    require(len(descriptors) == len(rows) == 120 and len(set(map(str, descriptors))) == 120,
            "Linker needs 120 distinct sealed descriptors")
    require(all(re.fullmatch(r"/proc/self/fd/[0-9]+", str(value)) for value in descriptors),
            "Unsealed linker input path")
    base = LINKER.read_text()
    require(base.count("\n}") == 1 and ".hia." not in base, "Unexpected original linker template")
    sections = []
    for index, name in sorted(plan.RENAMED_METADATA.items()):
        source = rows[index]["metadata_section"]
        require(source is not None and rows[index]["image_metadata_section"] == name,
                "Per-object metadata custody changed")
        sections.append('    ' + name + ' 0 : { "' + str(descriptors[index]) + '"(' + source + ') } :NONE')
    for name in sorted({row["metadata_section"] for row in rows if row["metadata_section"]}):
        sections.append("    " + name + " 0 : { *(" + name + ") } :NONE")
    # Named selections precede catch-all selections; no input metadata is
    # rewritten or promoted to another ABI contract.
    return base.replace("\n}", "\n" + "\n".join(sections) + "\n}").encode()


def loaded_bytes(parsed, raw, address, size, flags=5):
    require(type(address) is int and type(size) is int and 0 <= address < 1 << 64 and
            0 < size <= (1 << 64) - address, "Invalid image extent")
    matches = []
    for segment in parsed["segments"]:
        if segment["type"] != 1 or segment["flags"] != flags: continue
        require(segment["file_bytes"] <= segment["memory_bytes"] and
                segment["offset"] + segment["file_bytes"] <= len(raw), "Truncated PT_LOAD")
        require(segment["address"] == segment["physical"], "Unexpected physical image alias")
        if segment["address"] <= address and address + size <= segment["address"] + segment["file_bytes"]:
            at = segment["offset"] + address - segment["address"]
            matches.append(raw[at:at + size])
    require(len(matches) == 1 and len(matches[0]) == size, "No unique complete actual PT_LOAD extent")
    return matches[0]


def relocate_text(parsed, image, expected_exports):
    text = parsed["sections"][".text"]; wanted = bytearray(text["data"])
    require(text["type"] == 1 and text["flags"] == 6 and len(wanted) > 0, "Bad native text")
    exports = {name: row for name, row in parsed["symbols"].items()
               if row["info"] == 18 and row["section"] == text["index"]}
    require(set(exports) == set(expected_exports), "Unexpected native public exports")
    bases = set()
    for name, row in exports.items():
        require(name in image["symbols"], "Final export absent")
        target = image["symbols"][name]
        require(target["info"] == 18 and target["other"] == 0 and
                target["section"] == image["sections"][".text"]["index"], "Bad final export")
        bases.add(target["value"] - row["value"])
    require(len(bases) == 1, "Object export anchors disagree")
    base = bases.pop(); relocations = []; offsets = set()
    for name, section in parsed["sections"].items():
        require(section["type"] not in (4, 9) or not section["size"] or name == ".rela.text",
                "Unexpected native relocation section")
    rel = parsed["sections"].get(".rela.text", {"data": b"", "size": 0})
    require(rel["size"] == len(rel["data"]) and rel["size"] % 24 == 0, "Bad native relocation table")
    for at in range(0, len(rel["data"]), 24):
        offset, info, addend = struct.unpack_from("<QQq", rel["data"], at)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= offset and
                offset + 4 <= len(wanted) and
                all(offset + 4 <= other or other + 4 <= offset for other in offsets),
                "Unsupported native relocation")
        require(wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4),
                "Native relocation is not an unresolved direct call")
        require(info >> 32 < len(parsed["records"]), "Invalid relocation symbol")
        symbol = parsed["records"][info >> 32]
        require(symbol["section"] == symbol["value"] == symbol["size"] == 0,
                "Native import is not undefined")
        name = symbol["name"]; require(name in image["symbols"], "Missing native relocation target")
        target_row = image["symbols"][name]
        require(target_row["info"] == 18 and target_row["other"] == 0 and
                target_row["section"] == image["sections"][".text"]["index"],
                "Native import target is not a public code symbol")
        target = target_row["value"]; delta = target + addend - base - offset
        require(-(1 << 31) <= delta < 1 << 31, "Native rel32 overflow")
        struct.pack_into("<i", wanted, offset, delta); offsets.add(offset)
        relocations.append(dict(offset=offset, target=name, address=target, displacement=delta))
    return base, bytes(wanted), {name: image["symbols"][name]["value"] for name in exports}, relocations


def metadata_binding(rows, objects, images):
    require(len(images) == 2, "Metadata must bind both final images")
    expected = {}; chunks = {}
    for row, parsed in zip(rows, objects, strict=True):
        source, destination = row["metadata_section"], row["image_metadata_section"]
        found = {name for name in parsed["sections"] if name.startswith(".hia.")}
        require(found == ({source} if source else set()), "Native metadata section inventory changed")
        if source is None: continue
        section = parsed["sections"][source]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8),
                "Input metadata permissions changed")
        data = section["data"]; previous = expected.setdefault(destination, bytearray())
        chunks.setdefault(destination, []).append(dict(object_index=row["index"], input_section=source,
            offset=len(previous), bytes=len(data), sha256=sha(data)))
        previous.extend(data)
    records = []
    for image in images:
        require({name for name in image["sections"] if name.startswith(".hia.")} == set(expected),
                "Final metadata section inventory differs")
        for name, wanted in expected.items():
            section = image["sections"][name]
            require(section["type"] == 1 and section["flags"] == 0 and section["address"] == 0 and
                    section["alignment"] == 8 and section["data"] == bytes(wanted),
                    "Complete metadata differs: " + name)
    for name in sorted(expected):
        data = bytes(expected[name])
        records.append(dict(section=name, bytes=len(data), sha256=sha(data), chunks=chunks[name]))
    return records


def bind(objects, rows, observer_path, linked, image):
    """Bind all original raw objects to both actual PT_LOAD byte streams."""
    require(len(objects) == len(rows) == 120, "Fresh object inventory must contain 120 objects")
    paths = [Path(p).resolve() for p in objects]
    require(len(set(paths)) == 120, "Duplicate original native object path")
    receipts = [identity(p) for p in paths]
    originals = [p.read_bytes() for p in paths]
    require([sha(raw) for raw in originals] == [r["sha256"] for r in receipts],
            "Raw native input changed while reading")
    parsed_objects = []
    for raw in originals:
        require(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", raw, 16) == (1, 62),
                "Native compiler output is not x86-64 ET_REL")
        parsed_objects.append(object_elf(raw))
    image_paths = [Path(linked).resolve(), Path(image).resolve()]
    image_receipts = [identity(p) for p in image_paths]
    raw_images = [p.read_bytes() for p in image_paths]
    images = [original_runtime.elf(raw) for raw in raw_images]
    require([value["bits"] for value in images] == [64, 32] and
            all(value["kind"] == 2 for value in images), "Need final ELF64 and ELF32 ET_EXEC images")
    per_image = []
    for bits, parsed, raw in zip((64, 32), images, raw_images, strict=True):
        bound = []
        for row, path, receipt, original, parsed_object in zip(
                rows, paths, receipts, originals, parsed_objects, strict=True):
            base, wanted, exports, relocations = relocate_text(parsed_object, parsed, row["exports"])
            require(loaded_bytes(parsed, raw, base, len(wanted)) == wanted,
                    "Complete relocated native text differs in actual PT_LOAD")
            imports = Counter({r["name"]: r["calls"] for r in row["records"] if r["kind"] == 1})
            require(Counter(r["target"] for r in relocations) == imports,
                    "Complete native call sites differ from original HIA declarations")
            bound.append(dict(path=str(path), object_sha256=receipt["sha256"],
                text_base=base, text_bytes=len(wanted),
                original_text_sha256=sha(parsed_object["sections"][".text"]["data"]),
                loaded_text_sha256=sha(wanted), exports=exports, relocations=relocations))
        per_image.append(dict(bits=bits, native=bound))
    require(per_image[0]["native"] == per_image[1]["native"],
            "ELF32 conversion changed complete native image bindings")
    metadata = metadata_binding(rows, parsed_objects, images)
    executable = dict(
        observer=identity(observer_path), linked=image_receipts[0], image=image_receipts[1],
        native_inventory=dict(object_paths=[str(p) for p in paths],
            object_sha256=[r["sha256"] for r in receipts], selected_object_count=120),
        executable_binding=dict(schema=SCHEMA, images=per_image, complete_metadata=metadata,
            native_object_count=120, complete_native_text_bytes=sum(
                r["text_bytes"] for r in per_image[0]["native"]),
            native_relocations=sum(len(r["relocations"]) for r in per_image[0]["native"]),
            all_native_bytes_bound=True, actual_pt_load_bytes_checked=True,
            input_metadata_rewritten=False, old_images_used_as_compile_inputs=False))
    physical = original_runtime.physical_binding(linked)
    checked_images, _, native_rows = fault.bind_images(executable, physical["symbols"])
    fault.bind_native(checked_images, native_rows, physical["symbols"])
    original_rows = raw_objects.bind_original_objects(checked_images, native_rows, physical["symbols"])
    custody = stacks.inventory(executable, checked_images, native_rows, original_rows)
    require(custody["selected_object_count"] == 120 and custody["public_exports"] == 127,
            "Prepared native provider custody changed")
    require(executable["executable_binding"]["native_relocations"] == 183,
            "Prepared native relocation count changed")
    executable["executable_binding"]["provider_custody"] = custody
    for path, before in zip(paths, receipts, strict=True):
        require(identity(path) == before, "Original object changed during complete binding")
    for path, before in zip(image_paths, image_receipts, strict=True):
        require(identity(path) == before, "Linked image changed during complete binding")
    return executable


def prove(executable):
    """Run unchanged transport and reconstructed strong outer-stack readers.

    These readers may invoke the recorded system disassembler, but they never
    execute a runtime subject, compiler or guest. The native ordinary admission
    gates remain a separate, explicit builder stage.
    """
    derivation = source_derivation()
    before = {key: identity(executable[key]["path"]) for key in ("observer", "linked", "image")}
    require(all(before[key] == executable[key] for key in before), "Fresh image receipt changed")
    physical = original_runtime.physical_binding(executable["linked"]["path"])
    linked, image = executable["linked"]["path"], executable["image"]["path"]
    observer_binding = observer.observer_bytes_binding(executable)
    # The reused observer reader binds every actual allocated byte and assembler
    # relocation. Its retained umask derivation is supplemented by the exact
    # prepared source derivation, not mislabeled as the prepared assembly source.
    result = dict(schema=SCHEMA + ".proofs", status="PASS",
        observer_allocated_bytes_binding=observer_binding,
        prepared_source_derivation=derivation,
        prepared_boot_binding=prepared_boot.binding(linked, image, physical["symbols"]),
        prepared_memory_binding=prepared_memory.binding(linked, image, physical["symbols"]),
        user_entry_binding=entry.binding(linked, image, physical["symbols"]),
        outer_stack_proof=stacks.prove(executable, physical["symbols"]),
        historical_full_build_reader_reexecuted=False,
        historical_builder_source_restored=False, original_checkers_modified=False,
        compiler_invocations=0, subject_native_calls=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    for key, receipt in before.items():
        require(identity(receipt["path"]) == receipt, "Image input changed during original proof")
    return result
