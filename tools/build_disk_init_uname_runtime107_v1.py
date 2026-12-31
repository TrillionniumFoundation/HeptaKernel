#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the two existing uname HIA owners with a verified runtime105.

This is a new 107-object image. It retains the cold-memory and initial-entry
owners, verifies the original runtime with its own frozen source, and proves
the changed callback and the complete new image independently. No guest or
default-adoption credit is granted by linking.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime107 composition requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_user_entry_runtime_v1 as previous
import build_disk_init_uname_owned_v1_runtime as uname
import author_disk_init_uname_runtime107_v1 as author
import disk_init_uname_runtime107_binding_v1 as cold_binding
import disk_init_uname_runtime107_bootcall_v1 as bootcall_retention
import disk_init_uname_runtime107_observer_v1 as observer_binding
import disk_init_uname_runtime107_owner_v1 as owner_binding
import check_disk_init_uname_runtime107_v1_stack as syscall_stack
import check_disk_init_uname_runtime107_v1_callback_stack as callback_stack
import test_uname64_initial_v1_native as owner_component
from hia_python_imports import local_import_closure

native, original = previous.native, previous.original
identity, sha, require, same = uname.identity, uname.sha, uname.require, uname.same
checked, save = uname.read_receipt, uname.write_json
SCHEMA = "heptakernel.disk-init-uname-runtime107-build.v1"
EXPORT, OWNER = author.EXPORT, author.OWNER
FALSE_CLAIMS = ("runtime_qualified", "guest_qualified", "default_runtime_integrated",
                "default_runtime_adopted", "unified_mixed_profile_gate_claimed")


def read(path):
    return json.loads(Path(path).read_bytes())


def source_identity_equivalent(left, right):
    """Relocated source files must contain the same complete bytes."""
    return all(left[name] == right[name] for name in ("bytes", "sha256"))


def safe_output(path, reports):
    path = Path(path).resolve()
    protected = {ROOT}
    for report_path in reports:
        report_path = Path(report_path).resolve()
        protected.add(report_path.parent)
        data = read(report_path)
        if isinstance(data.get("output"), str):
            protected.add(Path(data["output"]).resolve())
        for name, row in data.get("source_inputs", {}).items():
            source = Path(row["path"]).resolve()
            if not Path(name).is_absolute():
                relative = Path(name)
                require(relative.parts and ".." not in relative.parts, "Invalid source-relative path")
                root = source
                for _ in relative.parts:
                    root = root.parent
                require(root / relative == source, "Source receipt path mismatch")
                protected.add(root)
    require(all(not path.is_relative_to(root) and not root.is_relative_to(path) for root in protected),
            "Output overlaps source or input evidence")
    require(not path.exists(), "Output already exists")
    return path


def reader_environment(temporary):
    temporary = Path(temporary)
    require(temporary.is_absolute(), "Reader temporary directory must be absolute")
    return dict(PATH=os.defpath, LC_ALL="C", LANG="C", TMPDIR=str(temporary))


def reader(output, label, script, report_path, flag, journal, *, timeout=300):
    script, report_path = Path(script).resolve(), Path(report_path).resolve()
    before = dict(script=identity(script), report=identity(report_path), python=identity(sys.executable))
    command = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(script), flag, str(report_path)]
    require(isinstance(label, str) and label and
            all(character in "abcdefghijklmnopqrstuvwxyz0123456789-_" for character in label),
            "Invalid saved reader label")
    temporary = Path(output).resolve() / "reader-temporary" / label
    require(not temporary.parent.is_symlink() and temporary.resolve() == temporary,
            "Reader scratch escaped output")
    temporary.mkdir(parents=True, exist_ok=False)
    environment = reader_environment(temporary)
    started = time.monotonic()
    try:
        process = subprocess.run(command, cwd=script.parent.parent, env=environment,
                                 capture_output=True, timeout=timeout)
        stdout, stderr, code, timed_out = process.stdout, process.stderr, process.returncode, False
    except subprocess.TimeoutExpired as error:
        stdout, stderr, code, timed_out = error.stdout or b"", error.stderr or b"", None, True
    streams = {}
    for name, raw in (("stdout", stdout), ("stderr", stderr)):
        path = output / (label + "." + name)
        path.write_bytes(raw)
        streams[name] = identity(path)
    journal.append(dict(label=label, command=command, cwd=str(script.parent.parent),
                        environment=environment, timeout_seconds=timeout, elapsed_seconds=time.monotonic()-started,
                        exit_code=code, timed_out=timed_out, inputs=before, **streams))
    save(output / "readers.json", journal)
    require(code == 0 and not timed_out and not stderr.strip(), "Original saved reader failed: " + label)
    require(before == dict(script=identity(script), report=identity(report_path), python=identity(sys.executable)),
            "Original saved reader input changed")
    return json.loads(stdout)


def baseline105(path, *, output=None, journal=None):
    path = Path(path).resolve()
    baseline = read(path)
    require(baseline["schema"] == previous.SCHEMA and baseline["status"] == "BUILT" and
            baseline["native_linked_object_count"] == 105, "Need a complete runtime105 build")
    row = baseline["source_inputs"]["tools/build_disk_init_user_entry_runtime_v1.py"]
    checked(row)
    require(source_identity_equivalent(row, identity(previous.__file__)), "Runtime105 verifier source differs")
    require(baseline["tools"]["python"] == identity(sys.executable), "Baseline interpreter differs")
    if output is not None:
        result = reader(output, "baseline105-readback", row["path"], path, "--verify-only", journal, timeout=7200)
        require(result["status"] == "BUILT" and result["native_linked_object_count"] == 105 and
                result["hia_compiler_invocations"] == result["guest_executions"] == 0,
                "Runtime105 readback result differs")
    else:
        temporary_root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        require(temporary_root.is_absolute() and temporary_root.is_dir(),
                "No valid temporary directory for baseline readback")
        with tempfile.TemporaryDirectory(prefix="hia-uname107-baseline105-",
                                         dir=temporary_root) as directory:
            process = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B",
                row["path"], "--verify-only", str(path)], cwd=Path(row["path"]).parent.parent,
                env=reader_environment(Path(directory)), capture_output=True, timeout=7200)
        require(process.returncode == 0 and not process.stderr.strip(), "Runtime105 saved verifier refused")
        result = json.loads(process.stdout)
        require(result["status"] == "BUILT" and result["native_linked_object_count"] == 105,
                "Wrong baseline reader result")
    same(read(path), baseline, "Runtime105 report changed during readback")
    require(baseline["runtime_qualified"] is False and baseline["full_linux_acceptance"] == "HOLD",
            "Baseline build scope changed")
    return baseline


def ancestors(baseline):
    base104 = read(previous.checked(baseline["baseline_report"]))
    base103 = read(previous.checked(base104["baseline_report"]))
    base101 = previous.previous.retained_101(base103)
    require(base104["native_linked_object_count"] == 104 and base103["native_linked_object_count"] == 103,
            "Incorrect runtime105 ancestry")
    return base104, base103, base101


def select_caller(path):
    candidate = read(path)
    uname.caller_build.verify(candidate)
    require(candidate["status"] == "COMPILED" and candidate["identical_native_compiles"] == 2,
            "Unqualified owned-uname caller")
    return candidate


def select_owner(path):
    """Accept the original native UTS campaign, keeping its scope independent."""
    report = read(path)
    require(report["schema"] == "heptakernel.uname64-initial-native.v1" and report["status"] == "PASS",
            "Need the original initial-UTS native campaign")
    require(report["full_linux_acceptance"] == "HOLD", "UTS native campaign acceptance scope changed")
    built = report["build"]
    require(built["qualification"] == owner_component.disjoint.validate_compiler(
        Path(built["compiler"]["path"]).parent), "UTS compiler qualification changed")
    checked(built["compiler"]); checked(built["core"]); checked(built["library"])
    require(built["core"]["sha256"] == read(ROOT / "compatibility/hia-toolchain-lock.json")["compiler_sha256"],
            "UTS Core compiler differs")
    require(set(built["sources"]) == {str(p.relative_to(ROOT)) for p in (
        owner_component.author.FRAME_SOURCE, owner_component.author.OWNER_SOURCE, owner_component.author.PROVIDER)},
        "UTS source inventory differs")
    for relative, row in built["sources"].items():
        checked(row)
        require(source_identity_equivalent(row, identity(ROOT / relative)), "UTS source differs: " + relative)
    objects = built["objects"]
    require(len(objects) == 3, "Initial-UTS original graph must contain three objects")
    for row in objects:
        raw = Path(row["path"]).read_bytes()
        require(sha(raw) == row["object_sha256"] and row["empty_PATH_identical_compiles"] == 2,
                "UTS graph object changed")
        require(row["compiler_sha256"] == built["compiler"]["sha256"], "UTS object compiler differs")
        require(uname.abi_records(Path(row["path"])) == row["abi"], "UTS ABI changed")
    owner = objects[1]
    require(owner["source_sha256"] == sha(owner_component.author.OWNER_SOURCE.read_bytes()), "Wrong UTS owner source")
    records = owner["abi"]
    require(len(records) == 1 and {key: records[0][key] for key in (
        "name", "kind", "parameters", "result", "effects", "calls", "contract")} ==
        dict(name=OWNER, kind=2, parameters=[7], result=3, effects=12, calls=0, contract=1),
        "UTS owner contract differs")
    gate, linked = built["graph"]["prelink"], built["graph"]["linked"]
    require((gate["objects"], gate["records"], gate["relocations"], gate["code"]) == (3, 5, 2, 0),
            "Initial-UTS original admission differs")
    require(gate["admitted_object_sha256"] == [row["object_sha256"] for row in objects] and
            gate["immutable_link_inputs"] and gate["complete_readonly_input_unchanged"], "UTS graph not admitted")
    require(linked["path"] == built["library"]["path"] and linked["shared_sha256"] == built["library"]["sha256"]
            and linked["undefined_symbols"] == [] and linked["admitted_objects_match_linked_objects"],
            "UTS original linked graph differs")
    trace = report["result"]["observations"]
    checked(trace)
    count = owner_component.replay(trace["path"])
    require(count == report["result"]["native_frame_calls"] == report["result"]["saved_replay_calls"] == 3746
            and report["result"]["native_owner_calls"] == 7 and report["result"]["all_valid_offsets"] == 3707
            and report["result"]["all_bytes_and_canaries_compared"] is True,
            "Initial-UTS complete native observations differ")
    owner_binding.binding(report)
    return report, owner


def inventory(baseline, candidate, owner):
    old = baseline["inventory_extension"]
    require(old["current_native_objects"] == len(old["object_paths"]) == len(old["object_sha256"]) == 105,
            "Incomplete original runtime105 inventory")
    paths = old["object_paths"] + [candidate["native"]["path"], owner["path"]]
    digests = old["object_sha256"] + [candidate["native"]["object_sha256"], owner["object_sha256"]]
    require(len(paths) == len(set(paths)) == len(digests) == 107, "Runtime107 object collision")
    for path, digest in zip(paths, digests, strict=True):
        require(sha(Path(path).read_bytes()) == digest, "Native input changed")
    bootcall = native.bootcall.make_inputs(paths, digests, old["bootcall_inputs"]["callers"])
    require(native.bootcall.require_extension(old["bootcall_inputs"], bootcall) == bootcall,
            "Original bootcall inventory changed")
    return dict(object_paths=paths, object_sha256=digests, original_native_objects=105,
                added_native_objects=2, current_native_objects=107, bootcall_inputs=bootcall,
                timercall_inputs=old["timercall_inputs"], original_objects_recompiled=False,
                original_inventory_unchanged=True, appended_exports=[EXPORT, OWNER])


def added_inventory(selected):
    # The retained complete uname binders select positions 101/102. Give those
    # helpers the original 101-object prefix plus the two exact appended inputs;
    # the whole107 inventory is separately validated and is never relabeled.
    return {key: selected[key][:101] + selected[key][105:] for key in ("object_paths", "object_sha256")}


def providers(base101, candidate, owner, selected):
    bound = uname.provider_binding(base101, candidate, owner, added_inventory(selected))
    all_exports = {}
    for index, (path, digest) in enumerate(zip(selected["object_paths"], selected["object_sha256"], strict=True)):
        for name in uname.object_exports(Path(path).read_bytes()):
            require(name not in all_exports, "Runtime107 native export collision: " + name)
            all_exports[name] = dict(path=path, object_sha256=digest, index=index)
    for name, row in bound["all_exports"].items():
        require(all_exports[name]["path"] == row["path"] and all_exports[name]["object_sha256"] == row["object_sha256"],
                "Changed uname provider ownership")
    require(all_exports[EXPORT]["index"] == 105 and all_exports[OWNER]["index"] == 106,
            "Wrong appended owner positions")
    return dict(original_101_and_uname_provider_binding=bound, complete_native_export_map=all_exports,
                preserved_native_objects=105, appended_native_objects=2,
                ordinary_import_contracts_bound=True, added_privileged_imports=0,
                unified_mixed_profile_gate_claimed=False)


def source_inputs(baseline, candidate, owner_report):
    paths = local_import_closure(ROOT, [Path(__file__).resolve()]) | {
        author.BOOT, author.LINKER, author.STACK, author.CALLBACK, author.MEMORY, author.BOOTCALL, author.OBSERVER,
        previous.author.TARGET, original.LINKER, author.retained.BOOT, author.retained.LINKER,
        owner_component.author.OWNER_SOURCE, ROOT / "compatibility/uname64-initial-v1-abi.json",
        ROOT / "compatibility/disk-init-uname-frame-v1-abi.json"}
    rows = {}
    for source in (baseline["source_inputs"], candidate["source_inputs"], owner_report["build"]["sources"]):
        for row in source.values():
            checked(row)
            require(row["path"] not in rows or rows[row["path"]] == row, "Conflicting source receipt")
            rows[row["path"]] = row
    for path in paths:
        row = identity(path)
        require(row["path"] not in rows or rows[row["path"]] == row, "Changed input source")
        rows[row["path"]] = row
    return dict(sorted(rows.items()))



def complete_metadata(baseline, selected, final, old_final):
    old_sections = {name: row for name, row in old_final["sections"].items() if name.startswith(".hia.")}
    require(set(old_sections) | {author.OWNED_SECTION, author.OWNER_SECTION} ==
            {name for name in final["sections"] if name.startswith(".hia.")}, "Metadata inventory changed")
    result = {}
    for name, row in old_sections.items():
        current = final["sections"][name]
        require(all(current[key] == row[key] for key in ("data", "size", "type", "flags", "alignment", "address")),
                "Original runtime105 metadata changed: " + name)
        result[name] = dict(bytes=row["size"], sha256=sha(row["data"]), original_runtime105=True)
    for index, output_name, source_name in ((105, author.OWNED_SECTION, ".hia.uabi"),
                                           (106, author.OWNER_SECTION, ".hia.abi")):
        parsed = native.object_elf(Path(selected["object_paths"][index]).read_bytes())
        require({name for name in parsed["sections"] if name.startswith(".hia.")} == {source_name},
                "Added owner has extra metadata")
        expected, observed = parsed["sections"][source_name], final["sections"][output_name]
        require(all(observed[key] == expected[key] for key in ("data", "size", "type", "flags", "alignment"))
                and observed["address"] == 0 and observed["type"] == 1 and observed["flags"] == 0,
                "Added metadata owner differs")
        result[output_name] = dict(bytes=observed["size"], sha256=sha(observed["data"]),
                                  native_index=index, source_section=source_name)
    return result


def composition_binding(baseline, candidate, owner, linked, image):
    base104, base103, base101 = ancestors(baseline)
    anonymous, paging = previous.previous.retained_components(base103)
    memory = read(previous.checked(base104["component_report"]))
    entry_part = read(previous.checked(baseline["component_report"]))
    entry_graph = read(previous.checked(entry_part["build_report"]))
    selected = inventory(baseline, candidate, owner)
    first101 = native.linked_binding(base101["native"], linked, image)
    images, metadata, aggregates, retention = [], [], [], []
    for key, path, retained in zip(("linked", "image"), (linked, image), first101["images"], strict=True):
        raw = Path(path).read_bytes(); final = native.image_elf(raw)
        old_final = native.image_elf(checked(baseline["executable"][key]))
        old_rows = retained["native"] + [previous.previous.anon_build.configuration_text(anonymous, final),
            previous.previous.retained_build.configuration_text(paging, final),
            previous.previous.memory_commit_text(memory, final)]
        entry_bound = previous.component.native.text_binding(entry_graph["native"]["path"], path)
        entry_object = native.object_elf(Path(entry_graph["native"]["path"]).read_bytes())
        entry_metadata = final["sections"][previous.SECTION]
        require(entry_metadata["data"] == entry_object["sections"][".hia.abi"]["data"], "User-entry ABI differs")
        old_rows.append(dict(path=entry_graph["native"]["path"], object_sha256=entry_graph["native"]["object_sha256"],
            text_base=entry_bound["text_base"], text_bytes=entry_bound["text_bytes"],
            original_text_sha256=entry_bound["text_sha256"], loaded_text_sha256=entry_bound["text_sha256"],
            exports={previous.EXPORT: final["symbols"][previous.EXPORT]["value"]}, relocations=[],
            metadata_section=previous.SECTION, metadata_offset=0, metadata_bytes=entry_metadata["size"],
            metadata_sha256=sha(entry_metadata["data"]), abi_records=entry_graph["native"]["abi"]))
        require(len(old_rows) == 105 and [row["path"] for row in old_rows] == selected["object_paths"][:105],
                "Complete original runtime105 native binding differs")
        reference = next(row for row in baseline["executable"]["executable_binding"]["images"] if row["bits"] == final["bits"])
        # The new linker consumes inputs in their explicit inventory order. The
        # existing baseline's complete object bytes and within-object order are
        # retained; final absolute placements are re-proven for this new image.
        require([row["object_sha256"] for row in reference["native"]] == selected["object_sha256"][:105],
                "Runtime105 retained byte inventory differs")
        added = uname.added_text_binding(added_inventory(selected), final)
        rows = old_rows + added
        require([row["path"] for row in rows] == selected["object_paths"], "Complete runtime107 binding differs")
        ordered = sorted(rows, key=lambda row: row["text_base"])
        require(all(a["text_base"] + a["text_bytes"] <= b["text_base"] for a, b in zip(ordered, ordered[1:])),
                "Native text ranges overlap")
        text = final["sections"][".text"]
        require(all(text["address"] <= row["text_base"] < row["text_base"]+row["text_bytes"] <=
                    text["address"]+text["size"] for row in rows), "Native text lies outside executable section")
        metadata.append(complete_metadata(baseline, selected, final, old_final))
        aggregate = native.bootcall.bind_image(selected["bootcall_inputs"], final)
        require(aggregate["object_inventory_count"] == 107, "Bootcall graph lacks the complete native inventory")
        retention.append(bootcall_retention.retained_bootcall_aggregate(
            baseline["executable"]["executable_binding"]["bootcall_aggregate"], aggregate))
        aggregates.append(aggregate)
        images.append(dict(retained, native=rows))
        require(Path(path).read_bytes() == raw, "Image changed while binding")
    same(images[0]["native"], images[1]["native"], "ELF32 native text differs")
    same(metadata[0], metadata[1], "ELF32 metadata differs")
    same(aggregates[0], aggregates[1], "ELF32 bootcall graph differs")
    same(retention[0], retention[1], "ELF32 retained bootcall contract differs")
    return dict(first101, images=images, total_native_object_count=107,
                original_native_objects_unchanged=105, appended_native_objects=2,
                original_runtime105_report=baseline["executable"], bootcall_aggregate=aggregates[0],
                complete_metadata=metadata[0], retained_bootcall_aggregate=retention[0],
                complete_added_uname_text_and_metadata_bound=True,
                full_native_placement_reverified=True, inventory_order_preserved=True,
                original_physical_order_preserved=False, object_internal_offsets_preserved=True,
                mixed_profile_prelink_claimed=False)


def proofs(executable):
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    physical = original.physical_binding(linked)
    symbols = physical["symbols"]
    cold = cold_binding.binding(linked, image, symbols)
    require(cold["physical_binding"] == physical and cold["assembly_calls_bound"] == 27, "Cold path changed")
    require(cold["retained_native_call_binding"]["bridge"]["target_symbol"] == EXPORT, "Wrong syscall bridge")
    adapted = cold["retained_bindings"]
    transport = {name: (adapted[name] if name in adapted else getattr(original, name + "_binding")(linked, image, symbols))
                 for name in previous.previous.RETAINED_BINDINGS if name != "timer"}
    transport["memory_commit"] = cold["memory_commit_binding"]
    transport["loader_alias_retire"] = cold["configuration_binding"]["loader_alias_retire_binding"]
    transport["pages_start_alias"] = adapted["pages_start_alias"]
    entry = previous.entry_binding.binding(linked, image, symbols)
    boot = original.boot_stack.prove(executable, symbols)
    fault = original.fault_stack.prove(executable, physical, expected_capture_kind="hia-fault-publish-v1")
    syscall = syscall_stack.prove(executable, physical, callback_kind="native-dispatch")
    callback = callback_stack.prove(executable, physical)
    require(all(row["native_regions"] == 107 for row in (boot, fault, syscall, callback)),
            "A stack proof omitted part of the full image")
    require(boot["required_stack_bytes"] <= 65536 and boot["configured_stack_bytes"] == 65536,
            "Original boot stack policy changed")
    parsed = [native.image_elf(checked(executable[key])) for key in ("linked", "image")]
    same(uname.image_symbols(parsed), symbols, "Image physical symbols differ")
    return dict(physical_binding=physical, cold_memory_binding=cold, retained_transport_bindings=transport,
                user_entry_binding=entry, boot_stack_proof=boot, fault_stack_proof=fault,
                syscall_stack_proof=syscall, callback_stack_proof=callback,
                complete_observer_bytes=observer_binding.observer_bytes_binding(executable),
                normal_return_binding=uname.normal_return_binding(parsed, symbols),
                actual_callback_calls=uname.observer_linked_calls(checked(executable["observer"]), linked, image),
                static_only=True, guest_executions=0, full_linux_acceptance="HOLD")


def descriptor_binding(sealing, selected, script):
    descriptors, host = sealing["native_descriptors"], sealing["host_descriptors"]
    require(len(descriptors) == 107 and len(host) == 2 and len(set(descriptors+host)) == 109,
            "Sealed descriptor inventory differs")
    require(all(type(value) is int and value >= 0 for value in descriptors+host), "Invalid sealed descriptor")
    require(sealing["native_seals"] == sealing["host_seals"] == 15, "Native or host input is not sealed")
    same(sealing["object_sha256"], selected["object_sha256"], "Sealed object bytes differ")
    same(script, author.linker_bytes(descriptors[101:107]), "Linker script differs")
    paths = ["/proc/self/fd/"+str(value) for value in descriptors+host]
    for fd in descriptors[101:107]:
        require([path for path in paths if fnmatch.fnmatchcase(path, author.descriptor_pattern(fd))] ==
                ["/proc/self/fd/"+str(fd)], "Metadata selector has another owner")
    return dict(sealed_native_objects=107, sealed_host_objects=2, metadata_owner_indices=list(range(101,107)),
                singleton_selectors=True, actual_linker_script_bound=True)


def link(output, baseline, candidate, owner, selected, tools, commands):
    observer = output / "observer.o"
    with uname.sealed_objects([author.BOOT], [identity(author.BOOT)["sha256"]]) as assembly:
        uname.run(output, "assemble", [tools["as"]["path"], "--64", "-o", observer, assembly["paths"][0]],
                  commands, pass_fds=assembly["descriptors"])
        uname.verify_originals([author.BOOT], assembly["payloads"])
        assembly_sealing = dict(descriptors=assembly["descriptors"], seals=assembly["seals"], source=identity(author.BOOT))
    require(len(uname._observer_calls(observer.read_bytes())) == 1, "Expected exactly one uname callback")
    observer_providers = uname.observer_provider_bindings(selected, observer.read_bytes())
    script, linked, image = output / "runtime107.ld", output / "guest.elf", output / "guest32.elf"
    with uname.sealed_objects(selected["object_paths"], selected["object_sha256"]) as objects:
        script.write_bytes(author.linker_bytes(list(objects["descriptors"])[101:107]))
        with uname.sealed_objects([observer, script], [identity(observer)["sha256"], identity(script)["sha256"]]) as host:
            sealing = dict(native_descriptors=list(objects["descriptors"]), host_descriptors=list(host["descriptors"]),
                           native_seals=objects["seals"], host_seals=host["seals"], object_sha256=objects["sha256"])
            descriptors = descriptor_binding(sealing, selected, script.read_bytes())
            uname.run(output, "link", [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z",
                "max-page-size=0x1000", "-T", host["paths"][1], "-o", linked, host["paths"][0], *objects["paths"]],
                commands, pass_fds=objects["descriptors"]+host["descriptors"])
            uname.verify_originals([observer, script], host["payloads"])
        uname.verify_originals(selected["object_paths"], objects["payloads"])
    require(not uname.run(output, "undefined", [tools["nm"]["path"], "-u", linked], commands).strip(),
            "Linked kernel has unresolved symbols")
    uname.run(output, "convert", [tools["objcopy"]["path"], "-O", "elf32-i386", linked, image], commands)
    return dict(linked=identity(linked), image=identity(image), observer=identity(observer), linker=identity(script),
                assembly_sealing=assembly_sealing, sealed_inputs=sealing, descriptor_binding=descriptors,
                observer_provider_binding=observer_providers,
                executable_binding=composition_binding(baseline, candidate, owner, linked, image),
                image_frozen_monotonic_ns=time.monotonic_ns())


def verify_journals(report, baseline):
    """Bind recorded subprocess identity, operands, environment and streams."""
    output = Path(report["output"])
    executable, tools = report["executable"], report["tools"]
    same(tools, uname.tools_for(ancestors(baseline)[2]), "Host tool inventory changed")
    assembly, sealing = executable["assembly_sealing"], executable["sealed_inputs"]
    assembly_fds = assembly["descriptors"]
    require(len(assembly_fds) == 1 and type(assembly_fds[0]) is int and assembly_fds[0] >= 0
            and assembly["seals"] == 15, "Assembly source not sealed")
    same(assembly["source"], identity(author.BOOT), "Assembly source identity differs")
    fdpath = lambda value: "/proc/self/fd/" + str(value)
    native_fds, host_fds = sealing["native_descriptors"], sealing["host_descriptors"]
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    specifications = [
        ("assemble", [tools["as"]["path"], "--64", "-o", executable["observer"]["path"],
                      fdpath(assembly_fds[0])], assembly_fds),
        ("link", [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z",
                  "max-page-size=0x1000", "-T", fdpath(host_fds[1]), "-o", linked,
                  fdpath(host_fds[0]), *map(fdpath, native_fds)], native_fds + host_fds),
        ("undefined", [tools["nm"]["path"], "-u", linked], []),
        ("convert", [tools["objcopy"]["path"], "-O", "elf32-i386", linked, image], []),
    ]
    require(len(report["commands"]) == len(specifications), "Host command count differs")
    for row, (label, command, descriptors) in zip(report["commands"], specifications, strict=True):
        same((row["label"], row["command"], row["inherited_descriptors"]),
             (label, command, list(descriptors)), "Host command operands differ")
        same((row["cwd"], row["environment"], row["timeout_seconds"]),
             (str(output), {"PATH": ""}, 120), "Host command environment differs")
    scripts = [
        ("baseline105-readback", baseline["source_inputs"]["tools/build_disk_init_user_entry_runtime_v1.py"]["path"],
         "baseline", "--verify-only", 7200),
        ("uname-caller-readback", uname.caller_build.__file__, "candidate", "--replay-report", 300),
        ("uts-owner-readback", owner_component.__file__, "owner", "--replay", 300),
    ]
    require(len(report["readers"]) == len(scripts), "Saved reader count differs")
    for row, (label, script, key, flag, timeout) in zip(report["readers"], scripts, strict=True):
        script = Path(script).resolve()
        target = report["inputs"][key]
        command = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(script), flag, target["path"]]
        same((row["label"], row["command"], row["cwd"], row["environment"], row["timeout_seconds"]),
             (label, command, str(script.parent.parent),
              reader_environment(output / "reader-temporary" / label), timeout),
             "Saved reader invocation differs")
        same(row["inputs"], dict(script=identity(script), report=target, python=identity(sys.executable)),
             "Saved reader input receipts differ")
        require(not checked(row["stderr"]).strip(), "Saved reader emitted an error")
        result = json.loads(checked(row["stdout"]))
        if key == "baseline":
            require(result["status"] == "BUILT" and result["native_linked_object_count"] == 105
                    and result["hia_compiler_invocations"] == result["guest_executions"] == 0,
                    "Saved baseline reader result differs")
        elif key == "candidate":
            same(result, dict(status="PASS", mode="saved-replay", new_subject_executions=0),
                 "Saved caller readback differs")
        else:
            same(result, dict(status="PASS", replayed_cases=3746, new_native_calls=0),
                 "Saved UTS readback differs")
    for row in report["commands"] + report["readers"]:
        require(type(row["exit_code"]) is int and row["exit_code"] == 0 and row["timed_out"] is False,
                "Unsuccessful subprocess recorded")
        require(type(row["elapsed_seconds"]) in (int, float) and 0 <= row["elapsed_seconds"] < 86400,
                "Invalid subprocess duration")
        for stream in ("stdout", "stderr"):
            require(row[stream]["path"] == str(output / (row["label"] + "." + stream)),
                    "Subprocess stream lies outside its output")
            checked(row[stream])
    require(checked(report["commands"][2]["stdout"]).strip() == b"", "Unresolved native symbols")


def verify(path_or_report):
    report = read(path_or_report) if isinstance(path_or_report, (str, Path)) else path_or_report
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Incomplete runtime107 composition")
    require(report["full_linux_acceptance"] == "HOLD", "Runtime107 acceptance scope changed")
    require(report["native_linked_object_count"] == 107 and all(report[name] is False for name in FALSE_CLAIMS),
            "Runtime107 build scope changed")
    require(report["hia_compiler_invocations"] == report["new_native_calls"] == report["guest_executions"] == 0,
            "Static composition claimed target execution")
    frozen = report["executable"]["image_frozen_monotonic_ns"]
    require(type(frozen) is int and frozen > 0, "Missing completed image freeze time")
    previous.verify_artifact_manifest(report)
    baseline = baseline105(report["inputs"]["baseline"]["path"])
    candidate = select_caller(report["inputs"]["candidate"]["path"])
    owner_report, owner = select_owner(report["inputs"]["owner"]["path"])
    same(report["owner_native_evidence"], owner_binding.binding(owner_report), "Tested UTS graph changed")
    for row in report["inputs"].values(): checked(row)
    same(report["source_derivation"], author.check(), "Source derivation changed")
    same(report["source_inputs"], source_inputs(baseline, candidate, owner_report), "Source closure changed")
    for number, (name, row) in enumerate(report["source_inputs"].items()):
        same((Path(report["output"])/"inputs"/(str(number)+".source")).read_bytes(), checked(row), "Saved source differs")
    selected = inventory(baseline, candidate, owner)
    same(report["inventory_extension"], selected, "Native inventory changed")
    same(report["provider_binding"], providers(ancestors(baseline)[2], candidate, owner, selected), "Provider graph changed")
    executable = report["executable"]
    for key in ("linked", "image", "observer", "linker"): checked(executable[key])
    same(executable["descriptor_binding"], descriptor_binding(executable["sealed_inputs"], selected,
         checked(executable["linker"])), "Sealed descriptor binding changed")
    same(executable["observer_provider_binding"], uname.observer_provider_bindings(selected, checked(executable["observer"])),
         "Observer provider graph changed")
    same(executable["executable_binding"], composition_binding(baseline, candidate, owner,
         executable["linked"]["path"], executable["image"]["path"]), "Complete native image changed")
    same(report["proofs"], proofs(executable), "Image proof changed")
    same(read(Path(report["output"])/"commands.json"), report["commands"], "Host command journal changed")
    same(read(Path(report["output"])/"readers.json"), report["readers"], "Saved reader journal changed")
    require([row["label"] for row in report["commands"]] == ["assemble", "link", "undefined", "convert"],
            "Host command inventory differs")
    require([row["label"] for row in report["readers"]] ==
            ["baseline105-readback", "uname-caller-readback", "uts-owner-readback"], "Saved reader inventory differs")
    for row in report["commands"] + report["readers"]:
        require(row["exit_code"] == 0 and row["timed_out"] is False, "Failed command recorded as success")
        checked(row["stdout"]); checked(row["stderr"])
    for row in report["tools"].values(): checked(row)
    verify_journals(report, baseline)
    previous.verify_artifact_manifest(report)
    return report


def build(args):
    output = safe_output(args.output, (args.baseline_report, args.candidate_report, args.owner_report))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), native_linked_object_count=107,
                  hia_compiler_invocations=0, new_native_calls=0, guest_executions=0,
                  full_linux_acceptance="HOLD", commands=[], readers=[], **dict.fromkeys(FALSE_CLAIMS, False))
    try:
        report["inputs"] = {name: identity(path) for name, path in
                            (("baseline",args.baseline_report),("candidate",args.candidate_report),("owner",args.owner_report))}
        baseline = baseline105(args.baseline_report, output=output, journal=report["readers"])
        caller_result = reader(output, "uname-caller-readback", uname.caller_build.__file__, args.candidate_report,
                               "--replay-report", report["readers"])
        require(caller_result == dict(status="PASS", mode="saved-replay", new_subject_executions=0),
                "Caller saved readback differs")
        owner_result = reader(output, "uts-owner-readback", owner_component.__file__, args.owner_report,
                              "--replay", report["readers"])
        require(owner_result == dict(status="PASS", replayed_cases=3746, new_native_calls=0), "UTS saved readback differs")
        candidate, (owner_report, owner) = select_caller(args.candidate_report), select_owner(args.owner_report)
        base101 = ancestors(baseline)[2]
        require(candidate["compiler"]["sha256"] == base101["native"]["compiler_identities"]["user_views"]["sha256"]
                and owner["compiler_sha256"] == base101["native"]["compiler_identities"]["disjoint"]["sha256"],
                "New HIA owners use different compiler identities")
        selected = inventory(baseline, candidate, owner)
        sources = source_inputs(baseline, candidate, owner_report)
        tools = uname.tools_for(base101)
        require(tools["python"] == identity(sys.executable), "Native composition interpreter differs")
        report.update(source_derivation=author.check(), source_inputs=sources, tools=tools,
                      owner_native_evidence=owner_binding.binding(owner_report),
                      inventory_extension=selected, provider_binding=providers(base101,candidate,owner,selected))
        inputs = output/"inputs"; inputs.mkdir()
        for number, (name, row) in enumerate(sources.items()):
            (inputs/(str(number)+".source")).write_bytes(checked(row))
        report["executable"] = link(output, baseline, candidate, owner, selected, tools, report["commands"])
        report["proofs"] = proofs(report["executable"])
        save(output/"proofs.json", report["proofs"])
        report.update(status="BUILT", artifact_manifest=previous.artifact_manifest(output))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output/"report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline-report", "candidate-report", "owner-report", "output", "verify-only"):
        parser.add_argument("--"+name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        require(not any((args.baseline_report,args.candidate_report,args.owner_report,args.output)), "Choose build or readback")
        result = verify(args.verify_only)
    else:
        require(all((args.baseline_report,args.candidate_report,args.owner_report,args.output)), "Need three original reports and a fresh output")
        result = build(args)
    print(json.dumps({name:result[name] for name in ("schema","status","output","native_linked_object_count",
                     "hia_compiler_invocations","guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
