#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the three complete getrusage HIA objects with a verified runtime105.

This is a new 108-object image. It retains the cold-memory and initial-entry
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
    raise SystemExit("Runtime108 composition requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_user_entry_runtime_v1 as previous
import build_disk_init_uname_owned_v1_runtime as uname
import author_disk_init_getrusage_nochild_runtime_v1 as author
import disk_init_getrusage_nochild_runtime_binding_v1 as binding
import disk_init_getrusage_nochild_reservation_v1 as reservation
import disk_init_getrusage_nochild_v1_build_support as component
import disk_init_memory_commit_binding_v1 as cold_binding
import disk_init_getrusage_nochild_bootcall_v1 as bootcall_retention
import disk_init_getrusage_nochild_observer_v1 as observer_binding
import check_disk_init_getrusage_nochild_v1_stack as syscall_stack
import check_disk_init_getrusage_nochild_v1_callback_stack as callback_stack
from hia_python_imports import local_import_closure

native, original = previous.native, previous.original
identity, sha, require, same = uname.identity, uname.sha, uname.require, uname.same
checked, save = uname.read_receipt, uname.write_json
SCHEMA = "heptakernel.disk-init-getrusage-nochild-runtime-build.v1"
EXPORT = author.EXPORT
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
        with tempfile.TemporaryDirectory(prefix="hia-uname108-baseline105-",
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
    candidate=read(path)
    component.verify(candidate)
    require(candidate["status"]=="COMPILED" and candidate["unique_complete_objects"]==3,
            "Need three complete qualified getrusage objects")
    return candidate





def inventory(baseline,candidate):
    return binding.inventory(baseline,candidate)





def providers(candidate,selected):
    return binding.providers(candidate,selected)


def source_inputs(baseline,candidate):
    paths=local_import_closure(ROOT,[Path(__file__).resolve()])|{
        author.BOOT,author.LINKER,author.STACK,author.CALLBACK,author.BOOTCALL,author.OBSERVER,
        component.SOURCE,component.ABI,previous.author.TARGET,original.LINKER,
        ROOT/"tools/check_disk_init_uname_owned_v1_stack.py",
        ROOT/"tools/check_disk_init_uname_owned_v1_callback_stack.py"}
    rows={}
    for source in (baseline["source_inputs"],candidate["source_inputs"]):
        for row in source.values():
            checked(row)
            require(row["path"] not in rows or rows[row["path"]]==row,"Conflicting source receipt")
            rows[row["path"]]=row
    for path in paths:
        require(not path.is_symlink() and path.resolve()==path,"Source path escaped")
        row=identity(path)
        require(row["path"] not in rows or rows[row["path"]]==row,"Changed source receipt")
        rows[row["path"]]=row
    return dict(sorted(rows.items()))



def complete_metadata(baseline,selected,final,old_final):
    return binding.complete_metadata(baseline,selected,final,old_final)


def composition_binding(baseline, candidate, linked, image):
    base104, base103, base101 = ancestors(baseline)
    anonymous, paging = previous.previous.retained_components(base103)
    memory = read(previous.checked(base104["component_report"]))
    entry_part = read(previous.checked(baseline["component_report"]))
    entry_graph = read(previous.checked(entry_part["build_report"]))
    selected = inventory(baseline, candidate)
    first101 = native.linked_binding(base101["native"], linked, image)
    images, metadata, aggregates, retention = [], [], [], []
    for key, path, retained in zip(("linked", "image"), (linked, image), first101["images"], strict=True):
        raw = Path(path).read_bytes(); final = native.image_elf(raw)
        old_final = native.image_elf(checked(baseline["executable"][key]))
        old_rows = retained["native"] + [previous.previous.anon_build.configuration_text(anonymous, final),
            previous.previous.retained_build.configuration_text(paging, final),
            previous.previous.memory_commit_text(memory, final)]
        entry_bound = binding.user_entry_text_binding(entry_graph["native"]["path"], final)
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
        added = binding.added_text_binding(selected, final)
        rows = old_rows + added
        require([row["path"] for row in rows] == selected["object_paths"], "Complete runtime108 binding differs")
        ordered = sorted(rows, key=lambda row: row["text_base"])
        require(all(a["text_base"] + a["text_bytes"] <= b["text_base"] for a, b in zip(ordered, ordered[1:])),
                "Native text ranges overlap")
        text = final["sections"][".text"]
        require(all(text["address"] <= row["text_base"] < row["text_base"]+row["text_bytes"] <=
                    text["address"]+text["size"] for row in rows), "Native text lies outside executable section")
        metadata.append(complete_metadata(baseline, selected, final, old_final))
        aggregate = native.bootcall.bind_image(selected["bootcall_inputs"], final)
        require(aggregate["object_inventory_count"] == 108, "Bootcall graph lacks the complete native inventory")
        retention.append(bootcall_retention.retained_bootcall_aggregate(
            baseline["executable"]["executable_binding"]["bootcall_aggregate"], aggregate))
        aggregates.append(aggregate)
        images.append(dict(retained, native=rows))
        require(Path(path).read_bytes() == raw, "Image changed while binding")
    same(images[0]["native"], images[1]["native"], "ELF32 native text differs")
    same(metadata[0], metadata[1], "ELF32 metadata differs")
    same(aggregates[0], aggregates[1], "ELF32 bootcall graph differs")
    same(retention[0], retention[1], "ELF32 retained bootcall contract differs")
    return dict(first101, images=images, total_native_object_count=108,
                original_native_objects_unchanged=105, appended_native_objects=3,
                original_runtime105_report=baseline["executable"], bootcall_aggregate=aggregates[0],
                complete_metadata=metadata[0], retained_bootcall_aggregate=retention[0],
                complete_added_getrusage_text_and_metadata_bound=True,
                full_native_placement_reverified=True, inventory_order_preserved=True,
                original_physical_order_preserved=False, object_internal_offsets_preserved=True,
                mixed_profile_prelink_claimed=False)


def proofs(baseline, executable):
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    workspace = binding.physical_binding(baseline, executable)
    physical = workspace["physical_binding"]
    symbols = physical["symbols"]
    cold = cold_binding.binding(linked, image, symbols)
    require(cold["physical_binding"] == physical and cold["assembly_calls_bound"] == 27, "Cold path changed")
    require(cold["retained_native_call_binding"]["bridge"]["target_symbol"] == "native_disk_init_usercopy_frame", "Wrong syscall bridge")
    workspace=dict(workspace,reservation_binding=reservation.binding(baseline,workspace,cold,
        executable["executable_binding"]["images"][0]["native"]))
    adapted = cold["retained_bindings"]
    transport = {name: (binding.callback_observe_binding(linked,image,symbols) if name=="callback_observe"
                        else adapted[name] if name in adapted
                        else getattr(original,name+"_binding")(linked,image,symbols))
                 for name in previous.previous.RETAINED_BINDINGS if name!="timer"}
    transport["memory_commit"] = cold["memory_commit_binding"]
    transport["loader_alias_retire"] = cold["configuration_binding"]["loader_alias_retire_binding"]
    transport["pages_start_alias"] = adapted["pages_start_alias"]
    entry = previous.entry_binding.binding(linked, image, symbols)
    boot = original.boot_stack.prove(executable, symbols)
    fault = original.fault_stack.prove(executable, physical, expected_capture_kind="hia-fault-publish-v1")
    syscall = syscall_stack.prove(executable, physical, callback_kind="native-dispatch")
    callback = callback_stack.prove(executable, physical)
    require(all(row["native_regions"] == 108 for row in (boot, fault, syscall, callback)),
            "A stack proof omitted part of the full image")
    require(boot["required_stack_bytes"] <= 65536 and boot["configured_stack_bytes"] == 65536,
            "Original boot stack policy changed")
    parsed = [native.image_elf(checked(executable[key])) for key in ("linked", "image")]
    same(uname.image_symbols(parsed), symbols, "Image physical symbols differ")
    return dict(physical_binding=physical, separate_workspace_binding=workspace, cold_memory_binding=cold, retained_transport_bindings=transport,
                user_entry_binding=entry, boot_stack_proof=boot, fault_stack_proof=fault,
                syscall_stack_proof=syscall, callback_stack_proof=callback,
                complete_observer_bytes=observer_binding.observer_bytes_binding(executable),
                normal_return_binding=uname.normal_return_binding(parsed, symbols),
                actual_callback_calls=binding.observer_linked_calls(checked(executable["observer"]), linked, image),
                static_only=True, guest_executions=0, full_linux_acceptance="HOLD")


def descriptor_binding(sealing, selected, script):
    descriptors, host = sealing["native_descriptors"], sealing["host_descriptors"]
    require(len(descriptors) == 108 and len(host) == 2 and len(set(descriptors+host)) == 110,
            "Sealed descriptor inventory differs")
    require(all(type(value) is int and value >= 0 for value in descriptors+host), "Invalid sealed descriptor")
    require(sealing["native_seals"] == sealing["host_seals"] == 15, "Native or host input is not sealed")
    same(sealing["object_sha256"], selected["object_sha256"], "Sealed object bytes differ")
    same(script, author.linker_bytes(descriptors[101:108]), "Linker script differs")
    paths = ["/proc/self/fd/"+str(value) for value in descriptors+host]
    for fd in descriptors[101:108]:
        require([path for path in paths if fnmatch.fnmatchcase(path, author.descriptor_pattern(fd))] ==
                ["/proc/self/fd/"+str(fd)], "Metadata selector has another owner")
    return dict(sealed_native_objects=108, sealed_host_objects=2, metadata_owner_indices=list(range(101,108)),
                singleton_selectors=True, actual_linker_script_bound=True)


def link(output, baseline, candidate, selected, tools, commands):
    observer = output / "observer.o"
    with uname.sealed_objects([author.BOOT], [identity(author.BOOT)["sha256"]]) as assembly:
        uname.run(output, "assemble", [tools["as"]["path"], "--64", "-o", observer, assembly["paths"][0]],
                  commands, pass_fds=assembly["descriptors"])
        uname.verify_originals([author.BOOT], assembly["payloads"])
        assembly_sealing = dict(descriptors=assembly["descriptors"], seals=assembly["seals"], source=identity(author.BOOT))
    observer_providers = binding.observer_provider_bindings(selected, observer.read_bytes())
    script, linked, image = output / "runtime108.ld", output / "guest.elf", output / "guest32.elf"
    with uname.sealed_objects(selected["object_paths"], selected["object_sha256"]) as objects:
        script.write_bytes(author.linker_bytes(list(objects["descriptors"])[101:108]))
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
                executable_binding=composition_binding(baseline, candidate, linked, image),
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
        ("getrusage-component-readback", component.__file__, "candidate", "--verify-only", 300),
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
        else:
            require(result["status"]=="COMPILED" and result["unique_complete_objects"]==3 and
                    result["native_subject_calls"]==result["guest_executions"]==0,
                    "Saved component reader scope differs")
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
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Incomplete runtime108 composition")
    require(report["full_linux_acceptance"] == "HOLD", "Runtime108 acceptance scope changed")
    require(report["native_linked_object_count"] == 108 and all(report[name] is False for name in FALSE_CLAIMS),
            "Runtime108 build scope changed")
    require(report["hia_compiler_invocations"] == report["new_native_calls"] == report["guest_executions"] == 0,
            "Static composition claimed target execution")
    frozen = report["executable"]["image_frozen_monotonic_ns"]
    require(type(frozen) is int and frozen > 0, "Missing completed image freeze time")
    previous.verify_artifact_manifest(report)
    baseline = baseline105(report["inputs"]["baseline"]["path"])
    candidate = select_caller(report["inputs"]["candidate"]["path"])
    for row in report["inputs"].values(): checked(row)
    same(report["source_derivation"], author.check(), "Source derivation changed")
    same(report["source_inputs"], source_inputs(baseline, candidate), "Source closure changed")
    for number, (name, row) in enumerate(report["source_inputs"].items()):
        same((Path(report["output"])/"inputs"/(str(number)+".source")).read_bytes(), checked(row), "Saved source differs")
    selected = inventory(baseline, candidate)
    same(report["inventory_extension"], selected, "Native inventory changed")
    same(report["provider_binding"], providers(candidate, selected), "Provider graph changed")
    executable = report["executable"]
    for key in ("linked", "image", "observer", "linker"): checked(executable[key])
    same(executable["descriptor_binding"], descriptor_binding(executable["sealed_inputs"], selected,
         checked(executable["linker"])), "Sealed descriptor binding changed")
    same(executable["observer_provider_binding"], binding.observer_provider_bindings(selected, checked(executable["observer"])),
         "Observer provider graph changed")
    same(executable["executable_binding"], composition_binding(baseline, candidate,
         executable["linked"]["path"], executable["image"]["path"]), "Complete native image changed")
    same(report["proofs"], proofs(baseline, executable), "Image proof changed")
    same(read(Path(report["output"])/"commands.json"), report["commands"], "Host command journal changed")
    same(read(Path(report["output"])/"readers.json"), report["readers"], "Saved reader journal changed")
    require([row["label"] for row in report["commands"]] == ["assemble", "link", "undefined", "convert"],
            "Host command inventory differs")
    require([row["label"] for row in report["readers"]] ==
            ["baseline105-readback", "getrusage-component-readback"], "Saved reader inventory differs")
    for row in report["commands"] + report["readers"]:
        require(row["exit_code"] == 0 and row["timed_out"] is False, "Failed command recorded as success")
        checked(row["stdout"]); checked(row["stderr"])
    for row in report["tools"].values(): checked(row)
    verify_journals(report, baseline)
    previous.verify_artifact_manifest(report)
    return report


def build(args):
    output = safe_output(args.output, (args.baseline_report, args.candidate_report))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), native_linked_object_count=108,
                  hia_compiler_invocations=0, new_native_calls=0, guest_executions=0,
                  full_linux_acceptance="HOLD", commands=[], readers=[], **dict.fromkeys(FALSE_CLAIMS, False))
    try:
        report["inputs"] = {name: identity(path) for name, path in
                            (("baseline",args.baseline_report),("candidate",args.candidate_report))}
        baseline = baseline105(args.baseline_report, output=output, journal=report["readers"])
        caller_result = reader(output, "getrusage-component-readback", component.__file__, args.candidate_report,
                               "--verify-only", report["readers"])
        require(caller_result["status"]=="COMPILED" and caller_result["unique_complete_objects"]==3,
                "Component saved readback differs")
        candidate = select_caller(args.candidate_report)
        base101 = ancestors(baseline)[2]
        require(candidate["user_compiler"]["sha256"] == base101["native"]["compiler_identities"]["user_views"]["sha256"]
                and candidate["ordinary"]["compilers"]["disjoint"]["sha256"] == base101["native"]["compiler_identities"]["disjoint"]["sha256"],
                "New HIA owners use different compiler identities")
        selected = inventory(baseline, candidate)
        sources = source_inputs(baseline, candidate)
        tools = uname.tools_for(base101)
        require(tools["python"] == identity(sys.executable), "Native composition interpreter differs")
        report.update(source_derivation=author.check(), source_inputs=sources, tools=tools,
                      inventory_extension=selected, provider_binding=providers(candidate,selected))
        inputs = output/"inputs"; inputs.mkdir()
        for number, (name, row) in enumerate(sources.items()):
            (inputs/(str(number)+".source")).write_bytes(checked(row))
        report["executable"] = link(output, baseline, candidate, selected, tools, report["commands"])
        report["proofs"] = proofs(baseline, report["executable"])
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
    for name in ("baseline-report", "candidate-report", "output", "verify-only"):
        parser.add_argument("--"+name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        require(not any((args.baseline_report,args.candidate_report,args.output)), "Choose build or readback")
        result = verify(args.verify_only)
    else:
        require(all((args.baseline_report,args.candidate_report,args.output)), "Need two original reports and a fresh output")
        result = build(args)
    print(json.dumps({name:result[name] for name in ("schema","status","output","native_linked_object_count",
                     "hia_compiler_invocations","guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
