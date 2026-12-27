#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a separate 103-object image selecting the complete HIA callback owner.

The retained runtime102 is verified by its own original executable verifier.
All of its whole objects remain linked. A separate byte/metadata/transport
proof covers this image; no legacy object count or labels are fabricated.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Callback complete image verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_callback_complete_v1 as author
import build_disk_init_fault_controls_runtime as predecessor

common = predecessor.common
require, sha, identity = common.require, common.sha, common.identity
read_receipt, write_json, section_bytes = common.read_receipt, common.write_json, common.section_bytes
SCHEMA = "heptakernel.callback-complete-v1-image.v1"
SOURCE = ROOT / "src/disk_init_callback_complete_v1.hepta"
SOURCE_SHA256 = "8bcfaafeedd070e5defae7a2043272a8e8cddd5024e86a8d1b062f54bef5a04f"
EXPORT = author.EXPORT


def configure(report):
    global runtime, native, snapshots, stack_checker, native_test
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report["schema"] == predecessor.SCHEMA and report["status"] == "BUILT" and
            report["native_linked_object_count"] == 102, "Expected the original runtime102 report")
    base101 = predecessor.configure(report["baseline"]["report"]["path"])
    runtime, native, snapshots = predecessor.runtime, predecessor.native, predecessor.snapshots
    # Import additive modules from this checkout after the original modules
    # have retained their original roots. No module globals are rebound.
    stack_checker = predecessor.module_from_path("_callback_complete_v1_stack",
        ROOT / "tools/check_disk_init_callback_complete_v1_stack.py")
    native_test = predecessor.module_from_path("_callback_complete_v1_native_test",
        ROOT / "tests/test_disk_init_callback_complete_v1.py")
    return base101


def command(output, label, argv, journal, *, pass_fds=(), timeout=900):
    argv = list(map(str, argv))
    started = time.monotonic()
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    with stdout.open("xb") as out, stderr.open("xb") as err:
        result = subprocess.run(argv, cwd=output, stdout=out, stderr=err,
            env=dict(os.environ, TMPDIR=str(output)), pass_fds=pass_fds, timeout=timeout)
    journal.append(dict(label=label, command=argv, cwd=str(output), returncode=result.returncode,
        timeout_seconds=timeout, elapsed_seconds=time.monotonic() - started,
        temporary_directory=str(output), inherited_descriptors=list(pass_fds),
        stdout=identity(stdout), stderr=identity(stderr)))
    write_json(output / "commands.json", journal)
    require(result.returncode == 0, "Tool failed: " + label)
    return stdout.read_bytes()


def original(path, output=None, journal=None, *, rerun=False):
    receipt = identity(path)
    report = json.loads(read_receipt(receipt))
    configure(report)
    matches = [row for name, row in report["source_inputs"].items()
               if name.endswith("/tools/build_disk_init_fault_controls_runtime.py")]
    require(len(matches) == 1, "Original runtime102 verifier is not unique")
    verifier = matches[0]
    read_receipt(verifier)
    if rerun:
        argv = [sys.executable, "-I", "-B", verifier["path"], "--verify-report", receipt["path"]]
        if output is None:
            checked = subprocess.run(argv, capture_output=True, timeout=900)
            require(checked.returncode == 0, "Original runtime102 readback failed: " +
                    checked.stderr.decode(errors="replace"))
            raw = checked.stdout
        else:
            raw = command(output, "verify-predecessor", argv, journal)
        checked = json.loads(raw)
        require(checked["status"] == "BUILT" and checked["native_objects"] == 102,
                "Original verifier returned a different image scope")
    for row in report["source_inputs"].values():
        read_receipt(row)
    for row in report["tools"].values():
        read_receipt(row)
    for key in ("linked", "image", "observer", "linker"):
        read_receipt(report["executable"][key])
    rows = report["executable"]["executable_binding"]["images"][0]["native"]
    require(len(rows) == len({r["path"] for r in rows}) == 102, "Original object inventory differs")
    for row in rows:
        require(sha(Path(row["path"]).read_bytes()) == row["object_sha256"], "Original object changed")
    require(identity(path) == receipt, "Original report changed during verification")
    return report, dict(report=receipt, verifier=verifier, original_whole_objects=102,
        original_verifier_used_on_original_image=True, original_verifier_used_on_new_image=False)


def native_catalog(report):
    """Recreate every deterministic input, result and category in the host run."""
    records = [json.loads(line) for line in gzip.decompress(read_receipt(report["cases"])).splitlines()]
    require(len(records) == 274, "Native evidence count changed")
    base = records[0]["page_address"]
    require(type(base) is int and 0x08001000 <= base <= 0x08001000 + 127 * 0x10000 and
            (base - 0x08001000) % 0x10000 == 0, "Native guarded page reservation differs")
    expected_cases = native_test.cases(base, base - 4096)
    require(len(expected_cases) == len(records), "Native case catalog size changed")
    totals = dict(native_calls=0, normal=0, terminal=0, bridge_errors=0, boundary_refusals=0,
                  reference_calls=0, reference_cases=0)
    keys = {"index", "name", "arguments", "page_address", "before_hex", "after_hex",
            "result", "expected", "reference_result"}
    for index, (row, case) in enumerate(zip(records, expected_cases, strict=True)):
        name, args, words, differential = case
        require(set(row) == keys and type(row["index"]) is int and row["index"] == index and
                row["name"] == name and row["arguments"] == args and row["page_address"] == base and
                all(type(value) is int and 0 <= value <= native_test.MASK for value in row["arguments"]),
                "Native ordered case identity/arguments differ")
        before = bytearray(hashlib.shake_256(name.encode()).digest(4096))
        for address, value in words.items():
            struct.pack_into("<Q", before, address - base, value & native_test.MASK)
        require(row["before_hex"] == before.hex(), "Native deterministic before-page differs")
        result, after = native_test.prediction(bytes(before), base, args)
        require(type(row["result"]) is type(row["expected"]) is int and
                result == row["result"] == row["expected"] and after.hex() == row["after_hex"],
                "Native complete-page evidence differs")
        require((type(row["reference_result"]) is int and row["reference_result"] == result)
                if differential else row["reference_result"] is None,
                "Native differential result or refusal scope differs")
        totals["native_calls"] += 1
        kind = "boundary_refusals" if not differential else (
            "normal" if args[3] & 0xffffffff == 0 else
            "terminal" if args[3] & 0xffffffff == 16 else "bridge_errors")
        totals[kind] += 1
        if differential:
            totals["reference_cases"] += 1
            totals["reference_calls"] += 1 + int(result == 16)
    totals.update(status="PASS", compared_bytes_per_case=4096, complete_native_text_reread=True,
                  guarded_page_mapping=True, protected_unused_frame_and_process=True, guest_executions=0)
    require(report["native"] == totals, "Native category/differential totals or scope changed")
    return totals


def native_reference_binding(report, base, output):
    rows = base["executable"]["executable_binding"]["images"][0]["native"]
    objects = []
    for name in ("native_disk_init_callback_dispatch", "native_disk_init_callback_finish", "native_disk_init_exit_publish"):
        selected = [r for r in rows if name in r["exports"]]
        require(len(selected) == 1, "Original native reference owner differs: " + name)
        objects.append(selected[0]["path"])
    require(native_test.bind_objects(objects, Path(output) / "original-providers.so") == report["reference_bindings"],
            "Complete original differential provider text changed")
    return objects


def component(path, base):
    receipt = identity(path)
    report = json.loads(read_receipt(receipt))
    require(report["schema"] == "heptakernel.disk-init-callback-complete-v1-native.v1" and
            report["status"] == "PASS" and report["runtime_qualified"] is False and
            report["actual_compiler_executions"] == 2 and report["guest_executions"] == 0,
            "Expected actual native complete-v1 qualification")
    require(sha(SOURCE.read_bytes()) == SOURCE_SHA256 == report["source"]["sha256"],
            "Complete HIA owner source changed")
    require(report["compiler"]["sha256"] == native_test.COMPILER_SHA256,
            "Complete owner compiler release changed")
    read_receipt(report["compiler"])
    for name, row in report["source_inputs"].items():
        require(read_receipt(row) == (ROOT / name).read_bytes(), "Native input differs: " + name)
        saved = Path(path).parent / "inputs" / name
        require(saved.read_bytes() == read_receipt(row), "Native source snapshot changed")
    rows = report["commands"]
    output = Path(path).resolve().parent
    reference_objects = native_reference_binding(report, base, output)
    reference_library = output / "original-providers.so"
    expected_commands = {
        "compile-1": [report["compiler"]["path"]],
        "compile-2": [report["compiler"]["path"]],
        "alias": ["objcopy", "--redefine-sym", "f0=" + EXPORT, str(output / "complete-original.o"), str(output / "complete.o")],
        "link": ["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(output / "complete.so"), str(output / "complete.o")],
        "candidate-assemble": ["cc", "-c", "-m64", "-nostdlib", "-fno-pie", "-o", str(output / "candidate-boot.o"),
            report["source_inputs"]["arch/x86_64/disk_init_callback_complete_v1_boot.S"]["path"]],
        "reference-link": ["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(reference_library), *reference_objects],
        "native-execution": [sys.executable, "-I", "-B", report["source_inputs"]["tests/test_disk_init_callback_complete_v1.py"]["path"],
            "--execute-native", str(output / "complete.so"), "--output", str(output), "--reference-library", str(reference_library)]}
    require([r["label"] for r in rows] == list(expected_commands), "Native command inventory changed")
    for row in rows:
        require(row["returncode"] == 0 and row["command"] == expected_commands[row["label"]],
                "Native qualification command attribution differs")
        for stream in ("stdout", "stderr"):
            require(row[stream]["path"] == str(output / (row["label"] + "." + stream)), "Native command log path differs")
        read_receipt(row["stdout"])
        read_receipt(row["stderr"])
    first, second = (read_receipt(row["stdout"]) for row in rows[:2])
    require(first == second and first.startswith(b"\x7fELF"), "Native compiler outputs differ")
    obj = read_receipt(report["native_object"])
    parsed, raw = native.object_elf(obj), native.object_elf(first)
    require(parsed["sections"][".text"]["data"] == raw["sections"][".text"]["data"],
            "Renaming modified complete native text")
    require(not any(r["size"] for r in parsed["sections"].values() if r["type"] in (4, 9)) and
            not any(r["name"] and r["section"] == 0 for r in parsed["records"]),
            "Complete owner has imports or relocations")
    text = parsed["sections"][".text"]
    require({n for n, r in parsed["symbols"].items() if r["info"] == 18 and
             r["section"] == text["index"]} == {EXPORT}, "Complete owner export universe differs")
    read_receipt(report["shared_library"])
    require(native_test.bind_objects([report["native_object"]["path"]], report["shared_library"]["path"])
            == report["native_binding"], "Complete original host-linked text changed")
    native_catalog(report)
    require(identity(path) == receipt, "Native report changed during readback")
    return report, dict(report=receipt, object=report["native_object"], source=report["source"],
        compiler=report["compiler"], recorded_native_calls=274, repeated_native_calls=0,
        complete_page_evidence_rechecked=True, complete_ordered_catalog_recreated=True,
        original_differential_graph_rebound=True, input_sources_match_candidate=True)


def selected_objects(base, part):
    rows = base["executable"]["executable_binding"]["images"][0]["native"]
    paths = [row["path"] for row in rows] + [part["native_object"]["path"]]
    hashes = [row["object_sha256"] for row in rows] + [part["native_object"]["sha256"]]
    require(len(paths) == len(set(paths)) == len(hashes) == 103, "103 whole objects must remain distinct")
    return paths, hashes


def source_inputs(base, part):
    rows = {row["path"]: row for row in base["source_inputs"].values()}
    rows.update({row["path"]: row for row in part["source_inputs"].values()})
    paths = stack_checker.source_paths() | runtime.boot_stack.source_paths() | {
        Path(__file__).resolve(), Path(predecessor.__file__).resolve(), Path(common.__file__).resolve(),
        ROOT / "tools/build_disk_init_workspace_claim_runtime.py",
        ROOT / "tools/check_disk_init_fault_controls_stack.py"}
    for path in paths:
        rows[str(path.resolve())] = identity(path)
    return dict(sorted(rows.items()))


def physical_transport(executable, physical, base):
    s, previous = physical["symbols"], base["physical_binding"]["symbols"]
    roots = [row for row in physical["resident_roots"] if row["kind"] != "readonly"]
    require(roots == [r for r in base["physical_binding"]["resident_roots"] if r["kind"] != "readonly"],
            "Original writable resident roots changed")
    require(s["__writable_start"] == previous["__writable_start"] == 0x400000 and
            s["__kernel_end"] == previous["__kernel_end"] == 0x4d2000,
            "Original writable arena changed")
    images = [runtime.elf(read_receipt(executable[k])) for k in ("linked", "image")]
    old = runtime.elf(read_receipt(base["executable"]["linked"]))
    for name in (".data", ".bss"):
        require(all(all(image["sections"][name][key] == old["sections"][name][key]
            for key in ("type", "flags", "address", "size", "data")) for image in images),
            "Initial writable storage changed: " + name)
    targets = dict(runtime.CALLS, fault_controls=predecessor.EXPORT, callback_complete=EXPORT)
    del targets["callback_dispatch"]
    del targets["exit_publish"]
    require(len(targets) == 25, "Expected exactly 25 direct assembly CALL sites")
    calls = {}
    for name, target in targets.items():
        site, returned = s[name + "_call_site"], s[name + "_call_return"]
        require(site + 5 == returned, "Direct CALL boundary changed")
        code = b"\xe8" + struct.pack("<i", s[target] - returned)
        require(all(section_bytes(image, site, 5) == code for image in images), "Direct CALL changed: " + name)
        calls[name] = dict(site=site, returned=returned, target=target, bytes_hex=code.hex())
    unchanged = ("fault_publish", "callback_observe", "exec_start", "paging", "paging_start",
        "stop_report", "activation_start", "paging_activate", "descriptor_start", "import_prepare",
        "syscall_start", "boot_policy", "stack", "context_start", "pages_start", "pages_start_alias",
        "timer", "memory_admit", "memory_start", "pmm", "user_memory_claim", "loader_alias_retire",
        "anonymous", "anon_start", "device_prepare", "pic")
    bindings = {name: getattr(runtime, name + "_binding")(
        executable["linked"]["path"], executable["image"]["path"], s) for name in unchanged}
    # This retained binding proves the publisher call; the separate fault
    # proof establishes HIA ownership of the preceding control capture.
    publisher = bindings["fault_publish"]
    publisher["architecture_capture_and_control_reads_remain_in_assembly"] = False
    publisher["architecture_frame_capture_remains_in_assembly"] = True
    publisher["control_register_capture_owned_by_hia"] = True
    return dict(direct_assembly_calls=calls, direct_assembly_call_sites=25,
        original_writable_roots=roots, initial_writable_storage_unchanged=True,
        unchanged_transport_bindings=bindings, new_elf_resident_roots=0,
        retained_original_whole_objects=102, selected_complete_owner=EXPORT,
        original_dispatch_and_exit_exports_retained=True, original_direct_dispatch_and_exit_calls=0)


def stack_proofs(executable, physical):
    result = dict(boot=runtime.boot_stack.prove(executable, physical["symbols"]),
        fault=predecessor.candidate_fault_proof(executable, physical),
        callback_complete=stack_checker.prove(executable, physical))
    require(all(row["status"] == "PASS" for row in result.values()), "Candidate stack proof failed")
    require(result["fault"]["native_regions"] == result["callback_complete"]["native_regions"] == 103,
            "Stack proof omitted a whole native object")
    return result


def scope_contract(report):
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Expected built complete-v1 image")
    require((report["native_linked_object_count"], report["retained_native_objects"],
             report["appended_native_objects"], report["external_native_call_sites"]) == (103, 102, 1, 130),
            "Image object/call scope changed")
    require(report["runtime_qualified"] is report["default_profile_changed"] is False and
            report["guest_executions"] == report["new_native_host_executions"] == report["new_compiler_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Image readback scope promotion is forbidden")


def command_contracts(report, base):
    """Attribute the complete recorded argv, sealed FD order and temporary root."""
    tools = report["tools"]
    expected_tools = {name: base["tools"][name] for name in ("cc", "ld", "nm", "objcopy", "objdump")}
    expected_tools["python"] = identity(sys.executable)
    require(tools == expected_tools, "Exact image tool inventory or baseline identities changed")
    output = Path(report["output"])
    require(output.is_absolute() and output.resolve() == output, "Build output root is not canonical")
    rows = report["commands"]
    labels = ["verify-predecessor", "assemble-0", "assemble-1", "disassembly", "observer-undefined", "link", "undefined", "convert"]
    require([row["label"] for row in rows] == labels, "Build command inventory changed")
    linked, image, observer, source = (output / name for name in ("guest.elf", "guest32.elf", "runtime-0.o", "runtime.S"))
    link_fds = rows[5]["inherited_descriptors"]
    require(type(link_fds) is list and len(link_fds) == len(set(link_fds)) == 105 and
            all(type(fd) is int and fd >= 3 for fd in link_fds), "Sealed link descriptor inventory differs")
    fd_paths = ["/proc/self/fd/" + str(fd) for fd in link_fds]
    commands = [
        [sys.executable, "-I", "-B", report["baseline"]["verifier"]["path"], "--verify-report", report["baseline"]["report"]["path"]],
        [tools["cc"]["path"], "-m64", "-c", "-nostdlib", "-fno-pie", str(source), "-o", str(observer)],
        [tools["cc"]["path"], "-m64", "-c", "-nostdlib", "-fno-pie", str(source), "-o", str(output / "runtime-1.o")],
        [tools["objdump"]["path"], "-dr", str(observer)],
        [tools["nm"]["path"], "-u", str(observer)],
        [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", fd_paths[-1],
         "-o", str(linked), *fd_paths[:-1]],
        [tools["nm"]["path"], "-u", str(linked)],
        [tools["objcopy"]["path"], "-O", "elf32-i386", str(linked), str(image)]]
    keys = {"label", "command", "cwd", "returncode", "timeout_seconds", "elapsed_seconds",
            "temporary_directory", "inherited_descriptors", "stdout", "stderr"}
    for index, (row, argv) in enumerate(zip(rows, commands, strict=True)):
        require(set(row) == keys and row["command"] == argv and row["cwd"] == str(output) and
                row["temporary_directory"] == str(output) and row["timeout_seconds"] == 900 and
                row["returncode"] == 0, "Recorded build command/temporary directory differs: " + row["label"])
        require(type(row["elapsed_seconds"]) in (int, float) and math.isfinite(row["elapsed_seconds"]) and
                row["elapsed_seconds"] >= 0, "Invalid command duration")
        require(row["inherited_descriptors"] == (link_fds if index == 5 else []), "Unaccounted inherited descriptors")
        for stream in ("stdout", "stderr"):
            require(row[stream]["path"] == str(output / (row["label"] + "." + stream)), "Build log pathname differs")


def build(output, baseline_report, native_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_qualified=False,
        guest_executions=0, new_native_host_executions=0, new_compiler_executions=0,
        default_profile_changed=False, full_linux_acceptance="HOLD")
    journal = []
    try:
        base, base_binding = original(baseline_report, output, journal, rerun=True)
        part, part_binding = component(native_report, base)
        sources = source_inputs(base, part)
        result.update(baseline=base_binding, component=part_binding, source_inputs=sources,
            input_snapshots=common.save_inputs(output, sources), commands=journal,
            caller=author.inspect(author.TARGET.read_bytes(), author.ORIGINAL.read_bytes()))
        tools = {name: base["tools"][name] for name in ("cc", "ld", "nm", "objcopy", "objdump")}
        tools["python"] = identity(sys.executable)
        result["tools"] = tools
        paths, hashes = selected_objects(base, part)
        source = output / "runtime.S"
        source.write_bytes(author.TARGET.read_bytes())
        objects = []
        for index in range(2):
            obj = output / ("runtime-%d.o" % index)
            command(output, "assemble-%d" % index,
                [tools["cc"]["path"], "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", obj], journal)
            objects.append(obj)
        require(objects[0].read_bytes() == objects[1].read_bytes(), "Repeated assembly differs")
        observer = objects[0]
        raw_dis = command(output, "disassembly", [tools["objdump"]["path"], "-dr", observer], journal)
        runtime.check_assembly_disassembly(raw_dis.decode(), observer)
        undefined = command(output, "observer-undefined", [tools["nm"]["path"], "-u", observer], journal)
        wanted = set(runtime.CALLS.values()) - {"native_disk_init_callback_dispatch", "native_disk_init_exit_publish"}
        wanted |= {predecessor.EXPORT, EXPORT, "native_syscall_capture", "native_disk_init_irq_user",
                   "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
        require({line.split()[-1].decode() for line in undefined.splitlines()} == wanted,
                "Candidate assembly import universe differs")
        linked, image, linker = output / "guest.elf", output / "guest32.elf", output / "runtime.ld"
        linker.write_bytes(read_receipt(base["executable"]["linker"]))
        with snapshots.sealed_objects([observer], [sha(observer.read_bytes())]) as boot, \
             snapshots.sealed_objects(paths, hashes) as native_inputs, \
             snapshots.sealed_objects([linker], [sha(linker.read_bytes())]) as script:
            command(output, "link", [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z",
                "max-page-size=0x1000", "-T", script["paths"][0], "-o", linked,
                *boot["paths"], *native_inputs["paths"]], journal,
                pass_fds=boot["descriptors"] + native_inputs["descriptors"] + script["descriptors"])
            snapshots.verify_originals([observer], boot["payloads"])
            snapshots.verify_originals(paths, native_inputs["payloads"])
            snapshots.verify_originals([linker], script["payloads"])
            result["sealed_inputs"] = dict(objects=103, object_sha256=hashes,
                native_seals=native_inputs["seals"], observer_seals=boot["seals"], linker_seals=script["seals"])
        require(not command(output, "undefined", [tools["nm"]["path"], "-u", linked], journal).strip(),
                "Linked image contains unresolved symbols")
        command(output, "convert", [tools["objcopy"]["path"], "-O", "elf32-i386", linked, image], journal)
        executable = dict(linked=identity(linked), image=identity(image), observer=identity(observer),
            linker=identity(linker), executable_binding=native_image_binding(paths, hashes, linked, image))
        physical = runtime.physical_binding(linked)
        result.update(executable=executable, physical_binding=physical,
            observer_binding=common.observer_binding(observer, linked, image),
            physical_transport=physical_transport(executable, physical, base))
        write_json(output / "report.json", result)
        result["stack_proofs"] = stack_proofs(executable, physical)
        result.update(status="BUILT", native_linked_object_count=103, retained_native_objects=102,
            appended_native_objects=1, external_native_call_sites=130,
            image_frozen_monotonic_ns=time.monotonic_ns())
        verify(result, rerun_baseline=False, rerun_stack=False)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", result)
    return result


def verify(report, *, rerun_baseline=True, rerun_stack=True):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    scope_contract(report)
    base, binding = original(report["baseline"]["report"]["path"], rerun=rerun_baseline)
    require(binding == report["baseline"], "Original baseline binding changed")
    part, binding = component(report["component"]["report"]["path"], base)
    require(binding == report["component"], "Native component binding changed")
    require(source_inputs(base, part) == report["source_inputs"], "Candidate source universe changed")
    require(set(report["input_snapshots"]) == set(report["source_inputs"]), "Source snapshot inventory differs")
    for name, row in report["source_inputs"].items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "Saved source bytes changed")
    require(author.inspect(author.TARGET.read_bytes(), author.ORIGINAL.read_bytes()) == report["caller"],
            "Candidate assembly derivation changed")
    output, executable = Path(report["output"]), report["executable"]
    require((output / "runtime.S").read_bytes() == author.TARGET.read_bytes() and
            (output / "runtime-0.o").read_bytes() == (output / "runtime-1.o").read_bytes() ==
            read_receipt(executable["observer"]), "Assembled source or repeated object changed")
    require(read_receipt(executable["linker"]) == read_receipt(base["executable"]["linker"]), "Linker changed")
    for name in ("linked", "image"):
        read_receipt(executable[name])
    paths, hashes = selected_objects(base, part)
    require(executable["executable_binding"] == native_image_binding(paths, hashes,
        executable["linked"]["path"], executable["image"]["path"]), "Whole native image binding changed")
    physical = runtime.physical_binding(executable["linked"]["path"])
    require(physical == report["physical_binding"] and
            physical_transport(executable, physical, base) == report["physical_transport"], "Physical transport changed")
    require(common.observer_binding(executable["observer"]["path"], executable["linked"]["path"],
        executable["image"]["path"]) == report["observer_binding"], "Complete assembly binding changed")
    seals = report["sealed_inputs"]
    require(seals["objects"] == 103 and seals["object_sha256"] == hashes and
            seals["native_seals"] == seals["observer_seals"] == seals["linker_seals"] == snapshots.ALL_SEALS,
            "Sealed link input identities changed")
    require(set(report["stack_proofs"]) == {"boot", "fault", "callback_complete"} and
            all(row["status"] == "PASS" for row in report["stack_proofs"].values()), "Missing stack proof")
    if rerun_stack:
        require(stack_proofs(executable, physical) == report["stack_proofs"], "Complete stack proof changed")
    require(json.loads((output / "commands.json").read_bytes()) == report["commands"], "Command journal changed")
    command_contracts(report, base)
    for row in report["commands"]:
        require(row["returncode"] == 0 and row["cwd"] == str(output), "Build command failed or moved")
        read_receipt(row["stdout"])
        read_receipt(row["stderr"])
    for row in report["tools"].values():
        read_receipt(row)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("baseline-report", "native-report", "output", "verify-report"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.verify_report:
        require(not any((args.baseline_report, args.native_report, args.output)), "Readback arguments conflict")
        report = verify(args.verify_report)
    else:
        require(all((args.baseline_report, args.native_report, args.output)), "Missing build argument")
        report = build(args.output, args.baseline_report, args.native_report)
    print(json.dumps(dict(status=report["status"], native_objects=103, assembly_calls=25,
        image=report["executable"]["image"], stack_statuses={k: v["status"] for k, v in report["stack_proofs"].items()},
        guest_executions=0, default_profile_changed=False), sort_keys=True))


# The complete 103-object binder follows below, before main is invoked.


def native_image_binding(paths,hashes,linked,image):
    images=[runtime.elf(Path(p).read_bytes()) for p in (linked,image)]
    require([i['bits'] for i in images]==[64,32],'Actual image formats differ')
    rows=[];metadata={};exports={}
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest and struct.unpack_from('<HHI',raw,16)==(1,62,1),'Native object differs')
        parsed=native.object_elf(raw);text=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
        require(public and not set(public)&set(exports),'Native exports collide or vanish')
        bases={images[0]['symbols'][n]['value']-r['value'] for n,r in public.items()}
        require(len(bases)==1,'Whole native text placement differs');base=bases.pop();wanted=bytearray(text['data'])
        rel=parsed['sections'].get('.rela.text',dict(size=0,data=b''));calls=[];touched=set()
        require(all(not r['size'] or n=='.rela.text' for n,r in parsed['sections'].items() if r['type'] in (4,9)),
                'Native object has unmodeled relocation sections')
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted) and
                    wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4),'Unmodeled native call relocation')
            require(not touched&set(range(offset,offset+4)),'Overlapping native relocations');touched.update(range(offset,offset+4))
            symbol=parsed['records'][info>>32];require(symbol['section']==0,'External call has a local target')
            name=symbol['name'];dest=images[0]['symbols'][name]
            require(dest['info']==18 and dest['section']==images[0]['sections']['.text']['index'],'Native import is not an executable native export')
            address=dest['value'];delta=address+addend-base-offset;require(-(1<<31)<=delta<1<<31,'Native rel32 overflow')
            struct.pack_into('<i',wanted,offset,delta);calls.append(dict(offset=offset,target=name,address=address,displacement=delta))
        for final in images:
            require(section_bytes(final,base,len(wanted))==wanted,'Complete loaded native text differs')
            for name,row in public.items():
                actual=final['symbols'][name]
                require(actual['value']==base+row['value'] and actual['section']==final['sections']['.text']['index'] and
                        all(actual[k]==row[k] for k in ('info','other','size')),'Native export symbol differs')
        row=dict(path=str(Path(path).resolve()),object_sha256=digest,text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports={n:base+r['value'] for n,r in public.items()},relocations=calls,metadata_blocks=[])
        exports.update(row['exports'])
        for name,section in parsed['sections'].items():
            if name.startswith('.hia.'):
                require(index < 101, 'New scalar helper has unexpected metadata')
                target=name
                require((section['type'],section['flags'],section['alignment'])==(1,0,8) and section['size']%8==0,'Metadata geometry differs')
                data=metadata.setdefault(target,bytearray())
                row['metadata_blocks'].append(dict(section=target,source_section=name,offset=len(data),bytes=section['size'],sha256=sha(section['data'])))
                data.extend(section['data'])
            elif section['flags']&2 and name!='.text':require(section['size']==0,'Native object has unmodeled allocated storage')
        rows.append(row)
    require(len(rows)==103 and sum(len(r['relocations']) for r in rows[:101])==130 and
            not rows[101]['relocations'] and not rows[102]['relocations'],
            'Full original/new object-call inventory differs')
    require(all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(rows,rows[1:])),'Whole native text overlaps or reordered')
    meta={};bound=[]
    for final in images:
        actual={n:r['value'] for n,r in final['symbols'].items() if r['info']==18 and r['section']==final['sections']['.text']['index']}
        require(actual==exports,'Final native export universe differs')
        require({n for n in final['sections'] if n.startswith('.hia.')}==set(metadata),'Metadata section universe differs')
        for name,data in metadata.items():
            s=final['sections'][name]
            require((s['type'],s['flags'],s['alignment'],s['address'])==(1,0,8,0) and s['data']==data,'Complete metadata differs: '+name)
            meta[name]=dict(bytes=len(data),sha256=sha(data),alignment=8)
        loads=[{k:s[k] for k in ('type','flags','address','physical','file_bytes','memory_bytes','alignment')}
               for s in final['segments'] if s['type']==1]
        bound.append(dict(bits=final['bits'],native=rows,load_segments=loads))
    expected_allocated = {'.multiboot': (1, 2), '.text': (1, 6), '.rodata': (1, 2),
                          '.data': (1, 3), '.bss': (8, 3)}
    allocated = []
    for final in images:
        selected = {name: section for name, section in final['sections'].items() if section['flags'] & 2}
        require(set(selected) == set(expected_allocated), 'Final allocated section universe differs')
        require([segment['type'] for segment in final['segments']] == [1, 1] and
                [segment['flags'] for segment in final['segments']] == [5, 6],
                'Final program-header universe differs')
        layout = {}
        for name, section in sorted(selected.items()):
            require((section['type'], section['flags']) == expected_allocated[name] and section['size'] > 0,
                    'Final allocated section kind or permissions differ: ' + name)
            layout[name] = {key: section[key] for key in ('type', 'flags', 'address', 'size', 'alignment')}
            layout[name]['sha256'] = sha(section['data'])
        allocated.append(layout)
    require(allocated[0] == allocated[1] and bound[0]['load_segments'] == bound[1]['load_segments'],
            'ELF32 altered allocated bytes or PT_LOAD geometry')
    return dict(images=bound,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        complete_allocated_section_binding=allocated[0],exact_allocated_section_universe=True,
        whole_native_metadata=meta,native_objects=103,native_external_call_sites=130,
        original_whole_objects_retained=102,appended_whole_objects=1,
        original_metadata_aggregates_preserved=True,unified_mixed_profile_gate_claimed=False)


if __name__ == "__main__":
    main()
