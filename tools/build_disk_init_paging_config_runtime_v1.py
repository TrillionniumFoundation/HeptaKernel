#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose qualified HIA paging initialization with a verified runtime102 build.

The complete 102 objects and metadata remain byte-bound.  The paging ABI is
retained in its own checked ELF section.  This builder links existing qualified
objects; it does not compile HIA, change the default entry, or execute guests.
"""
from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Production configuration composition requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_runtime as original
import build_disk_init_anon_config_runtime_v1 as retained_build
import disk_init_paging_config_binding_v1 as configuration
import author_disk_init_paging_config_boot_v1 as author
import test_disk_init_paging_config_v1 as component

native = original.native
sha, identity = original.sha, original.identity
SCHEMA = "heptakernel.disk-init-paging-config-runtime-build.v1"
INVENTORY_SCHEMA = "heptakernel.disk-init-paging-config-runtime-inventory.v1"
EXPORT = configuration.EXPORT
SECTION = ".hia.paging_config"
BOOT = author.TARGET
ABI_EXPECTED = dict(kind=2, name=EXPORT, parameters=[7, 6, 6],
                    result=1, effects=14, contract=1, register_words=6, calls=0)
RETAINED_BINDINGS = (
    "fault_publish", "exit_publish", "callback_observe", "callback_dispatch",
    "exec_start", "paging", "paging_start", "pic", "stop_report",
    "activation_start", "paging_activate", "descriptor_start", "device_prepare",
    "import_prepare", "syscall_start", "boot_policy", "stack", "context_start",
    "pages_start", "timer", "memory_admit", "memory_start",
    "pmm", "user_memory_claim", "anon_start",
)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_identity(row):
    assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
    assert identity(row["path"]) == row
    return Path(row["path"]).resolve()


def original_build(path):
    """Verify the retained 102 report against its own images, without adaptation."""
    path = Path(path).resolve()
    before = identity(path)
    report = retained_build.verify(path)
    assert identity(path) == before
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 102
    extension = report["inventory_extension"]
    assert extension["current_native_objects"] == 102
    assert len(extension["object_paths"]) == len(extension["object_sha256"]) == 102
    assert report["executable"]["executable_binding"]["total_native_object_count"] == 102
    return report


def retained_101(baseline):
    """Read the already verified, byte-pinned ancestor without changing its report."""
    path = read_identity(baseline["baseline_report"])
    report = json.loads(path.read_bytes())
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 101
    assert len(report["native"]["object_paths"]) == 101
    return report


def retained_component(baseline):
    path = read_identity(baseline["component_report"])
    report = json.loads(path.read_bytes())
    assert report["schema"] == retained_build.component.SCHEMA and report["status"] == "PASS"
    return report


def qualified_component(path, replay_path, *, replay_evidence=None):
    path, replay_path = Path(path).resolve(), Path(replay_path).resolve()
    report = json.loads(path.read_bytes())
    assert Path(report["output"]).resolve() == path.parent
    assert report["schema"] == component.SCHEMA and report["status"] == "PASS"
    assert report["source_only"] is False and report["guest_executions"] == 0
    assert (report["native_calls"], report["incorrect_calls"],
            report["successful_initializations"], report["repeated_live_root_refusals"]) == (628, 9, 28, 12)
    assert report["binding"] == component.source_binding()
    for name, row in report["source_inputs"].items():
        source = (ROOT / name).resolve()
        assert source.is_relative_to(ROOT) and str(source.relative_to(ROOT)) == name
        assert identity(source) == row
        assert identity(path.parent / "inputs" / name)["sha256"] == row["sha256"]
    for name, row in report["artifacts"].items():
        artifact = (path.parent / name).resolve()
        assert artifact.is_relative_to(path.parent) and str(artifact.relative_to(path.parent)) == name
        assert identity(artifact) == row
    for row in report["tools"].values():
        read_identity(row)
    qualification = component.disjoint.validate_compiler(
        Path(report["compiler_qualification"]["directory"]))
    assert qualification == report["compiler_qualification"]
    graph = report["graphs"]["production"]
    compiled = graph["compiled"]
    assert compiled["source_sha256"] == report["binding"]["source"]["sha256"]
    assert compiled["compiler_sha256"] == report["tools"]["disjoint"]["sha256"]
    assert compiled["empty_PATH_identical_compiles"] == 2
    assert sha(Path(compiled["path"]).read_bytes()) == compiled["object_sha256"]
    records = component.abi_records(Path(compiled["path"]))
    assert records == compiled["abi"] and len(records) == 1
    assert {key: records[0][key] for key in ABI_EXPECTED} == ABI_EXPECTED
    gate = graph["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"],
            gate["object_capacity"], gate["code"]) == (1, 1, 0, 24, 0)
    assert gate["admitted_object_sha256"] == [compiled["object_sha256"]]
    assert gate["immutable_link_inputs"] and gate["complete_readonly_input_unchanged"]
    assert graph["graph"]["linked"]["undefined_symbols"] == []
    read_identity(graph["library"])
    assert graph["graph"]["linked"]["shared_sha256"] == graph["library"]["sha256"]
    replay = json.loads(replay_path.read_bytes())
    assert replay["schema"] == component.SCHEMA + ".replay" and replay["status"] == "PASS"
    assert replay["source_report"] == identity(path)
    assert (replay["saved_native_calls"], replay["saved_incorrect_calls"],
            replay["complete_before_after_bytes_checked"]) == (628, 9, 141548)
    assert all(replay[key] == 0 for key in
               ("new_compiler_invocations", "new_native_calls", "new_guest_executions"))
    # The frozen reader installs a permanent execution-denying audit hook.
    # Keep that hook inside an independent process so the parent can still link.
    reader = Path(component.__file__).resolve()
    python = Path(sys.executable).resolve()
    reader_before, python_before = identity(reader), identity(python)
    report_before, saved_before = identity(path), identity(replay_path)
    assert python_before == report["tools"]["python"]
    assert reader_before == report["source_inputs"][str(reader.relative_to(ROOT))]
    with tempfile.TemporaryDirectory(prefix="hia-paging-config-saved-replay-") as directory:
        replay_output = Path(directory) / "replay.json"
        argv = [str(python), "-I", "-S", "-B", str(reader),
                "--replay", str(path), "--output", str(replay_output)]
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=120)
        evidence = dict(schema=SCHEMA + ".component-replay", reader=reader_before,
            python=python_before, source_report=report_before, saved_replay=saved_before,
            argv=argv, cwd=str(ROOT), exit=result.returncode,
            stdout=result.stdout.decode("utf-8", errors="replace"),
            stderr=result.stderr.decode("utf-8", errors="replace"),
            ephemeral_output=str(replay_output), independent_process=True,
            new_hia_compiler_invocations=0, new_native_calls=0, new_guest_executions=0)
        if result.returncode == 0:
            observed = json.loads(replay_output.read_bytes())
            evidence["observed_report"] = observed
            evidence["observed_report_sha256"] = sha(replay_output.read_bytes())
        if replay_evidence is not None:
            replay_evidence = Path(replay_evidence)
            assert not replay_evidence.exists()
            write_json(replay_evidence, evidence)
        assert result.returncode == 0, ("frozen component semantic replay rejected",
                                       result.returncode, evidence["stderr"])
        assert not result.stderr.strip() and observed == replay
    assert identity(reader) == reader_before and identity(python) == python_before
    assert identity(path) == report_before and identity(replay_path) == saved_before
    return report


def source_inputs(baseline, part):
    merged = dict(baseline["source_inputs"])
    own = {
        Path(__file__).resolve(), Path(configuration.__file__).resolve(),
        Path(retained_build.__file__).resolve(), Path(author.__file__).resolve(),
        author.ORIGINAL, BOOT, original.LINKER,
        ROOT / "tests/test_disk_init_paging_config_runtime_binding_v1.py",
        ROOT / "tests/test_disk_init_paging_config_runtime_data_v1.py",
        ROOT / "tools/disk_init_paging_config_runtime_provider_v1.py",
        ROOT / "tools/run_disk_init_paging_config_runtime_v1.py",
        ROOT / "tests/disk_init_paging_config_runtime_observer_v1.py",
        ROOT / "docs/native-disk-init-paging-config-runtime-v1.md",
    }
    additions = dict(part["source_inputs"])
    additions.update({str(path.relative_to(ROOT)): identity(path) for path in own})
    for name, row in additions.items():
        assert name not in merged or merged[name] == row, ("source identity conflict", name)
        merged[name] = row
    return merged


def check_sources(output, rows):
    for name, row in rows.items():
        path = (ROOT / name).resolve()
        assert path.is_relative_to(ROOT) and name == str(path.relative_to(ROOT))
        assert identity(path) == row
        copy = Path(output) / "inputs" / name
        assert identity(copy)["sha256"] == row["sha256"] and copy.stat().st_size == row["bytes"]


def config_object(part):
    row = part["graphs"]["production"]["compiled"]
    raw = Path(row["path"]).read_bytes()
    assert sha(raw) == row["object_sha256"]
    parsed = native.object_elf(raw)
    sections = parsed["sections"]
    assert set(sections) == {"", ".text", ".hia.abi", ".rela.text",
                             ".symtab", ".strtab", ".shstrtab", ".note.GNU-stack"}
    text, metadata = sections[".text"], sections[".hia.abi"]
    assert text["size"] == row["text_bytes"] > 0
    assert sha(text["data"]) == row["text_sha256"]
    assert metadata["type"] == 1 and metadata["flags"] == 0 and metadata["alignment"] == 8
    assert all(not section["size"] for section in sections.values() if section["type"] in (4, 9))
    assert not [symbol for symbol in parsed["records"] if symbol["name"] and symbol["section"] == 0]
    exports = {name: symbol for name, symbol in parsed["symbols"].items()
               if symbol["info"] == 18 and symbol["section"] == text["index"]}
    assert set(exports) == {EXPORT}
    return parsed


def inventory(baseline, part):
    old = baseline["inventory_extension"]
    ancestor = retained_101(baseline)["native"]
    row = part["graphs"]["production"]["compiled"]
    paths = old["object_paths"] + [row["path"]]
    digests = old["object_sha256"] + [row["object_sha256"]]
    assert len(paths) == len(set(paths)) == len(digests) == 103
    assert row["object_sha256"] not in old["object_sha256"]
    assert paths[:102] == old["object_paths"] and digests[:102] == old["object_sha256"]
    config_object(part)
    for profile in ("core", "disjoint"):
        assert part["tools"][profile]["sha256"] == ancestor["compiler_identities"][profile]["sha256"]
    for path, digest in zip(paths, digests, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    previous = old["bootcall_inputs"]
    current = native.bootcall.make_inputs(paths, digests, previous["callers"])
    assert native.bootcall.require_extension(previous, current) == current
    timer = old["timercall_inputs"]
    assert len(previous["object_paths"]) == 102
    assert len(timer["object_paths"]) == 99
    assert timer == native.timercall_inputs(ancestor)
    return dict(schema=INVENTORY_SCHEMA, object_paths=paths, object_sha256=digests,
        original_native_objects=102, added_native_objects=1, current_native_objects=103,
        original_inventory_preserved=True, original_object_order_preserved=True,
        original_objects_recompiled=False, configuration_object_recompiled=False,
        appended_index=102, appended_export=EXPORT, appended_object=identity(row["path"]),
        appended_ordinary_abi_records=1, appended_external_imports=0,
        appended_relocations=0, separate_metadata_section=SECTION,
        old_ordinary_metadata_unchanged=True, retained_anon_metadata_unchanged=True,
        configuration_metadata_complete=True, mixed_native_prelink_gate_claimed=False,
        default_runtime_installed=False, bootcall_inputs=current, timercall_inputs=timer)


def linker_source(retained_descriptor, config_descriptor):
    retained_descriptor, config_descriptor = str(retained_descriptor), str(config_descriptor)
    for descriptor in (retained_descriptor, config_descriptor):
        assert re.fullmatch(r"/proc/self/fd/[0-9]+", descriptor)
    assert retained_descriptor != config_descriptor
    original_bytes = original.LINKER.read_bytes()
    text = original_bytes.decode("ascii")
    assert text.endswith("}\n") and ".hia.abi" not in text
    assert SECTION not in text and retained_build.SECTION not in text
    addition = (
        "    /* Preserve both qualified configuration ABIs and the original ABI. */\n"
        '    .hia.anon_config 0 : { "' + retained_descriptor + '"(.hia.abi) } :NONE\n'
        '    .hia.paging_config 0 : { "' + config_descriptor + '"(.hia.abi) } :NONE\n'
        "    .hia.abi 0 : { *(.hia.abi) } :NONE\n"
    )
    result = (text[:-2] + addition + "}\n").encode("ascii")
    assert result.decode("ascii").replace(addition, "") == text
    return result


def configuration_text(part, final):
    row = part["graphs"]["production"]["compiled"]
    parsed = config_object(part)
    text, metadata = parsed["sections"][".text"], parsed["sections"][".hia.abi"]
    exported = parsed["symbols"][EXPORT]
    symbol = final["symbols"][EXPORT]
    assert (symbol["info"], symbol["other"], symbol["size"]) == (
        exported["info"], exported["other"], exported["size"])
    assert symbol["section"] == final["sections"][".text"]["index"]
    base = symbol["value"] - exported["value"]
    assert native.disk.block.section_bytes_at(final, base, text["size"]) == text["data"]
    loaded = final["sections"][SECTION]
    assert loaded["type"] == 1 and loaded["flags"] == 0 and loaded["alignment"] == 8
    assert loaded["size"] == metadata["size"] and loaded["data"] == metadata["data"]
    return dict(path=row["path"], object_sha256=row["object_sha256"], text_base=base,
        text_bytes=text["size"], original_text_sha256=sha(text["data"]),
        loaded_text_sha256=sha(text["data"]), exports={EXPORT: symbol["value"]},
        relocations=[], metadata_section=SECTION, metadata_offset=0,
        metadata_bytes=metadata["size"], metadata_sha256=sha(metadata["data"]),
        abi_records=component.abi_records(Path(row["path"])))


def composition_binding(baseline, part, linked, image):
    ancestor = retained_101(baseline)
    anonymous = retained_component(baseline)
    retained = native.linked_binding(ancestor["native"], linked, image)
    extension = inventory(baseline, part)
    rows, retained_rows, images, aggregates = [], [], [], []
    for key, path, prior in zip(("linked", "image"), (linked, image), retained["images"], strict=True):
        raw = Path(path).read_bytes()
        final = native.image_elf(raw)
        assert len(prior["native"]) == 101 and final["bits"] == prior["bits"]
        before = native.image_elf(Path(baseline["executable"][key]["path"]).read_bytes())
        old_sections = {name: section for name, section in before["sections"].items()
                        if name.startswith(".hia.")}
        assert retained_build.SECTION in old_sections and SECTION not in old_sections
        added_sections = {name for name in final["sections"] if name.startswith(".hia.")}
        assert added_sections == set(old_sections) | {SECTION}
        for name, section in old_sections.items():
            current = final["sections"][name]
            assert all(current[field] == section[field]
                       for field in ("size", "type", "flags", "alignment", "data")), name
        old_config = retained_build.configuration_text(anonymous, final)
        old_native = prior["native"] + [old_config]
        assert len(old_native) == 102
        row = configuration_text(part, final)
        reference = next(entry for entry in baseline["executable"]["executable_binding"]["images"]
                         if entry["bits"] == final["bits"])
        assert len(reference["native"]) == 102
        before_order = sorted(range(102), key=lambda index: reference["native"][index]["text_base"])
        after_order = sorted(range(102), key=lambda index: old_native[index]["text_base"])
        assert before_order == after_order, "retained 102 native text relative order changed"
        regions = old_native + [row]
        for index, left in enumerate(regions):
            for right in regions[index + 1:]:
                assert (left["text_base"] + left["text_bytes"] <= right["text_base"] or
                        right["text_base"] + right["text_bytes"] <= left["text_base"]), "overlapping native text"
        middle = native.bootcall.bind_image(baseline["inventory_extension"]["bootcall_inputs"], final)
        aggregate = native.bootcall.bind_image(extension["bootcall_inputs"], final)
        previous = retained["bootcall_aggregate"]
        assert set(aggregate) == set(middle) == set(previous)
        for record, count in ((previous, 101), (middle, 102), (aggregate, 103)):
            assert all(record[field] == previous[field] for field in previous
                       if field not in ("object_inventory_count", "input_sha256"))
            assert (record["object_inventory_count"], record["contributing_objects"],
                    record["metadata_bytes"], record["metadata_records"],
                    record["external_call_sites"]) == (count, 3, 2656, 8, 5)
        assert len({record["input_sha256"] for record in (previous, middle, aggregate)}) == 3
        rows.append(row)
        retained_rows.append(old_config)
        aggregates.append(aggregate)
        images.append({**prior, "native": regions})
        assert Path(path).read_bytes() == raw
    assert [row["bits"] for row in images] == [64, 32]
    assert rows[0] == rows[1] and retained_rows[0] == retained_rows[1]
    assert aggregates[0] == aggregates[1]
    assert retained["timercall_aggregate"]["object_inventory_count"] == 99
    return dict(retained, images=images, base_native_object_count=102,
        new_native_object_count=1, total_native_object_count=103,
        configuration_complete_native_text_bound=True,
        configuration_complete_metadata_bound=True,
        configuration_object=rows[0], retained_configuration_object=retained_rows[0],
        configuration_profile="hepta.hia.program.disjoint.v1",
        configuration_ordinary_graph_objects=1, configuration_external_imports=0,
        configuration_metadata_section=SECTION, original_ordinary_metadata_unchanged=True,
        retained_anon_metadata_unchanged=True, original_native_objects_unchanged=102,
        original_native_validator_unchanged=True,
        original_native_text_relative_order_preserved=True,
        configuration_text_disjoint_from_all_original_objects=True,
        configuration_mixed_native_prelink_gate_claimed=False,
        configuration_inventory_extension=extension, bootcall_aggregate=aggregates[0])


def link(output, baseline, part, observer):
    output = Path(output).resolve()
    extension = inventory(baseline, part)
    paths, digests = extension["object_paths"], extension["object_sha256"]
    observer_id = identity(observer)
    linker = output / "paging-config-runtime.ld"
    linked, image = output / "guest.elf", output / "guest32.elf"
    assert not any(path.exists() for path in (linker, linked, image))
    with native.sealed_objects([observer], [observer_id["sha256"]]) as boot, \
         native.sealed_objects(paths, digests) as objects:
        retained_descriptor, descriptor = map(str, objects["paths"][-2:])
        linker.write_bytes(linker_source(retained_descriptor, descriptor))
        linker_id = identity(linker)
        native._run(output, "link", [
            baseline["tools"]["ld"]["path"], "-nostdlib", "-z", "noexecstack",
            "-z", "max-page-size=0x1000", "-T", linker, "-o", linked,
            *boot["paths"], *objects["paths"]],
            pass_fds=boot["descriptors"] + objects["descriptors"])
        native.verify_originals([observer], boot["payloads"])
        native.verify_originals(paths, objects["payloads"])
        sealing = dict(objects=103, object_sha256=objects["sha256"],
            seals=objects["seals"], observer_seals=boot["seals"],
            original_compiler_objects_preserved=True)
    assert not native._run(output, "undefined-linked",
                           [baseline["tools"]["nm"]["path"], "-u", linked]).strip()
    native._run(output, "convert", [
        baseline["tools"]["objcopy"]["path"], "-O", "elf32-i386", linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = composition_binding(baseline, part, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
        linker=linker_id, linker_original=identity(original.LINKER),
        retained_configuration_sealed_descriptor=retained_descriptor,
        configuration_sealed_descriptor=descriptor, sealed_inputs=sealing,
        executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / "link-report.json", result)
    return result


def proofs(executable):
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    physical = original.physical_binding(linked)
    symbols = physical["symbols"]
    paging = configuration.binding(linked, image, symbols)
    assert paging["physical_binding"] == physical
    config = paging["configuration_binding"]
    calls = original.call_binding(linked, image, symbols)
    assert len(calls) == 25 and calls == paging["retained_native_call_binding"]
    assert paging["assembly_calls_bound"] == 27 and paging["whole_text_pt_load_bytes_checked"] is True
    adapted = paging["retained_bindings"]
    assert set(adapted) == {"memory_start", "paging_start", "pmm", "user_memory_claim",
                            "paging", "pages_start_alias"}
    retained = {}
    for name in RETAINED_BINDINGS:
        if name in adapted:
            retained[name] = adapted[name]
        else:
            retained[name] = getattr(original, name + "_binding")(linked, image, symbols)
    retained["loader_alias_retire"] = config["loader_alias_retire_binding"]
    retained["pages_start_alias"] = adapted["pages_start_alias"]
    assert retained["pages_start_alias"]["loader_alias_retirement"] == retained["loader_alias_retire"]
    assert config["original_anon_start_binding"] == retained["anon_start"]
    derivation = configuration.source_derivation()
    assert derivation == paging["source_derivation"]
    assert derivation["complete_function_inverses"] is True
    boot = original.boot_stack.prove(executable, symbols)
    assert boot["native_regions"] == 103 and boot["candidate_only"] is False
    assert boot["configured_stack_bytes"] == 65536 and boot["required_stack_bytes"] <= 65536
    for export in (retained_build.EXPORT, EXPORT):
        entries = [row for row in boot["functions"] if row["name"] == export]
        assert len(entries) == 1, "both configuration calls must be reachable in the actual boot graph"
    fault = original.fault_stack.prove(executable, physical,
        expected_capture_kind="hia-fault-publish-v1")
    syscall = original.syscall_exit_stack.prove(executable, physical,
        expected_exit_kind="hia-exit-publish-v1",
        expected_callback_kind="hia-callback-observe-v1", callback_kind="native-dispatch")
    callback = original.callback_finish_stack.prove(executable, physical)
    return dict(physical_binding=physical, retained_native_call_binding=calls,
        retained_transport_bindings=retained, configuration_binding=config,
        paging_configuration_binding=paging, retained_transport_source_derivation=derivation,
        boot_stack_proof=boot, fault_stack_proof=fault,
        syscall_exit_stack_proof=syscall, callback_finish_stack_proof=callback)


def verify(report_or_path):
    if isinstance(report_or_path, (str, Path)):
        path = Path(report_or_path).resolve()
        report = json.loads(path.read_bytes())
        assert Path(report["output"]).resolve() == path.parent
    else:
        report = report_or_path
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert report["runtime_qualified"] is False and report["guest_executions"] == 0
    assert report["default_runtime_installed"] is False
    assert report["hia_compiler_invocations"] == 0 and report["new_native_calls"] == 0
    assert report["native_linked_object_count"] == 103
    assert report["original_native_objects_recompiled"] is False
    assert report["configuration_object_recompiled"] is False
    baseline = original_build(read_identity(report["baseline_report"]))
    part = qualified_component(read_identity(report["component_report"]),
                               read_identity(report["component_saved_replay"]))
    evidence = json.loads(read_identity(report["component_replay_evidence"]).read_bytes())
    assert evidence["schema"] == SCHEMA + ".component-replay"
    assert evidence["independent_process"] is True and evidence["exit"] == 0
    assert evidence["source_report"] == report["component_report"]
    assert evidence["saved_replay"] == report["component_saved_replay"]
    assert evidence["reader"] == identity(component.__file__)
    assert evidence["python"] == part["tools"]["python"]
    assert evidence["cwd"] == str(ROOT)
    assert evidence["argv"] == [evidence["python"]["path"], "-I", "-S", "-B",
        evidence["reader"]["path"], "--replay", report["component_report"]["path"],
        "--output", evidence["ephemeral_output"]]
    assert Path(evidence["ephemeral_output"]).name == "replay.json"
    assert not evidence["stderr"].strip()
    assert evidence["observed_report"] == json.loads(
        Path(report["component_saved_replay"]["path"]).read_bytes())
    assert evidence["observed_report_sha256"] == report["component_saved_replay"]["sha256"]
    assert all(evidence[key] == 0 for key in
        ("new_hia_compiler_invocations", "new_native_calls", "new_guest_executions"))
    assert report["component_saved_calls_semantically_replayed"] is True
    assert report["source_derivation"] == author.check()
    assert report["source_inputs"] == source_inputs(baseline, part)
    check_sources(report["output"], report["source_inputs"])
    assert report["tools"] == baseline["tools"]
    for row in report["tools"].values():
        read_identity(row)
    executable = report["executable"]
    for name in ("linked", "image", "observer", "linker", "linker_original"):
        read_identity(executable[name])
    assert executable["linker_original"] == identity(original.LINKER)
    assert Path(executable["linker"]["path"]).read_bytes() == linker_source(
        executable["retained_configuration_sealed_descriptor"],
        executable["configuration_sealed_descriptor"])
    extension = inventory(baseline, part)
    assert report["inventory_extension"] == extension
    assert executable["sealed_inputs"]["objects"] == 103
    assert executable["sealed_inputs"]["seals"] == executable["sealed_inputs"]["observer_seals"] == 15
    assert executable["sealed_inputs"]["original_compiler_objects_preserved"] is True
    assert executable["sealed_inputs"]["object_sha256"] == extension["object_sha256"]
    assert executable["executable_binding"] == composition_binding(baseline, part,
        executable["linked"]["path"], executable["image"]["path"])
    assert report["proofs"] == proofs(executable)
    if "artifact_manifest" in report:
        manifest = report["artifact_manifest"]
        path = Path(manifest["path"])
        raw = path.read_bytes()
        assert sha(raw) == manifest["sha256"]
        rows = json.loads(raw)
        assert len(rows) == manifest["files"]
        for name, row in rows.items():
            path = Path(report["output"]) / name
            raw = path.read_bytes()
            assert row == dict(bytes=len(raw), sha256=sha(raw))
    return report


def build(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output),
        runtime_qualified=False, default_runtime_installed=False, guest_executions=0,
        hia_compiler_invocations=0, new_native_calls=0, native_linked_object_count=103,
        original_native_objects_recompiled=False, configuration_object_recompiled=False,
        full_linux_acceptance="HOLD")
    try:
        baseline = original_build(args.baseline_report)
        assert identity(sys.executable) == baseline["tools"]["python"]
        part = qualified_component(args.config_report, args.config_replay_report,
            replay_evidence=output / "component-replay.json")
        report.update(component_replay_evidence=identity(output / "component-replay.json"),
            component_saved_calls_semantically_replayed=True,baseline_report=identity(args.baseline_report),
            component_report=identity(args.config_report),
            component_saved_replay=identity(args.config_replay_report),
            source_derivation=author.check(), source_inputs=source_inputs(baseline, part),
            tools=dict(baseline["tools"]), inventory_extension=inventory(baseline, part))
        for name, row in report["source_inputs"].items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row["sha256"]
            target.write_bytes(raw)
        write_json(output / "report.json", report)
        observer = output / "runtime.o"
        commands = []
        original.command(output, "assemble", [
            report["tools"]["cc"]["path"], "-m64", "-c", "-nostdlib",
            "-fno-pie", BOOT, "-o", observer], commands)
        dis = original.command(output, "disassembly", [
            report["tools"]["objdump"]["path"], "-dr", observer], commands).decode()
        undefined = original.command(output, "undefined-observer", [
            report["tools"]["nm"]["path"], "-u", observer], commands)
        wanted = set(original.CALLS.values()) | {
            retained_build.EXPORT, EXPORT, "native_syscall_capture", "native_disk_init_irq_user",
            "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == wanted
        original.check_assembly_disassembly(dis, observer)
        for target in set(original.CALLS.values()) | {retained_build.EXPORT, EXPORT}:
            assert len(re.findall(r"\bR_X86_64_PLT32\s+" + re.escape(target) + r"-", dis)) == 1
        assert all(word not in BOOT.read_text() for word in
                   ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin"))
        report.update(assembly_commands=commands, executable=link(output, baseline, part, observer))
        report["proofs"] = proofs(report["executable"])
        write_json(output / "proofs.json", report["proofs"])
        # Verify once after the manifest exists; that complete verification also
        # checks every earlier binding and source without an identical extra pass.
        report.update(status="BUILT", all_sources_tools_objects_and_images_reread=True,
                      artifact_manifest=original.artifact_manifest(output))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--config-report", type=Path)
    parser.add_argument("--config-replay-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        assert not any((args.baseline_report, args.config_report, args.config_replay_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.baseline_report, args.config_report, args.config_replay_report, args.output))
        result = build(args)
    print(json.dumps(dict(schema=SCHEMA, status=result["status"], output=result["output"],
        native_objects=result["native_linked_object_count"],
        hia_compiler_invocations=result["hia_compiler_invocations"],
        guest_executions=result["guest_executions"]), sort_keys=True))


if __name__ == "__main__":
    main()
