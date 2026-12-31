#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose runtime105 with native initial user-entry state publication."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("User-entry composition requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_memory_commit_runtime_v1 as previous
import author_disk_init_user_entry_boot_v1 as author
import disk_init_user_entry_binding_v1 as entry_binding
import test_disk_init_user_entry_v1 as component

original, native = previous.original, previous.native
sha, identity = previous.sha, previous.identity
SCHEMA = "heptakernel.disk-init-user-entry-runtime-build.v1"
EXPORT = component.native.EXPORT
SECTION = ".hia.user_entry"
BOOT = author.TARGET


def read(path): return json.loads(Path(path).read_bytes())
def save(path, value): Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
def checked(row): return previous.read_identity(row)


def artifact_rows(output):
    output = Path(output).resolve(); rows = {}
    excluded = {output / "report.json", output / "artifact-manifest.json"}
    for path in sorted(output.rglob("*")):
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) or stat.S_ISDIR(mode), ("special output", str(path))
        if path.is_file() and path not in excluded:
            raw = path.read_bytes()
            rows[path.relative_to(output).as_posix()] = dict(bytes=len(raw), sha256=sha(raw))
    return rows


def artifact_manifest(output):
    output = Path(output).resolve(); path = output / "artifact-manifest.json"
    assert not path.exists()
    rows = artifact_rows(output); save(path, rows)
    assert artifact_rows(output) == rows
    return dict(path=str(path), sha256=sha(path.read_bytes()), files=len(rows), all_artifacts_reread=True)


def verify_artifact_manifest(report):
    manifest = report["artifact_manifest"]
    assert Path(manifest["path"]) == Path(report["output"]) / "artifact-manifest.json"
    raw = Path(manifest["path"]).read_bytes()
    assert sha(raw) == manifest["sha256"]
    rows = json.loads(raw)
    assert len(rows) == manifest["files"] and manifest["all_artifacts_reread"] is True
    assert rows == artifact_rows(report["output"])


def selected_component(path, *, evidence=None):
    path = Path(path).resolve()
    before = identity(path)
    report = read(path)
    assert report["schema"] == component.SCHEMA and report["status"] == "PASS"
    assert report["output"] == str(path.parent)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(component.__file__).resolve()),
            "--verify-only", str(path)]
    process = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
    result = dict(argv=argv, exit=process.returncode, stdout=process.stdout.decode(), stderr=process.stderr.decode(),
                  reader=identity(component.__file__), python=identity(sys.executable),
                  component_report=before, new_hia_compilers=0, new_native_subject_calls=0)
    if evidence is not None: save(evidence, result)
    assert process.returncode == 0 and not process.stderr.strip(), result
    replay = json.loads(process.stdout)
    assert replay == dict(status="PASS", observations=742, protected_observations=26, incorrect_variants=8,
                          new_hia_compilers=0, new_native_subject_calls=0, new_guest_executions=0)
    assert identity(path) == before
    graph = read(checked(report["build_report"]))
    assert graph["variant"] == "production" and graph["schema"] == component.native.SCHEMA
    assert graph["binding"] == component.native.source_binding()
    return report, graph


def inventory(baseline, graph):
    prior = baseline["inventory_extension"]
    paths = prior["object_paths"] + [graph["native"]["path"]]
    digests = prior["object_sha256"] + [graph["native"]["object_sha256"]]
    assert len(paths) == len(set(paths)) == len(digests) == 105
    assert len(prior["object_paths"]) == prior["current_native_objects"] == 104
    for path, digest in zip(paths, digests, strict=True): assert sha(Path(path).read_bytes()) == digest
    bootcall = native.bootcall.make_inputs(paths, digests, prior["bootcall_inputs"]["callers"])
    assert native.bootcall.require_extension(prior["bootcall_inputs"], bootcall) == bootcall
    return dict(object_paths=paths, object_sha256=digests, original_native_objects=104,
                added_native_objects=1, current_native_objects=105, appended_export=EXPORT,
                original_objects_recompiled=False, appended_object_recompiled=False,
                bootcall_inputs=bootcall, timercall_inputs=prior["timercall_inputs"],
                separate_metadata_section=SECTION)


def linker_source(descriptors):
    assert len(descriptors) == 4 and len(set(descriptors)) == 4
    assert all(re.fullmatch(r"/proc/self/fd/[0-9]+", str(item)) for item in descriptors)
    base = previous.linker_source(*descriptors[:3]).decode()
    marker = "    .hia.abi 0 : { *(.hia.abi) } :NONE\n"
    assert base.count(marker) == 1 and SECTION not in base
    addition = f'    {SECTION} 0 : {{ "{descriptors[3]}"(.hia.abi) }} :NONE\n'
    return base.replace(marker, addition + marker).encode()


def retained_bootcall_aggregate(before, after):
    """Preserve original contracts while admitting fully rebound text addresses.

    Both aggregates must come from bootcall.bind_image on their respective
    complete images. A larger boot observer can move every retained function;
    text bases, exported addresses and resolved calls are image coordinates,
    not immutable object identity. bind_image has already checked every byte
    and relocation against the original objects in each image.
    """
    assert set(before) == set(after)
    assert before["object_inventory_count"] == 104 and after["object_inventory_count"] == 105
    changed = {"object_inventory_count", "input_sha256", "callers"}
    for field in set(before) - changed:
        assert before[field] == after[field], ("changed bootcall contract", field)
    old_callers, new_callers = before["callers"], after["callers"]
    assert len(old_callers) == len(new_callers) == before["contributing_objects"]
    assert len({row["path"] for row in old_callers}) == len(old_callers)
    image_fields = {"text_base", "exports", "relocations", "loaded_text_sha256"}
    target_addresses = ({}, {})
    moves, sites = [], 0
    for old, new in zip(old_callers, new_callers, strict=True):
        assert set(old) == set(new)
        for field in set(old) - image_fields:
            assert old[field] == new[field], ("changed bootcall object", old["path"], field)
        assert set(old["exports"]) == set(new["exports"])
        for name in old["exports"]:
            offset = old["exports"][name] - old["text_base"]
            assert 0 <= offset < old["text_bytes"]
            assert new["exports"][name] - new["text_base"] == offset, ("moved export in object", name)
        assert len(old["relocations"]) == len(new["relocations"])
        for left, right in zip(old["relocations"], new["relocations"], strict=True):
            assert set(left) == set(right) == {"offset", "target", "address", "displacement"}
            assert (left["offset"], left["target"]) == (right["offset"], right["target"])
            for side, caller, relocation in ((0, old, left), (1, new, right)):
                at = relocation["offset"]
                assert 1 <= at and at + 4 <= caller["text_bytes"]
                assert relocation["displacement"] == relocation["address"] - caller["text_base"] - at - 4
                assert -(1 << 31) <= relocation["displacement"] < (1 << 31)
                target, address = relocation["target"], relocation["address"]
                assert target_addresses[side].setdefault(target, address) == address
            sites += 1
        moves.append(dict(path=old["path"], object_sha256=old["object_sha256"],
                          previous_text_base=old["text_base"], current_text_base=new["text_base"],
                          address_delta=new["text_base"] - old["text_base"]))
    assert sites == before["external_call_sites"]
    assert set(target_addresses[0]) == set(target_addresses[1])
    return dict(schema="heptakernel.disk-init-user-entry-retained-bootcall.v1", status="BOUND",
                retained_callers=len(moves), retained_external_call_sites=sites,
                complete_original_objects_and_metadata_preserved=True,
                original_export_offsets_preserved=True, original_call_sites_and_targets_preserved=True,
                both_images_fully_rebound=True, caller_addresses=moves,
                provider_addresses={name: dict(previous=target_addresses[0][name],
                                               current=target_addresses[1][name])
                                    for name in sorted(target_addresses[0])})


def image_text_binding(obj, image):
    """Bind the unchanged ELF64 object in either supported runtime image class.

    The component's shared-library reader intentionally accepts ELF64 only.
    Runtime composition also emits an ELF32 container for the same native
    code, so only the destination uses the existing runtime image parser.
    """
    original = component.native.elf(Path(obj).read_bytes())
    linked = native.image_elf(Path(image).read_bytes())
    assert linked["bits"] in (64, 32)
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
    return dict(export=EXPORT, object=identity(obj), library=identity(image),
                text_base=address, text_bytes=len(actual), text_sha256=sha(actual),
                external_relocations=0, complete_original_text_preserved=True)


def composition_binding(baseline, graph, linked, image):
    base103 = read(checked(baseline["baseline_report"]))
    base101 = previous.retained_101(base103)
    anonymous, paging = previous.retained_components(base103)
    memory = read(checked(baseline["component_report"]))
    retained = native.linked_binding(base101["native"], linked, image)
    extension = inventory(baseline, graph)
    obj = native.object_elf(Path(graph["native"]["path"]).read_bytes())
    result_images, aggregates, relocation_proofs = [], [], []
    for key, path, old in zip(("linked", "image"), (linked, image), retained["images"], strict=True):
        raw = Path(path).read_bytes(); final = native.image_elf(raw)
        earlier = native.image_elf(Path(checked(baseline["executable"][key])).read_bytes())
        sections = {name: value for name, value in earlier["sections"].items() if name.startswith(".hia.")}
        assert {name for name in final["sections"] if name.startswith(".hia.")} == set(sections) | {SECTION}
        for name, value in sections.items():
            assert all(final["sections"][name][field] == value[field]
                       for field in ("size", "type", "flags", "alignment", "data")), name
        old_native = old["native"] + [previous.anon_build.configuration_text(anonymous, final),
                                      previous.retained_build.configuration_text(paging, final),
                                      previous.memory_commit_text(memory, final)]
        assert len(old_native) == 104
        reference = next(row for row in baseline["executable"]["executable_binding"]["images"] if row["bits"] == final["bits"])
        assert len(reference["native"]) == 104
        assert sorted(range(104), key=lambda i: reference["native"][i]["text_base"]) == sorted(
            range(104), key=lambda i: old_native[i]["text_base"])
        bound = image_text_binding(graph["native"]["path"], path)
        metadata = final["sections"][SECTION]
        assert metadata["type"] == 1 and metadata["flags"] == 0 and metadata["alignment"] == 8
        assert metadata["data"] == obj["sections"][".hia.abi"]["data"]
        added = dict(path=graph["native"]["path"], object_sha256=graph["native"]["object_sha256"],
                     text_base=bound["text_base"], text_bytes=bound["text_bytes"],
                     original_text_sha256=bound["text_sha256"], loaded_text_sha256=bound["text_sha256"],
                     exports={EXPORT: final["symbols"][EXPORT]["value"]}, relocations=[],
                     metadata_section=SECTION, metadata_offset=0, metadata_bytes=metadata["size"],
                     metadata_sha256=sha(metadata["data"]), abi_records=graph["native"]["abi"])
        regions = old_native + [added]
        ordered = sorted(regions, key=lambda row: row["text_base"])
        assert all(a["text_base"] + a["text_bytes"] <= b["text_base"] for a, b in zip(ordered, ordered[1:]))
        aggregate = native.bootcall.bind_image(extension["bootcall_inputs"], final)
        assert aggregate["object_inventory_count"] == 105
        relocation_proofs.append(retained_bootcall_aggregate(
            baseline["executable"]["executable_binding"]["bootcall_aggregate"], aggregate))
        aggregates.append(aggregate)
        result_images.append(dict(old, native=regions))
        assert Path(path).read_bytes() == raw
    assert [row["bits"] for row in result_images] == [64, 32] and aggregates[0] == aggregates[1]
    assert relocation_proofs[0] == relocation_proofs[1]
    assert result_images[0]["native"] == result_images[1]["native"]
    return dict(retained, images=result_images, base_native_object_count=104, new_native_object_count=1,
                total_native_object_count=105, bootcall_aggregate=aggregates[0],
                retained_bootcall_relocations=relocation_proofs[0],
                original_native_objects_unchanged=104, complete_user_entry_text_and_metadata_bound=True)


def proofs(executable):
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    physical = original.physical_binding(linked)
    symbols = physical["symbols"]
    cold = previous.configuration.binding(linked, image, symbols)
    assert cold["physical_binding"] == physical and cold["assembly_calls_bound"] == 27
    calls = cold["retained_native_call_binding"]
    assert len(calls) == 25 and set(calls) == set(previous.CALLS)
    for name, target in previous.CALLS.items():
        assert calls[name]["target_symbol"] == target and calls[name]["target"] == symbols[target]
    adapted = cold["retained_bindings"]
    transport = {name: (adapted[name] if name in adapted else
                       getattr(original, name + "_binding")(linked, image, symbols))
                 for name in previous.RETAINED_BINDINGS if name != "timer"}
    transport["memory_commit"] = cold["memory_commit_binding"]
    transport["loader_alias_retire"] = cold["configuration_binding"]["loader_alias_retire_binding"]
    transport["pages_start_alias"] = adapted["pages_start_alias"]
    entry = entry_binding.binding(linked, image, symbols)
    boot = original.boot_stack.prove(executable, symbols)
    fault = original.fault_stack.prove(executable, physical, expected_capture_kind="hia-fault-publish-v1")
    syscall = original.syscall_exit_stack.prove(executable, physical,
        expected_exit_kind="hia-exit-publish-v1", expected_callback_kind="hia-callback-observe-v1",
        callback_kind="native-dispatch")
    callback = original.callback_finish_stack.prove(executable, physical)
    assert all(row["native_regions"] == 105 for row in (boot, fault, syscall, callback))
    assert boot["candidate_only"] is False and boot["configured_stack_bytes"] == 65536
    assert boot["required_stack_bytes"] <= 65536
    assert sum(row["name"] == EXPORT for row in boot["functions"]) == 1
    return dict(physical_binding=physical, retained_memory_and_configuration_binding=cold,
                retained_transport_bindings=transport, user_entry_binding=entry,
                retained_transport_calls_bound=27, new_transport_calls_bound=2, assembly_calls_bound=29,
                boot_stack_proof=boot, fault_stack_proof=fault,
                syscall_exit_stack_proof=syscall, callback_finish_stack_proof=callback)


def baseline_report(path, *, evidence=None):
    path = Path(path).resolve()
    before = identity(path)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(previous.__file__).resolve()),
            "--verify-only", str(path)]
    process = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=7200)
    receipt = dict(argv=argv, exit=process.returncode, stdout=process.stdout.decode(), stderr=process.stderr.decode(),
                   reader=identity(previous.__file__), python=identity(sys.executable), source_report=before)
    if evidence is not None: save(evidence, receipt)
    assert process.returncode == 0 and not process.stderr.strip(), receipt
    assert identity(path) == before
    baseline = read(path)
    assert baseline["schema"] == previous.SCHEMA and baseline["status"] == "BUILT"
    assert baseline["native_linked_object_count"] == 104
    assert baseline["runtime_qualified"] is False and baseline["full_linux_acceptance"] == "HOLD"
    assert baseline["tools"]["python"] == identity(sys.executable)
    return baseline


def source_inputs(baseline, graph):
    from hia_python_imports import local_import_closure
    paths = local_import_closure(ROOT, [Path(__file__).resolve()]) | {
        BOOT, author.ORIGINAL, ROOT / "docs/native-disk-init-user-entry-runtime-v1.md",
        ROOT / "tools/disk_init_user_entry_runtime_v1.mk"}
    rows = dict(baseline["source_inputs"])
    additions = dict(graph["source_inputs"])
    additions.update({str(path.relative_to(ROOT)): identity(path) for path in paths})
    for name, value in additions.items():
        assert name not in rows or rows[name] == value, ("changed retained source", name)
        rows[name] = value
    return rows


def link(output, baseline, graph, observer):
    extension = inventory(baseline, graph)
    paths, digests = extension["object_paths"], extension["object_sha256"]
    linker, linked, image = output / "user-entry-runtime.ld", output / "guest.elf", output / "guest32.elf"
    observer_identity = identity(observer)
    with native.sealed_objects([observer], [observer_identity["sha256"]]) as boot, \
            native.sealed_objects(paths, digests) as objects:
        descriptors = list(map(str, objects["paths"][-4:]))
        linker.write_bytes(linker_source(descriptors))
        native._run(output, "link", [baseline["tools"]["ld"]["path"], "-nostdlib", "-z", "noexecstack",
                    "-z", "max-page-size=0x1000", "-T", linker, "-o", linked,
                    *boot["paths"], *objects["paths"]], pass_fds=boot["descriptors"] + objects["descriptors"])
        native.verify_originals([observer], boot["payloads"])
        native.verify_originals(paths, objects["payloads"])
        sealing = dict(objects=105, object_sha256=objects["sha256"], seals=objects["seals"],
                       observer_seals=boot["seals"], original_compiler_objects_preserved=True)
    assert not native._run(output, "undefined-linked", [baseline["tools"]["nm"]["path"], "-u", linked]).strip()
    native._run(output, "convert", [baseline["tools"]["objcopy"]["path"], "-O", "elf32-i386", linked, image])
    assert identity(observer) == observer_identity
    return dict(linked=identity(linked), image=identity(image), observer=observer_identity,
                linker=identity(linker), linker_original=identity(original.LINKER),
                metadata_descriptors=descriptors, sealed_inputs=sealing,
                executable_binding=composition_binding(baseline, graph, linked, image),
                image_frozen_monotonic_ns=time.monotonic_ns())


def verify(path_or_report):
    report = read(path_or_report) if isinstance(path_or_report, (str, Path)) else path_or_report
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert report["native_linked_object_count"] == 105
    assert report["hia_compiler_invocations"] == report["new_native_calls"] == report["guest_executions"] == 0
    assert report["runtime_qualified"] is False and report["default_runtime_installed"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    verify_artifact_manifest(report)
    baseline = baseline_report(checked(report["baseline_report"]))
    part, graph = selected_component(checked(report["component_report"]))
    assert report["component_native_report"] == part["build_report"]
    assert report["source_derivation"] == author.check()
    assert report["source_inputs"] == source_inputs(baseline, graph)
    for name, row in report["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (Path(report["output"]) / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    assert report["tools"] == baseline["tools"]
    for row in report["tools"].values(): checked(row)
    for key in ("baseline_replay_evidence", "component_replay_evidence"):
        evidence = read(checked(report[key]))
        assert evidence["exit"] == 0 and not evidence["stderr"].strip()
        assert evidence["python"] == identity(sys.executable)
    executable = report["executable"]
    for key in ("linked", "image", "observer", "linker", "linker_original"): checked(executable[key])
    assert executable["linker_original"] == identity(original.LINKER)
    assert Path(executable["linker"]["path"]).read_bytes() == linker_source(executable["metadata_descriptors"])
    extension = inventory(baseline, graph)
    assert report["inventory_extension"] == extension
    assert executable["sealed_inputs"]["objects"] == 105
    assert executable["sealed_inputs"]["seals"] == executable["sealed_inputs"]["observer_seals"] == 15
    assert executable["sealed_inputs"]["object_sha256"] == extension["object_sha256"]
    assert executable["executable_binding"] == composition_binding(
        baseline, graph, executable["linked"]["path"], executable["image"]["path"])
    assert report["proofs"] == proofs(executable)
    verify_artifact_manifest(report)
    return report


def build(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), runtime_qualified=False,
                  default_runtime_installed=False, guest_executions=0, hia_compiler_invocations=0,
                  new_native_calls=0, native_linked_object_count=105, full_linux_acceptance="HOLD")
    try:
        baseline = baseline_report(args.baseline_report, evidence=output / "baseline-replay.json")
        part, graph = selected_component(args.component_report, evidence=output / "component-replay.json")
        base103 = read(checked(baseline["baseline_report"]))
        ancestor = previous.retained_101(base103)
        for profile in ("core", "disjoint"):
            assert graph["compilers"][profile]["sha256"] == ancestor["native"]["compiler_identities"][profile]["sha256"]
        report.update(baseline_report=identity(args.baseline_report), component_report=identity(args.component_report),
                      component_native_report=part["build_report"],
                      baseline_replay_evidence=identity(output / "baseline-replay.json"),
                      component_replay_evidence=identity(output / "component-replay.json"),
                      source_derivation=author.check(), source_inputs=source_inputs(baseline, graph),
                      tools=dict(baseline["tools"]), inventory_extension=inventory(baseline, graph))
        for name, row in report["source_inputs"].items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            target.chmod((ROOT / name).stat().st_mode & 0o777)
            assert sha(target.read_bytes()) == row["sha256"]
        save(output / "report.json", report)
        observer, commands = output / "runtime.o", []
        original.command(output, "assemble", [report["tools"]["cc"]["path"], "-m64", "-c", "-nostdlib",
                         "-fno-pie", BOOT, "-o", observer], commands)
        disassembly = original.command(output, "disassembly", [report["tools"]["objdump"]["path"], "-dr", observer], commands).decode()
        undefined = original.command(output, "undefined-observer", [report["tools"]["nm"]["path"], "-u", observer], commands)
        ordinary_targets = set(previous.CALLS.values()) | {previous.anon_build.EXPORT, previous.retained_build.EXPORT}
        wanted = ordinary_targets | {EXPORT, "native_syscall_capture", "native_disk_init_irq_user",
                                     "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == wanted
        original.check_assembly_disassembly(disassembly, observer)
        for target in ordinary_targets | {EXPORT}:
            count = len(re.findall(r"\bR_X86_64_PLT32\s+" + re.escape(target) + r"-", disassembly))
            assert count == (2 if target == EXPORT else 1), (target, count)
        report.update(assembly_commands=commands, executable=link(output, baseline, graph, observer))
        report["proofs"] = proofs(report["executable"])
        save(output / "proofs.json", report["proofs"])
        report.update(status="BUILT", artifact_manifest=artifact_manifest(output))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--component-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert not any((args.baseline_report, args.component_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.baseline_report, args.component_report, args.output))
        result = build(args)
    print(json.dumps({key: result[key] for key in ("schema", "status", "output", "native_linked_object_count",
                                                 "hia_compiler_invocations", "guest_executions")}, sort_keys=True))


if __name__ == "__main__": main()
