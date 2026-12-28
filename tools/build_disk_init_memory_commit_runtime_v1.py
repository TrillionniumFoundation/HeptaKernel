#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the qualified HIA memory-success owner with a verified runtime103.

All 103 prior objects and metadata remain byte-bound. The six-object component
adds one wrapper, imports the unchanged memory-admit provider, and publishes
phase 2 only after a complete-u64 success. This builder does not compile HIA,
change the default entry, or execute guests.
"""
from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import re
import subprocess
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Production configuration composition requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_runtime as original
import build_disk_init_paging_config_runtime_v1 as retained_build
import disk_init_memory_commit_binding_v1 as configuration
import author_disk_init_memory_commit_boot_v1 as author
import test_disk_init_memory_commit_v1 as component

native = original.native
sha, identity = original.sha, original.identity
SCHEMA = "heptakernel.disk-init-memory-commit-runtime-build.v1"
INVENTORY_SCHEMA = "heptakernel.disk-init-memory-commit-runtime-inventory.v1"
EXPORT = configuration.EXPORT
SECTION = ".hia.memory_commit"
PROVIDER = "native_disk_init_memory_admit"
anon_build = retained_build.retained_build
object_elf, disk = native.object_elf, native.disk
CALLS = dict(original.CALLS)
assert CALLS["memory"] == PROVIDER
CALLS["memory"] = EXPORT
BOOT = author.TARGET
ABI_EXPECTED = dict(kind=2, name=EXPORT, parameters=[6, 6, 7],
                    result=1, effects=14, contract=1, register_words=6, calls=0)
RETAINED_BINDINGS = (
    "fault_publish", "exit_publish", "callback_observe", "callback_dispatch",
    "exec_start", "paging", "paging_start", "pic", "stop_report",
    "activation_start", "paging_activate", "descriptor_start", "device_prepare",
    "import_prepare", "syscall_start", "boot_policy", "stack", "context_start",
    "pages_start", "timer", "memory_start",
    "pmm", "user_memory_claim", "anon_start",
)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_identity(row):
    assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
    assert identity(row["path"]) == row
    return Path(row["path"]).resolve()


def original_build(path):
    """Verify the complete retained 103 report against its own original images."""
    path = Path(path).resolve()
    before = identity(path)
    report = retained_build.verify(path)
    assert identity(path) == before
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 103
    extension = report["inventory_extension"]
    assert extension["current_native_objects"] == 103
    assert len(extension["object_paths"]) == len(extension["object_sha256"]) == 103
    assert report["executable"]["executable_binding"]["total_native_object_count"] == 103
    return report

def retained_102(baseline):
    path = read_identity(baseline["baseline_report"])
    report = json.loads(path.read_bytes())
    assert report["schema"] == anon_build.SCHEMA and report["status"] == "BUILT"
    assert report["native_linked_object_count"] == 102
    return report


def retained_101(baseline):
    """Read byte-pinned ancestors only after the complete 103 verifier passed."""
    return retained_build.retained_101(retained_102(baseline))

def retained_components(baseline):
    paging = json.loads(read_identity(baseline["component_report"]).read_bytes())
    assert paging["schema"] == retained_build.component.SCHEMA and paging["status"] == "PASS"
    anonymous = retained_build.retained_component(retained_102(baseline))
    return anonymous, paging


def component_graph(part):
    path = read_identity(part["native_reports"]["production"])
    graph = json.loads(path.read_bytes())
    assert graph["schema"] == component.native.SCHEMA and graph["status"] == "COMPILED"
    assert graph["variant"] == "production" and Path(graph["output"]).resolve() == path.parent
    return graph

def qualified_component(path, replay_path, *, replay_evidence=None):
    """Read the original six-object qualification and replay every saved root."""
    path, replay_path = Path(path).resolve(), Path(replay_path).resolve()
    report = json.loads(path.read_bytes())
    assert Path(report["output"]).resolve() == path.parent
    assert report["schema"] == component.SCHEMA and report["status"] == "PASS"
    assert report["runtime_qualified"] is False and report["guest_executions"] == 0
    assert report["full_linux_acceptance"] == "HOLD"
    assert (report["coordinator_calls"], report["real_coordinator_calls"],
            report["controlled_coordinator_calls"], report["direct_original_provider_calls"],
            report["explicit_hia_entry_invocations"], report["compiled_incorrect_owners_detected"]) == (
                199, 61, 138, 51, 258, 8)
    assert (report["successful_real_cases"], report["replay_refusals"],
            report["exact_coordinator_root_bytes"], report["exact_guard_bytes"]) == (
                12, 2, 837493200, 48000)
    assert report["original_five_objects_preserved"] is True
    assert report["complete_loaded_text_unchanged"] is True
    assert report["source_derivation"] == component.derivation_check()
    for name, row in report["source_inputs"].items():
        source = (ROOT / name).resolve()
        assert source.is_relative_to(ROOT) and str(source.relative_to(ROOT)) == name
        assert identity(source) == row
        assert identity(path.parent / "inputs" / name)["sha256"] == row["sha256"]
    for row in report["artifacts"].values():
        read_identity(row)
    for row in report["tools"].values():
        read_identity(row)
    assert set(report["native_reports"]) == {"production", *component.variants(component.author.module())}
    for row in report["native_reports"].values():
        read_identity(row)
    graph = component_graph(report)
    # Original native.verify is run nine times by the isolated frozen CLI below.
    # Its retained source_paths() enumerates sys.modules, so invoking it after
    # importing the full runtime would change the historical component closure.
    assert graph["original_provider_objects_byte_identical"] is True
    assert graph["binding"] == component.native.source_binding()
    row = graph["native"]
    assert row["source_sha256"] == sha(component.native.SOURCE.read_bytes())
    assert row["compiler_sha256"] == graph["compiler"]["sha256"]
    assert row["empty_PATH_identical_compiles"] == 2
    records = component.native.abi_records(Path(row["path"]))
    assert records == row["abi"] and len(records) == 2
    assert {key: records[0][key] for key in ABI_EXPECTED} == ABI_EXPECTED
    assert {key: records[1][key] for key in ABI_EXPECTED} == dict(
        ABI_EXPECTED, kind=1, name=PROVIDER, calls=1)
    gate = graph["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"],
            gate["object_capacity"], gate["code"]) == (6, 11, 5, 24, 0)
    assert gate["admitted_object_sha256"] == graph["graph"]["object_sha256"]
    assert gate["immutable_link_inputs"] and gate["complete_readonly_input_unchanged"]
    assert graph["graph"]["linked"]["undefined_symbols"] == []
    assert graph["shared_library"]["sha256"] == graph["graph"]["linked"]["shared_sha256"]
    replay = json.loads(replay_path.read_bytes())
    assert replay == report["saved_replay"] and replay["status"] == "PASS"
    assert replay["positive"] == dict(status="PASS", coordinator_observations=199,
        direct_provider_observations=51, complete_root_bytes=837493200,
        complete_guard_bytes=48000, new_native_executions=0,
        new_guest_executions=0, every_blob_hash_read_back=True)
    assert replay["negative"] == dict(status="PASS", compiled_incorrect_owners=8,
        new_native_executions=0)
    assert replay["new_native_executions"] == replay["new_guest_executions"] == 0
    reader, python = Path(component.__file__).resolve(), Path(sys.executable).resolve()
    reader_before, python_before = identity(reader), identity(python)
    report_before, saved_before = identity(path), identity(replay_path)
    graph_before = identity(report["native_reports"]["production"]["path"])
    assert python_before == report["tools"]["python"]
    assert reader_before == report["source_inputs"][str(reader.relative_to(ROOT))]
    # The frozen CLI installs a permanent no-execution hook. Keep it outside
    # the linker process; this is a complete semantic replay, not a counter check.
    argv = [str(python), "-I", "-S", "-B", str(reader), "--verify-report", str(path)]
    result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
    evidence = dict(schema=SCHEMA + ".component-replay", reader=reader_before,
        python=python_before, source_report=report_before, saved_replay=saved_before,
        native_report=graph_before, argv=argv, cwd=str(ROOT), exit=result.returncode,
        stdout=result.stdout.decode("utf-8", errors="replace"),
        stderr=result.stderr.decode("utf-8", errors="replace"),
        stdout_sha256=sha(result.stdout), independent_process=True,
        native_reports_required=9, native_report_verifications=(9 if result.returncode == 0 else None),
        new_hia_compiler_invocations=0,
        new_native_calls=0, new_guest_executions=0)
    if result.returncode == 0:
        evidence["observed_report"] = json.loads(result.stdout)
    if replay_evidence is not None:
        replay_evidence = Path(replay_evidence)
        assert not replay_evidence.exists()
        write_json(replay_evidence, evidence)
    assert result.returncode == 0, ("frozen component semantic replay rejected",
                                   result.returncode, evidence["stderr"])
    assert not result.stderr.strip() and evidence["observed_report"] == replay
    assert identity(reader) == reader_before and identity(python) == python_before
    assert identity(path) == report_before and identity(replay_path) == saved_before
    assert identity(graph_before["path"]) == graph_before
    return report

def source_inputs(baseline, part):
    merged = dict(baseline["source_inputs"])
    own = {
        Path(__file__).resolve(), Path(configuration.__file__).resolve(),
        Path(retained_build.__file__).resolve(), Path(author.__file__).resolve(),
        author.ORIGINAL, BOOT, original.LINKER,
        ROOT / "tests/test_disk_init_memory_commit_runtime_binding_v1.py",
        ROOT / "tests/test_disk_init_memory_commit_runtime_data_v1.py",
        ROOT / "tools/disk_init_memory_commit_runtime_provider_v1.py",
        ROOT / "tools/run_disk_init_memory_commit_runtime_v1.py",
        ROOT / "tests/disk_init_memory_commit_runtime_observer_v1.py",
        ROOT / "docs/native-disk-init-memory-commit-runtime-v1.md",
    }
    additions = dict(part["source_inputs"])
    additions.update(component_graph(part)["source_inputs"])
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


def config_object_from_graph(graph):
    row = graph["native"]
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
    relocation = sections[".rela.text"]
    assert relocation["type"] == 4 and relocation["size"] == relocation["stride"] == 24
    assert relocation["link"] == sections[".symtab"]["index"]
    assert relocation["info"] == text["index"]
    assert all(not section["size"] or name == ".rela.text"
               for name, section in sections.items() if section["type"] in (4, 9))
    undefined = [symbol for symbol in parsed["records"] if symbol["name"] and symbol["section"] == 0]
    assert len(undefined) == 1
    assert undefined[0] == dict(name=PROVIDER, info=18, other=0, section=0, value=0, size=0)
    exports = {name: symbol for name, symbol in parsed["symbols"].items()
               if symbol["info"] == 18 and symbol["section"] == text["index"]}
    assert set(exports) == {EXPORT}
    records = component.native.abi_records(Path(row["path"]))
    assert records == row["abi"] and len(records) == 2
    assert {k: records[0][k] for k in ABI_EXPECTED} == ABI_EXPECTED
    assert {k: records[1][k] for k in ABI_EXPECTED} == dict(ABI_EXPECTED, kind=1, name=PROVIDER, calls=1)
    return parsed


def config_object(part):
    return config_object_from_graph(component_graph(part))

def inventory(baseline, part):
    old = baseline["inventory_extension"]
    ancestor = retained_101(baseline)["native"]
    graph = component_graph(part)
    row = graph["native"]
    paths = old["object_paths"] + [row["path"]]
    digests = old["object_sha256"] + [row["object_sha256"]]
    assert len(paths) == len(set(paths)) == len(digests) == 104
    assert row["object_sha256"] not in old["object_sha256"]
    assert paths[:103] == old["object_paths"] and digests[:103] == old["object_sha256"]
    config_object_from_graph(graph)
    for field, profile in (("core_compiler", "core"), ("compiler", "disjoint")):
        assert graph[field]["sha256"] == ancestor["compiler_identities"][profile]["sha256"]
    for path, digest in zip(paths, digests, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    retained = graph["original"]["records"]
    prior_graph = ancestor["memory_admit"]["graph"]
    assert len(retained) == len(graph["retained"]) == len(prior_graph["object_paths"]) == 5
    provider_inventory = []
    for record, copy, prior_path, digest in zip(retained, graph["retained"],
            prior_graph["object_paths"], prior_graph["object_sha256"], strict=True):
        assert record["export"] == copy["export"]
        assert record["object"]["path"] == prior_path
        assert record["object"]["sha256"] == copy["object"]["sha256"] == digest
        assert record["source"]["sha256"] == copy["source"]["sha256"]
        assert record["abi"] == copy["abi"]
        assert old["object_paths"].count(prior_path) == 1
        index = old["object_paths"].index(prior_path)
        assert old["object_sha256"][index] == digest
        assert Path(record["object"]["path"]).read_bytes() == Path(copy["object"]["path"]).read_bytes()
        assert Path(record["source"]["path"]).read_bytes() == Path(copy["source"]["path"]).read_bytes()
        provider_inventory.append(dict(index=index, export=record["export"], object=record["object"],
            source=record["source"], text_sha256=record["text_sha256"], abi=record["abi"],
            component_copy=copy["object"]))
    assert provider_inventory[0]["export"] == PROVIDER
    previous = old["bootcall_inputs"]
    current = native.bootcall.make_inputs(paths, digests, previous["callers"])
    assert native.bootcall.require_extension(previous, current) == current
    timer = old["timercall_inputs"]
    assert len(previous["object_paths"]) == 103 and len(timer["object_paths"]) == 99
    assert timer == native.timercall_inputs(ancestor)
    return dict(schema=INVENTORY_SCHEMA, object_paths=paths, object_sha256=digests,
        original_native_objects=103, added_native_objects=1, current_native_objects=104,
        original_inventory_preserved=True, original_object_order_preserved=True,
        original_objects_recompiled=False, memory_commit_object_recompiled=False,
        appended_index=103, appended_export=EXPORT, appended_object=identity(row["path"]),
        appended_ordinary_abi_records=2, appended_external_imports=1,
        appended_relocations=1, separate_metadata_section=SECTION,
        old_ordinary_metadata_unchanged=True, retained_anon_metadata_unchanged=True,
        retained_paging_metadata_unchanged=True, memory_commit_metadata_complete=True,
        retained_memory_provider_objects_unchanged=5,
        retained_memory_provider_inventory=provider_inventory,
        memory_commit_closed_graph_objects=6, memory_commit_closed_graph_abi_records=11,
        memory_commit_closed_graph_calls=5, mixed_native_prelink_gate_claimed=False,
        default_runtime_installed=False, bootcall_inputs=current, timercall_inputs=timer)

def linker_source(anonymous_descriptor, paging_descriptor, commit_descriptor):
    descriptors = list(map(str, (anonymous_descriptor, paging_descriptor, commit_descriptor)))
    assert len(set(descriptors)) == 3
    for descriptor in descriptors:
        assert re.fullmatch(r"/proc/self/fd/[0-9]+", descriptor)
    original_bytes = original.LINKER.read_bytes()
    text = original_bytes.decode("ascii")
    assert text.endswith("}\n") and ".hia.abi" not in text
    assert all(section not in text for section in (anon_build.SECTION, retained_build.SECTION, SECTION))
    addition = (
        "    /* Preserve both configuration ABIs and the memory owner ABI. */\n"
        '    .hia.anon_config 0 : { "' + descriptors[0] + '"(.hia.abi) } :NONE\n'
        '    .hia.paging_config 0 : { "' + descriptors[1] + '"(.hia.abi) } :NONE\n'
        '    .hia.memory_commit 0 : { "' + descriptors[2] + '"(.hia.abi) } :NONE\n'
        "    .hia.abi 0 : { *(.hia.abi) } :NONE\n"
    )
    result = (text[:-2] + addition + "}\n").encode("ascii")
    assert result.decode("ascii").replace(addition, "") == text
    return result

TEXT_BINDING_CHANGES = (
    ("def callback_dispatch_graph_text_binding(built,final):", "def memory_commit_text(part,final):", 1),
    ("    \"\"\"Bind both complete objects, their relocation and exact ABI bytes.\"\"\"", "    \"\"\"Bind the complete wrapper, its retained-provider call and exact ABI.\"\"\"", 1),
    ("    part=built['callback_dispatch'];rows={EXPORT:part['caller'],**part['providers']}", "    part=component_graph(part);config_object_from_graph(part);rows={EXPORT:part['native']}", 1),
    ("component.CALL_TARGETS[name]", "[PROVIDER]", 3),
    ("component.abi_records", "component.native.abi_records", 1),
    ("len(records)==(2 if name==EXPORT else 1)", "len(records)==2", 1),
    ("metadata=parsed['sections']['.hia.abi'];loaded=final['sections']['.hia.abi']", "metadata=parsed['sections']['.hia.abi'];loaded=final['sections'][SECTION]", 1),
    ("at=native_metadata_offset(built,row['path'])", "at=0", 1),
    ("metadata_section='.hia.abi'", "metadata_section=SECTION", 1),
    ("    return result", "    return result[EXPORT]", 1),
)


def memory_commit_text_source_derivation():
    """Retain the complete original relocation/text algorithm by exact inverse."""
    source = inspect.getsource(native.callback_dispatch_graph_text_binding).rstrip()
    derived = inspect.getsource(memory_commit_text).rstrip()
    forward = source
    for old, new, count in TEXT_BINDING_CHANGES:
        assert old and new and old != new and type(count) is int and count > 0
        assert forward.count(old) == count, ("native text forward count", old)
        forward = forward.replace(old, new)
    assert forward == derived, "complete native text binder derivation"
    inverse = derived
    for old, new, count in reversed(TEXT_BINDING_CHANGES):
        assert inverse.count(new) == count, ("native text inverse count", new)
        inverse = inverse.replace(new, old)
    assert inverse == source
    assert object_elf is native.object_elf and disk is native.disk
    assert native.callback_dispatch_graph_text_binding.__globals__["object_elf"] is object_elf
    assert native.callback_dispatch_graph_text_binding.__globals__["disk"] is disk
    assert PROVIDER == component.native.original.EXPORT and EXPORT == component.native.EXPORT
    assert memory_commit_text.__globals__["component_graph"] is component_graph
    assert memory_commit_text.__globals__["config_object_from_graph"] is config_object_from_graph
    return dict(schema=SCHEMA + ".native-text-source-derivation",
        original_source=identity(Path(inspect.getsourcefile(native.callback_dispatch_graph_text_binding))),
        original_function="callback_dispatch_graph_text_binding", derived_function="memory_commit_text",
        original_function_sha256=sha(source.encode()), derived_function_sha256=sha(derived.encode()),
        explicit_replacements=len(TEXT_BINDING_CHANGES), complete_function_inverse=True,
        changes=[dict(original=a, derived=b, occurrences=n) for a, b, n in TEXT_BINDING_CHANGES],
        original_function_unmodified=True, original_object_parser_identity_retained=True)


def memory_commit_text(part,final):
    """Bind the complete wrapper, its retained-provider call and exact ABI."""
    part=component_graph(part);config_object_from_graph(part);rows={EXPORT:part['native']}
    result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=object_elf(raw);section=parsed['sections']['.text']
        exports={symbol_name:entry for symbol_name,entry in parsed['symbols'].items()
            if entry['info']==18 and entry['section']==section['index']}
        assert set(exports)=={name}
        symbol=final['symbols'][name]
        assert (symbol['info'],symbol['other'],symbol['size'])==(exports[name]['info'],exports[name]['other'],exports[name]['size'])
        assert symbol['section']==final['sections']['.text']['index']
        address=symbol['value']-exports[name]['value']
        wanted=bytearray(section['data']);calls=[]
        relocations=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocations['size']==24*len([PROVIDER])
        assert all(not entry['size'] or section_name=='.rela.text'
            for section_name,entry in parsed['sections'].items() if entry['type'] in (4,9))
        for offset in range(0,relocations['size'],24):
            at,info,addend=struct.unpack_from('<QQq',relocations['data'],offset)
            assert info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=len(wanted)
            assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in [PROVIDER]
            destination=final['symbols'][target]['value'];displacement=destination+addend-address-at
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,at,displacement)
            calls.append(dict(offset=at,target=target,address=destination,displacement=displacement))
        assert [call['target'] for call in calls]==[PROVIDER]
        assert disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        result[name]=dict(path=row['path'],object_sha256=row['object_sha256'],text_base=address,
            text_bytes=len(wanted),original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            exports={name:final['symbols'][name]['value']},relocations=calls)
        records=component.native.abi_records(Path(row['path']))
        assert records==row['abi'] and len(records)==2
        metadata=parsed['sections']['.hia.abi'];loaded=final['sections'][SECTION]
        at=0
        assert loaded['type']==1 and loaded['flags']==0 and loaded['alignment']==8
        assert at+metadata['size']<=loaded['size']
        if name==EXPORT:assert at+metadata['size']==loaded['size']
        assert loaded['data'][at:at+metadata['size']]==metadata['data']
        result[name].update(metadata_section=SECTION,metadata_offset=at,
            metadata_bytes=metadata['size'],metadata_sha256=sha(metadata['data']),abi_records=records)
    intervals.sort();assert all(left[1]<=right[0] for left,right in zip(intervals,intervals[1:]))
    return result[EXPORT]

def composition_binding(baseline, part, linked, image):
    ancestor = retained_101(baseline)
    anonymous, paging_part = retained_components(baseline)
    retained = native.linked_binding(ancestor["native"], linked, image)
    extension = inventory(baseline, part)
    graph = component_graph(part)
    rows, kept_configurations, images, aggregates, bound_graphs = [], [], [], [], []
    for key, path, prior in zip(("linked", "image"), (linked, image), retained["images"], strict=True):
        raw = Path(path).read_bytes()
        final = native.image_elf(raw)
        assert len(prior["native"]) == 101 and final["bits"] == prior["bits"]
        before = native.image_elf(Path(baseline["executable"][key]["path"]).read_bytes())
        old_sections = {name: section for name, section in before["sections"].items()
                        if name.startswith(".hia.")}
        assert {anon_build.SECTION, retained_build.SECTION} <= set(old_sections)
        assert SECTION not in old_sections
        added_sections = {name for name in final["sections"] if name.startswith(".hia.")}
        assert added_sections == set(old_sections) | {SECTION}
        for name, section in old_sections.items():
            current = final["sections"][name]
            assert all(current[field] == section[field]
                       for field in ("size", "type", "flags", "alignment", "data")), name
        old_anonymous = anon_build.configuration_text(anonymous, final)
        old_paging = retained_build.configuration_text(paging_part, final)
        old_native = prior["native"] + [old_anonymous, old_paging]
        assert len(old_native) == 103
        row = memory_commit_text(part, final)
        reference = next(entry for entry in baseline["executable"]["executable_binding"]["images"]
                         if entry["bits"] == final["bits"])
        assert len(reference["native"]) == 103
        before_order = sorted(range(103), key=lambda index: reference["native"][index]["text_base"])
        after_order = sorted(range(103), key=lambda index: old_native[index]["text_base"])
        assert before_order == after_order, "retained 103 native text relative order changed"
        regions = old_native + [row]
        for index, left in enumerate(regions):
            for right in regions[index + 1:]:
                assert (left["text_base"] + left["text_bytes"] <= right["text_base"] or
                        right["text_base"] + right["text_bytes"] <= left["text_base"]), "overlapping native text"
        component_rows = {EXPORT: row}
        for record in extension["retained_memory_provider_inventory"]:
            old_row = old_native[record["index"]]
            assert old_row["path"] == record["object"]["path"]
            assert old_row["object_sha256"] == record["object"]["sha256"]
            assert old_row["original_text_sha256"] == record["text_sha256"]
            assert set(old_row["exports"]) == {record["export"]}
            component_rows[record["export"]] = old_row
        assert len(component_rows) == 6
        assert row["relocations"][0]["target"] == PROVIDER
        assert row["relocations"][0]["address"] == component_rows[PROVIDER]["exports"][PROVIDER]
        assert sum(len(x["relocations"]) for x in component_rows.values()) == 5
        middle = native.bootcall.bind_image(baseline["inventory_extension"]["bootcall_inputs"], final)
        aggregate = native.bootcall.bind_image(extension["bootcall_inputs"], final)
        previous = retained["bootcall_aggregate"]
        assert set(aggregate) == set(middle) == set(previous)
        for record, count in ((previous, 101), (middle, 103), (aggregate, 104)):
            assert all(record[field] == previous[field] for field in previous
                       if field not in ("object_inventory_count", "input_sha256"))
            assert (record["object_inventory_count"], record["contributing_objects"],
                    record["metadata_bytes"], record["metadata_records"],
                    record["external_call_sites"]) == (count, 3, 2656, 8, 5)
        assert len({record["input_sha256"] for record in (previous, middle, aggregate)}) == 3
        rows.append(row)
        kept_configurations.append(dict(anonymous=old_anonymous, paging=old_paging))
        bound_graphs.append(component_rows)
        aggregates.append(aggregate)
        images.append({**prior, "native": regions})
        assert Path(path).read_bytes() == raw
    assert [row["bits"] for row in images] == [64, 32]
    assert rows[0] == rows[1] and kept_configurations[0] == kept_configurations[1]
    assert bound_graphs[0] == bound_graphs[1] and aggregates[0] == aggregates[1]
    assert retained["timercall_aggregate"]["object_inventory_count"] == 99
    return dict(retained, images=images, base_native_object_count=103,
        new_native_object_count=1, total_native_object_count=104,
        memory_commit_complete_native_text_bound=True,
        memory_commit_complete_metadata_bound=True, memory_commit_object=rows[0],
        memory_commit_graph_native_text=bound_graphs[0],
        retained_configuration_objects=kept_configurations[0], retained_configuration_graphs=2,
        memory_commit_profile="hepta.hia.program.disjoint.v1",
        memory_commit_closed_graph_objects=6, memory_commit_closed_graph_abi_records=11,
        memory_commit_closed_graph_calls=5, memory_commit_external_imports=1,
        memory_commit_metadata_section=SECTION, original_ordinary_metadata_unchanged=True,
        retained_anon_metadata_unchanged=True, retained_paging_metadata_unchanged=True,
        retained_memory_provider_objects_unchanged=5, original_native_objects_unchanged=103,
        original_native_validator_unchanged=True,
        original_native_text_relative_order_preserved=True,
        memory_commit_text_disjoint_from_all_original_objects=True,
        memory_commit_mixed_native_prelink_gate_claimed=False,
        memory_commit_inventory_extension=extension,
        memory_commit_native_text_source_derivation=memory_commit_text_source_derivation(),
        bootcall_aggregate=aggregates[0])

def link(output, baseline, part, observer):
    output = Path(output).resolve()
    extension = inventory(baseline, part)
    paths, digests = extension["object_paths"], extension["object_sha256"]
    observer_id = identity(observer)
    linker = output / "memory-commit-runtime.ld"
    linked, image = output / "guest.elf", output / "guest32.elf"
    assert not any(path.exists() for path in (linker, linked, image))
    with native.sealed_objects([observer], [observer_id["sha256"]]) as boot, \
         native.sealed_objects(paths, digests) as objects:
        anonymous_descriptor, paging_descriptor, commit_descriptor = map(str, objects["paths"][-3:])
        linker.write_bytes(linker_source(anonymous_descriptor, paging_descriptor, commit_descriptor))
        linker_id = identity(linker)
        native._run(output, "link", [
            baseline["tools"]["ld"]["path"], "-nostdlib", "-z", "noexecstack",
            "-z", "max-page-size=0x1000", "-T", linker, "-o", linked,
            *boot["paths"], *objects["paths"]],
            pass_fds=boot["descriptors"] + objects["descriptors"])
        native.verify_originals([observer], boot["payloads"])
        native.verify_originals(paths, objects["payloads"])
        sealing = dict(objects=104, object_sha256=objects["sha256"],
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
        anonymous_configuration_sealed_descriptor=anonymous_descriptor,
        paging_configuration_sealed_descriptor=paging_descriptor,
        memory_commit_sealed_descriptor=commit_descriptor, sealed_inputs=sealing,
        executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / "link-report.json", result)
    return result

def proofs(executable):
    linked, image = (executable[key]["path"] for key in ("linked", "image"))
    physical = original.physical_binding(linked)
    symbols = physical["symbols"]
    memory = configuration.binding(linked, image, symbols)
    assert memory["physical_binding"] == physical
    paging = memory["paging_configuration_binding"]
    config = memory["configuration_binding"]
    assert paging["schema"] == configuration.PAGING_SCHEMA
    assert config == paging["configuration_binding"]
    calls = memory["retained_native_call_binding"]
    assert calls == configuration.retained_call_binding(linked, image, symbols)
    assert len(calls) == 25 and set(calls) == set(CALLS)
    assert original.CALLS["memory"] == PROVIDER and CALLS == configuration.CALLS
    for name, target in CALLS.items():
        assert calls[name]["target_symbol"] == target and calls[name]["target"] == symbols[target]
    assert memory["assembly_calls_bound"] == paging["assembly_calls_bound"] == 27
    assert memory["whole_text_pt_load_bytes_checked"] is True
    assert memory["phase2_publication_owned_by_hia"] is True
    assert memory["assembly_phase2_store_bytes"] == 0
    adapted = memory["retained_bindings"]
    assert adapted == paging["retained_bindings"]
    assert set(adapted) == {"memory_start", "paging_start", "pmm", "user_memory_claim",
                            "paging", "pages_start_alias"}
    retained = {}
    for name in RETAINED_BINDINGS:
        retained[name] = (adapted[name] if name in adapted else
                          getattr(original, name + "_binding")(linked, image, symbols))
    retained["memory_commit"] = memory["memory_commit_binding"]
    retained["loader_alias_retire"] = config["loader_alias_retire_binding"]
    retained["pages_start_alias"] = adapted["pages_start_alias"]
    assert retained["pages_start_alias"]["loader_alias_retirement"] == retained["loader_alias_retire"]
    assert config["original_anon_start_binding"] == retained["anon_start"]
    assert retained["memory_start"]["memory_commit_binding"] == retained["memory_commit"]
    assert retained["memory_start"]["phase_bytes_hex"] == ""
    derivation = configuration.source_derivation()
    assert derivation == memory["source_derivation"] == paging["source_derivation"]
    assert derivation["complete_function_inverses"] is True
    boot = original.boot_stack.prove(executable, symbols)
    assert boot["native_regions"] == 104 and boot["candidate_only"] is False
    assert boot["configured_stack_bytes"] == 65536 and boot["required_stack_bytes"] <= 65536
    for export in (anon_build.EXPORT, retained_build.EXPORT, EXPORT, PROVIDER):
        entries = [row for row in boot["functions"] if row["name"] == export]
        assert len(entries) == 1, "both configurations and the memory call chain must be reachable"
    fault = original.fault_stack.prove(executable, physical,
        expected_capture_kind="hia-fault-publish-v1")
    syscall = original.syscall_exit_stack.prove(executable, physical,
        expected_exit_kind="hia-exit-publish-v1",
        expected_callback_kind="hia-callback-observe-v1", callback_kind="native-dispatch")
    callback = original.callback_finish_stack.prove(executable, physical)
    assert all(row["native_regions"] == 104 for row in (fault, syscall, callback))
    return dict(physical_binding=physical, retained_native_call_binding=calls,
        retained_transport_bindings=retained, configuration_binding=config,
        paging_configuration_binding=paging, memory_commit_binding=memory,
        retained_transport_source_derivation=derivation,
        memory_commit_native_text_source_derivation=memory_commit_text_source_derivation(),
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
    assert report["native_linked_object_count"] == 104
    assert report["original_native_objects_recompiled"] is False
    assert report["memory_commit_object_recompiled"] is False
    baseline = original_build(read_identity(report["baseline_report"]))
    part = qualified_component(read_identity(report["component_report"]),
                               read_identity(report["component_saved_replay"]))
    assert report["component_native_report"] == part["native_reports"]["production"]
    read_identity(report["component_native_report"])
    evidence = json.loads(read_identity(report["component_replay_evidence"]).read_bytes())
    assert evidence["schema"] == SCHEMA + ".component-replay"
    assert evidence["independent_process"] is True and evidence["exit"] == 0
    assert evidence["source_report"] == report["component_report"]
    assert evidence["native_report"] == report["component_native_report"]
    assert evidence["saved_replay"] == report["component_saved_replay"]
    assert evidence["reader"] == identity(component.__file__)
    assert evidence["python"] == part["tools"]["python"] and evidence["cwd"] == str(ROOT)
    assert evidence["argv"] == [evidence["python"]["path"], "-I", "-S", "-B",
        evidence["reader"]["path"], "--verify-report", report["component_report"]["path"]]
    assert not evidence["stderr"].strip()
    assert sha(evidence["stdout"].encode()) == evidence["stdout_sha256"]
    assert json.loads(evidence["stdout"]) == evidence["observed_report"]
    assert evidence["observed_report"] == json.loads(
        Path(report["component_saved_replay"]["path"]).read_bytes())
    assert evidence["native_reports_required"] == evidence["native_report_verifications"] == 9
    assert all(evidence[key] == 0 for key in
        ("new_hia_compiler_invocations", "new_native_calls", "new_guest_executions"))
    assert report["component_saved_calls_semantically_replayed"] is True
    assert report["source_derivation"] == author.check()
    assert report["native_text_source_derivation"] == memory_commit_text_source_derivation()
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
        executable["anonymous_configuration_sealed_descriptor"],
        executable["paging_configuration_sealed_descriptor"],
        executable["memory_commit_sealed_descriptor"])
    extension = inventory(baseline, part)
    assert report["inventory_extension"] == extension
    assert executable["sealed_inputs"]["objects"] == 104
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
        hia_compiler_invocations=0, new_native_calls=0, native_linked_object_count=104,
        original_native_objects_recompiled=False, memory_commit_object_recompiled=False,
        full_linux_acceptance="HOLD")
    try:
        baseline = original_build(args.baseline_report)
        assert identity(sys.executable) == baseline["tools"]["python"]
        part = qualified_component(args.component_report, args.component_replay_report,
            replay_evidence=output / "component-replay.json")
        report.update(component_replay_evidence=identity(output / "component-replay.json"),
            component_saved_calls_semantically_replayed=True, baseline_report=identity(args.baseline_report),
            component_report=identity(args.component_report),
            component_native_report=part["native_reports"]["production"],
            component_saved_replay=identity(args.component_replay_report),
            source_derivation=author.check(),
            native_text_source_derivation=memory_commit_text_source_derivation(),
            source_inputs=source_inputs(baseline, part),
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
        wanted = set(CALLS.values()) | {
            anon_build.EXPORT, retained_build.EXPORT, "native_syscall_capture",
            "native_disk_init_irq_user", "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == wanted
        original.check_assembly_disassembly(dis, observer)
        for target in set(CALLS.values()) | {anon_build.EXPORT, retained_build.EXPORT}:
            assert len(re.findall(r"\bR_X86_64_PLT32\s+" + re.escape(target) + r"-", dis)) == 1
        assert len(CALLS) == 25 and PROVIDER not in wanted
        assert all(word not in BOOT.read_text() for word in
                   ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin"))
        report.update(assembly_commands=commands, executable=link(output, baseline, part, observer))
        report["proofs"] = proofs(report["executable"])
        write_json(output / "proofs.json", report["proofs"])
        # One complete closing verification includes the saved artifact manifest.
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
    parser.add_argument("--component-report", type=Path)
    parser.add_argument("--component-replay-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        assert not any((args.baseline_report, args.component_report, args.component_replay_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.baseline_report, args.component_report, args.component_replay_report, args.output))
        result = build(args)
    print(json.dumps(dict(schema=SCHEMA, status=result["status"], output=result["output"],
        native_objects=result["native_linked_object_count"],
        hia_compiler_invocations=result["hia_compiler_invocations"],
        guest_executions=result["guest_executions"]), sort_keys=True))

if __name__ == "__main__":
    main()
