#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the legacy boot custody to the explicit current relative data layout.

This assembles two relocatable files for comparison. It does not link or boot
either image, qualify resident fit, or execute a kernel or mapping entry.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import struct
import subprocess
import time
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

SCHEMA = "heptakernel.default-task-workspace-mapping-boot-compatibility.v1"
LAYOUT_SCHEMA = "heptakernel.default-task-workspace-mapping-boot-layout.v1"
LEGACY_PATH = "tests/fixtures/default_task_workspace_mapping_legacy_boot.S"
CURRENT_PATH = "arch/x86_64/disk_init_boot.S"
LEGACY_IDENTITY = dict(
    bytes=21429,
    sha256="f65c92ab3953bc1b79fc6daf5ae822bac283bac23f2e61ee19ecbfb11b757f38",
    git_blob_sha1="7dcfd793a41b2e38124c90465fe9b33c8c6fb9e6")
CURRENT_IDENTITY = dict(
    bytes=22996,
    sha256="f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99",
    git_blob_sha1="4633aec69979a26169df253ffceddad991c1f3f3")
RUNTIME99_SCHEMA = "heptakernel.default-task-workspace-mapping-boot-compatibility.v2"
RUNTIME99_LAYOUT_SCHEMA = "heptakernel.default-task-workspace-mapping-boot-layout.v2"
RUNTIME99_IDENTITY = dict(
    bytes=24065,
    sha256="74c9743e28b61ba35b4d5ca30d1a2a25095441d9450b1a90d58733b69651a7d4",
    git_blob_sha1="7f2cbc26af44e33a7a0e8a3ed314e70b47ce3755")
RUNTIME99_SOURCE_COMMIT = "afbb52f930511e4610069fdd5de1beb42844a553"
PREVIOUS_SOURCE_COMMIT = "63a0859c37fa9f463363284a5dfbea86e35cdbe0"
RUNTIME100_SCHEMA = "heptakernel.default-task-workspace-mapping-boot-compatibility.v3"
RUNTIME100_LAYOUT_SCHEMA = "heptakernel.default-task-workspace-mapping-boot-layout.v3"
RUNTIME100_IDENTITY = dict(
    bytes=25494,
    sha256="62fc2721f6d9e81e339db779dcb304448a4658c05adb55db72ad335f539f9279",
    git_blob_sha1="c16fba544f96e3ebaa54f2790c208cb6b5ab2669")
RUNTIME100_SOURCE_COMMIT = "a54e69f4fb3fdc3e8a23014d00c3d343376b13a9"
TAIL_START = b'.section .data,"aw",@progbits\n'
OLD_TABLES = b"idt: .skip 4096\ntss: .skip 104\n.balign 4096\n"
NEW_TABLES = b"""idt: .skip 4096
tss: .skip 104
descriptor_state: .skip 16
descriptor_tables_observation_end:
.if descriptor_state-idt != 4200
.error "descriptor observations must follow the original IDT/TSS root"
.endif
.if descriptor_tables_observation_end-idt != 4216
.error "descriptor table and observation authority must remain 4216 bytes"
.endif
.balign 4096
"""
OLD_SLOT = b"descriptor_state: .skip 16\n"
NEW_SLOT = b"""/* Keep the former observation slot and every subsequent address. */
descriptor_state_reserved: .skip 16
"""
STACK_BYTES = dict(boot=65536, fault=16384, syscall=262144, irq=262144)
SOURCE_NEGATIVE_CASES = (
    "disk-size-before-data", "disk-base-before-data", "boot-stack-capacity",
    "old-layout-assertion", "new-layout-assertion", "reserved-descriptor-slot")
OBJECT_NEGATIVE_CASES = (
    "data-bytes", "data-relocation-target", "data-symbol-section",
    "bss-symbol-value", "absolute-disk-size")


def bytes_identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(
                    b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def file_identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), **bytes_identity(path.read_bytes()))


def substitute_once(raw, old, new):
    assert raw.count(old) == 1, old
    return raw.replace(old, new, 1)


def data_tail(raw):
    assert raw.count(TAIL_START) == 1
    return raw[raw.index(TAIL_START):]


def constants(raw):
    return re.findall(rb"(?m)^\.(?:set|equ|equiv)\s+[^\n]+\n", raw)


def assertions(raw):
    return re.findall(rb'(?m)^\.if [^\n]+\n\.error [^\n]+\n\.endif\n', raw)


def storage_directives(raw):
    kinds = (b"balign", b"quad", b"ascii", b"fill", b"skip")
    return [(kind.decode(), line.decode()) for line in raw.splitlines()
            for kind in re.findall(rb"(?:^|:|;)\s*\.(\w+)\b", line)
            if kind in kinds]


def projection(legacy, current):
    """Check the complete data tail and every .set/.equ definition."""
    before, after = data_tail(legacy), data_tail(current)
    assert constants(legacy) == constants(current)
    assert b".set DISK,0x800000\n" in constants(current)
    assert b".set DISK_BYTES,4194304\n" in constants(current)
    inverse = substitute_once(after, NEW_TABLES, OLD_TABLES)
    inverse = substitute_once(inverse, NEW_SLOT, OLD_SLOT)
    assert inverse == before
    forward = substitute_once(before, OLD_SLOT, NEW_SLOT)
    forward = substitute_once(forward, OLD_TABLES, NEW_TABLES)
    assert forward == after
    old_asserts, new_asserts = assertions(before), assertions(after)
    added = assertions(NEW_TABLES)
    assert len(old_asserts) == 21 and len(new_asserts) == 23 and len(added) == 2
    assert [row for row in new_asserts if row not in added] == old_asserts
    old_storage, new_storage = storage_directives(before), storage_directives(after)
    assert len(old_storage) == 110 and len(new_storage) == 111
    assert storage_directives(inverse) == old_storage
    for name, size in STACK_BYTES.items():
        assert (name + "_stack: .skip " + str(size) + "\n").encode() in before
    return dict(
        entire_data_tail_inverse_equal=True, entire_data_tail_forward_equal=True,
        inverse_transform_count=2, all_set_equ_definitions_equal=True,
        constant_definitions=[row.decode().rstrip("\n") for row in constants(current)],
        legacy_tail=bytes_identity(before), current_tail=bytes_identity(after),
        legacy_storage_alignment_directives=110,
        current_storage_alignment_directives=111,
        legacy_layout_assertions=21, current_layout_assertions=23,
        every_original_assertion_retained=True,
        original_assertions=[row.decode() for row in old_asserts],
        additional_assertions=[row.decode() for row in added],
        four_stack_bytes=STACK_BYTES,
        disk_snapshot=dict(first=0x800000, bytes=4194304,
                           reservation=[0x7ff000, 0xc01000], space_reclaimed_here=0))


def source_negative_controls(legacy, current):
    changes = (
        (b".set DISK_BYTES,4194304\n", b".set DISK_BYTES,2097152\n"),
        (b".set DISK,0x800000\n", b".set DISK,0x900000\n"),
        (b"boot_stack: .skip 65536\n", b"boot_stack: .skip 65552\n"),
        (assertions(data_tail(legacy))[0], b""),
        (assertions(NEW_TABLES)[0], b""),
        (b"descriptor_state_reserved: .skip 16\n",
         b"descriptor_state_reserved: .skip 32\n"))
    rejected = []
    for name, (old, new) in zip(SOURCE_NEGATIVE_CASES, changes, strict=True):
        mutated = substitute_once(current, old, new)
        try:
            projection(legacy, mutated)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError(("layout source control accepted", name))
    assert tuple(rejected) == SOURCE_NEGATIVE_CASES
    return rejected


def current_source_variant(current_identity):
    """Admit exactly one complete reviewed source; never learn a pin from input."""
    if current_identity == CURRENT_IDENTITY:
        return "runtime97"
    if current_identity == RUNTIME99_IDENTITY:
        return "runtime99"
    if current_identity == RUNTIME100_IDENTITY:
        return "runtime100"
    raise AssertionError(("unqualified complete boot source", current_identity))


def layout_schema_for_binding(binding):
    if binding["schema"] == SCHEMA:
        return LAYOUT_SCHEMA
    if binding["schema"] == RUNTIME99_SCHEMA:
        return RUNTIME99_LAYOUT_SCHEMA
    assert binding["schema"] == RUNTIME100_SCHEMA
    return RUNTIME100_LAYOUT_SCHEMA


def source_binding(root, contract):
    root = Path(root).resolve()
    old = contract["unchanged_old_contracts"]["boot_source"]
    assert {key: old[key] for key in ("bytes", "sha256")} == {
        key: LEGACY_IDENTITY[key] for key in ("bytes", "sha256")}
    assert old["git_blob"] == LEGACY_IDENTITY["git_blob_sha1"]
    assert old["path"] == CURRENT_PATH
    expected = dict(
        schema=SCHEMA, basis="legacy-custody-plus-current-relative-layout",
        integration_base="8fe520a1fef47ea555f0f1c2eceb84519ceb63ef",
        legacy_fixture=dict(path=LEGACY_PATH, **LEGACY_IDENTITY),
        current_source=dict(path=CURRENT_PATH, **CURRENT_IDENTITY),
        inverse_transforms=2, legacy_storage_alignment_directives=110,
        current_storage_alignment_directives=111, legacy_layout_assertions=21,
        current_layout_assertions=23,
        independent_relocatable_object_comparison_required=True,
        current_whole_boot_equal_to_legacy=False, resident_fit_proved=False,
        whole_image_stack_proved=False, runtime_qualified=False)
    assert contract["boot_source_compatibility"] == expected
    legacy = (root / LEGACY_PATH).read_bytes()
    current = (root / CURRENT_PATH).read_bytes()
    assert bytes_identity(legacy) == LEGACY_IDENTITY
    variant = current_source_variant(bytes_identity(current))
    proof = projection(legacy, current)
    binding = dict(
        schema=SCHEMA, basis=expected["basis"],
        legacy_fixture=file_identity(root / LEGACY_PATH),
        current_source=file_identity(root / CURRENT_PATH),
        projection=proof,
        negative_source_controls=source_negative_controls(legacy, current),
        current_whole_boot_equal_to_legacy=False,
        legacy_source_kept_byte_for_byte=True,
        subject_entry_calls=0, guest_executions=0, runtime_qualified=False,
        resident_fit_proved=False, whole_image_stack_proved=False)
    if variant == "runtime99":
        binding.update(
            schema=RUNTIME99_SCHEMA,
            source_admission_basis="runtime99-full-source-plus-original-relative-layout",
            retained_original_contract=expected,
            source_revision=dict(
                name="runtime99",
                source_reference_commit=RUNTIME99_SOURCE_COMMIT,
                qualified_original_source_commit="1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51",
                previous_source=dict(
                    commit=PREVIOUS_SOURCE_COMMIT, path=CURRENT_PATH,
                    **CURRENT_IDENTITY),
                admitted_source=dict(
                    commit=RUNTIME99_SOURCE_COMMIT, path=CURRENT_PATH,
                    **RUNTIME99_IDENTITY)),
            original_projection_and_controls_preserved=True,
            original_contract_reissued=False,
            old_execution_receipts_relabelled=False)
    if variant == "runtime100":
        binding.update(
            schema=RUNTIME100_SCHEMA,
            source_admission_basis="runtime100-full-source-plus-original-relative-layout",
            retained_original_contract=expected,
            source_revision=dict(
                name="runtime100",
                source_reference_commit=RUNTIME100_SOURCE_COMMIT,
                previous_source=dict(
                    commit=RUNTIME99_SOURCE_COMMIT, path=CURRENT_PATH,
                    **RUNTIME99_IDENTITY),
                admitted_source=dict(
                    commit=RUNTIME100_SOURCE_COMMIT, path=CURRENT_PATH,
                    **RUNTIME100_IDENTITY)),
            original_projection_and_controls_preserved=True,
            original_contract_reissued=False,
            old_execution_receipts_relabelled=False,
            selected_runtime102_layout_requires_separate_chain=True)
    return binding


def object_view(raw, parse_elf):
    assert raw[:6] == b"\x7fELF\x02\x01"
    assert struct.unpack_from("<HHI", raw, 16) == (1, 62, 1)
    obj = parse_elf(raw)
    sections = obj["sections"]
    names = {row["index"]: name for name, row in sections.items()}

    def symbol(row):
        section = row["section"]
        return dict(name=row["name"], info=row["info"], other=row["other"],
                    section=names[section] if section < 0xff00 else section,
                    value=row["value"], size=row["size"])

    storage = {}
    for name in (".data", ".bss"):
        section = sections[name]
        storage[name] = {key: section[key] for key in
                         ("type", "flags", "address", "size", "alignment")}
    assert storage == {
        ".data": dict(type=1, flags=3, address=0, size=126976, alignment=4096),
        ".bss": dict(type=8, flags=3, address=0, size=730808, alignment=4096)}
    symbols = {name: symbol(row) for name, row in obj["symbols"].items()
               if name and row["section"] in
               (sections[".data"]["index"], sections[".bss"]["index"])}
    absolute = {name: symbol(row) for name, row in obj["symbols"].items()
                if name and row["section"] == 0xfff1}
    relocation_sections = [
        (name, row) for name, row in sections.items()
        if row["type"] in (4, 9) and row["info"] in
        (sections[".data"]["index"], sections[".bss"]["index"])]
    assert len(relocation_sections) == 1
    name, relocation = relocation_sections[0]
    assert name == ".rela.data" and relocation["type"] == 4
    assert relocation["stride"] == 24 and relocation["size"] == 408
    assert relocation["info"] == sections[".data"]["index"]
    relocations = []
    for offset in range(0, relocation["size"], 24):
        at, info, addend = struct.unpack_from("<QQq", relocation["data"], offset)
        relocations.append(dict(offset=at, type=info & 0xffffffff, addend=addend,
                                target=symbol(obj["records"][info >> 32])))
    assert len(relocations) == 17 and all(row["type"] == 1 for row in relocations)
    return dict(sections=storage, data=bytes_identity(sections[".data"]["data"]),
                symbols=symbols, absolute=absolute, data_relocations=relocations)


def compare_views(legacy, current):
    assert legacy["sections"] == current["sections"]
    assert legacy["data"] == current["data"]
    assert legacy["data_relocations"] == current["data_relocations"]
    assert legacy["absolute"] == current["absolute"]
    assert legacy["absolute"]["DISK"]["value"] == 0x800000
    assert legacy["absolute"]["DISK_BYTES"]["value"] == 4194304
    old_symbols, new_symbols = legacy["symbols"], current["symbols"]
    assert set(new_symbols) - set(old_symbols) == {
        "descriptor_state_reserved", "descriptor_tables_observation_end"}
    assert not set(old_symbols) - set(new_symbols)
    projected = copy.deepcopy(new_symbols)
    reserved = projected.pop("descriptor_state_reserved")
    end = projected.pop("descriptor_tables_observation_end")
    moved = projected["descriptor_state"]
    assert old_symbols["descriptor_state"]["section"] == ".bss"
    assert old_symbols["descriptor_state"]["value"] == 664752
    assert reserved["section"] == moved["section"] == end["section"] == ".bss"
    assert (reserved["value"], moved["value"], end["value"]) == (664752, 28776, 28792)
    assert moved["value"] - new_symbols["idt"]["value"] == 4200
    assert end["value"] - new_symbols["idt"]["value"] == 4216
    reserved["name"] = "descriptor_state"
    projected["descriptor_state"] = reserved
    assert projected == old_symbols
    for name, size in STACK_BYTES.items():
        assert old_symbols[name + "_stack"] == new_symbols[name + "_stack"]
        assert old_symbols[name + "_top"] == new_symbols[name + "_top"]
        assert new_symbols[name + "_top"]["value"] - new_symbols[
            name + "_stack"]["value"] == size


def object_negative_controls(legacy, current):
    rejected = []
    for name in OBJECT_NEGATIVE_CASES:
        changed = copy.deepcopy(current)
        if name == "data-bytes":
            changed["data"]["sha256"] = "0" * 64
        elif name == "data-relocation-target":
            changed["data_relocations"][0]["target"]["name"] = "__kernel_end"
        elif name == "data-symbol-section":
            key = next(key for key, row in changed["symbols"].items()
                       if row["section"] == ".data")
            changed["symbols"][key]["section"] = ".bss"
        elif name == "bss-symbol-value":
            changed["symbols"]["irq_top"]["value"] += 16
        elif name == "absolute-disk-size":
            changed["absolute"]["DISK_BYTES"]["value"] = 2097152
        try:
            compare_views(legacy, changed)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError(("layout object control accepted", name))
    assert tuple(rejected) == OBJECT_NEGATIVE_CASES
    return rejected


def comparison(legacy_path, current_path, parse_elf):
    legacy_raw, current_raw = Path(legacy_path).read_bytes(), Path(current_path).read_bytes()
    legacy = object_view(legacy_raw, parse_elf)
    current = object_view(current_raw, parse_elf)
    assert parse_elf(legacy_raw)["sections"][".data"]["data"] == parse_elf(
        current_raw)["sections"][".data"]["data"]
    compare_views(legacy, current)
    return dict(
        legacy=legacy, current=current,
        every_original_data_bss_symbol_preserved_after_explicit_mapping=True,
        complete_data_bytes_equal=True, all_17_data_relocations_equal=True,
        all_absolute_symbols_equal=True, four_stack_boundaries_equal=True,
        negative_object_controls=object_negative_controls(legacy, current),
        relative_relocatable_layout_only=True, resident_fit_proved=False,
        whole_image_stack_proved=False, runtime_qualified=False,
        subject_entry_calls=0, guest_executions=0)


def build(output, root, contract, parse_elf):
    root, output = Path(root).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    tool = shutil.which("as")
    assert tool is not None
    assembler = Path(tool).resolve()
    binding = source_binding(root, contract)
    report = dict(schema=layout_schema_for_binding(binding),
                  status="INCOMPLETE", output=str(output),
                  assembler=file_identity(assembler), commands=[],
                  source_binding=binding,
                  hia_subject_object_compiles=0, subject_entry_calls=0,
                  guest_executions=0, runtime_qualified=False)
    try:
        for label, relative in (("legacy", LEGACY_PATH), ("current", CURRENT_PATH)):
            source, target = root / relative, output / (label + ".o")
            argv = [str(assembler), "--64", "--fatal-warnings", "-o",
                    str(target), str(source)]
            started = time.monotonic()
            completed = subprocess.run(argv, cwd=root, capture_output=True, timeout=30)
            stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
            stdout.write_bytes(completed.stdout)
            stderr.write_bytes(completed.stderr)
            report["commands"].append(dict(
                label=label, argv=argv, cwd=str(root), returncode=completed.returncode,
                elapsed_seconds=time.monotonic() - started,
                source=file_identity(source), stdout=file_identity(stdout),
                stderr=file_identity(stderr)))
            assert completed.returncode == 0
            assert completed.stdout == completed.stderr == b""
            report[label + "_object"] = file_identity(target)
        report["comparison"] = comparison(output / "legacy.o", output / "current.o", parse_elf)
        report.update(status="PASS", host_assembler_invocations=2)
        verify(report, root, contract, parse_elf)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def verify(report, root, contract, parse_elf):
    root, output = Path(root).resolve(), Path(report["output"]).resolve()
    binding = source_binding(root, contract)
    assert report["schema"] == layout_schema_for_binding(binding) and report["status"] == "PASS"
    assert report["source_binding"] == binding
    assert file_identity(report["assembler"]["path"]) == report["assembler"]
    assert len(report["commands"]) == report["host_assembler_invocations"] == 2
    assert report["hia_subject_object_compiles"] == report["subject_entry_calls"] == 0
    assert report["guest_executions"] == 0 and report["runtime_qualified"] is False
    for command, (label, relative) in zip(report["commands"],
            (("legacy", LEGACY_PATH), ("current", CURRENT_PATH)), strict=True):
        target = output / (label + ".o")
        assert command["label"] == label and command["cwd"] == str(root)
        assert command["argv"] == [report["assembler"]["path"], "--64",
            "--fatal-warnings", "-o", str(target), str(root / relative)]
        assert command["returncode"] == 0 and command["elapsed_seconds"] >= 0
        assert command["source"] == file_identity(root / relative)
        for stream in ("stdout", "stderr"):
            path = output / (label + "." + stream)
            assert command[stream] == file_identity(path) and path.read_bytes() == b""
        assert report[label + "_object"] == file_identity(target)
    assert report["comparison"] == comparison(
        output / "legacy.o", output / "current.o", parse_elf)
    return report
