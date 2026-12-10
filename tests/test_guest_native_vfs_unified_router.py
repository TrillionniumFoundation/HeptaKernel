#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual file exec through the native unified router and private staging arena."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools"), str(ROOT)]
import test_guest_native_linux_vfs_combo as combo
import test_guest_open_native as opening
import build_hia_linux_vfs_dispatch as build
from hia_object_snapshot import sealed_objects, verify_originals
from build_guest_open import compile_object, run, sha, symbols, text_section

pio, raw, common, scenario = combo.pio, combo.raw, combo.common, combo.scenario
U64 = (1 << 64) - 1
PACKET = "src/x86_vfs_open_packet.hepta"
STAGING = "src/x86_vfs_user_staging.hepta"
OBSERVER = "tests/fixtures/vfs_unified_router_observer.S"
CASES = ("ok", "router-truncate-u64", "stage-out-half", "private-reply-probe")
CALL_GUARDS = (0x554e494649454451, 0x5041434b4554454e)
ARENA_GUARDS = (0x4152454e414c4546, 0x4152454e41524947)
STATE_GUARDS = (0x71b4938adc512ef0,) * 2
LARGE_RESULT = 4294967309
PREFIX_CALLS = 38
FIRST_READ = 49
SIZES = {"P": 1008, "I": 16880, "R": 27056, "O": 16880, "F": 376}


def frozen():
    names = set(combo.frozen())
    names.update(str(path.relative_to(ROOT)) for path in build.vectors.source_paths())
    names.update(str(path.relative_to(ROOT)) for path in build.positional_vectors.source_paths())
    names.update(str(path.relative_to(ROOT)) for path in build.positional_vectors2.source_paths())
    names.update((PACKET, STAGING, OBSERVER, "src/x86_linux_vfs_dispatch.hepta",
                  "tools/vfs_unified_router_guest.mk"))
    names.update(str(path.relative_to(ROOT)) for path in build.prelink_input_paths())
    names.update(str(module.SOURCE.relative_to(ROOT)) for module, _ in build.PROVIDERS.values())
    names.update(str(path.relative_to(ROOT)) for path, _ in build.ADAPTERS.values())
    names.update(str(path.relative_to(ROOT)) for path in ROOT.glob("compatibility/*toolchain-lock.json"))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Derive isolated fixtures only; production sources and old profiles stay exact."""
    records = combo.derive(out)

    def change(name, old, new, reason):
        path = ROOT / name
        before = path.read_bytes()
        assert before.count(old) == 1, (name, old)
        after = before.replace(old, new)
        path.write_bytes(after)
        directory = out / "unified-derivations" / str(len(records))
        directory.mkdir(parents=True)
        original, derived = directory / Path(name).name, directory / ("derived-" + Path(name).name)
        original.write_bytes(before)
        derived.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), reason=reason))

    name = "arch/x86_64/vfs_guest_open.inc.S"
    data = (ROOT / name).read_bytes()
    first = data.index(b"    movq gopen_saved(%rip), %rax\n", data.index(b"gopen_dispatch:\n"))
    last = data.index(b"gopen_dispatch_return:\n", first)
    change(name, data[first:last], b"""    movq gopen_saved(%rip), %rax
    cmpq $59, %rax
    je gexec_dispatch
    cmpq $60, %rax
    je gexec_exit
    /* Every other number enters the HIA router; there is no family dispatch here. */
    jmp gopen_unified
""", "Keep old exec/exit owners; route every other number, including truncate, through one native HIA entry.")
    data = (ROOT / name).read_bytes()
    first = data.index(b"gopen_io:\n")
    last = data.index(b'#include "vfs_guest_open_otrunc.inc.S"', first)
    change(name, data[first:last], b"""gopen_io:
    jmp gopen_unified
#include "../../tests/fixtures/vfs_unified_router_observer.S"

""", "Native HIA constructs call224 and stages the real user4096 into private arena4192.")
    change("arch/x86_64/vfs_guest_file_exec.inc.S", b"gexec_page_fault64:\n",
           b"""gexec_page_fault64:
#ifdef HEPTAKERNEL_UNIFIED_PRIVATE_PROBE
    /* Diagnostic only: capture the actual hardware frame before interpreting it. */
    movq %rsp, %rdi
    call unified_private_fault
    jmp gopen_bad_state
#endif
""", "An isolated CPL3 private-tail load records the real page-fault frame and CR2.")
    name = "tests/guest_file_exec_program.S"
    change(name, b"native_exec_after_snapshot:\n", b"""native_exec_after_snapshot:
#ifdef HEPTAKERNEL_UNIFIED_PRIVATE_PROBE
    movabsq $HEPTAKERNEL_UNIFIED_PRIVATE_ADDRESS, %rax
.global unified_private_load
unified_private_load:
    movq (%rax), %rax
#endif
""", "Private-address diagnostic executes only after the actual native exec publication.")
    old = b"""    movq %rdi, -64(%rsp)
    movq %rsi, -72(%rsp)
    movq %rdx, -80(%rsp)
    movq %r10, -88(%rsp)
"""
    change(name, old, b"    call unified_save_args\n",
           "Share exact four argument stores to retain the original 3840-byte ELF admission bound.")
    change(name, b"exec_preserved:\n", b"""unified_save_args:
    /* CALL pushes eight bytes; these are precisely the original four addresses. */
    movq %rdi, -56(%rsp)
    movq %rsi, -64(%rsp)
    movq %rdx, -72(%rsp)
    movq %r10, -80(%rsp)
    ret
exec_preserved:
""", "The compact helper changes no general register or flags and restores the same RSP.")
    change(name, b"    cmpq $\\wanted, %rax\n", b"""    .if (\\wanted > 2147483647) || (\\wanted < -2147483648)
    movabsq $\\wanted, %rcx
    cmpq %rcx, %rax
    .else
    cmpq $\\wanted, %rax
    .endif
""", "Actual CPL3 comparison accepts only the complete 64-bit lseek result.")
    data = (ROOT / name).read_bytes()
    updated = re.sub(rb"(?m)^(    exec_call )([0-9]+)(,)",
                     lambda match: match[1] + str(int(match[2]) + 2).encode() + match[3], data)
    marker = b"    exec_call 2, 72, 1, 1, 0, -9, 0\n"
    assert updated.count(marker) == 1
    updated = updated.replace(marker, b"""    exec_call 0, 8, 2, 4294967309, 0, 4294967309, 0
    exec_call 1, 8, 2, 2, 0, 2, 0
""" + marker)
    change(name, data, updated, "Post-exec large successful seek followed by cursor restoration before the existing mixed workload.")
    return records


def program(private_address=None):
    stem = Path("build/unified-router-program")
    flags = [] if private_address is None else [
        "-DHEPTAKERNEL_UNIFIED_PRIVATE_PROBE=1",
        "-DHEPTAKERNEL_UNIFIED_PRIVATE_ADDRESS=" + str(private_address)]
    run("cc", *flags, "-c", "-m64", "-nostdlib", "-fno-pie",
        "tests/guest_file_exec_program.S", "-o", stem.with_suffix(".o"))
    linker = stem.with_suffix(".ld")
    linker.write_text("SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n")
    run("ld", "-T", linker, "-o", stem.with_suffix(".elf"), stem.with_suffix(".o"))
    image = raw.initial.elf_image(text_section(stem.with_suffix(".elf"))[1])
    stem.with_suffix(".bin").write_bytes(image)
    table = symbols(stem.with_suffix(".elf"))
    sites = sorted((int(name.removeprefix("exec_site_")), address)
                   for name, address in table.items() if name.startswith("exec_site_"))
    assert len(sites) == 35 and len(image) <= 3840
    for index, address in sites:
        assert image[address - 0x400000:address - 0x400000 + 2] == b"\x0f\x05"
        assert table["exec_return_" + str(index)] == address + 2
    return image, table, sites


def sequence(image):
    rows = scenario.sequence(image)
    rows[PREFIX_CALLS:PREFIX_CALLS] = [
        ("seek", 8, 2, LARGE_RESULT, 0, 0, LARGE_RESULT, b""),
        ("seek", 8, 2, 2, 0, 0, 2, b"")]
    return rows


def history(image):
    """Integer/byte model is independent of guest buffers and native replies."""
    model = raw.initial.Model()
    generation, active = 1, 0
    result = []
    for phase, row in enumerate(sequence(image)):
        before = raw.initial.encode(model, generation, active)
        nr, wanted, read_bytes = row[1], row[6], b""
        if nr == 59 and wanted == 0:
            raw.initial.close_exec(model)
            generation, active, actual = 2, 1, 0
        elif nr in (17, 18):
            actual, read_bytes = scenario.positional.positional(model, row)
        elif nr in (0, 1):
            actual, user = scenario.sequential.io_result(model, row)
            read_bytes = user[:actual] if nr == 0 and actual > 0 else b""
        elif nr == 8:
            actual, _ = model.operate(7, row[2], row[3], row[4])
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        assert actual == wanted, (phase, row, actual)
        result.append(dict(phase=phase, case=row, before=before,
                           after=raw.initial.encode(model, generation, active), read_bytes=read_bytes))
    # Both successful seeks publish a fresh OFD epoch even though the second
    # restores the cursor. Cross-check every final byte against the old model,
    # accounting explicitly for exactly these two additional generations.
    expected = bytearray(scenario.expected_state(image))
    description = struct.unpack_from("<Q", expected, 2 * 32 + 8)[0]
    assert description == 2
    generation_at = 384 + 48 * (description - 1)
    generation = struct.unpack_from("<Q", expected, generation_at)[0]
    struct.pack_into("<Q", expected, generation_at, generation + 2)
    assert len(result) == 73 and result[-1]["after"] == expected
    assert result[PREFIX_CALLS]["case"][6] == LARGE_RESULT
    assert result[FIRST_READ]["read_bytes"] == image[1:5] == b"ELF\x02"
    return result


def prepare(case, private_address=None):
    payload, table, sites = program(private_address)
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == 73
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case == "router-truncate-u64":
        selected = selected[:PREFIX_CALLS + 1]
        selected[-1]["case"] = selected[-1]["case"][:6] + (13,) + selected[-1]["case"][7:]
    elif case == "stage-out-half":
        selected = selected[:FIRST_READ + 1]
    elif case == "private-reply-probe":
        assert private_address is not None
        selected = selected[:PREFIX_CALLS]
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=None if case != "private-reply-probe" else case,
                mutant=case if case in ("router-truncate-u64", "stage-out-half") else None,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=private_address, refusal_generation=0)


def independent_seek_receipt(out, prepared):
    """Retain model inputs/outputs before any QEMU output is read.

    history() already called Model.operate in full workload order. This
    receipt makes those independently produced complete states reviewable;
    the baseline +2 check is supplementary and never feeds guest expectations.
    """
    rows = prepared["normal_history"][PREFIX_CALLS:PREFIX_CALLS + 2]
    assert rows[0]["after"] == rows[1]["before"]
    blocks, operations = [], []
    for index, (row, offset) in enumerate(zip(rows, (LARGE_RESULT, 2))):
        assert row["case"] == ("seek", 8, 2, offset, 0, 0, offset, b"")
        before, after = row["before"], row["after"]
        description = struct.unpack_from("<Q", before, 2 * 32 + 8)[0]
        assert description == 2
        generation_at, cursor_at = 384 + 48 * (description - 1), 400 + 48 * (description - 1)
        generation = struct.unpack_from("<Q", before, generation_at)[0]
        cursor = struct.unpack_from("<Q", before, cursor_at)[0]
        expected = bytearray(before)
        struct.pack_into("<Q", expected, generation_at, generation + 1)
        struct.pack_into("<Q", expected, cursor_at, offset)
        assert after == expected
        operations.append(dict(phase=PREFIX_CALLS + index, independent_model_call=[7, 2, offset, 0],
                               result=offset, before_offset=len(blocks) * 9024, after_offset=(len(blocks) + 1) * 9024,
                               complete_state_bytes=9024, before_sha256=sha(before), after_sha256=sha(after),
                               ofd_number=description, epoch_before=generation, epoch_after=generation + 1,
                               cursor_before=cursor, cursor_after=offset,
                               changed_offsets=[at for at, (a, b) in enumerate(zip(before, after)) if a != b],
                               no_other_state_byte_changed=True))
        blocks.extend((before, after))
    original, restored = rows[0]["before"], rows[1]["after"]
    assert struct.unpack_from("<Q", original, 448)[0] == struct.unpack_from("<Q", restored, 448)[0] == 2
    expected = bytearray(original)
    struct.pack_into("<Q", expected, 432, struct.unpack_from("<Q", original, 432)[0] + 2)
    assert restored == expected
    lineage = []
    for row in prepared["normal_history"][PREFIX_CALLS:]:
        assert struct.unpack_from("<Q", row["after"], 2 * 32 + 8)[0] == 2
        lineage.append(dict(phase=row["phase"], syscall=row["case"][1],
                            fd2_ofd_number=2, epoch=struct.unpack_from("<Q", row["after"], 432)[0]))
    baseline = scenario.expected_state(prepared["payloads"]["parent"])
    final = prepared["normal_history"][-1]["after"]
    expected = bytearray(baseline)
    struct.pack_into("<Q", expected, 432, struct.unpack_from("<Q", baseline, 432)[0] + 2)
    assert final == expected
    path = out / (prepared["case"] + "-independent-seeks.bin")
    path.write_bytes(b"".join(blocks))
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=len(path.read_bytes()),
                generated_before_guest_execution=True, source="independent Model.operate history",
                operations=operations, cursor_restored_to=2, complete_state_only_epoch_plus_two_after_restore=True,
                all_later_fd2_lineage=lineage, no_later_close_or_reuse_of_this_fd=True,
                baseline_final_sha256=sha(baseline), independent_final_sha256=sha(final),
                baseline_plus_two_is_additional_crosscheck_not_guest_oracle=True)


def compile_base(args, out):
    objects, config = raw.compile_base(args)
    for alias in (*combo.linked.RETIRED, "native_vfs_syscall_frame"):
        assert alias in objects
        del objects[alias]
    _, entry = compile_object(str(args.compiler), common.EXPORT, (ROOT / common.SOURCE).read_bytes(),
                              "f0", common.EXPORT, "unified-linux-entry")
    entry.update(source=common.SOURCE, compiler_sha256=sha(args.compiler.read_bytes()))
    objects[common.EXPORT] = entry
    unified = build.build_bundle(args.link_subviews_compiler_dir / "compiler-rebuilt-2",
                                 args.link_views_compiler_dir / "compiler-rebuilt-2",
                                 args.compiler, out / "unified-base",
                                 disjoint_compiler_dir=disjoint_compiler_directory(args))
    directory = out / "production-bundle"
    directory.mkdir()
    extras = {}
    for name, path in (("packet", PACKET), ("staging", STAGING)):
        extras[name] = build.strict.compile_twice(args.link_views_compiler_dir / "compiler-rebuilt-2",
                                                  directory, name, (ROOT / path).read_bytes())
        extras[name]["source"] = path
    paths = [*unified["object_paths"], *(row["path"] for row in extras.values())]
    expected = [row["object_sha256"] for row in unified["linked"]["bindings"]]
    expected.extend(row["object_sha256"] for row in extras.values())
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)),
                                   expected_object_sha256=expected)
    # Count the constructor/staging ABI additions, never pin the production
    # provider count: future retained owners can join the native router bundle.
    expected_counts = (unified["prelink"]["objects"] + len(extras),
                       unified["prelink"]["records"] + 3,
                       unified["prelink"]["relocations"])
    assert tuple(receipt["prelink"][name] for name in ("objects", "records", "relocations")) == expected_counts
    production = dict(object_paths=paths, expected_object_sha256=expected, unified_build=unified,
                      extra_objects=extras, tools=unified["tools"], **receipt)
    return objects, config, production


def compile_control(args, out, case, production):
    if case not in ("router-truncate-u64", "stage-out-half"):
        return None
    directory = out / (case + "-bundle")
    directory.mkdir()
    if case == "router-truncate-u64":
        source = (ROOT / "src/x86_linux_vfs_dispatch.hepta").read_bytes()
        old = b"  ret(result_value)\n"
        new = b"""  control_mask:u64 = const() {"value":4294967295}
  control_low:u64 = bit.and(result_value,control_mask)
  ret(control_low)
"""
        assert source.count(old) == 1
        source = source.replace(old, new).replace(build.EXPORT.encode(), (build.EXPORT + "_control").encode())
        compiler = args.link_subviews_compiler_dir / "compiler-rebuilt-2"
        original_hash = production["unified_build"]["objects"]["router"]["object_sha256"]
    else:
        source = (ROOT / STAGING).read_bytes()
        old = b'  copy_size:usize = const() {"value":4096}'
        assert source.count(old) == 1
        source = source.replace(old, b'  copy_size:usize = const() {"value":2048}')
        for symbol in ("native_vfs_user_stage_in", "native_vfs_user_stage_out"):
            source = source.replace(symbol.encode(), (symbol + "_control").encode())
        compiler = args.link_views_compiler_dir / "compiler-rebuilt-2"
        original_hash = production["extra_objects"]["staging"]["object_sha256"]
    row = build.strict.compile_twice(compiler, directory, "control", source)
    assert row["object_sha256"] != original_hash
    paths = [*production["object_paths"], row["path"]]
    expected = [*production["expected_object_sha256"], row["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)),
                                   expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=row,
                tools=production["tools"], **receipt)


def link(out, prepared, base, config, production, control):
    case = prepared["case"]
    objects = {name: dict(meta) for name, meta in base.items()}
    for meta in objects.values():
        meta["object"] = str(Path(meta["object"]).resolve())
    flags = ["HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN",
             "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK",
             "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE", "HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC",
             "HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE", "HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS",
             "HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS", raw.FLAG, *config["flags"]]
    if case == "router-truncate-u64":
        flags.append("HEPTAKERNEL_UNIFIED_RESULT_CONTROL")
    elif case == "stage-out-half":
        flags.append("HEPTAKERNEL_UNIFIED_STAGE_OUT_CONTROL")
    elif case == "private-reply-probe":
        flags.append("HEPTAKERNEL_UNIFIED_PRIVATE_PROBE")
    # Independent workload extensions may select another compiled router
    # control through the same already observed post-exec transport.
    flags.extend(prepared.get("additional_boot_flags", ()))
    boot, kernel, image = (out / (case + suffix) for suffix in ("-boot.o", ".elf", "-multiboot.elf"))
    run("cc", *["-D" + flag + "=1" for flag in flags], "-c", "-m64", "-nostdlib", "-fno-pie",
        "-o", boot, "arch/x86_64/boot.S")
    privilege = raw.raw_capture.boot_checks(boot)
    disassembly = subprocess.check_output(["objdump", "-dr", boot], text=True)
    assert all(name not in disassembly for name in (*combo.linked.RETIRED, "native_vfs_exec_io_syscalls",
                                                   "native_vfs_exec_pio_syscalls", "native_vfs_request_copy",
                                                   "native_linux_vfs_io_dispatch"))
    assert disassembly.count(build.EXPORT + "-") == 1
    assert disassembly.count("native_vfs_open_packet-") == 1
    assert disassembly.count("native_vfs_user_stage_in-") == 1
    assert disassembly.count("native_vfs_user_stage_out-") == 1
    bundle = production if control is None else control
    gate_directory = out / (case + "-guest-prelink")
    gate_directory.mkdir()
    count = len(bundle["object_paths"])
    assert 1 <= count <= 32
    if count <= 24:
        load_gate, call_gate = build.load_unified_gate, build.strict.gate_call
        capacity, output_bytes = 24, 256
    else:
        load_gate, call_gate = build.prelink32.load_gate, build.prelink32.gate_call
        capacity, output_bytes = 32, build.prelink32.OUTPUT_BYTES
    library, gate, gate_receipt = load_gate(
        gate_directory, Path(production["tools"]["core"]["path"]))
    assert (gate_receipt["object_capacity"], gate_receipt["output_bytes"]) == (capacity, output_bytes)
    for key in ("profile", "source_sha256", "object_sha256", "loaded_complete_text_sha256", "lock_sha256"):
        assert gate_receipt[key] == bundle["prelink"]["native_gate"][key], ("guest prelink gate changed", key)
    core_paths = [boot, *[Path(meta["object"]) for meta in objects.values()]]
    core_hashes = [sha(boot.read_bytes()), *[meta["object_sha256"] for meta in objects.values()]]
    with sealed_objects(core_paths, core_hashes) as core_snapshot, \
         sealed_objects(bundle["object_paths"], bundle["expected_object_sha256"]) as snapshot:
        payload = build.strict.bundle(snapshot["payloads"])
        code, answer, workspace = call_gate(gate, payload)
        assert sha(payload) == bundle["prelink"]["input_sha256"]
        assert len(answer) == output_bytes
        assert sha(answer) == bundle["prelink"]["output_sha256"]
        (gate_directory / "bundle.bin").write_bytes(payload)
        (gate_directory / "output.bin").write_bytes(answer)
        (gate_directory / "workspace.bin").write_bytes(workspace)
        assert code == 0 and answer[:8] == b"HIALVO01"
        assert struct.unpack_from("<3Q", answer, 8) == tuple(
            bundle["prelink"][name] for name in ("objects", "records", "relocations"))
        command = ["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                   "-T", "arch/x86_64/linker.ld", "-o", str(kernel),
                   *map(str, core_snapshot["paths"]), *map(str, snapshot["paths"])]
        process = subprocess.run(command, capture_output=True, timeout=30,
                                 pass_fds=core_snapshot["descriptors"] + snapshot["descriptors"])
        assert process.returncode == 0, process.stderr
        binding = combo.bundle_binding(kernel, bundle, snapshot["payloads"])
        verify_originals(bundle["object_paths"], snapshot["payloads"])
        verify_originals(core_paths, core_snapshot["payloads"])
        receipt = dict(code=code, native_gate=gate_receipt, admitted_object_sha256=snapshot["sha256"],
                       profile=gate_receipt["profile"], object_capacity=capacity, output_bytes=output_bytes,
                       selected_by_object_count=True, same_gate_and_complete_output_as_bundle_admission=True,
                       objects=len(snapshot["paths"]), memfd_seals=snapshot["seals"],
                       input_sha256=sha(payload), output_sha256=sha(answer), workspace_sha256=sha(workspace),
                       gate_and_static_link_share_sealed_bytes=True, original_evidence_reread=True,
                       core_and_transport_objects=len(core_paths), core_and_transport_sha256=core_snapshot["sha256"],
                       all_core_and_transport_inputs_sealed=True, core_memfd_seals=core_snapshot["seals"])
    assert not subprocess.check_output(["nm", "-u", kernel]).strip()
    run("objcopy", "-O", "elf32-i386", kernel, image)
    table = symbols(kernel)
    assert all(name not in table for name in (*combo.linked.RETIRED, "native_vfs_syscall_frame",
                                             "native_linux_vfs_io_dispatch", "native_vfs_request_copy"))
    assert common.EXPORT in table
    arena_bytes = prepared.get("kernel_arena_bytes", 4192)
    observation_bytes = prepared.get("observation_bytes", 27056)
    assert type(arena_bytes) is int and arena_bytes >= 4192
    assert type(observation_bytes) is int and observation_bytes >= 27056
    spans = sorted((table[name], table[name] + size, name) for name, size in (
        ("linux_entry_left", 144), ("linux_entry_guard_record", 64), ("gopen_before", 9040),
        ("unified_call_left", 240), ("unified_arena_left", arena_bytes + 16),
        ("unified_counter", 8), ("unified_result", 8), ("unified_observation", observation_bytes),
        ("gopen_capture_descriptor", 16), ("gopen_capture_frame", 8), ("gopen_capture_context", 56),
        ("gopen_exec_selected_frame", 160), ("gexec_tx", 13456), ("gexec_reply", 9024),
        ("gexec_tables_a", 12288), ("gexec_tables_b", 12288), ("stack_bottom", 262144)))
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    for left, target, right, size in (
            ("linux_entry_left", "gopen_saved", "linux_entry_right", 128),
            ("gopen_before", "gopen_state", "gopen_state_after", 9024),
            ("unified_call_left", "unified_call", "unified_call_right", 224),
            ("unified_arena_left", "unified_arena", "unified_arena_right", arena_bytes)):
        assert table[left] + 8 == table[target] and table[target] + size == table[right]
    fixtures = {}
    for name in ("constants.inc.S", "user-calls.inc.S", "return-sites.inc.S",
                 "initial-state.bin", "expected-state.bin", "program.bin"):
        data = Path("build/guest-file-exec-" + name).read_bytes()
        path = out / (case + "-" + name)
        path.write_bytes(data)
        fixtures[str(path)] = sha(data)
    record = dict(case=case, elf=str(kernel), image=str(image), objects=objects, bundle=bundle,
                  guest_prelink=receipt, elf_sha256=sha(kernel.read_bytes()), image_sha256=sha(image.read_bytes()),
                  owned_spans=spans, assembly_privilege_sites=privilege, fixtures=fixtures,
                  old_program_syscalls=prepared["old_calls"], tables=prepared["tables"], calls=prepared["calls"],
                  raw_terminal_unchanged=True, actual_user_view_bytes=4096, actual_kernel_arena_bytes=arena_bytes,
                  actual_observation_bytes=observation_bytes,
                  private_reply_bytes=96, packet_and_staging_are_native_hia=True,
                  production_provider_bodies_unchanged=True,
                  control_selected_only_after_exec=control is not None and not control.get("same_symbol_replacement", False),
                  control_linked_for_entire_execution=control is not None and control.get("same_symbol_replacement", False),
                  unused_legacy_open_scalar_lifecycle_objects_retained=True,
                  original_exec_exit_paths_retained=True, truncate_uses_native_unified_router=True)
    record["binding"] = combo.verify_linked(record, prepared)
    assert record["binding"]["cross_object_bindings"] == binding
    return record


def capture_records(data, record, prepared):
    """Independent full160 raw, canonical saved128, and full160 selected return."""
    rows = common.parse(data)
    table, sequence_rows, at = symbols(record["elf"]), prepared["rows"], 1
    assert rows[0] == ("G", struct.pack("<3Q", 0, 0, table["gopen_capture_descriptor"]))
    model = raw.initial.Model()
    calls, publications, last_start, witnesses, final = [], [], None, 0, None
    while at < len(rows):
        index = len(calls)
        _, nr, a, b, c, d, wanted, _ = sequence_rows[index]
        assert [row[0] for row in rows[at:at + 2]] == ["A", "H"]
        original, context = rows[at][1], struct.unpack("<7Q", rows[at + 1][1])
        at += 2
        rip = (0x400000 + table["gopen_return_" + str(index)] - table["gopen_user_start"]
               if index < PREFIX_CALLS else prepared["tables"]["parent"]["exec_return_" + str(index - PREFIX_CALLS)])
        regs = dict(raw.raw_capture.SEEDS, rax=combo.raw_number(index, nr), rdi=a, rsi=b, rdx=c, r10=d,
                    rcx=rip, r11=0x202, rip=rip, flags=0x202, rsp=0x602000, cs=0x43, ss=0x3b)
        expected = struct.pack("<20Q", *(regs[name] & U64 for name in raw.RAW))
        assert original == expected, (prepared["case"], index, "raw160")
        assert context[:3] == (index + 1, table["stack_top"] - 160, table["stack_top"] - 224)
        assert context[3] & 0x600 == 0 and context[4:] == (table["gopen_capture_descriptor"], 0, table["stack_top"])
        if last_start is not None:
            assert rows[at] == ("U", last_start + struct.pack("<2Q", 0, 0x45584543534e4150))
            at += 1
            witnesses += 1
        guard = struct.pack("<8Q", index + 1, table["gopen_saved"], common.LEFT, common.RIGHT,
                            common.LEFT, common.RIGHT, 0, 0)
        assert rows[at] == ("N", guard)
        at += 1
        canonical = dict(regs, rax=nr)
        saved = struct.pack("<16Q", *(canonical[name] & U64 for name in raw.SAVED))
        assert rows[at] == ("B", saved)
        at += 1
        # No old S/L record is synthesized or accepted: unified R records prove
        # those actual calls below, with all three complete root buffers.
        success = nr == 59 and wanted == 0
        if success:
            model, published = raw.old_single.publication(rows, at, model, prepared["payloads"]["parent"], table, "ok")
            published["call_sequence"] = index
            publications.append(published)
            at += 4
            new_rip, new_rsp = published["receipt_header"][6:8]
            assert new_rsp >= 0x601800 + 176
        else:
            new_rip, new_rsp = rip, 0x602000
            if index < PREFIX_CALLS:
                raw.setter_scenario.advance(model, sequence_rows[index])
        call = dict(sequence=index, syscall=nr, raw_syscall=combo.raw_number(index, nr), result=wanted,
                    successful_exec=success, raw_sha256=sha(original), saved=saved.hex(), context=context,
                    canonical_saved_number=nr, immediate_snapshot_guards=True)
        if nr == 60:
            assert wanted == 0 and rows[at] == ("O", original)
            assert rows[at + 1] == ("Z", prepared["expected_state"])
            final = rows[at + 1][1]
            at += 2
            calls.append(call)
            assert at == len(rows)
            break
        assert [row[0] for row in rows[at:at + 5]] == ["O", "C", "V", "R", "K"]
        assert rows[at][1] == original
        expected_saved = bytearray(saved)
        if success:
            struct.pack_into("<2Q", expected_saved, 104, new_rip, 0x202)
        request = struct.pack("<2Q", wanted & U64, new_rsp)
        assert rows[at + 1] == ("C", request) and rows[at + 2] == ("V", bytes(expected_saved))
        selected = dict(regs, rax=wanted & U64, rcx=new_rip, r11=0x202, rip=new_rip,
                        flags=0x202, rsp=new_rsp, cs=0x43, ss=0x3b)
        expected = struct.pack("<20Q", *(selected[name] & U64 for name in raw.RAW))
        assert rows[at + 3] == ("R", expected), (index, "all 64 return bits and RCX/R11")
        assert rows[at + 4] == ("K", struct.pack("<4Q", table["gopen_exec_selected_frame"],
                                                table["gopen_capture_descriptor"], 0, table["stack_top"]))
        call.update(selected_frame=list(struct.unpack("<20Q", expected)), selected_frame_sha256=sha(expected))
        if success:
            last_start = expected
        calls.append(call)
        at += 5
    assert len(calls) == len(sequence_rows) and len(publications) == 1
    assert witnesses == len(sequence_rows) - PREFIX_CALLS
    assert (final == prepared["expected_state"]) if prepared["case"] == "ok" else final is None
    return dict(calls=calls, raw_captures=len(calls), selected_returns=sum("selected_frame" in row for row in calls),
                publications=publications, actual_cpl3_startup_witnesses=witnesses,
                final_state_sha256=sha(final) if final else None, original_capture_bytes_unchanged=True,
                immediate_snapshot_guard_records=len(calls), all_incoming_numbers_high32=True)


def parse(data):
    at, records = 0, []
    while at < len(data):
        assert at + 9 <= len(data)
        tag, size = chr(data[at]), struct.unpack_from("<Q", data, at + 1)[0]
        assert tag in SIZES and size == SIZES[tag] and at + 9 + size <= len(data), (at, tag, size)
        records.append((tag, data[at + 9:at + 9 + size]))
        at += 9 + size
    assert at == len(data)
    return records


def guarded(data, guards):
    assert len(data) >= 16
    assert struct.unpack_from("<Q", data)[0] == guards[0]
    assert struct.unpack_from("<Q", data, len(data) - 8)[0] == guards[1]
    return data[8:-8]


def stage_areas(data):
    assert len(data) == 8400
    return data[:4096], data[4096:4192], guarded(data[4192:], ARENA_GUARDS)


def route_areas(data):
    assert len(data) == 13488
    return (guarded(data[:240], CALL_GUARDS), guarded(data[240:4448], ARENA_GUARDS),
            guarded(data[4448:], STATE_GUARDS))


def check_unified(data, captured, record, prepared):
    records = parse(data)
    fault = records.pop()[1] if records and records[-1][0] == "F" else None
    indices = [index for index, row in enumerate(prepared["rows"]) if row[1] not in (59, 60)]
    assert len(records) == 4 * len(indices)
    table = symbols(record["elf"])
    previous_call, previous_arena = b"\xa5" * 224, b"\xa6" * 4192
    joined, differences = [], []
    for counter, phase in enumerate(indices, 1):
        quartet = records[(counter - 1) * 4:counter * 4]
        assert [row[0] for row in quartet] == ["P", "I", "R", "O"]
        row, normal = prepared["history"][phase], prepared["normal_history"][phase]
        _, nr, fd, address, count, offset, wanted, payload = row["case"]
        saved = bytes.fromhex(captured["calls"][phase]["saved"])
        after_exec = phase >= PREFIX_CALLS
        args = [(table["gopen_saved"], 128, table["gopen_namespace"], 96, table["unified_call"], 224),
                (0x600000, 4096, table["unified_arena"], 4192, 0, 0),
                (table["unified_call"], 224, table["unified_arena"], 4192, table["gopen_state"], 9024),
                (table["unified_arena"], 4192, 0x600000, 4096, 0, 0)]
        for stage, ((tag, data), arguments) in enumerate(zip(quartet, args)):
            header = struct.unpack_from("<10Q", data)
            assert header[:2] == (counter, phase) and header[2:8] == arguments
            assert header[8] == (wanted & U64 if tag == "R" else 0)
            assert header[9] == int(after_exec)
        packet = quartet[0][1]
        before, after = packet[80:544], packet[544:]
        assert before[:128] == after[:128] == saved
        assert before[128:224] == after[128:224] == opening.namespace()
        assert guarded(before[224:], CALL_GUARDS) == previous_call
        call = saved + opening.namespace()
        assert guarded(after[224:], CALL_GUARDS) == call
        incoming = quartet[1][1]
        user_before, neighbour_before, arena_before = stage_areas(incoming[80:8480])
        user_in_after, neighbour_in_after, arena_in_after = stage_areas(incoming[8480:])
        assert arena_before == previous_arena
        assert user_in_after == user_before and neighbour_in_after == neighbour_before
        assert arena_in_after == user_before + previous_arena[4096:]
        routing = quartet[2][1]
        call_before, router_arena_before, state_before = route_areas(routing[80:13568])
        call_after, router_arena_after, state_after = route_areas(routing[13568:])
        assert call_before == call_after == call
        assert router_arena_before == arena_in_after
        assert (state_before, state_after) == (normal["before"], normal["after"]), (prepared["case"], phase, "state9024")
        assert state_before[8992:] == state_after[8992:]
        expected_user = bytearray(user_before)
        if nr in (0, 17) and normal["read_bytes"]:
            start = address - 0x600000
            expected_user[start:start + len(normal["read_bytes"])] = normal["read_bytes"]
        if nr in (1, 18) and normal["case"][6] > 0:
            assert expected_user[address - 0x600000:address - 0x600000 + count] == payload
        expected_tail = (struct.pack("<Q", normal["case"][6] & U64) + bytes(88)
                         if nr in (3, 32, 8, 72, 77) else previous_arena[4096:])
        expected_arena = bytes(expected_user) + expected_tail
        assert router_arena_after == expected_arena, (prepared["case"], phase, "arena4192")
        outgoing = quartet[3][1]
        out_before, neighbour_out_before, arena_out_before = stage_areas(outgoing[80:8480])
        out_after, neighbour_out_after, arena_out_after = stage_areas(outgoing[8480:])
        assert out_before == user_before and neighbour_out_before == neighbour_before
        assert arena_out_before == arena_out_after == expected_arena
        expected_out = (expected_arena[:2048] + user_before[2048:]
                        if prepared["case"] == "stage-out-half" and after_exec else expected_arena[:4096])
        assert out_after == expected_out and neighbour_out_after == neighbour_before
        changed = [index for index, (actual, expected) in enumerate(zip(out_after, expected_user)) if actual != expected]
        equal = wanted == normal["case"][6] and not changed
        if not equal:
            differences.append(phase)
        joined.append(dict(counter=counter, phase=phase, syscall=nr, result=wanted, model_result=normal["case"][6],
                           raw_nr=combo.raw_number(phase, nr), after_actual_exec=after_exec,
                           four_native_calls_returned=True, immediate_guards_in_all_four_records=True,
                           call_sha256=sha(call), canonical_saved_source_unchanged=True,
                           all9024_state_bytes_match=True, private_pin32_preserved=True,
                           all4192_arena_bytes_match=True, private_reply_sha256=sha(expected_tail),
                           adjacent_user_stack96_unchanged=True, user_view_length_is_4096=True,
                           state_before_sha256=sha(state_before), state_after_sha256=sha(state_after),
                           user_before_sha256=sha(user_before), user_after_sha256=sha(out_after),
                           user_model_differing_offsets=changed, original_model_equal=equal,
                           result_bits=64, returned_result_xor=(wanted ^ normal["case"][6]) & U64))
        previous_call, previous_arena = call, expected_arena
    return joined, differences, fault, previous_arena[4096:]


def check_private_fault(fault, event, captured, record, prepared, last_tail):
    assert fault is not None and len(fault) == 376
    table = symbols(record["elf"])
    address = table["unified_arena"] + 4096
    assert address == prepared["private_address"]
    assert struct.unpack_from("<5Q", fault) == (
        PREFIX_CALLS, address, table["ist_stack_top"] - 48, table["unified_arena"], address)
    last = captured["calls"][-1]
    assert last["successful_exec"] and last["sequence"] == PREFIX_CALLS - 1
    selected = dict(zip(raw.RAW, last["selected_frame"]))
    rip = prepared["tables"]["parent"]["unified_private_load"]
    # A fault-class page fault saves RF=1 in its hardware RFLAGS frame.
    hardware = (5, rip, 0x43, selected["flags"] | 0x10000, selected["rsp"], 0x3b)
    assert struct.unpack_from("<6Q", fault, 40) == hardware
    assert fault[88:264] == struct.pack("<20Q", *last["selected_frame"]) + struct.pack("<2Q", 0, 0x45584543534e4150)
    assert fault[264:360] == last_tail and struct.unpack_from("<2Q", fault, 360) == ARENA_GUARDS
    assert (event["vector"], event["error"], event["cpl"], event["cs"],
            event["rip"], event["rsp"], event["ss"]) == (14, 5, 3, 0x43, rip, selected["rsp"], 0x3b)
    expected = dict(selected, rax=address)
    assert {name: event["registers"][name] for name in raw.RAW[:15]} == {name: expected[name] for name in raw.RAW[:15]}
    return dict(status="REFUSED", actual_error=5, cr2=address, actual_fault_rip=rip,
                hardware_frame=list(hardware), hardware_frame_sha256=sha(fault[40:88]),
                original_selected_startup_frame_matches_all176=True,
                actual_cpl3_read_of_private_reply_refused=True,
                same_private_reply_read_by_cpl0_after_publication=True,
                private_reply_sha256=sha(last_tail), immediate_private_arena_guards_unchanged=True,
                startup_rsp=selected["rsp"], all15_pre_fault_gprs_match=True)


def observe(args, out, record, prepared, board):
    case = prepared["case"]
    stem = case + "-" + board
    table = symbols(record["elf"])
    trace, frames, stages = (out / (stem + suffix) for suffix in (".trace", ".frames", ".stages"))
    command = [args.qemu, "-accel", "tcg", "-machine", board, "-cpu", "max", "-m", "128M",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", record["image"],
               "-d", "int", "-D", str(trace),
               "-chardev", "file,id=capture,path=" + str(frames),
               "-device", "isa-debugcon,iobase=0xe9,chardev=capture",
               "-chardev", "file,id=stages,path=" + str(stages),
               "-device", "isa-debugcon,iobase=0xe5,chardev=stages"]
    process = subprocess.run(command, capture_output=True, timeout=45)
    (out / (stem + ".log")).write_bytes(process.stdout)
    (out / (stem + ".stderr")).write_bytes(process.stderr)
    (out / (stem + ".process.json")).write_text(json.dumps(
        dict(command=command, returncode=process.returncode), indent=2) + "\n")
    assert not process.stderr
    captured = capture_records(frames.read_bytes(), record, prepared)
    joined, differences, fault, last_tail = check_unified(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    private = None
    if case == "ok":
        assert process.returncode == 45 and not events and not differences and fault is None
        assert captured["raw_captures"] == 73 and len(joined) == 66
        assert lines.count(raw.old_single.SUCCESS) == 1
        large = next(row for row in joined if row["phase"] == PREFIX_CALLS)
        assert large["result"] == LARGE_RESULT and large["original_model_equal"]
        assert captured["calls"][PREFIX_CALLS]["selected_frame"][14] == LARGE_RESULT
        assert {row["syscall"] for row in joined if row["after_actual_exec"]} == {0, 1, 3, 8, 17, 18, 32, 72, 257}
        status = "PASS"
    elif case == "private-reply-probe":
        assert process.returncode == 35 and len(events) == 1 and captured["raw_captures"] == PREFIX_CALLS
        assert not differences and lines.count(b"HIA GUEST OPEN STATE MISMATCH") == 1
        private = check_private_fault(fault, events[0], captured, record, prepared, last_tail)
        status = "REFUSED"
    else:
        count = PREFIX_CALLS + 1 if case == "router-truncate-u64" else FIRST_READ + 1
        assert process.returncode == 35 and len(events) == 1 and fault is None and captured["raw_captures"] == count
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        assert differences == [count - 1]
        final = joined[-1]
        if case == "router-truncate-u64":
            assert final["result"] == 13 and final["model_result"] == LARGE_RESULT
            assert final["returned_result_xor"] == 1 << 32 and not final["user_model_differing_offsets"]
            selected = dict(zip(raw.RAW, captured["calls"][-1]["selected_frame"]))
            selected["rcx"] = LARGE_RESULT  # The ELF's independent full-width expected-value load.
            assert {name: event["registers"][name] for name in raw.RAW[:15]} == {name: selected[name] for name in raw.RAW[:15]}
        else:
            assert final["result"] == final["model_result"] == 4 and final["returned_result_xor"] == 0
            assert final["user_model_differing_offsets"] == [2048, 2049, 2050, 2051]
        status = "DETECTED"
    msrs = raw.raw_capture.msr_snapshot(
        {"expected_lstar": table["native_vfs_syscall_dispatch"] + raw.raw_capture.HIGH},
        process.stdout.decode())
    assert combo.verify_linked(record, prepared) == record["binding"]
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
                raw_captures=captured["raw_captures"], selected_returns=captured["selected_returns"],
                unified_routes=len(joined), native_packet_calls=len(joined), native_staging_calls=2 * len(joined),
                immediate_stage_records=4 * len(joined), raw_high32_calls=captured["raw_captures"],
                raw_evidence=captured, unified_records=joined, events=events, msrs=msrs,
                private_reply_probe=private, first_production_model_disagreement=differences[0] if differences else None,
                frames_sha256=sha(frames.read_bytes()), stages_sha256=sha(stages.read_bytes()),
                trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def disjoint_compiler_directory(args):
    directory = getattr(args, "disjoint_compiler_dir", None)
    return (Path(args.link_subviews_compiler_dir).resolve().parent / "link-disjoint-compiler"
            if directory is None else Path(directory)).resolve()


def identities(args):
    return dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
                capture=raw.raw_capture.validate_capture(args.capture_compiler_dir),
                views=build.strict.bootstrap.validate_compiler(args.link_views_compiler_dir),
                subviews=build.subviews.validate_compiler(args.link_subviews_compiler_dir),
                disjoint=build.disjoint.validate_compiler(disjoint_compiler_directory(args)))


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-unified-router-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], independent_seek_models=[],
                  full_linux_acceptance="HOLD", all_target_code_hia=False, general_faultable_user_copy=False,
                  kernel_staging_only=True, original_raw_capture_preserved=True,
                  actual_root_sizes=[224, 4192, 9024], actual_user_window=[0x600000, 4096],
                  prefix_high32=combo.PREFIX_HIGH >> 32, suffix_high32=combo.SUFFIX_HIGH >> 32,
                  common_snapshot_normalization_means_router_normalization_is_idempotent=True)
    try:
        identity = identities(args)
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report["original_raw_guard_refusal"] = raw.guard_refusal(out)
        derivations = derive(out)
        report["fixture_derivations"] = derivations
        run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        base, config, production = compile_base(args, out)
        report["native_entry"], report["production_bundle"] = config, production
        for case in CASES:
            control = compile_control(args, out, case, production)
            if case == "private-reply-probe":
                discovery = out / "private-address-discovery"
                discovery.mkdir()
                first = prepare(case, 0x200000)
                first_record = link(discovery, first, base, config, production, None)
                address = symbols(first_record["elf"])["unified_arena"] + 4096
                prepared = prepare(case, address)
                report["private_address_discovery"] = dict(
                    build=first_record, placeholder_address=0x200000, resolved_private_address=address,
                    discovery_elf_bytes=len(first["payloads"]["parent"]), actual_elf_bytes=len(prepared["payloads"]["parent"]))
            else:
                prepared = prepare(case)
            report["independent_seek_models"].append(independent_seek_receipt(out, prepared))
            record = link(out, prepared, base, config, production, control)
            if case == "private-reply-probe":
                assert symbols(record["elf"])["unified_arena"] + 4096 == prepared["private_address"]
                assert len(first["payloads"]["parent"]) == len(prepared["payloads"]["parent"])
                report["private_address_discovery"]["same_size_relink_address_stable"] = True
            report["builds"].append(record)
            if case == "ok":
                report["linux_reference"] = combo.linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
                report["linux_reference"].update(post_exec_large_lseek=LARGE_RESULT, post_exec_cursor_restored_to=2,
                                                 full64_result_comparison_inside_identical_elf=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native unified VFS + private staging after actual exec " + observed["status"], flush=True)
            (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        altered = {row["path"]: row["after_sha256"] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == identities(args)
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report["observations"] if row["case"] == "ok"]
        report.update(status="PASS", all_inputs_reread=True, guest_runs=len(report["observations"]),
                      actual_exec_publications=len(report["observations"]),
                      positive_raw_captures=sum(row["raw_captures"] for row in positives),
                      positive_unified_routes=sum(row["unified_routes"] for row in positives),
                      positive_native_staging_calls=sum(row["native_staging_calls"] for row in positives),
                      positive_immediate_stage_records=sum(row["immediate_stage_records"] for row in positives),
                      positive_raw_high32_calls=sum(row["raw_high32_calls"] for row in positives),
                      guest_large_full64_result=LARGE_RESULT)
    except BaseException as error:
        report["failure"] = dict(type=type(error).__name__, detail=str(error))
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ("compiler", "kernel-compiler-dir", "capture-compiler-dir",
             "link-views-compiler-dir", "link-subviews-compiler-dir")
    for name in names:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workspace-worker", action="store_true")
    args = parser.parse_args()
    # Bind the launcher before the isolated worker changes its working directory.
    found = shutil.which(args.qemu)
    assert found, args.qemu
    args.qemu = str(Path(found).resolve())
    if args.qemu_binary:
        args.qemu_binary = args.qemu_binary.resolve()
    for name in names:
        attr = name.replace("-", "_")
        setattr(args, attr, getattr(args, attr).resolve())
    args.disjoint_compiler_dir = disjoint_compiler_directory(args)
    names += ("disjoint-compiler-dir",)
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
        workspace = out / "workspace"
        workspace.mkdir()
        inputs = frozen()
        for name in ("arch", "src", "tests", "tools", "compatibility"):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name, digest in inputs.items():
            target = workspace / name
            if not target.exists():
                # The frozen source closure also owns patches outside the
                # standard workspace trees; copy and verify those exact bytes.
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            assert sha(target.read_bytes()) == digest, name
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_unified_router.py"),
                   "--workspace-worker"]
        for name in names:
            command.extend(("--" + name, str(getattr(args, name.replace("-", "_")))))
        command.extend(("--qemu", args.qemu, "--output", str(out / "run")))
        if args.qemu_binary:
            command.extend(("--qemu-binary", str(args.qemu_binary.resolve())))
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / "run/report.json").read_bytes())
        assert report["inputs"] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ("live input changed", name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        assert process.returncode == 0 and report["status"] == "PASS"
    keys = ("status", "guest_runs", "positive_raw_captures", "positive_unified_routes",
            "positive_native_staging_calls", "positive_raw_high32_calls", "guest_large_full64_result")
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == "__main__":
    main()
