#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native preadv/pwritev after file exec, with complete independent roots."""
from __future__ import annotations

import argparse
import difflib
import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools"), str(ROOT)]
import test_guest_native_vfs_unified_router as transport
import build_hia_linux_vfs_dispatch as build
import vfs_native_preadv_support as reference
import vfs_native_iovec_support as sequential_reference
import vfs_iovec_model as model_iovec
from build_guest_open import run, sha, symbols

combo, raw, scenario = transport.combo, transport.raw, transport.scenario
PREFIX_CALLS, U64 = transport.PREFIX_CALLS, transport.U64
BASE, ARENA, OBSERVATION = 0x600000, 33272, 85216
STAGE_AREA, ROUTE_AREA = 37480, 42568
FIRST_READ = PREFIX_CALLS + 7
SOURCE = "src/x86_vfs_preadv_syscalls.hepta"
PROVIDER = "native_vfs_preadv_syscalls"
PROGRAM = "tests/fixtures/vfs_native_preadv_program.inc.S"
OBSERVER = "tests/fixtures/vfs_native_preadv_observer.S"
CASES = ("ok", "wrong-vector-result", "half-vector-scatter")
SIZES = {"P": 1008, "I": 75040, "R": OBSERVATION, "O": 75040}
BETA_FINAL = b"UVXYGO!\0\0\0XYG"
TABLE_WORDS = (
    0x600800, 2, 0x600a00, 2,
    0x600800, 2, 1 << 63, 1,
    0x600880, 2, 0x600881, 2,
    0x600b00, 3, 0x700000, 2,
    0x700000, 1, 0x600b20, 1,
    0x600c00, 1, 0x600c10, 2,
    0x600c20, 1, 0x700000, 2,
    0x600c30, 1, 0x600c40, 0,
    0x600d00, 2, 0x600d20, 3,
    0x600230, 16, 0x600a20, 4,
)


def suffix():
    """Independent syscall/argument/result specification, not parsed from ASM."""
    def row(kind, nr, fd=0, pointer=0, count=0, result=0, offset=0, payload=b""):
        return kind, nr, fd, pointer, count, offset, result, payload
    maximum = (1 << 63) - 1
    return [
        row("preadv", 295, 1, U64, 1025, -22, U64),
        row("pwritev", 296, 4, U64, 1025, -22, U64),
        row("preadv", 295, 1, U64, 1025, -9),
        row("pwritev", 296, 4, U64, 1025, -9),
        row("preadv", 295, 2, U64, 1025, -22),
        row("preadv", 295, 2, U64, 0, 0, maximum),
        row("preadv", 295, 2, BASE + 0x100, 2, -22, maximum - 1),
        row("preadv", 295, 2, BASE + 0x100, 2, 4, 1),
        row("seek", 8, 2, 0, 1, 2),
        row("seek", 8, 4, 0, 1, 3),
        row("dup", 32, 2, result=0),
        row("preadv", 295, 0, BASE + 0x140, 2, 4),
        row("seek", 8, 0, 0, 1, 2),
        row("preadv", 295, 6, BASE + 0x220, 2, 20),
        row("preadv", 295, 0, BASE + 0x160, 2, 3),
        row("pwritev", 296, 2, BASE + 0x1a0, 2, 3, 2),
        row("pwritev", 296, 0, BASE + 0x1c0, 2, 1, 5),
        row("seek", 8, 2, 0, 1, 2),
        row("open", 257, -100, raw.initial.BETA, 1026, 1),
        row("pwritev", 296, 1, BASE + 0x1e0, 2, 1),
        row("seek", 8, 1, 0, 1, 0),
        row("pwritev", 296, 1, BASE + 0x100, 2, -22, maximum - 1),
        row("pwritev", 296, 1, U64, 0, 0, maximum),
        row("preadv", 295, 2, BASE + 0x100, 2, 0, (1 << 32) + 1),
        row("preadv", 295, 2, BASE + 0x180, 2, -14),
        row("preadv", 295, 2, BASE + 0x120, 2, -14, maximum),
        row("preadv", 295, 2, BASE + 0x100, (1 << 32) | 2, 4, 1),
        row("pwritev", 296, 2, BASE + 0x1a0, 2, 3, 10),
        row("preadv", 295, 0, BASE + 0x200, 2, 5, 7),
        row("seek", 8, 0, 0, 1, 2),
        row("readv", 19, 2, BASE + 0x100, 2, 4),
        row("writev", 20, 0, BASE + 0x1e0, 2, 1),
        row("preadv", 295, 2, BASE + 0x100, 2, 4, 1),
        row("seek", 8, 2, 0, 1, 7),
        row("exit", 60),
    ]

def frozen():
    names = set(transport.frozen())
    names.update((SOURCE, PROGRAM, OBSERVER, "tests/test_guest_native_vfs_preadv.py",
                  "tools/vfs_native_preadv_guest.mk"))
    names.update(str(path.relative_to(ROOT)) for path in reference.build.source_paths())
    names.update(str(path.relative_to(ROOT)) for path in sequential_reference.build.source_paths())
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Change only the copied guest fixture and select a new named observer."""
    records = transport.derive(out)
    def change(name, before, after, reason):
        assert before != after
        path = ROOT / name
        assert path.read_bytes() == before
        path.write_bytes(after)
        directory = out / "preadv-derivations" / str(len(records))
        directory.mkdir(parents=True)
        original, derived = directory / "original.S", directory / "derived.S"
        original.write_bytes(before)
        derived.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), reason=reason))
    name = "arch/x86_64/vfs_guest_open.inc.S"
    before = (ROOT / name).read_bytes()
    old = b'"../../tests/fixtures/vfs_unified_router_observer.S"'
    assert before.count(old) == 1
    after = before.replace(old, b'"../../tests/fixtures/vfs_native_preadv_observer.S"')
    change(name, before, after,
           "Retain packet224 and both4192 staging views; observe and route the complete private33272 arena.")
    name = "tests/guest_file_exec_program.S"
    before = (ROOT / name).read_bytes()
    first, last = before.index(b"    exec_call 0,"), before.index(b"exec_bad:\n")
    after = before[:first] + b'#include "fixtures/vfs_native_preadv_program.inc.S"\n' + before[last:]
    old = b"    .if \\b > 0xffffffff\n"
    assert after.count(old) == 1
    after = after.replace(old, b"""    .if \\b < 0
    movq $\\b, %rsi
    .elseif \\b > 0xffffffff
""")
    old = b"    movl $\\c, %edx\n"
    assert after.count(old) == 1
    after = after.replace(old, b"""    .if \\c > 0xffffffff
    movabsq $\\c, %rdx
    .else
    movl $\\c, %edx
    .endif
""")
    old = b"    movq $\\fourth, %r10\n"
    assert after.count(old) == 1
    after = after.replace(old, b"""    .if (\\fourth > 0) && (\\fourth <= 0xffffffff)
    movl $\\fourth, %r10d
    .else
    movabsq $\\fourth, %r10
    .endif
""")
    for register, condition in ((b"a", b"edi"), (b"b", b"esi"), (b"c", b"edx")):
        old = b"    .if \\" + register + (b" > 0xffffffff\n" if register == b"c" else b" < 0\n")
        assert after.count(old) == 1
        new = (b"    .if \\" + register + b" == 0\n    xorl %" + condition + b", %" + condition +
               b"\n    .elseif \\" + register + (b" > 0xffffffff\n" if register == b"c" else b" < 0\n"))
        after = after.replace(old, new)
    change(name, before, after,
           "35 actual positional/sequential vector/alias/offset-order syscalls with identical Linux ELF; preserve full count high bits and every register witness.")
    return records


def table_bytes():
    return struct.pack("<40Q", *TABLE_WORDS)


def initial_user(image, *, after_exec=False):
    page = bytearray(4096)
    if after_exec:
        page[0x100:0x240] = table_bytes()
        for offset, data in ((0xc00, b"X"), (0xc10, b"YG"), (0xc20, b"O"),
                             (0xc30, b"!")):
            page[offset:offset + len(data)] = data
    else:
        page[:len(image)] = image
        page[0xf20:0xf26] = b"alphb\0"
        page[0xf80:0xf86] = b"alpha\0"
        struct.pack_into("<2Q", page, 0xf40, BASE + 0xf80, 0)
    page[0xf00:0xf06] = b"alpha\0"
    page[0xf10:0xf15] = b"beta\0"
    return bytes(page)


def sequence(image):
    return transport.sequence(image)[:PREFIX_CALLS] + suffix()


def history(image):
    """Produce every user4096 and canonical9024 byte before any native output."""
    model, generation, active = raw.initial.Model(), 1, 0
    page, result = initial_user(image), []
    for phase, row in enumerate(sequence(image)):
        nr, wanted, read_bytes = row[1], row[6], b""
        if phase == PREFIX_CALLS:
            page = initial_user(image, after_exec=True)
        elif phase < PREFIX_CALLS and nr == 18 and row[4] == 1:
            page = row[7] + page[1:]
        before, user_before = raw.initial.encode(model, generation, active), page
        if nr == 59 and wanted == 0:
            raw.initial.close_exec(model)
            generation, active, actual, page = 2, 1, 0, bytes(4096)
        elif nr in (295, 296):
            actual, page = reference.operate(model, nr - 295, row[2], page,
                                              row[3], row[4], BASE, row[5])
        elif nr in (19, 20):
            actual, page = model_iovec.operate(model, nr - 19, row[2], page, row[3], row[4], BASE)
        elif nr in (17, 18):
            if nr == 18 and wanted > 0:
                assert page[row[3] - BASE:row[3] - BASE + row[4]] == row[7]
            actual, read_bytes = scenario.positional.positional(model, row)
            if nr == 17 and actual > 0:
                after = bytearray(page)
                after[row[3] - BASE:row[3] - BASE + actual] = read_bytes
                page = bytes(after)
        elif nr in (0, 1):
            actual, user = scenario.sequential.io_result(model, row)
            if nr == 0 and actual > 0:
                read_bytes = user[:actual]
                after = bytearray(page)
                after[row[3] - BASE:row[3] - BASE + actual] = read_bytes
                page = bytes(after)
        elif nr == 8:
            actual, _ = model.operate(7, row[2], row[3], row[4])
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        assert actual == wanted, (phase, row, actual)
        after = raw.initial.encode(model, generation, active)
        assert len(before) == len(after) == 9024 and len(page) == 4096
        if nr in (19, 20, 295, 296) and actual <= 0:
            assert after == before and page == user_before
        if nr in (295, 296):
            assert after[:768] == before[:768], (phase, "positional FD/OFD mutation")
            if nr == 295:
                assert after == before, (phase, "preadv canonical mutation")
        result.append(dict(phase=phase, case=row, before=before, after=after,
                           user_before=user_before, user_after=page, read_bytes=read_bytes))
    assert len(result) == 73 and result[-1]["after"] == result[-2]["after"]
    assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == BETA_FINAL
    assert result[PREFIX_CALLS + 11]["user_after"][0x880:0x884] == b"UWX\0"
    assert result[PREFIX_CALLS + 13]["user_after"][0x230:0x240] == image[:16]
    assert result[PREFIX_CALLS + 13]["user_after"][0xa20:0xa24] == image[16:20]
    for phase, cursor in ((16, 2), (27, 2), (30, 6), (31, 7), (32, 7)):
        state = result[PREFIX_CALLS + phase]["after"]
        assert struct.unpack_from("<Q", state, 8)[0] == struct.unpack_from("<Q", state, 72)[0] == 2
        assert struct.unpack_from("<Q", state, 448)[0] == cursor
    return result


def prepare(case):
    payload, table, sites = transport.program()
    first, last = (table[name] - 0x400000 for name in ("native_preadv_tables", "native_preadv_tables_end"))
    assert payload[first:last] == table_bytes()
    # The identical ELF maps600000..602000, so601000 would be a false fault.
    loads = [struct.unpack_from("<IIQQQQQQ", payload, 64 + 56 * i) for i in range(2)]
    assert all(not (row[3] <= 0x700000 < row[3] + row[6]) for row in loads)
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == 73
    normal, selected = history(payload), []
    assert all(row["case"][1] not in (19, 20, 295, 296) for row in normal[:PREFIX_CALLS])
    for row in normal:
        selected.append(dict(row))
        if case != "ok" and row["phase"] == FIRST_READ:
            if case == "wrong-vector-result":
                selected[-1]["case"] = row["case"][:6] + (3,) + row["case"][7:]
            else:
                assert case == "half-vector-scatter"
                selected[-1]["user_after"] = row["user_after"][:2048] + row["user_before"][2048:]
            break
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=None, mutant=None if case == "ok" else case,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=None, refusal_generation=0,
                kernel_arena_bytes=ARENA, observation_bytes=OBSERVATION)


def compile_control(args, out, case, production):
    if case == "ok":
        return None
    directory = out / (case + "-bundle")
    directory.mkdir()
    original = (ROOT / SOURCE).read_bytes()
    if case == "wrong-vector-result":
        old, new = b"  ret(sr)\n", b'  wrong_count:u32 = const() {"value":3}\n  ret(wrong_count)\n'
    else:
        assert case == "half-vector-scatter"
        old = b'''block scatter_user(sa:mutbuf,sr:u32)
  user_at:usize = const() {"value":0}
  preview_at:usize = const() {"value":29176}
  page_size:usize = const() {"value":4096}'''
        new = old.replace(b'"value":4096', b'"value":2048')
    assert original.count(old) == 1
    changed = original.replace(old, new)
    (directory / "original-adapter.hepta").write_bytes(original)
    (directory / "changed-adapter.hepta").write_bytes(changed)
    (directory / "adapter.diff").write_text("".join(difflib.unified_diff(
        original.decode().splitlines(True), changed.decode().splitlines(True),
        fromfile=SOURCE, tofile=case + ".hepta")))
    adapter = build.strict.compile_twice(args.disjoint_compiler_dir / "compiler-rebuilt-2",
                                         directory, "control-adapter", changed)
    original_adapter = production["unified_build"]["objects"]["preadv_adapter"]
    assert adapter["object_sha256"] != original_adapter["object_sha256"]
    paths = list(production["object_paths"])
    expected = list(production["expected_object_sha256"])
    original_path = original_adapter["path"]
    assert paths.count(original_path) == 1
    replaced = paths.index(original_path)
    assert expected[replaced] == original_adapter["object_sha256"]
    paths[replaced], expected[replaced] = adapter["path"], adapter["object_sha256"]
    assert len(paths) == len(production["object_paths"]) == 25
    assert production["prelink"]["object_capacity"] == 32
    assert all(paths[i] == production["object_paths"][i] and
               expected[i] == production["expected_object_sha256"][i]
               for i in range(len(paths)) if i != replaced)
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)), expected_object_sha256=expected)
    assert tuple(receipt["prelink"][name] for name in ("objects", "records", "relocations", "object_capacity", "output_bytes", "profile")) == tuple(
        production["prelink"][name] for name in ("objects", "records", "relocations", "object_capacity", "output_bytes", "profile"))
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=adapter,
                control_adapter_object=adapter, original_adapter_source_sha256=sha(original),
                changed_adapter_source_sha256=sha(changed), same_symbol_replacement=True,
                replaced_object_index=replaced, original_object_sha256=original_adapter["object_sha256"],
                original_router_unchanged=True, object_capacity_unchanged=32,
                prefix_contains_no_vector_calls=True, tools=production["tools"], **receipt)


def packet(record, prepared, phase):
    table = symbols(record["elf"])
    _, nr, a, b, c, d, _, _ = prepared["normal_history"][phase]["case"]
    rip = (0x400000 + table["gopen_return_" + str(phase)] - table["gopen_user_start"]
           if phase < PREFIX_CALLS else prepared["tables"]["parent"]["exec_return_" + str(phase - PREFIX_CALLS)])
    regs = dict(raw.raw_capture.SEEDS, rax=nr, rdi=a, rsi=b, rdx=c, r10=d,
                rcx=rip, r11=0x202, rip=rip, flags=0x202, rsp=0x602000, cs=0x43, ss=0x3b)
    return struct.pack("<16Q", *(regs[name] & U64 for name in raw.SAVED)) + transport.opening.namespace()


def independent_roots(out, record, prepared, functions, sequential_functions):
    """Freeze all expected bytes before QEMU, including independently compiled scratch."""
    previous = b"\xa6" * ARENA
    roots, manifest = {}, []
    path = out / (prepared["case"] + "-independent-roots.jsonl.gz")
    with gzip.open(path, "wt", encoding="ascii") as stream:
        for row in prepared["history"]:
            phase, nr = row["phase"], row["case"][1]
            if nr in (59, 60):
                continue
            normal = prepared["normal_history"][phase]
            q = packet(record, prepared, phase)
            staged = row["user_before"] + previous[4096:]
            if nr in (19, 20, 295, 296):
                if nr in (295, 296):
                    code, same_q, expected, state = reference.reference(functions, q, staged, normal["before"])
                else:
                    code, same_q, old_arena, state = sequential_reference.reference(
                        sequential_functions, q, staged[:33264], normal["before"])
                    expected = old_arena + staged[33264:]
                assert code == normal["case"][6] and same_q == q
                assert expected[:4096] == normal["user_after"] and state == normal["after"], (phase, "independent composition/model")
            else:
                reply = (struct.pack("<Q", normal["case"][6] & U64) + bytes(88)
                         if nr in (3, 32, 8, 72, 77, 33, 292, 436) else previous[4096:4192])
                expected = normal["user_after"] + reply + previous[4192:]
            actual = row["user_after"] + expected[4096:]
            entry = dict(packet=q, arena_before=staged, arena_after=actual,
                         production_arena_after=expected, user_before=row["user_before"],
                         user_after=row["user_after"], production_user_after=normal["user_after"],
                         state_before=row["before"], state_after=row["after"],
                         production_state_after=normal["after"])
            roots[phase] = entry
            encoded = {key: value.hex() for key, value in entry.items()}
            encoded.update(phase=phase, syscall=nr, result=row["case"][6], model_result=normal["case"][6])
            stream.write(json.dumps(encoded, sort_keys=True, separators=(",", ":")) + "\n")
            manifest.append(dict(phase=phase, syscall=nr, result=row["case"][6], model_result=normal["case"][6],
                                 sha256={key: sha(value) for key, value in entry.items()}))
            previous = actual
    operations = []
    for row in prepared["normal_history"][PREFIX_CALLS:]:
        phase, nr = row["phase"], row["case"][1]
        if nr not in (19, 20, 295, 296):
            continue
        before, after = row["before"], row["after"]
        operations.append(dict(phase=phase, syscall=nr, fd=row["case"][2],
                               pointer=row["case"][3], count=row["case"][4], result=row["case"][6],
                               offset=row["case"][5], pos_h=raw.raw_capture.SEEDS["r8"],
                               fd_ofd_bytes_unchanged=(before[:768] == after[:768]),
                               state_before_sha256=sha(before), state_after_sha256=sha(after),
                               user_before_sha256=sha(row["user_before"]), user_after_sha256=sha(row["user_after"]),
                               changed_state_offsets=[i for i, (a, b) in enumerate(zip(before, after)) if a != b],
                               changed_user_offsets=[i for i, (a, b) in enumerate(zip(row["user_before"], row["user_after"])) if a != b]))
    return roots, dict(path=str(path), sha256=sha(path.read_bytes()), records=len(manifest),
                       generated_before_guest_execution=True, complete_state_bytes=9024,
                       complete_user_bytes=4096, complete_arena_bytes=ARENA,
                       pure_python_object_graph_and_vector_model=True,
                       private_scratch_from_separate_core_compiled_unchanged_providers=True,
                       manifest=manifest, vector_operations=operations,
                       invalid_segment_address=0x700000, invalid_address_outside_both_elf_load_segments=True,
                       final_beta_hex=BETA_FINAL.hex(),
                       final_state_sha256=sha(prepared["normal_history"][-1]["after"]))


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


def stage_areas(data):
    assert len(data) == STAGE_AREA
    return data[:4096], data[4096:4192], transport.guarded(data[4192:], transport.ARENA_GUARDS)


def route_areas(data):
    assert len(data) == ROUTE_AREA
    return (transport.guarded(data[:240], transport.CALL_GUARDS),
            transport.guarded(data[240:33528], transport.ARENA_GUARDS),
            transport.guarded(data[33528:], transport.STATE_GUARDS))


def check_stages(data, captured, record, prepared, roots):
    records = parse(data)
    indices = [index for index, row in enumerate(prepared["rows"]) if row[1] not in (59, 60)]
    assert len(records) == 4 * len(indices)
    table = symbols(record["elf"])
    previous_call, previous_arena = b"\xa5" * 224, b"\xa6" * ARENA
    joined, differences = [], []
    for counter, phase in enumerate(indices, 1):
        quartet = records[(counter - 1) * 4:counter * 4]
        assert [row[0] for row in quartet] == ["P", "I", "R", "O"]
        row, normal, expected = prepared["history"][phase], prepared["normal_history"][phase], roots[phase]
        nr, wanted = row["case"][1], row["case"][6]
        saved = bytes.fromhex(captured["calls"][phase]["saved"])
        args = [(table["gopen_saved"], 128, table["gopen_namespace"], 96, table["unified_call"], 224),
                (BASE, 4096, table["unified_arena"], 4192, 0, 0),
                (table["unified_call"], 224, table["unified_arena"], ARENA, table["gopen_state"], 9024),
                (table["unified_arena"], 4192, BASE, 4096, 0, 0)]
        for (tag, body), arguments in zip(quartet, args):
            header = struct.unpack_from("<10Q", body)
            assert header[:2] == (counter, phase) and header[2:8] == arguments, (phase, tag, header)
            assert header[8] == (wanted & U64 if tag == "R" else 0), (phase, tag, header[8], wanted)
            assert header[9] == int(phase >= PREFIX_CALLS)
        packet_bytes = quartet[0][1]
        before, after = packet_bytes[80:544], packet_bytes[544:]
        assert before[:128] == after[:128] == saved
        assert before[128:224] == after[128:224] == transport.opening.namespace()
        assert transport.guarded(before[224:], transport.CALL_GUARDS) == previous_call
        call = saved + transport.opening.namespace()
        assert transport.guarded(after[224:], transport.CALL_GUARDS) == call == expected["packet"]
        incoming = quartet[1][1]
        user_before, neighbour_before, arena_before = stage_areas(incoming[80:80 + STAGE_AREA])
        user_in_after, neighbour_in_after, arena_in_after = stage_areas(incoming[80 + STAGE_AREA:])
        assert arena_before == previous_arena, (phase, "prior entire arena")
        assert user_before == user_in_after == expected["user_before"], (phase, "independent input user4096")
        assert neighbour_in_after == neighbour_before
        assert arena_in_after == expected["arena_before"]
        routing = quartet[2][1]
        call_before, router_arena_before, state_before = route_areas(routing[80:80 + ROUTE_AREA])
        call_after, router_arena_after, state_after = route_areas(routing[80 + ROUTE_AREA:])
        assert call_before == call_after == call
        assert router_arena_before == arena_in_after
        assert (state_before, state_after) == (expected["state_before"], expected["state_after"]), (phase, "state9024")
        assert state_before[8992:] == state_after[8992:]
        assert router_arena_after == expected["arena_after"], (phase, "arena33272", [i for i,(a,b) in enumerate(zip(router_arena_after,expected["arena_after"])) if a!=b][:32])
        outgoing = quartet[3][1]
        out_before, neighbour_out_before, arena_out_before = stage_areas(outgoing[80:80 + STAGE_AREA])
        out_after, neighbour_out_after, arena_out_after = stage_areas(outgoing[80 + STAGE_AREA:])
        assert out_before == user_before and neighbour_out_before == neighbour_before
        assert arena_out_before == arena_out_after == router_arena_after
        assert out_after == expected["user_after"] and neighbour_out_after == neighbour_before
        user_diff = [i for i, (a, b) in enumerate(zip(out_after, expected["production_user_after"])) if a != b]
        state_diff = [i for i, (a, b) in enumerate(zip(state_after, expected["production_state_after"])) if a != b]
        arena_diff = [i for i, (a, b) in enumerate(zip(router_arena_after, expected["production_arena_after"])) if a != b]
        equal = wanted == normal["case"][6] and not user_diff and not state_diff and not arena_diff
        if not equal:
            differences.append(phase)
        joined.append(dict(counter=counter, phase=phase, syscall=nr, result=wanted, model_result=normal["case"][6],
                           raw_nr=combo.raw_number(phase, nr), after_actual_exec=phase >= PREFIX_CALLS,
                           four_native_calls_returned=True, immediate_guards_in_all_four_records=True,
                           call_sha256=sha(call), canonical_saved_source_unchanged=True,
                           all9024_state_bytes_match_selected_model=True, private_pin32_preserved=True,
                           all33272_arena_bytes_match_independent_reference=True,
                           all4096_user_before_and_after_bytes_match_selected_model=True,
                           old_staging_abi_remains4192=True, adjacent_user_stack96_unchanged=True,
                           scratch_before_sha256=sha(router_arena_before[4192:]),
                           scratch_after_sha256=sha(router_arena_after[4192:]),
                           private_reply_sha256=sha(router_arena_after[4096:4192]),
                           state_before_sha256=sha(state_before), state_after_sha256=sha(state_after),
                           user_before_sha256=sha(user_before), user_after_sha256=sha(out_after),
                           arena_before_sha256=sha(router_arena_before), arena_after_sha256=sha(router_arena_after),
                           user_model_differing_offsets=user_diff, original_model_equal=equal,
                           state_model_differing_offsets=state_diff, arena_model_differing_offsets=arena_diff,
                           result_bits=64, returned_result_xor=(wanted ^ normal["case"][6]) & U64))
        previous_call, previous_arena = call, router_arena_after
    return joined, differences


def observe(args, out, record, prepared, roots, board):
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
    process = subprocess.run(command, capture_output=True, timeout=60)
    (out / (stem + ".log")).write_bytes(process.stdout)
    (out / (stem + ".stderr")).write_bytes(process.stderr)
    (out / (stem + ".process.json")).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + "\n")
    assert not process.stderr
    captured = transport.capture_records(frames.read_bytes(), record, prepared)
    joined, differences = check_stages(stages.read_bytes(), captured, record, prepared, roots)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    vectors = [row for row in joined if row["syscall"] in (19, 20, 295, 296)]
    if case == "ok":
        assert process.returncode == 45 and not events and not differences
        assert captured["raw_captures"] == 73 and len(joined) == 66
        assert len(vectors) == sum(row[1] in (19, 20, 295, 296) for row in suffix())
        assert lines.count(raw.old_single.SUCCESS) == 1
        assert captured["final_state_sha256"] == sha(prepared["normal_history"][-1]["after"])
        status = "PASS"
    else:
        assert process.returncode == 35 and len(events) == 1
        assert captured["raw_captures"] == FIRST_READ + 1 and differences == [FIRST_READ]
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        final = joined[-1]
        assert final["syscall"] == 295 and final["model_result"] == 4
        assert not final["state_model_differing_offsets"]
        selected = dict(zip(raw.RAW, captured["calls"][-1]["selected_frame"]))
        if case == "wrong-vector-result":
            assert final["result"] == 3 and final["returned_result_xor"] == 7
            assert not final["user_model_differing_offsets"] and not final["arena_model_differing_offsets"]
            assert {name: event["registers"][name] for name in raw.RAW[:15]} == {name: selected[name] for name in raw.RAW[:15]}
        else:
            assert final["result"] == 4 and final["returned_result_xor"] == 0
            assert final["user_model_differing_offsets"] == final["arena_model_differing_offsets"] == [2048, 2049, 2560, 2561]
            # The actual post-return register checker leaves its guard in RAX;
            # all other preserved registers still equal the selected frame.
            names = [name for name in raw.RAW[:15] if name != "rax"]
            assert {name: event["registers"][name] for name in names} == {name: selected[name] for name in names}
            assert event["registers"]["rax"] == 0x735441434b475541
        status = "DETECTED"
    msrs = raw.raw_capture.msr_snapshot({"expected_lstar": table["native_vfs_syscall_dispatch"] + raw.raw_capture.HIGH}, process.stdout.decode())
    assert combo.verify_linked(record, prepared) == record["binding"]
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
                raw_captures=captured["raw_captures"], selected_returns=captured["selected_returns"],
                unified_routes=len(joined), native_packet_calls=len(joined), native_staging_calls=2 * len(joined),
                immediate_stage_records=4 * len(joined), raw_high32_calls=captured["raw_captures"],
                actual_vector_calls=len(vectors), vector_phases=[row["phase"] for row in vectors],
                raw_evidence=captured, unified_records=joined, events=events, msrs=msrs,
                first_production_model_disagreement=differences[0] if differences else None,
                frames_sha256=sha(frames.read_bytes()), stages_sha256=sha(stages.read_bytes()),
                trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def linux_reference(image, path):
    """Reuse only the actual Linux prefix transport with this workload's final file."""
    previous = combo.pio.scenario.BETA_FINAL
    combo.pio.scenario.BETA_FINAL = BETA_FINAL
    try:
        return combo.linux_reference(image, path)
    finally:
        combo.pio.scenario.BETA_FINAL = previous


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-preadv-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], independent_model_receipts=[],
                  full_linux_acceptance="HOLD", all_target_code_hia=False, general_faultable_user_copy=False,
                  kernel_staging_only=True, original_raw_capture_preserved=True,
                  actual_root_sizes=[224, ARENA, 9024], actual_user_window=[BASE, 4096],
                  stage_in_and_out_arena_bytes=4192, bounded_ram_inodes=2, bounded_fds_and_ofds=8,
                  prefix_high32=combo.PREFIX_HIGH >> 32, suffix_high32=combo.SUFFIX_HIGH >> 32,
                  unchanged_original_guest_profiles=True, actual_compiled_controls=True)
    try:
        identity = transport.identities(args)
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report["original_raw_guard_refusal"] = raw.guard_refusal(out)
        derivations = derive(out)
        report["fixture_derivations"] = derivations
        run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        base, config, production = transport.compile_base(args, out)
        report["native_entry"], report["production_bundle"] = config, production
        functions, libraries, receipts, counts = reference.core_oracles(args.compiler, out / "independent-oracles")
        assert libraries
        report["independent_core_oracles"] = receipts
        sequential_functions, sequential_libraries, sequential_receipts, sequential_counts = sequential_reference.core_oracles(
            args.compiler, out / "independent-sequential-oracles")
        assert sequential_libraries
        report["independent_sequential_core_oracles"] = sequential_receipts
        for case in CASES:
            control = compile_control(args, out, case, production)
            prepared = prepare(case)
            record = transport.link(out, prepared, base, config, production, control)
            report["builds"].append(record)
            roots, receipt = independent_roots(out, record, prepared, functions, sequential_functions)
            report["independent_model_receipts"].append(receipt)
            if case == "ok":
                report["linux_reference"] = linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
                report["linux_reference"].update(post_exec_vector_calls=sum(row[1] in (19, 20, 295, 296) for row in suffix()),
                    post_exec_calls=35, all_post_exec_results_compared_by_identical_elf=True,
                    identical_elf_scattered_bytes_checked=True, invalid_segment_address=0x700000,
                    multi_vector_read_and_write=True, alias_and_descriptor_overlap=True,
                    positive_prefix_read_and_write=True, shared_ofd_cursor_checked=True,
                    independent_ofd_cursor_preserved=True, count_high32_ignored=True,
                    full_r10_offset_preserved=True, pos_h_r8_ignored=raw.raw_capture.SEEDS["r8"],
                    negative_offset_precedes_fd=True, original_offset_overflow_precedes_append=True,
                    mixed_readv_writev_after_preadv=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, roots, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native preadv/pwritev after actual exec " + observed["status"], flush=True)
                (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        altered = {row["path"]: row["after_sha256"] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == transport.identities(args)
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report["observations"] if row["case"] == "ok"]
        report.update(status="PASS", all_inputs_reread=True, guest_runs=len(report["observations"]),
                      actual_exec_publications=len(report["observations"]),
                      positive_raw_captures=sum(row["raw_captures"] for row in positives),
                      positive_unified_routes=sum(row["unified_routes"] for row in positives),
                      positive_vector_calls=sum(row["actual_vector_calls"] for row in positives),
                      normally_returning_wrong_result_detected=2, normally_returning_wrong_scatter_detected=2,
                      independent_core_oracle_calls=counts,
                      independent_sequential_core_oracle_calls=sequential_counts)
    except BaseException as error:
        report["failure"] = dict(type=type(error).__name__, detail=str(error))
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ("compiler", "kernel-compiler-dir", "capture-compiler-dir", "link-views-compiler-dir",
             "link-subviews-compiler-dir", "disjoint-compiler-dir")
    for name in names:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workspace-worker", action="store_true")
    args = parser.parse_args()
    for name in names:
        attr = name.replace("-", "_")
        setattr(args, attr, getattr(args, attr).resolve())
    found = shutil.which(args.qemu)
    assert found, args.qemu
    args.qemu = str(Path(found).resolve())
    if args.qemu_binary:
        args.qemu_binary = args.qemu_binary.resolve()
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
                # Source-bound provider patches live outside the copied runtime
                # directories and remain mandatory build inputs in the worker.
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == digest, name
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_preadv.py"), "--workspace-worker"]
        for name in names:
            command.extend(("--" + name, str(getattr(args, name.replace("-", "_")))))
        command.extend(("--qemu", args.qemu, "--output", str(out / "run")))
        if args.qemu_binary:
            command.extend(("--qemu-binary", str(args.qemu_binary)))
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / "run/report.json").read_bytes())
        assert report["inputs"] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ("live input changed", name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        assert process.returncode == 0 and report["status"] == "PASS"
    keys = ("status", "guest_runs", "positive_raw_captures", "positive_unified_routes",
            "positive_vector_calls", "normally_returning_wrong_result_detected", "normally_returning_wrong_scatter_detected")
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == "__main__":
    main()
