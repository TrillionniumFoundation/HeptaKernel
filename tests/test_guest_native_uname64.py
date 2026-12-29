#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the explicit initial-UTS HIA graph through real CPL3 SYSCALL and IRET."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("native uname guest verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools"), str(ROOT)]
from test_guest_native_syscall_setup import compile_object, run, sha, symbols, text_section
from test_x86_syscall_capture import hardware_events, tools_identity, REGISTERS, CANARIES
from tools import bootstrap_hia_syscall_capture as capture_bootstrap
from tools import bootstrap_hia_kernel as kernel_bootstrap
from tools import bootstrap_hia_user_frame as user_bootstrap
import bootstrap_hia_link_disjoint as disjoint_bootstrap
import build_hia_linux_vfs_dispatch as admission
from hia_link_scalar_support import elf as parse_elf

FIXTURE = "tests/fixtures/uname64_syscall_guest_v1.S"
LINKER = "tests/fixtures/x86_user_frame_return.ld"
SOURCES = (
    ("frame", "src/x86_uname64_frame_v1.hepta", "native_uname64_frame_v1"),
    ("initial-uts", "src/uname64_initial_uts_v1.hepta", "native_uname64_initial_uts_v1"),
    ("publisher", "src/x86_uname64.hepta", "native_uname64"),
)
MASK = (1 << 64) - 1
USER_BASE, USER_GS, USER_RSP = 0x600000, 0x40003FF8, 0x40004087
HIGH_ALIAS = 0xFFFF800000000000
SAVED_WORDS = (14, 13, 8, 9, 10, 11, 7, 6, 5, 3, 2, 1, 0, 12, 4, 18)
EXPECTED_UTS = b"".join(value + bytes(65 - len(value)) for value in
    (b"Linux", b"heptakernel", b"0.1.0-heptakernel", b"HIA native kernel", b"x86_64", b"(none)"))
SCHEMA = "heptakernel.native-uname64-cpl3.v1"


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def cases():
    specs = (
        ("first", 63, USER_BASE, 1, 0x202),
        ("unaligned", 63, USER_BASE + 1, 1, 0x202),
        ("middle", 63, USER_BASE + 2048, 1, 0x202),
        ("last", 63, USER_BASE + 4096 - 390, 1, 0x202),
        ("below-window", 63, USER_BASE - 1, 1, 0x202),
        ("one-byte-overrun", 63, USER_BASE + 4096 - 389, 1, 0x202),
        ("next-unmapped-page", 63, USER_BASE + 4096, 1, 0x202),
        ("null", 63, 0, 1, 0x202),
        ("noncanonical", 63, 0x800000000000, 1, 0x202),
        ("upper-half", 63, 0xFFFF800000000000, 1, 0x202),
        ("wrapping-end", 63, MASK - 100, 1, 0x202),
        ("high-number-word", (1 << 32) | 63, USER_BASE + 64, 1, 0x202),
        ("negative-high-number-word", 0xFFFFFFFF0000003F, USER_BASE + 65, 1, 0x202),
        ("unknown", 64, USER_BASE, 1, 0x202),
        ("unknown-before-pointer", 64, 0, 1, 0x202),
        ("x32", 0x4000003F, USER_BASE, 1, 0x202),
        ("negative-number", MASK, USER_BASE, 1, 0x202),
        ("repeated-direction-flag", 63, USER_BASE + 17, 16, 0x602),
    )
    result = {}
    for name, number, pointer, count, flags in specs:
        wanted = (-38 if number & 0xFFFFFFFF != 63 else
                  -14 if not USER_BASE <= pointer <= USER_BASE + 4096 - 390 else 0)
        result[name] = dict(defines=dict(SC_NR=number, SC_POINTER=pointer,
            SC_EXPECTED=wanted, SC_CALLS=count, SC_FLAGS=flags))
    return result


def frozen_inputs():
    paths = {Path(__file__).resolve(), ROOT / FIXTURE, ROOT / LINKER,
             *(ROOT / path for _, path, _ in SOURCES),
             ROOT / "src/x86_native_syscall_dispatch.hepta",
             ROOT / "src/x86_syscall_setup.hepta",
             ROOT / "compatibility/uname64-initial-v1-abi.json",
             ROOT / "compatibility/hia-toolchain-lock.json",
             ROOT / "compatibility/hia-kernel-toolchain-lock.json",
             ROOT / "compatibility/hia-syscall-capture-toolchain-lock.json",
             ROOT / "compatibility/hia-user-frame-toolchain-lock.json",
             *admission.prelink_input_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.suffix == ".py" and ROOT in path.parents:
                paths.add(path)
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def qualified(profiles):
    return dict(capture=capture_bootstrap.validate_compiler(profiles["capture"]),
                kernel=kernel_bootstrap.validate_compiler(profiles["kernel"]),
                user_frame=user_bootstrap.validate_compiler(profiles["user-frame"]),
                disjoint=disjoint_bootstrap.validate_compiler(profiles["disjoint"]))


def ordinary_objects(out, core, compiler):
    directory = out / "ordinary"
    objects_dir, gate_dir = directory / "objects", directory / "admission"
    objects_dir.mkdir(parents=True)
    gate_dir.mkdir()
    records, compiled = {}, {}
    for name, path, symbol in SOURCES:
        source = (ROOT / path).read_bytes()
        row = admission.strict.compile_twice(compiler, objects_dir, name, source)
        row.update(original_source=path, original_source_sha256=sha(source), exported=symbol)
        compiled[name] = row
        records[name] = dict(object=row["path"], object_sha256=row["object_sha256"], symbol=symbol)
    graph = admission.admit_and_link(core, gate_dir,
        [Path(row["path"]) for row in compiled.values()], exported="native_uname64_frame_v1",
        expected_object_sha256=[row["object_sha256"] for row in compiled.values()])
    assert tuple(graph["prelink"][key] for key in ("objects", "records", "relocations")) == (3, 5, 2)
    return records, dict(objects=compiled, graph=graph)


def transport_objects(out, profiles):
    directory = out / "transport"
    directory.mkdir()
    specs = (
        ("capture", profiles["capture"] / "compiler-rebuilt-2",
         (ROOT / "src/x86_native_syscall_dispatch.hepta").read_bytes(), "native_syscall_capture"),
        ("setup", profiles["kernel"] / "compiler-rebuilt-2",
         (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter-user", profiles["user-frame"] / "compiler-rebuilt-2",
         user_bootstrap.load_overlay().program(), "native_enter_user"),
    )
    records = {name: compile_object(compiler, source, directory / name, alias=symbol)
               for name, compiler, source, symbol in specs}
    lock = json.loads((profiles["capture"] / "report.json").read_bytes())["syscall_capture"]
    assert records["capture"]["raw_object_sha256"] == lock["elf_sha256"]
    return records


def bind(elf_path, image_path, modules):
    """Reconstruct every import relocation and compare all six native .text spans."""
    linked = parse_elf(elf_path.read_bytes())
    final = linked["sections"][".text"]
    assert text_section(image_path) == (final["address"], final["data"])
    table = symbols(elf_path)
    bindings = []
    for name, meta in sorted(modules.items()):
        path = Path(meta["object"])
        raw = path.read_bytes()
        assert sha(raw) == meta["object_sha256"], name
        original = parse_elf(raw)
        source = original["sections"][".text"]
        entry = original["symbols"][meta["symbol"]]
        assert entry["section"] == source["index"]
        base = table[meta["symbol"]] - entry["value"]
        expected = bytearray(source["data"])
        relocations = []
        rel = original["sections"].get(".rela.text", {}).get("data", b"")
        assert len(rel) % 24 == 0
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from("<QQq", rel, at)
            assert info & 0xFFFFFFFF == 4 and addend == -4
            assert 1 <= offset <= len(expected) - 4
            assert expected[offset - 1] == 0xE8 and expected[offset:offset + 4] == bytes(4)
            target_name = original["records"][info >> 32]["name"]
            target = table[target_name]
            displacement = target + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into("<i", expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, target=target,
                                    addend=addend, displacement=displacement))
        index = base - final["address"]
        assert index >= 0 and final["data"][index:index + len(expected)] == bytes(expected), name
        bindings.append(dict(name=name, object_sha256=sha(raw), text_base=base,
            original_text_sha256=sha(source["data"]), linked_text_sha256=sha(expected),
            text_bytes=len(expected), only_declared_rel32_fields_changed=True, relocations=relocations))
    assert len(bindings) == 6
    assert sum(len(row["relocations"]) for row in bindings) == 2
    return table, bindings


def build(out, name, case, modules):
    directory = out / name
    directory.mkdir()
    boot, kernel, image = (directory / item for item in ("observer.o", "kernel.elf", "multiboot.elf"))
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value:#x}" for key, value in case["defines"].items()),
        "-o", boot, ROOT / FIXTURE)
    assembly = run("objdump", "-d", boot).decode()
    assert not re.search(r"\b(?:swapgs|iretq|iretl|iret|sysretq|sysret)\s*$", assembly, re.M)
    assert len(re.findall(r"\bsyscall\s*$", assembly, re.M)) == 1
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", kernel, boot, *(row["object"] for row in modules.values()))
    assert not run("nm", "-u", kernel).strip()
    run("objcopy", "-O", "elf32-i386", kernel, image)
    table, bindings = bind(kernel, image, modules)
    spans = [(table["syscall_top"] - 160, table["syscall_top"], "raw"),
             (table["uname_user"], table["uname_user"] + 4096, "user"),
             (table["uname_workspace"], table["uname_workspace"] + 544, "workspace")]
    spans.sort()
    assert all(0x100000 <= lo < hi < 0x400000 for lo, hi, _ in spans)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert table["uname_user"] % 4096 == 0 and table["syscall_top"] % 16 == 0
    assert table["uname_guard_before"] + 4096 == table["uname_user"]
    assert table["uname_user"] + 4096 == table["uname_guard_after"]
    return dict(name=name, image=str(image), elf=str(kernel), symbols=table, modules=modules,
        image_sha256=sha(image.read_bytes()), elf_sha256=sha(kernel.read_bytes()),
        observer_object=identity(boot), defines=case["defines"], bindings=bindings, owned_spans=spans,
        assembly_swapgs_sites=0, assembly_iret_sites=0, assembly_sysret_sites=0)


def decode(data):
    assert data[:5] == b"UNM01" and len(data) == 25629, ("receipt framing", len(data), data[:16])
    at = 5
    def take(size):
        nonlocal at
        value = data[at:at + size]
        assert len(value) == size
        at += size
        return value
    def words(count):
        return struct.unpack("<" + "Q" * count, take(count * 8))
    record = dict(metadata=words(20), raw_frame=words(20), state=words(1024),
                  user=words(512), observed=words(20), guards=words(3))
    record.update(uname=take(4096), workspace=take(544), before=take(4096), after=take(4096))
    assert at == len(data)
    return record


def expected_frame(case, image):
    definitions = case["defines"]
    registers = list(CANARIES)
    registers[4] = definitions["SC_FLAGS"]
    registers[9] = definitions["SC_POINTER"]
    registers[12] = 0x40000000 + image["symbols"]["user_after"] - image["symbols"]["user_page"]
    registers[14] = definitions["SC_NR"]
    return tuple(registers) + (registers[12], 0x43, registers[4], USER_RSP, 0x3B)


def check_case(record, events, case, image, *, shortened=False):
    """Independent full-byte oracle; no native response determines expected output."""
    assert len(events) == 1, events
    event = events[0]
    meta, state, user = record["metadata"], record["state"], record["user"]
    table, definitions = image["symbols"], case["defines"]
    captured = expected_frame(case, image)
    wanted = (-38 if definitions["SC_NR"] & 0xFFFFFFFF != 63 else
              -14 if not USER_BASE <= definitions["SC_POINTER"] <= USER_BASE + 4096 - 390 else 0)
    assert wanted == definitions["SC_EXPECTED"]
    returned = list(captured)
    returned[14] = wanted & MASK
    returned = tuple(returned)
    assert record["raw_frame"] == returned
    assert meta[:2] == (event["vector"], event["error"]) == (6, 0)
    observed = record["observed"]
    assert observed[:15] == tuple(event["registers"][reg] for reg in REGISTERS)
    assert observed[15:17] == (event["rip"], event["cs"])
    assert observed[18] == event["registers"]["rsp"]
    assert (observed[17] ^ event["rflags"]) & ~0x10000 == 0
    expected_done = 0x40000000 + table["user_done"] - table["user_page"]
    assert (event["vector"], event["cpl"], event["cs"], event["rip"]) == (6, 3, 0x43, expected_done)
    assert observed[18:] == (0x40003000, 0x3B)
    assert meta[3:8] == (0x18, 0, USER_GS, table["gs_descriptor"], 0x4B)
    assert meta[8] == 0x0030000800000000 and meta[9] == 0x200
    assert meta[10] == meta[15] == table["native_syscall_capture"] + HIGH_ALIAS
    assert meta[11] == 0xD01 and meta[12] & 0x10000 == 0
    assert meta[13:15] == (table["gs_descriptor"], table["syscall_top"])
    assert meta[16:20] == (captured[15], expected_done, USER_GS, 2)
    assert record["guards"] == (0xA5A5A5A5A5A5A5A5,) * 3
    assert record["before"] == bytes([0x5A]) * 4096 and record["after"] == bytes([0xC3]) * 4096

    count = definitions["SC_CALLS"]
    expected_state = [0] * 1024
    expected_state[0] = table["native_syscall_callback"]
    expected_state[1] = expected_state[7] = table["syscall_top"]
    expected_state[2] = count
    for index in range(count):
        expected_state[32 + index * 20:52 + index * 20] = captured
        expected_state[512 + index * 20:532 + index * 20] = returned
    assert state == tuple(expected_state), "capture/return log or descriptor differs"
    workspace = bytearray([0xC7] * 544)
    workspace[:128] = struct.pack("<16Q", *(captured[index] for index in SAVED_WORDS))
    struct.pack_into("<2Q", workspace, 128, 1, wanted & MASK)
    workspace[144:534] = EXPECTED_UTS
    assert record["workspace"] == bytes(workspace), "complete workspace differs"

    expected_output = bytearray([0xA5] * 4096)
    payload = bytearray(EXPECTED_UTS)
    if shortened:
        assert wanted == 0
        for index in (64, 129, 194, 259, 324, 389):
            payload[index] = 0xA5
    if wanted == 0:
        offset = definitions["SC_POINTER"] - USER_BASE
        expected_output[offset:offset + 390] = payload
    assert record["uname"] == bytes(expected_output), "complete output page differs"
    expected_user = bytearray(4096)
    for offset, value in ((0, count), (8, 0x6EADBEEF), (16, 0x6EADBEEF),
                          (24, 0x4B), (32, 0x4B), (64, captured[17]), (72, USER_RSP)):
        struct.pack_into("<Q", expected_user, offset, value)
    struct.pack_into("<15Q", expected_user, 128, *returned[:15])
    if wanted == 0:
        expected_user[512:902] = payload
    assert struct.pack("<512Q", *user) == bytes(expected_user), "complete CPL3 observation page differs"
    return dict(actual_cpl3_syscalls=count, native_returns=count, expected_result=wanted,
        captured_frame_sha256=sha(struct.pack("<20Q", *captured)),
        returned_frame_sha256=sha(struct.pack("<20Q", *returned)),
        output_page_sha256=sha(record["uname"]), workspace_sha256=sha(record["workspace"]),
        cpl3_readback_bytes=390 if wanted == 0 else 0, all_390_bytes_observed_from_cpl3=wanted == 0,
        all_nonresult_frame_fields_preserved=True, all_output_bytes_compared=True,
        full_physical_guards_unchanged=True, unmapped_user_stack=True,
        actual_user_gs_restored=True, completed_cpl3_rip=event["rip"],
        hardware_event=event)


def check_control(record, events, case, image):
    try:
        check_case(record, events, case, image)
    except AssertionError as error:
        refusal = str(error)
    else:
        raise AssertionError("Independent unchanged observer accepted shortened HIA publication")
    assert refusal == "complete output page differs", refusal
    result = check_case(record, events, case, image, shortened=True)
    offset = case["defines"]["SC_POINTER"] - USER_BASE
    observed = record["uname"][offset:offset + 390]
    mismatch = [index for index, (a, b) in enumerate(zip(observed, EXPECTED_UTS)) if a != b]
    assert mismatch == [64, 129, 194, 259, 324, 389]
    return dict(**result, independent_oracle_refused=True, refusal=refusal,
                differing_uts_offsets=mismatch, source_mutant_executed=True,
                compiler_or_guest_binary_patched=False)


def observe(qemu, out, name, board, case, image, *, control=False):
    directory = out / name
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    assert sha(Path(image["image"]).read_bytes()) == image["image_sha256"]
    assert sha(Path(image["elf"]).read_bytes()) == image["elf_sha256"]
    assert bind(Path(image["elf"]), Path(image["image"]), image["modules"])[1] == image["bindings"]
    command = [qemu, "-accel", "tcg", "-machine", board, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(debug),
               "-kernel", image["image"], "-d", "int", "-D", str(trace)]
    try:
        result = subprocess.run(command, capture_output=True, timeout=30)
        process = dict(command=command, returncode=result.returncode,
                       stdout_sha256=sha(result.stdout), stderr_sha256=sha(result.stderr))
        (directory / (board + ".stdout")).write_bytes(result.stdout)
        (directory / (board + ".stderr")).write_bytes(result.stderr)
    except subprocess.TimeoutExpired as error:
        process = dict(command=command, returncode=None, status="TIMEOUT_FAILURE")
        (directory / (board + ".stdout")).write_bytes(error.stdout or b"")
        (directory / (board + ".stderr")).write_bytes(error.stderr or b"")
        save(directory / (board + ".process.json"), process)
        raise
    save(directory / (board + ".process.json"), process)
    assert result.returncode == 33, (name, board, process, result.stderr.decode(errors="replace"))
    assert not result.stdout and not result.stderr, (name, board, result.stdout, result.stderr)
    record, events = decode(debug.read_bytes()), hardware_events(trace.read_text())
    evidence = (check_control if control else check_case)(record, events, case, image)
    assert bind(Path(image["elf"]), Path(image["image"]), image["modules"])[1] == image["bindings"]
    assert sha(Path(image["image"]).read_bytes()) == image["image_sha256"]
    assert sha(Path(image["elf"]).read_bytes()) == image["elf_sha256"]
    files = {suffix: identity(directory / (board + "." + suffix))
             for suffix in ("frames", "trace", "stdout", "stderr", "process.json")}
    return dict(name=name, board=board, status="DETECTED" if control else "PASS",
                exit_code=result.returncode, command=command, files=files, evidence=evidence)


def shortened_publisher(out, core, compiler, modules):
    directory = out / "shortened-publisher"
    directory.mkdir()
    original = (ROOT / "src/x86_uname64.hepta").read_bytes()
    old, new = b'width:u64 = const() {"value":65}', b'width:u64 = const() {"value":64}'
    assert original.count(old) == 1
    changed = original.replace(old, new)
    row = admission.strict.compile_twice(compiler, directory, "shortened", changed)
    assert row["object_sha256"] != modules["publisher"]["object_sha256"]
    changed_modules = dict(modules)
    changed_modules["publisher"] = dict(object=row["path"], object_sha256=row["object_sha256"],
                                        symbol="native_uname64")
    gate = directory / "admission"
    gate.mkdir()
    ordinary = [changed_modules[name] for name, _, _ in SOURCES]
    graph = admission.admit_and_link(core, gate, [Path(item["object"]) for item in ordinary],
        exported="native_uname64_frame_v1",
        expected_object_sha256=[item["object_sha256"] for item in ordinary])
    assert tuple(graph["prelink"][key] for key in ("objects", "records", "relocations")) == (3, 5, 2)
    return changed_modules, dict(compiled=row, graph=graph,
        original_source_sha256=sha(original), mutated_source_sha256=sha(changed),
        exact_source_replacement=dict(before=old.decode(), after=new.decode(), occurrences=1),
        compiler_or_guest_binary_patched=False)


def replay(report_path):
    report_path = report_path.resolve()
    report = json.loads(report_path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    original = report["output"]
    def rebase(value):
        if isinstance(value, str) and value.startswith(original + "/"):
            return str(report_path.parent) + value[len(original):]
        if isinstance(value, list):
            return [rebase(item) for item in value]
        if isinstance(value, dict):
            return {key: rebase(item) for key, item in value.items()}
        return value
    report = rebase(report)
    for relative, digest in report["frozen_inputs"].items():
        frozen = report_path.parent / "inputs" / relative
        assert sha(frozen.read_bytes()) == digest, relative
        live = ROOT / relative
        assert live.is_file() and sha(live.read_bytes()) == digest, ("replay input differs", relative)
    expected = cases()
    assert {(row["name"], row["board"]) for row in report["observations"]} == {
        (name, board) for name in expected for board in ("pc", "q35")}
    assert len(report["observations"]) == 36 and len(report["controls"]) == 1
    rows = [(row, expected[row["name"]], False) for row in report["observations"]]
    control = report["controls"][0]
    assert len(control["runs"]) == 2 and {row["board"] for row in control["runs"]} == {"pc", "q35"}
    rows.extend((row, expected["first"], True) for row in control["runs"])
    for row, case, is_control in rows:
        image = report["images"][row["name"]]
        assert image["defines"] == case["defines"]
        assert sha(Path(image["elf"]).read_bytes()) == image["elf_sha256"]
        assert sha(Path(image["image"]).read_bytes()) == image["image_sha256"]
        assert bind(Path(image["elf"]), Path(image["image"]), image["modules"])[1] == image["bindings"]
        assert identity(image["observer_object"]["path"]) == image["observer_object"]
        for item in row["files"].values():
            assert identity(item["path"]) == item
        process = json.loads(Path(row["files"]["process.json"]["path"]).read_bytes())
        assert process["returncode"] == row["exit_code"] == 33
        assert rebase(process["command"]) == row["command"]
        for stream in ("stdout", "stderr"):
            assert process[stream + "_sha256"] == row["files"][stream]["sha256"] == sha(b"")
        record = decode(Path(row["files"]["frames"]["path"]).read_bytes())
        events = hardware_events(Path(row["files"]["trace"]["path"]).read_text())
        actual = (check_control if is_control else check_case)(record, events, case, image)
        assert actual == row["evidence"]
    count = sum(row["evidence"]["actual_cpl3_syscalls"] for row in report["observations"])
    returns = sum(row["evidence"]["native_returns"] for row in report["observations"])
    assert count == returns == report["native_captures"] == report["native_returns"] == 66
    assert report["guest_runs"] == len(rows) == 38
    assert report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD"
    return dict(status="PASS", guest_runs=38, native_captures=count, native_returns=returns,
                shortened_copy_controls=2, new_native_calls=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path)
    for profile in ("kernel", "capture", "user-frame", "disjoint"):
        parser.add_argument("--" + profile + "-compiler-dir", type=Path)
    parser.add_argument("--qemu")
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        print(json.dumps(replay(args.replay), sort_keys=True))
        return
    assert args.compiler and args.output and args.qemu
    profiles = {name: getattr(args, name.replace("-", "_") + "_compiler_dir")
                for name in ("kernel", "capture", "user-frame", "disjoint")}
    assert all(profiles.values())
    profiles = {name: path.resolve() for name, path in profiles.items()}
    core, out = args.compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(out), observations=[], controls=[], images={},
        default_runtime_adopted=False, all_target_code_hia=False, full_linux_acceptance="HOLD",
        physical_hardware_execution=False,
        scope="Explicit single-owner 4096-byte window; assembly boot/observation transport")
    try:
        qualifications = qualified(profiles)
        assert sha(core.read_bytes()) == json.loads(
            (ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        executables = tools_identity(args.qemu, args.qemu_binary)
        executables["core-compiler"] = identity(core)
        executables["disjoint-compiler"] = identity(profiles["disjoint"] / "compiler-rebuilt-2")
        inputs = frozen_inputs()
        report.update(compiler_identities=qualifications, tools=executables, frozen_inputs=inputs,
                      source_commit=run("git", "-C", ROOT, "rev-parse", "HEAD").decode().strip())
        for relative, digest in inputs.items():
            source = (ROOT / relative).read_bytes()
            assert sha(source) == digest
            target = out / "inputs" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source)
        save(out / "report.json", report)
        ordinary, report["ordinary"] = ordinary_objects(out, core,
            profiles["disjoint"] / "compiler-rebuilt-2")
        transport = transport_objects(out, profiles)
        modules = {**ordinary, **transport}
        report["transport"] = transport
        chosen = cases()
        for name, case in chosen.items():
            image = build(out, name, case, modules)
            report["images"][name] = image
            for board in ("pc", "q35"):
                row = observe(args.qemu, out, name, board, case, image)
                report["observations"].append(row)
                save(out / "report.json", report)
                print(name + "/" + board + ": PASS", flush=True)
        changed, control = shortened_publisher(out, core,
            profiles["disjoint"] / "compiler-rebuilt-2", modules)
        label, case = "control-short-field", chosen["first"]
        image = build(out, label, case, changed)
        report["images"][label] = image
        control.update(name=label, status="DETECTED", runs=[])
        report["controls"].append(control)
        for board in ("pc", "q35"):
            control["runs"].append(observe(args.qemu, out, label, board, case, image, control=True))
            save(out / "report.json", report)
            print(label + "/" + board + ": DETECTED", flush=True)
        assert frozen_inputs() == inputs, "A direct or indirect project input changed"
        assert qualified(profiles) == qualifications, "A qualified compiler changed"
        actual_tools = tools_identity(args.qemu, args.qemu_binary)
        actual_tools["core-compiler"] = identity(core)
        actual_tools["disjoint-compiler"] = identity(profiles["disjoint"] / "compiler-rebuilt-2")
        assert actual_tools == executables
        count = sum(row["evidence"]["actual_cpl3_syscalls"] for row in report["observations"])
        returns = sum(row["evidence"]["native_returns"] for row in report["observations"])
        assert len(report["observations"]) == 36 and count == returns == 66
        report.update(status="PASS", guest_runs=38, native_captures=count, native_returns=returns,
                      negative_control_native_calls=2, all_inputs_reread=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save(out / "report.json", report)
    print(json.dumps({key: report[key] for key in
                      ("status", "guest_runs", "native_captures", "native_returns")}), flush=True)


if __name__ == "__main__":
    main()
