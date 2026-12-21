#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise full bridge words through the exact production callback suffix.

All inputs are ordinary allocated host buffers. The test covers high-half
bridge results whose low word selects the normal path, including the actual
assembly adapter, HIA dispatcher, original finish provider and ordinary RET.
No privileged operations, frame bridge, architectural user return or guest run.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Callback bridge-word verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import test_disk_init_callback_finish_transport as transport
from hia_object_snapshot import sealed_objects, verify_originals

native, runtime = transport.native, transport.runtime
SCHEMA = "heptakernel.disk-init-callback-dispatch-bridge-words.v1"
MASK = (1 << 64) - 1
GUARD = bytes([0xA7]) * 32
UPPER = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
LOWER = (0, 16, 1, 17, 0xFFFFFFFF)
RESULTS = (0, 1 << 32, MASK)
COUNTS = (0, MASK)


def expected(bridge, frame_address, frame, before):
    """Original EAX branch semantics and the documented finish record layout."""
    low = bridge % (1 << 32)
    if low == 16:
        return 16, 0, 0, 1, before
    if low != 0:
        return bridge, 1, bridge, 0, before
    after = bytearray(before)
    struct.pack_into("<Q", after, 16, 11)
    struct.pack_into("<Q", after, 40,
                     (struct.unpack_from("<Q", before, 40)[0] + 1) % (1 << 64))
    after[112:120] = frame[112:120]
    struct.pack_into("<Q", after, 200, frame_address)
    return frame_address, 0, 0, 0, bytes(after)


def validate(row):
    before = bytes.fromhex(row["runtime_before"])
    frame = bytes.fromhex(row["frame_before"])
    assert len(before) == 512 and len(frame) == 160
    assert struct.unpack_from("<Q", before, 40)[0] == row["initial_completion_count"]
    assert struct.unpack_from("<Q", frame, 112)[0] == row["syscall_result"]
    wanted = expected(row["bridge_status"], row["frame_address"], frame, before)
    assert tuple(row[name] for name in ("returned", "fatal", "fatal_status", "exited")) == wanted[:4]
    assert bytes.fromhex(row["runtime_allocation_after"]) == GUARD + wanted[4] + GUARD
    assert bytes.fromhex(row["frame_allocation_after"]) == GUARD + frame + GUARD


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", native_dispatcher_entries=0,
                  ordinary_host_only=True, frame_bridge_calls=0, privileged_calls=0,
                  guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        native_report = Path(native_report).resolve()
        report_bytes = native_report.read_bytes()
        part = json.loads(report_bytes)
        native.verify(part)
        graph_rows = {native.EXPORT: part["caller"], **part["providers"]}
        assert set(graph_rows) == {native.EXPORT, native.PROVIDER}
        assert part["native_object_count"] == 2
        assert runtime.native.EXPORTS["callback_dispatch"] == native.EXPORT
        source_files = set(native.source_paths()) | {
            Path(__file__).resolve(), Path(transport.__file__).resolve(),
            Path(runtime.__file__).resolve(), runtime.BOOT,
            Path(runtime.boot_author.__file__).resolve(), runtime.boot_author.ORIGINAL,
        }
        sources = {str(p.relative_to(ROOT)): native.identity(p) for p in sorted(source_files)}
        for name in sources:
            saved = output / "inputs" / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes((ROOT / name).read_bytes())
        raw = transport.fixture_source()
        source, observer, library = (output / "transport.S", output / "transport.o", output / "transport.so")
        source.write_bytes(raw)
        commands = []

        def command(label, argv, pass_fds=()):
            process = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            (output / (label + ".stdout")).write_bytes(process.stdout)
            (output / (label + ".stderr")).write_bytes(process.stderr)
            commands.append(dict(argv=list(map(str, argv)), returncode=process.returncode))
            assert process.returncode == 0, process.stderr.decode(errors="replace")

        command("assemble", ["cc", "-m64", "-c", "-fPIC", "-nostdlib", str(source), "-o", str(observer)])
        paths = [observer, *map(Path, part["graph"]["object_paths"])]
        hashes = [native.sha(observer.read_bytes()), *part["graph"]["object_sha256"]]
        with sealed_objects(paths, hashes) as sealed:
            command("link", ["ld", "-shared", "-Bsymbolic", "--no-undefined", "-z", "noexecstack",
                             "-o", str(library), *sealed["paths"]], sealed["descriptors"])
            verify_originals(paths, sealed["payloads"])
        parsed = runtime.elf(library.read_bytes())
        symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
        binding = runtime.callback_dispatch_binding(library, library, symbols)
        graph_binding = native.text_bindings(graph_rows, library)
        subject = C.CDLL(str(library))
        entry = subject.callback_finish_transport_invoke
        entry.argtypes, entry.restype = [C.c_void_p, C.c_uint64], C.c_uint64
        text = parsed["sections"][".text"]
        base = C.cast(entry, C.c_void_p).value - symbols["callback_finish_transport_invoke"]

        def loaded_text():
            assert C.string_at(base + text["address"], text["size"]) == text["data"]

        loaded_text()
        runtime_root = (C.c_ubyte * 576).in_dll(subject, "transport_runtime_backing")
        frame_root = (C.c_ubyte * 224).in_dll(subject, "transport_frame_backing")
        fatal = C.c_uint64.in_dll(subject, "transport_fatal")
        fatal_status = C.c_uint64.in_dll(subject, "transport_fatal_status")
        exited = C.c_uint64.in_dll(subject, "transport_exit")
        frame_address = C.addressof(frame_root) + len(GUARD)
        rows, categories = [], dict(normal=0, terminal=0, refusal=0)
        for upper in UPPER:
            for lower in LOWER:
                bridge = (upper << 32) | lower
                for result in RESULTS:
                    for count in COUNTS:
                        seed = struct.pack("<QQQ", bridge, result, count)
                        dirty = hashlib.shake_256(b"callback-bridge-words-v1" + seed).digest(672)
                        before, frame = bytearray(dirty[:512]), bytearray(dirty[512:])
                        struct.pack_into("<Q", before, 40, count)
                        struct.pack_into("<Q", frame, 112, result)
                        C.memmove(C.addressof(runtime_root), GUARD + before + GUARD, 576)
                        C.memmove(C.addressof(frame_root), GUARD + frame + GUARD, 224)
                        fatal.value = fatal_status.value = exited.value = 0
                        returned = entry(frame_address, bridge)
                        report["native_dispatcher_entries"] += 1
                        row = dict(index=len(rows), bridge_status=bridge, frame_address=frame_address,
                                   syscall_result=result, initial_completion_count=count,
                                   returned=returned, fatal=fatal.value, fatal_status=fatal_status.value,
                                   exited=exited.value, runtime_before=bytes(before).hex(),
                                   frame_before=bytes(frame).hex(),
                                   runtime_allocation_after=bytes(runtime_root).hex(),
                                   frame_allocation_after=bytes(frame_root).hex())
                        rows.append(row)
                        validate(row)
                        categories["normal" if lower == 0 else "terminal" if lower == 16 else "refusal"] += 1
        assert report["native_dispatcher_entries"] == len(rows) == 150
        assert categories == dict(normal=30, terminal=30, refusal=90)
        assert sum(row["bridge_status"] != 0 and row["bridge_status"] % (1 << 32) == 0 for row in rows) == 24
        loaded_text()
        native.verify(part)
        assert native_report.read_bytes() == report_bytes and transport.fixture_source() == raw
        for name, identity in sources.items():
            assert native.identity(ROOT / name) == identity
            assert (output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
        native.write_json(output / "observations.json", rows)
        report.update(status="PASS", native_report=native.identity(native_report), source_inputs=sources,
                      categories=categories, high_half_normal_returns=24,
                      normal_finish_entries_by_bound_control_flow=30,
                      provider_instructions_independently_traced=False,
                      library=native.identity(library), native_graph=graph_rows,
                      native_text_binding=graph_binding, production_transport_binding=binding,
                      complete_loaded_text_bytes=text["size"], complete_loaded_text_sha256=native.sha(text["data"]),
                      complete_loaded_text_unchanged=True, commands=commands,
                      compared_payload_bytes=150 * 672, compared_guard_bytes=150 * 128,
                      observations=native.identity(output / "observations.json"))
        report["artifacts"] = {str(p.relative_to(output)): native.identity(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p.name != "report.json" and not p.is_relative_to(output / "inputs")}
    except BaseException as error:
        report.update(error=repr(error))
        raise
    finally:
        native.write_json(output / "report.json", report)
    return report


def verify_saved(path):
    path = Path(path).resolve()
    report = json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    for name, identity in report["source_inputs"].items():
        assert native.identity(ROOT / name) == identity
        assert (path.parent / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for name, identity in report["artifacts"].items():
        assert native.identity(path.parent / name) == identity
    assert native.identity(report["native_report"]["path"]) == report["native_report"]
    native.verify(json.loads(Path(report["native_report"]["path"]).read_bytes()))
    rows = json.loads((path.parent / "observations.json").read_bytes())
    assert len(rows) == report["native_dispatcher_entries"] == 150
    combinations = [((upper << 32) | lower, result, count)
                    for upper in UPPER for lower in LOWER for result in RESULTS for count in COUNTS]
    categories = dict(normal=0, terminal=0, refusal=0)
    for index, (row, inputs) in enumerate(zip(rows, combinations, strict=True)):
        assert row["index"] == index
        assert (row["bridge_status"], row["syscall_result"], row["initial_completion_count"]) == inputs
        validate(row)
        low = row["bridge_status"] % (1 << 32)
        categories["normal" if low == 0 else "terminal" if low == 16 else "refusal"] += 1
    assert categories == report["categories"] == dict(normal=30, terminal=30, refusal=90)
    assert report["high_half_normal_returns"] == 24
    assert sum(row["bridge_status"] != 0 and row["bridge_status"] % (1 << 32) == 0 for row in rows) == 24
    return dict(status="SAVED_REPLAY_PASS", rechecked_observations=len(rows),
                native_dispatcher_entries=0, privileged_calls=0, guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--native-report", type=Path)
    group.add_argument("--verify-saved", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.verify_saved:
        assert args.output is None
        result = verify_saved(args.verify_saved)
    else:
        assert args.output is not None
        result = run(args.native_report, args.output)
    print(json.dumps({key: result[key] for key in (
        "status", "native_dispatcher_entries", "high_half_normal_returns", "categories",
        "rechecked_observations", "privileged_calls", "guest_executions") if key in result}, sort_keys=True))


if __name__ == "__main__":
    main()
