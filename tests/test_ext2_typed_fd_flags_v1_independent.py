#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent descriptor-local laws over a natively initialized eight-FD owner.

No candidate oracle is imported. The old image/context helpers supply initial
bytes only. Expected F_SETFD/F_GETFD effects follow the public descriptor-bit
contract, and separate owned copies establish sequential commutativity.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import itertools
import json
import lzma
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
MASK = (1 << 64) - 1
CONTEXT, OUTPUT = 1336192, 4096
ROWS, STATE, STATE_BYTES, MIRROR, REPLY = 192, 704, 8992, 9696, 18688
INIT = "native_ext2_dir_fd_init"
OPEN = "native_ext2_regular_fd_open_v1"
DISPATCH = "native_ext2_dir_fd_dispatch"
SCHEMA = "heptakernel.ext2-typed-fd-flags-v1-independent.v1"
LOADER = "tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py"
LOADER_SHA = "f9eb3d4874b9be6093a9ee84bf7473dc02cf5527fb3d2ba9691638a2fff07bfd"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def word(raw, at=0):
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value & MASK)


def request(raw, nr=72, fd=0, command=2, argument=0):
    result = bytearray(raw)
    for at, value in ((0, nr), (24, fd), (32, command), (40, argument), (48, 0)):
        put(result, at, value)
    return bytes(result)


class Allocation:
    def __init__(self, body, alignment, label, native):
        self.length, self.offset, self.label = len(body), 64 + alignment, label
        size = self.offset + max(1, len(body)) + 64
        pattern = bytes((i * 37 + 19) & 255 for i in range(256))
        raw = (pattern * ((size + 255) // 256))[:size]
        self.native = native
        if native:
            self.memory = C.create_string_buffer(raw, size)
            self.pointer = C.addressof(self.memory) + self.offset
            assert self.pointer % 8 == alignment
        else:
            self.memory = bytearray(raw)
        self.write(body)

    def complete(self):
        return self.memory.raw if self.native else bytes(self.memory)

    def replace(self, raw):
        assert len(raw) == len(self.complete())
        if self.native:
            C.memmove(C.addressof(self.memory), raw, len(raw))
        else:
            self.memory[:] = raw

    def body(self):
        return self.complete()[self.offset:self.offset + self.length]

    def write(self, body):
        assert len(body) == self.length
        if self.native:
            if body:
                C.memmove(self.pointer, body, len(body))
        else:
            self.memory[self.offset:self.offset + self.length] = body


class Blobs:
    def __init__(self, path, create=False):
        self.path = Path(path)
        if create:
            self.path.mkdir()

    def put(self, raw):
        digest = sha(raw)
        path = self.path / (digest + ".xz")
        if not path.exists():
            path.write_bytes(lzma.compress(raw, preset=0))
        return {"bytes": len(raw), "sha256": digest}

    def get(self, row):
        raw = lzma.decompress((self.path / (row["sha256"] + ".xz")).read_bytes())
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
        return raw


class Driver:
    def __init__(self, store, executable, *, functions=None, text_check=None, journal=None, rows=None):
        self.store, self.executable = store, executable
        self.functions, self.text_check, self.journal = functions, text_check, journal
        self.rows = [] if rows is None else rows
        self.native = functions is not None
        self.index = 0
        self.native_call_attempts = 0

    def invoke(self, label, entry, allocations):
        before = [item.complete() for item in allocations]
        descriptor = [{"label": item.label, "offset": item.offset, "length": item.length}
                      for item in allocations]
        if self.native:
            assert self.text_check() == self.executable
            arguments = [value for item in allocations for value in (item.pointer, item.length)]
            function = self.functions[entry]
            self.native_call_attempts += 1
            code = int(function(*arguments))
            after = [item.complete() for item in allocations]
            row = {"index": self.index, "label": label, "entry": entry, "return": code,
                   "executable_before": self.executable, "executable_after": self.text_check(),
                   "allocations": [{**meta, "before": self.store.put(first), "after": self.store.put(last)}
                                   for meta, first, last in zip(descriptor, before, after)]}
            self.rows.append(row)
            self.journal.write(json.dumps(row, sort_keys=True) + "\n")
            self.journal.flush()
        else:
            assert self.index < len(self.rows)
            row = self.rows[self.index]
            assert (row["index"], row["label"], row["entry"]) == (self.index, label, entry)
            assert len(row["allocations"]) == 3
            for item, meta, first, saved in zip(allocations, descriptor, before, row["allocations"]):
                assert {key: saved[key] for key in meta} == meta
                assert self.store.get(saved["before"]) == first, (label, item.label, "input")
                item.replace(self.store.get(saved["after"]))
            code = row["return"]
            after = [item.complete() for item in allocations]
        assert row["executable_before"] == row["executable_after"] == self.executable
        for item, first, last in zip(allocations, before, after):
            assert first[:item.offset] == last[:item.offset]
            assert first[item.offset + item.length:] == last[item.offset + item.length:]
        self.index += 1
        return code


class Owner:
    def __init__(self, driver, bodies, name, alignment=3):
        self.driver, self.name = driver, name
        self.allocations = [Allocation(body, (alignment + index) % 8, name + "/" + key, driver.native)
                            for index, (key, body) in enumerate(zip(("image", "context", "output"), bodies))]

    def snapshot(self):
        return tuple(item.body() for item in self.allocations)

    def flags(self, fd):
        return word(self.allocations[1].body(), STATE + 256 + fd * 16 + 8)

    def call(self, label, entry, expected, patch=None, mode=None):
        if patch is not None:
            self.allocations[1].write(request(self.allocations[1].body(), **patch))
        before = self.snapshot()
        code = self.driver.invoke(self.name + "/" + label, entry, self.allocations)
        after = self.snapshot()
        assert code == (expected & MASK), (label, code, expected)
        assert before[0] == after[0] and before[2] == after[2], (label, "image/output")
        if mode in ("set", "get"):
            predicted = bytearray(before[1])
            fd = word(predicted, 24) & 0xffffffff
            if mode == "set":
                flag = word(predicted, 40) & 1
                for base in (STATE, MIRROR):
                    put(predicted, base + 256 + 16 * fd + 8, flag)
            predicted[REPLY:REPLY + 96] = struct.pack("<Q", expected & MASK) + bytes(88)
            assert bytes(predicted) == after[1], (label, "descriptor-local effect")
        elif mode == "unchanged":
            assert before[1] == after[1], (label, "refusal mutation")
        return after

    def set(self, fd, value, label, *, raw_fd=None, command=2):
        return self.call(label, DISPATCH, 0,
                         {"fd": fd if raw_fd is None else raw_fd, "command": command, "argument": value}, "set")

    def get(self, fd, label, *, raw_fd=None, command=1):
        value = self.flags(fd)
        return self.call(label, DISPATCH, value,
                         {"fd": fd if raw_fd is None else raw_fd, "command": command}, "get")


def campaign(driver):
    import ext2_regular_read_owner_v1_cases as fixtures
    import ext2_dir_fd_owner_reference as initial_bytes
    fixture = fixtures.fixture(1024)
    output = bytes((i * 73 + 211) & 255 for i in range(OUTPUT))
    owner = Owner(driver, (fixture["image"], initial_bytes.context(), output), "retained")
    owner.call("initialize", INIT, 0)
    owner.call("open", OPEN, 0, {"nr": MASK, "fd": fixture["inode"], "command": 0})
    for fd in range(1, 8):
        owner.call("duplicate-" + str(fd), DISPATCH, fd, {"nr": 32})
    context = owner.snapshot()[1]
    assert all(word(context, STATE + fd * 32 + 8) == 1 for fd in range(8))
    assert word(context, STATE + 384 + 40) == 8
    assert context[STATE:STATE + STATE_BYTES] == context[MIRROR:MIRROR + STATE_BYTES]
    assert word(context, ROWS) == 3

    for bit in range(64):
        fd = (bit * 5 + 3) % 8
        owner.set(fd, 1 << bit, "argument-bit-" + str(bit))
        owner.get(fd, "argument-readback-" + str(bit))
    for bit in range(32, 64):
        fd = (bit * 3) % 8
        owner.set(fd, bit & 1, "fd-upper-bit-" + str(bit), raw_fd=fd | (1 << bit))
        owner.get(fd, "fd-upper-readback-" + str(bit), raw_fd=fd | (1 << bit))
        owner.set(fd, (bit + 1) & 1, "command-upper-bit-" + str(bit), command=2 | (1 << bit))
        owner.get(fd, "command-upper-readback-" + str(bit), command=1 | (1 << bit))

    baseline = owner.snapshot()
    pairs = []
    for first, second in itertools.combinations(range(8), 2):
        left = Owner(driver, baseline, f"pair-{first}-{second}-forward", (first + second) % 8)
        right = Owner(driver, baseline, f"pair-{first}-{second}-reverse", (first + second + 3) % 8)
        a, b = 1 - left.flags(first), 1 - left.flags(second)
        left.set(first, a, "first")
        left.set(second, b, "second")
        right.set(second, b, "second")
        right.set(first, a, "first")
        left_final, right_final = left.snapshot(), right.snapshot()
        assert left_final[0] == right_final[0] and left_final[2] == right_final[2]
        assert left_final[1][128:] == right_final[1][128:]
        pairs.append({"fds": [first, second], "normalized_context_sha256": sha(left_final[1][128:])})

    for fd in range(8):
        first = owner.set(fd, fd & 1, "idempotent-first-" + str(fd))
        second = owner.set(fd, fd & 1, "idempotent-repeat-" + str(fd))
        assert first == second

    saturated = bytearray(owner.snapshot()[1])
    for fd in range(8):
        put(saturated, STATE + fd * 32, MASK)
        put(saturated, STATE + 256 + fd * 16, MASK)
    put(saturated, STATE + 384, MASK)
    put(saturated, ROWS + 8, MASK)
    saturated[MIRROR:MIRROR + STATE_BYTES] = saturated[STATE:STATE + STATE_BYTES]
    terminal = Owner(driver, (baseline[0], bytes(saturated), baseline[2]), "saturated-generations", 7)
    for fd in range(8):
        terminal.set(fd, 1 - terminal.flags(fd), "set-" + str(fd))
        terminal.get(fd, "get-" + str(fd))

    for fd in (8, 0xffffffff, 0x80000000, MASK):
        for command in (0, 1, 2):
            owner.call(f"bad-fd-{fd}-{command}", DISPATCH, -9,
                       {"fd": fd, "command": command, "argument": MASK}, "unchanged")
    for command in (0, 3, 4, 0xffffffff, MASK):
        owner.call("unsupported-command-" + str(command), DISPATCH, -95,
                   {"fd": 7, "command": command, "argument": MASK}, "unchanged")
    for nr in ((1 << 32) | 72, (1 << 63) | 72, MASK):
        owner.call("full-syscall-number-" + str(nr), DISPATCH, -38,
                   {"nr": nr, "fd": 7, "argument": 1}, "unchanged")
    corrupt = bytearray(owner.snapshot()[1])
    corrupt[MIRROR + 200] ^= 1
    refused = Owner(driver, (baseline[0], bytes(corrupt), baseline[2]), "outer-guard", 1)
    for fd, command in ((0, 2), (8, 2), (0, 0)):
        refused.call(f"priority-{fd}-{command}", DISPATCH, -5,
                     {"fd": fd, "command": command, "argument": 1}, "unchanged")
    return {"records": driver.index, "argument_bits": 64, "fd_upper_bits": 32,
            "command_upper_bits": 32, "descriptor_slots": 8, "commuting_pairs": pairs,
            "idempotent_descriptors": 8, "saturated_generation_descriptors": 8,
            "ordinary_owned_copy_branches": 56, "operation_oracle_calls": 0,
            "concurrency_claimed": False, "physical_lifetime_claimed": False}


def loader_module():
    assert sha((ROOT / LOADER).read_bytes()) == LOADER_SHA
    import test_ext2_regular_fd_read_dispatch_v1_enumeration as loader
    return loader


def select_subprocess_backend():
    """Keep Popen's audited fork/exec backend across CPython versions.

    The frozen loader permits Popen of its exact decoder while independently
    refusing direct spawn APIs. CPython 3.13 otherwise adds os.posix_spawn
    inside that permitted Popen. This selects the earlier process backend;
    it does not alter the original audit hook or its event allowlist.
    """
    previous = subprocess._USE_POSIX_SPAWN
    assert type(previous) is bool
    subprocess._USE_POSIX_SPAWN = False
    return {"python": identity(sys.executable), "python_version": sys.version,
            "subprocess_backend": "Popen fork/exec", "previous_use_posix_spawn": previous,
            "selected_use_posix_spawn": False, "original_audit_hook_unchanged": True}


def refusal_controls(loader):
    loader.AUDIT_PHASE = "graph-verification"
    start = len(loader.PROCESS_EVENTS)
    try:
        pid = os.posix_spawn("/usr/bin/true", ["/usr/bin/true"], {})
    except AssertionError as error:
        assert error.args == ({"forbidden_execution_event": "os.posix_spawn", "phase": "graph-verification"},)
    else:
        os.waitpid(pid, 0)
        raise AssertionError("Direct posix_spawn was accepted")
    try:
        subprocess.run(["/usr/bin/true"], capture_output=True, check=True)
    except AssertionError as error:
        assert error.args == ({"executable": "/usr/bin/true", "argv": ["/usr/bin/true"],
                               "phase": "graph-verification"},)
    else:
        raise AssertionError("Unapproved Popen executable was accepted")
    events = loader.PROCESS_EVENTS[start:]
    assert events == [
        {"forbidden_execution_event": "os.posix_spawn", "phase": "graph-verification"},
        {"executable": "/usr/bin/true", "argv": ["/usr/bin/true"], "phase": "graph-verification"},
    ]
    return {"status": "PASS", "events": events, "new_executable_processes": 0,
            "direct_spawn_refused": True, "unapproved_executable_refused": True}


def graph_and_sources(path, loader):
    loader.AUDIT_PHASE = "graph-verification"
    import ext2_typed_fd_flags_v1_build_support as builder
    graph = json.loads(Path(path).read_bytes())
    builder.verify(graph)
    composition = graph["binding"]["composition"]
    assert (composition["objects"], composition["records"], composition["relocations"],
            composition["export_count"], composition["metadata_bytes"]) == (7, 18, 7, 11, 5984)
    assert {INIT, OPEN, DISPATCH} <= set(composition["exports"])
    paths = set(builder.source_paths()) | builder.local_imports({Path(__file__).resolve(), ROOT / LOADER})
    return builder, graph, paths


def execute(graph_path, output):
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {"schema": SCHEMA, "status": "RUNNING", "output": str(output),
              "library_load_attempts": 0, "new_library_loads": 0, "admitted_library_loads": 0,
              "subject_calls": 0, "native_call_attempts": 0, "completed_guarded_calls": 0,
              "new_subject_compiles": 0, "new_guests": 0, "full_linux_acceptance": "HOLD",
              "default_runtime_integrated": False, "candidate_model_oracle_used": False}
    loader, driver = None, None
    try:
        report["runtime"] = select_subprocess_backend()
        save(output / "report.json", report)
        loader = loader_module()
        report["process_refusal_controls"] = refusal_controls(loader)
        builder, graph, paths = graph_and_sources(graph_path, loader)
        report["graph_report"] = identity(graph_path)
        report["source_inputs"] = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
        for path in sorted(paths):
            target = output / "source" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        library_path = Path(graph["graph"]["linked"]["path"])
        original = library_path.read_bytes()
        text = loader.elf_text(original)[1]
        executable = {"complete_file_sha256": sha(original), "loaded_text_sha256": sha(text),
                      "complete_file_bytes": len(original), "loaded_text_bytes": len(text)}
        report["executable"] = executable
        store = Blobs(output / "blobs", create=True)
        loader.AUDIT_PHASE = "native"
        with loader.frozen_library(library_path, output, report,
                                   export_names=graph["binding"]["composition"]["exports"]) as (functions, receipt):
            address = int(receipt["loaded_text_base"], 16)
            def check_text():
                assert library_path.read_bytes() == os.pread(receipt["fd"], len(original) + 1, 0) == original
                assert C.string_at(address, len(text)) == text
                return executable
            with (output / "journal.jsonl").open("w") as journal:
                driver = Driver(store, executable, functions=functions, text_check=check_text, journal=journal)
                report["campaign"] = campaign(driver)
        report["loaded_library"] = loader.loaded_file_binding(graph, output)
        report["native_library_events"] = list(loader.NATIVE_EVENTS)
        assert loader.NATIVE_EVENTS == [{"path": report["loaded_library"]["sealed_path"], "phase": "native"}]
        assert report["library_load_attempts"] == report["new_library_loads"] == report["admitted_library_loads"] == 1
        loader.AUDIT_PHASE = "graph-verification"
        builder.verify(graph)
        assert identity(graph_path) == report["graph_report"]
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row
            assert (output / "source" / name).read_bytes() == (ROOT / name).read_bytes()
        assert not (set(loader.PROJECT_READS) - set(report["source_inputs"]))
        report["journal"] = identity(output / "journal.jsonl")
        report["process_events"] = list(loader.PROCESS_EVENTS)
        decoder = Path("/usr/bin/objdump").resolve()
        report["new_decoder_processes"] = sum("executable" in row and Path(row["executable"]).resolve() == decoder
                                               for row in loader.PROCESS_EVENTS)
        report["status"] = "PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        if loader is not None:
            loader.AUDIT_PHASE = "finalize"
        report["native_call_attempts"] = 0 if driver is None else driver.native_call_attempts
        report["subject_calls"] = report["native_call_attempts"]
        report["completed_guarded_calls"] = 0 if driver is None else driver.index
        save(output / "report.json", report)
    return report


def replay(report_path, output):
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    result = {"schema": SCHEMA + ".saved", "status": "RUNNING", "new_subject_calls": 0,
              "new_subject_compiles": 0, "new_subject_library_loads": 0, "new_guests": 0}
    loader = None
    try:
        result["runtime"] = select_subprocess_backend()
        saved = json.loads(report_path.read_bytes())
        assert saved["schema"] == SCHEMA and saved["status"] == "PASS"
        assert saved["candidate_model_oracle_used"] is False
        original = Path(saved["output"])
        for name, row in saved["source_inputs"].items():
            assert identity(ROOT / name) == row
            assert (original / "source" / name).read_bytes() == (ROOT / name).read_bytes()
        assert identity(saved["graph_report"]["path"]) == saved["graph_report"]
        assert identity(saved["journal"]["path"]) == saved["journal"]
        loader = loader_module()
        result["process_refusal_controls"] = refusal_controls(loader)
        assert result["process_refusal_controls"] == saved["process_refusal_controls"]
        _, graph, _ = graph_and_sources(saved["graph_report"]["path"], loader)
        assert loader.loaded_file_binding(graph, original) == saved["loaded_library"]
        raw = Path(graph["graph"]["linked"]["path"]).read_bytes()
        text = loader.elf_text(raw)[1]
        assert saved["executable"] == {"complete_file_sha256": sha(raw), "loaded_text_sha256": sha(text),
                                       "complete_file_bytes": len(raw), "loaded_text_bytes": len(text)}
        rows = [json.loads(line) for line in (original / "journal.jsonl").read_text().splitlines()]
        loader.AUDIT_PHASE = "saved-replay"
        driver = Driver(Blobs(original / "blobs"), saved["executable"], rows=rows)
        assert campaign(driver) == saved["campaign"]
        assert driver.index == len(rows) == saved["subject_calls"] == saved["native_call_attempts"] == saved["completed_guarded_calls"]
        assert driver.native_call_attempts == 0
        assert not loader.NATIVE_EVENTS
        result.update(status="PASS", original_report=identity(report_path), records_replayed=driver.index,
                      candidate_model_oracle_used=False, complete_case_order_and_allocations_bound=True)
        result["process_events"] = list(loader.PROCESS_EVENTS)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        if loader is not None:
            loader.AUDIT_PHASE = "finalize"
        save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--graph-report", type=Path)
    group.add_argument("--verify-only", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    output = args.output.resolve()
    if output.is_relative_to(ROOT):
        raise SystemExit("Evidence output must be outside the source checkout")
    result = (execute(args.graph_report.resolve(), output) if args.graph_report
              else replay(args.verify_only.resolve(), output))
    print(json.dumps({key: result[key] for key in ("status", "subject_calls", "records_replayed", "error")
                      if key in result}, sort_keys=True))
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
