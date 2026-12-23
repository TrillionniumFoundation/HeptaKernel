#!/usr/bin/env python3
"""Bounded ordinary openat host observations and nonexecuting saved replay."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import functools
import hashlib
import json
import lzma
import os
import shutil
import stat
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_cases as cases
import ext2_typed_openat_v1_enumeration_build_support as build
import ext2_typed_openat_v1_reference as reference
import hia_object_snapshot as snapshots
import hia_ordinary_elf as ordinary_elf

SCHEMA = "heptakernel.ext2-typed-openat-v1-host.v1"
EXPORT = reference.EXPORT
ROOT_NAMES = ("image", "context", "captured_path")
MAX_BUFFER = 32 * 1024 * 1024
MAX_LINE = 32768
GUARD_BYTES = 32
EXPECTED_CASES = 225
ABI_ARGUMENTS = [ctypes.c_void_p, ctypes.c_size_t] * 3
MODEL_PINS = {
    "tests/ext2_typed_openat_v1_reference.py":
        (14527, "d57a04dccbac9fdd83b61a5e7c94cdc96caba6a56cee102eb035b62a0c0b36b6"),
    "tests/ext2_typed_openat_v1_cases.py":
        (23841, "2b156850271a3ec0c09e61401497f02a9b49850ab0243d4eba40c30172b22a39"),
}
HOST_INPUTS = (
    "tests/ext2_typed_openat_v1_host_support.py",
    "tests/test_ext2_typed_openat_v1_host.py",
    "tests/test_ext2_typed_openat_v1_host_controls.py",
    "tests/test_ext2_typed_openat_v1_host_admission_controls.py",
    "docs/native-ext2-typed-openat-v1-host.md",
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    assert stat.S_ISREG(before.st_mode) and before.st_size <= MAX_BUFFER + 1048576
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while block := stream.read(min(1048576, MAX_BUFFER + 1048576 - count + 1)):
            count += len(block)
            assert count <= MAX_BUFFER + 1048576
            digest.update(block)
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode)
    assert count == before.st_size
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest(),
                mode=stat.S_IMODE(before.st_mode))


def checked(row):
    path = Path(row["path"])
    assert path.is_absolute() and path.resolve() == path
    assert type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_BUFFER + 1048576
    assert identity(path) == row, str(path)
    with path.open("rb") as stream:
        raw = stream.read(row["bytes"] + 1)
    assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], str(path)
    return raw


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def read_json(path):
    path = Path(path)
    assert path.stat().st_size <= MAX_BUFFER
    return json.loads(path.read_bytes())


def independent_case(row):
    assert row["exported"] == EXPORT
    before = (row["image"], row["context"], row["path"])
    assert all(isinstance(raw, bytes) and len(raw) <= MAX_BUFFER for raw in before)
    expected_result, expected_roots = cases.expected(row)
    parsed_result, parsed_context = reference.oracle(*before)
    assert (parsed_result, (before[0], parsed_context, before[2])) == (
        expected_result, expected_roots), row["name"]
    assert before == (row["image"], row["context"], row["path"])
    assert tuple(map(len, before)) == tuple(map(len, expected_roots))
    return expected_result, expected_roots


def model_summary():
    assert cases.model is reference and cases.owner is reference.owner
    assert reference.expected.__globals__ is vars(reference)
    assert reference.owner.oracle.__globals__ is vars(reference.owner)
    for name, expected in MODEL_PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), sha(raw)) == expected, name
    inventory = []
    counts = Counter()
    for row in cases.selected_cases():
        result, after = independent_case(row)
        counts["negative" if result >= 1 << 63 else "positive"] += 1
        counts["directory_query_refusals"] += row["fact"].get("adapter_query") is not None
        inventory.append(dict(name=row["name"], result=str(result),
                              before=[sha(row[key]) for key in ("image", "context", "path")],
                              after=[sha(raw) for raw in after]))
    assert len(inventory) == len({row["name"] for row in inventory}) == EXPECTED_CASES
    assert counts == Counter(positive=103, negative=122, directory_query_refusals=7)
    return dict(cases=EXPECTED_CASES, **counts, inventory=inventory,
                model_binding=reference.binding(), setup_native_calls=0,
                state_origin="independent model-established preconditions")


@functools.lru_cache(maxsize=1)
def source_paths():
    paths = set(build.source_paths())
    paths.update(ROOT / name for name in (*HOST_INPUTS, *reference.source_paths()))
    return sorted(build.local_imports(paths))


def snapshot_sources(output):
    rows = {}
    for path in source_paths():
        name = path.relative_to(ROOT).as_posix()
        before = identity(path)
        destination = output / "inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(checked(before))
        destination.chmod(before["mode"])
        assert destination.read_bytes() == checked(before)
        rows[name] = before
    return rows


def verify_sources(rows, output):
    assert set(rows) == {path.relative_to(ROOT).as_posix() for path in source_paths()}
    for name, row in rows.items():
        assert Path(row["path"]) == ROOT / name
        saved = output / "inputs" / name
        assert checked(row) == saved.read_bytes(), name
        assert stat.S_IMODE(saved.stat().st_mode) == row["mode"]


def artifact_inventory(output):
    assert not any(path.is_symlink() for path in output.rglob("*"))
    return {path.relative_to(output).as_posix(): identity(path)
            for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def verify_artifacts(report):
    output = Path(report["output"])
    assert output.is_absolute() and output.resolve() == output
    assert artifact_inventory(output) == report["output_files"]


def verify_original_report(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["mode"] == "native" and report["calls_finalized"] is True
    assert report["qualification"] == qualification()
    assert report["calls"] == dict(attempted=EXPECTED_CASES, returned=EXPECTED_CASES,
                                    entries={EXPORT: EXPECTED_CASES})
    assert report["new_native_calls"] == EXPECTED_CASES
    assert report["native_call_count_bounds"] == [EXPECTED_CASES, EXPECTED_CASES]
    assert (report["library_load_attempts"], report["new_library_loads"], report["admitted_library_loads"]) == (1, 1, 1)
    assert report["new_hia_compiles"] == report["new_gate_calls"] == 0
    assert report["privileged_calls"] == report["guest_executions"] == 0
    assert report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD"
    audit = report["source_audit"]
    assert len(audit["library_events"]) == 1
    load = audit["library_events"][0]
    assert load["phase"] == "native" and load["path"].startswith("/proc/self/fd/")
    descriptor = load["path"].removeprefix("/proc/self/fd/")
    assert descriptor.isdecimal() and str(int(descriptor)) == descriptor
    assert audit["new_decoder_processes"] == len(audit["processes"]) == 2
    checked(audit["decoder"])
    for process in audit["processes"]:
        assert process["phase"] == "graph-verification" and process["executable"] == audit["decoder"]["path"]
    assert set(audit["project_reads"]) <= set(report["source_inputs"])


def fresh_output(path, *protected):
    output = Path(path).resolve()
    for other in (ROOT, *map(lambda item: Path(item).resolve(), protected)):
        assert not output.is_relative_to(other) and not other.is_relative_to(output), (
            "Output roots must be disjoint", str(output), str(other))
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    return output


def private_temporary_directory():
    directory = Path(os.environ.get("TMPDIR", ""))
    assert directory.is_absolute() and directory.resolve() == directory
    details = directory.stat()
    assert stat.S_ISDIR(details.st_mode) and details.st_uid == os.geteuid()
    assert details.st_mode & 0o077 == 0
    assert Path(tempfile.gettempdir()).resolve() == directory
    return dict(path=str(directory), mode=stat.S_IMODE(details.st_mode), uid=details.st_uid)


class ExecutionAudit:
    def __init__(self):
        self.active = False
        self.phase = "source"
        self.allowed_library = None
        self.processes = []
        self.loads = []
        self.project_reads = set()
        self.decoder = identity(Path(shutil.which("objdump") or "").resolve())

    def event(self, event, arguments):
        if not self.active:
            return
        if event == "open" and isinstance(arguments[0], (str, bytes)):
            path = Path(os.fsdecode(arguments[0])).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                self.project_reads.add(path.relative_to(ROOT).as_posix())
        if event in ("os.system", "os.fork", "os.forkpty", "pty.spawn") or event.startswith(
                ("os.exec", "os.spawn", "os.posix_spawn")):
            raise AssertionError(("Execution barrier", event, self.phase))
        if event == "subprocess.Popen":
            row = dict(executable=os.fsdecode(arguments[0]),
                       argv=list(map(os.fsdecode, arguments[1])), phase=self.phase)
            self.processes.append(row)
            assert self.phase == "graph-verification" and row["executable"] == self.decoder["path"], row
            assert identity(row["executable"]) == self.decoder
        if event == "ctypes.dlopen":
            row = dict(path=arguments[0], phase=self.phase)
            self.loads.append(row)
            assert self.phase == "native" and self.allowed_library is not None, row
            assert arguments[0] == self.allowed_library, row
        if event in ("ctypes.call_function", "ctypes.string_at", "ctypes.wstring_at", "ctypes.memoryview_at"):
            assert self.phase == "native", (event, self.phase)

    def __enter__(self):
        sys.addaudithook(self.event)
        self.active = True
        return self

    def __exit__(self, *_arguments):
        self.active = False

    def receipt(self):
        return dict(processes=self.processes, library_events=self.loads,
                    project_reads=sorted(self.project_reads), decoder=self.decoder,
                    new_decoder_processes=len(self.processes))


def verify_graph(path, audit):
    audit.phase = "graph-verification"
    graph_identity = identity(path)
    graph = json.loads(checked(graph_identity))
    build.verify(graph)
    verify_admission(graph)
    assert graph["schema"] == build.SCHEMA and graph["status"] == "COMPILED"
    assert graph["binding"]["composition"] == build.composition(build.LINK_ORDER)
    assert build.ROLE_RECORDS["openat"][0] == [EXPORT, 2, [6, 7, 6], 1, 14, 6, 0, 1]
    assert graph["subject_host_calls"] == graph["privileged_subject_operations"] == graph["guest_executions"] == 0
    assert graph["actual_hia_compiler_processes"] == 17 and graph["actual_native_gate_calls"] == 1
    assert checked(graph_identity) == Path(path).read_bytes()
    audit.phase = "source"
    return graph, graph_identity


def verify_admission(graph):
    output = Path(graph["output"]) / "admission"
    lock_path = build.unified.UNIFIED_GATE_LOCK
    lock = read_json(lock_path)
    assert lock["schema"] == "heptakernel.hia-view-prelink24-lock.v1"
    for relative, digest in lock["preserved_inputs"].items():
        assert sha((ROOT / relative).read_bytes()) == digest
    source, gate = (output / "gate.hepta").read_bytes(), (output / "gate.o").read_bytes()
    assert source == (ROOT / lock["source"]).read_bytes() and sha(source) == lock["source_sha256"]
    assert gate == (output / "gate.stdout").read_bytes() and sha(gate) == lock["object_sha256"]
    assert (output / "gate.stderr").read_bytes() == b""
    text = build.elf(gate)["sections"][".text"]["data"]
    assert build.elf((output / "gate.so").read_bytes())["sections"][".text"]["data"] == text
    assert sha(text) == lock["text_sha256"]
    expected_gate = dict(abi_record_capacity=lock["abi_record_capacity"], compiler_sha256=lock["compiler_sha256"],
        loaded_complete_text_sha256=lock["text_sha256"], loaded_complete_text_unchanged=True,
        lock_sha256=sha(lock_path.read_bytes()), object_capacity=lock["object_capacity"],
        object_sha256=lock["object_sha256"], original_16_object_gate_and_locks_unchanged=True,
        output_bytes=lock["output_bytes"], profile=lock["profile"], source_sha256=lock["source_sha256"],
        undefined_symbols=[], workspace_bytes=lock["workspace_bytes"])
    objects = [Path(graph["objects"][role]["path"]).read_bytes() for role in build.LINK_ORDER]
    payload = (output / "bundle.bin").read_bytes()
    answer = (output / "gate-output.bin").read_bytes()
    workspace = (output / "gate-workspace.bin").read_bytes()
    assert payload == build.unified.bundle(objects)
    assert len(answer) == lock["output_bytes"] == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", answer, 8) == (8, 20, 8)
    order = list(struct.unpack_from("<8Q", answer, 32))
    assert sorted(order) == list(range(8)) and answer[96:] == bytes(160)
    assert len(workspace) == lock["workspace_bytes"]
    assert graph["graph"]["prelink"] == dict(
        admitted_object_sha256=[sha(raw) for raw in objects], code=0,
        complete_readonly_input_unchanged=True, immutable_link_inputs=True,
        input_sha256=sha(payload), linux_memfd_seals=15, native_gate=expected_gate,
        object_capacity=lock["object_capacity"], objects=8, order=order,
        output_bytes=lock["output_bytes"], output_sha256=sha(answer), profile=lock["profile"],
        records=20, relocations=8, selected_by_object_count=True, workspace_sha256=sha(workspace))
    original_link = read_json(output / "static-link-report.json")
    assert original_link["status"] == "STATIC_LINKED"
    assert original_link["prelink"] == graph["graph"]["prelink"]
    assert original_link["linked"] == graph["graph"]["linked"]


def admitted_library_bytes(graph):
    path = Path(graph["graph"]["linked"]["path"])
    raw = path.read_bytes()
    assert sha(raw) == graph["graph"]["linked"]["shared_sha256"]
    rows = [graph["objects"][role] for role in build.LINK_ORDER]
    assert build.text_bindings(rows, path) == graph["static_text_binding"]
    parsed = build.elf(raw)
    ordinary_elf.validate(raw, parsed, graph["binding"]["composition"]["exports"])
    assert raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HHI", raw, 16) == (3, 62, 1)
    assert not any(name in parsed["sections"] for name in (
        ".init", ".fini", ".init_array", ".fini_array", ".preinit_array", ".rela.dyn", ".rela.plt"))
    dynamic = parsed["sections"].get(".dynamic", {}).get("data", b"")
    assert len(dynamic) % 16 == 0
    forbidden = {1, 12, 13, 15, 22, 25, 26, 27, 28, 29, 32, 33}
    assert not any(tag in forbidden for tag, _value in struct.iter_unpack("<qQ", dynamic))
    offset = struct.unpack_from("<Q", raw, 32)[0]
    width, count = struct.unpack_from("<HH", raw, 54)
    assert width == 56 and 0 < count <= 32 and offset + width * count <= len(raw)
    text = parsed["sections"][".text"]
    covering = []
    for index in range(count):
        kind, flags, file_at, address, _physical, file_bytes, memory_bytes, _align = struct.unpack_from(
            "<II6Q", raw, offset + width * index)
        if kind == 0x6474e551:
            assert not flags & 1
        if kind != 1:
            continue
        assert file_bytes <= memory_bytes and file_at + file_bytes <= len(raw)
        assert flags & 3 != 3
        if address <= text["address"] and text["address"] + text["size"] <= address + file_bytes:
            assert flags == 5
            start = file_at + text["address"] - address
            assert raw[start:start + text["size"]] == text["data"]
            covering.append(index)
    assert len(covering) == 1
    return raw, parsed


def guard_for(name):
    return hashlib.shake_256(("openat-guard/" + name).encode()).digest(2 * GUARD_BYTES)


class Buffer:
    def __init__(self, name, body):
        assert isinstance(body, bytes) and len(body) <= MAX_BUFFER
        self.name = name
        self.size = len(body)
        self.guard = guard_for(name)
        self.storage = ctypes.create_string_buffer(self.size + 2 * GUARD_BYTES)
        self.address = ctypes.addressof(self.storage) + GUARD_BYTES
        self.storage.raw = self.guard[:GUARD_BYTES] + body + self.guard[GUARD_BYTES:]

    def body(self):
        return self.storage.raw[GUARD_BYTES:-GUARD_BYTES]

    def guards(self):
        return self.storage.raw[:GUARD_BYTES] + self.storage.raw[-GUARD_BYTES:]


def allocations_for(row, buffers):
    assert len(buffers) == 3
    before = (row["image"], row["context"], row["path"])
    allocations = []
    for name, raw, buffer in zip(ROOT_NAMES, before, buffers, strict=True):
        assert type(buffer) is Buffer
        assert buffer.name == row["name"] + "/" + name
        assert buffer.address == ctypes.addressof(buffer.storage) + GUARD_BYTES
        assert buffer.size == len(raw) and ctypes.sizeof(buffer.storage) == len(raw) + 2 * GUARD_BYTES
        assert buffer.body() == raw and buffer.guards() == guard_for(buffer.name)
        allocations.append(dict(root=name, address=hex(buffer.address), bytes=buffer.size,
                                guard_bytes=GUARD_BYTES))
    verify_allocations(allocations, before)
    return allocations


def verify_allocations(allocations, before):
    assert len(allocations) == len(before) == 3
    spans = []
    for name, allocation, raw in zip(ROOT_NAMES, allocations, before, strict=True):
        assert set(allocation) == {"root", "address", "bytes", "guard_bytes"}
        assert allocation["root"] == name and allocation["guard_bytes"] == GUARD_BYTES
        address = int(allocation["address"], 16)
        assert hex(address) == allocation["address"]
        size = allocation["bytes"]
        assert type(size) is int and size == len(raw) and 0 <= size <= MAX_BUFFER
        assert GUARD_BYTES <= address and address + size + GUARD_BYTES < 1 << 64
        span = (address - GUARD_BYTES, address + size + GUARD_BYTES)
        assert all(span[1] <= start or end <= span[0] for start, end in spans)
        spans.append(span)


class Store:
    def __init__(self, output, *, create=False):
        self.output = Path(output)
        self.directory = self.output / "buffers"
        if create:
            self.directory.mkdir()
        assert self.directory.is_dir()

    def put(self, raw):
        assert isinstance(raw, bytes) and len(raw) <= MAX_BUFFER
        digest = sha(raw)
        path = self.directory / (digest + ".xz")
        if not path.exists():
            path.write_bytes(lzma.compress(raw, preset=1))
        row = dict(path="buffers/" + path.name, bytes=len(raw), sha256=digest,
                   compressed=identity(path))
        assert self.get(row) == raw
        return row

    def get(self, row):
        assert type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_BUFFER
        digest = row["sha256"]
        assert len(digest) == 64 and all(character in "0123456789abcdef" for character in digest)
        assert row["path"] == "buffers/" + digest + ".xz"
        path = self.output / row["path"]
        assert path.resolve() == path and row["compressed"]["path"] == str(path)
        assert path.stat().st_size <= MAX_BUFFER + 1048576
        compressed = checked(row["compressed"])
        decoder = lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)
        raw = decoder.decompress(compressed, max_length=row["bytes"] + 1)
        assert decoder.eof and not decoder.unused_data
        assert len(raw) == row["bytes"] and sha(raw) == digest
        return raw


def verify_observation(row, result, after, guards_before, guards_after):
    expected_result, expected_roots = independent_case(row)
    assert type(result) is int and 0 <= result <= reference.MASK
    assert result == expected_result, dict(case=row["name"], actual=str(result), expected=str(expected_result))
    assert tuple(after) == expected_roots, dict(case=row["name"], reason="complete root mismatch")
    expected_guards = [guard_for(row["name"] + "/" + name).hex() for name in ROOT_NAMES]
    assert guards_before == guards_after == expected_guards, dict(case=row["name"], reason="guard mismatch")
    assert after[0] == row["image"] and after[2] == row["path"]
    assert after[1][:128] == row["context"][:128]
    if result >= 1 << 63:
        allowed = bytearray(row["context"])
        query = row["fact"].get("adapter_query")
        if query is not None:
            struct.pack_into("<Q", allowed, reference.QUERY, query)
        assert after[1] == bytes(allowed)


def make_observation(row, sequence, result, after, allocations, guards_before, guards_after, store):
    expected_result, _expected_roots = independent_case(row)
    return dict(sequence=sequence, name=row["name"], exported=EXPORT, origin=row["origin"],
                state_origin="independent model-established precondition; no native setup credit",
                before=[store.put(row[key]) for key in ("image", "context", "path")],
                after=[store.put(raw) for raw in after], allocations=allocations,
                expected_result=str(expected_result), actual_result=str(result),
                guards_before=guards_before, guards_after=guards_after)


def verify_saved_observation(observed, row, sequence, store):
    assert observed["sequence"] == sequence and observed["name"] == row["name"]
    assert observed["exported"] == EXPORT and observed["origin"] == row["origin"]
    assert observed["state_origin"] == "independent model-established precondition; no native setup credit"
    assert len(observed["before"]) == len(observed["after"]) == 3
    before = tuple(store.get(item) for item in observed["before"])
    after = tuple(store.get(item) for item in observed["after"])
    assert before == (row["image"], row["context"], row["path"])
    verify_allocations(observed["allocations"], before)
    result = int(observed["actual_result"])
    assert str(result) == observed["actual_result"]
    assert observed["expected_result"] == str(independent_case(row)[0])
    verify_observation(row, result, after, observed["guards_before"], observed["guards_after"])
    return result


def read_line(stream):
    line = stream.readline(MAX_LINE + 1)
    assert line and len(line) <= MAX_LINE and line.endswith("\n"), "Missing or oversized evidence row"
    return json.loads(line)


def call_event(event, row, sequence, result=None):
    value = dict(event=event, name=row["name"], exported=EXPORT, sequence=sequence)
    if event == "return":
        value["result"] = str(result)
    return value


def replay_observations(report):
    output = Path(report["output"])
    store = Store(output)
    count = 0
    with (output / "observations.jsonl").open() as observations, (output / "calls.jsonl").open() as journal:
        for count, row in enumerate(cases.selected_cases(), 1):
            observed = read_line(observations)
            result = verify_saved_observation(observed, row, count, store)
            assert read_line(journal) == call_event("begin", row, count)
            assert read_line(journal) == call_event("return", row, count, result)
        assert observations.read(1) == journal.read(1) == "", "Extra evidence rows"
    assert count == EXPECTED_CASES
    assert report["calls"] == dict(attempted=count, returned=count, entries={EXPORT: count})
    assert read_json(output / "call-progress.json") == dict(status="RETURNED", calls=report["calls"])
    return dict(status="SAVED_OBSERVATIONS_PASS", original_native_returns=count,
                full_roots_and_guards=True, new_native_calls=0, new_library_loads=0)


def run_calls(function, output, report):
    store = Store(output, create=True)
    counts = report["calls"]
    with (output / "calls.jsonl").open("x") as journal, (output / "observations.jsonl").open("x") as observations:
        for sequence, row in enumerate(cases.selected_cases(), 1):
            independent_case(row)
            buffers = [Buffer(row["name"] + "/" + name, row[key])
                       for name, key in zip(ROOT_NAMES, ("image", "context", "path"), strict=True)]
            allocations = allocations_for(row, buffers)
            guards_before = [buffer.guards().hex() for buffer in buffers]
            pending = dict(sequence=sequence, name=row["name"], exported=EXPORT,
                           allocations=allocations, guards_before=guards_before,
                           before=[store.put(row[key]) for key in ("image", "context", "path")])
            save(output / "pending-call.json", pending)
            arguments = [value for buffer in buffers for value in (buffer.address, buffer.size)]
            journal.write(json.dumps(call_event("begin", row, sequence), sort_keys=True) + "\n")
            journal.flush()
            counts["attempted"] += 1
            save(output / "call-progress.json", dict(status="AT_CALL_BOUNDARY", calls=counts))
            save(output / "report.json", report)
            result = int(function(*arguments))
            counts["returned"] += 1
            counts["entries"][EXPORT] = counts["returned"]
            journal.write(json.dumps(call_event("return", row, sequence, result), sort_keys=True) + "\n")
            journal.flush()
            after = tuple(buffer.body() for buffer in buffers)
            guards_after = [buffer.guards().hex() for buffer in buffers]
            observed = make_observation(row, sequence, result, after, allocations,
                                        guards_before, guards_after, store)
            observations.write(json.dumps(observed, sort_keys=True) + "\n")
            observations.flush()
            save(output / "call-progress.json", dict(status="RETURNED", calls=counts))
            save(output / "report.json", report)
            verify_observation(row, result, after, guards_before, guards_after)
    assert counts == dict(attempted=EXPECTED_CASES, returned=EXPECTED_CASES, entries={EXPORT: EXPECTED_CASES})


def mapped_text(address, size, descriptor):
    assert 0 < address < address + size < 1 << 64
    matches = []
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split()
        start, end = (int(value, 16) for value in fields[0].split("-"))
        if start <= address and address + size <= end:
            assert fields[1] == "r-xp" and int(fields[4]) == os.fstat(descriptor).st_ino
            assert "memfd:ext2-typed-openat-v1-host" in line
            matches.append(line)
    assert len(matches) == 1, "Complete text is not in the admitted resident executable mapping"
    return matches


def seal_descriptor(descriptor, raw):
    written = 0
    while written < len(raw):
        count = os.write(descriptor, raw[written:])
        assert count > 0
        written += count
    assert os.pread(descriptor, len(raw) + 1, 0) == raw
    seals = snapshots.ALL_SEALS
    assert (snapshots.ADD_SEALS, snapshots.GET_SEALS, seals) == (1033, 1034, 15)
    fcntl.fcntl(descriptor, snapshots.ADD_SEALS, seals)
    assert fcntl.fcntl(descriptor, snapshots.GET_SEALS) == seals
    write_errno = None
    try:
        os.pwrite(descriptor, b"\0", 0)
    except OSError as error:
        write_errno = error.errno
    assert write_errno == errno.EPERM and os.pread(descriptor, len(raw) + 1, 0) == raw
    return seals, write_errno


@contextlib.contextmanager
def frozen_library(graph, output, report, audit):
    assert sys.platform == "linux" and os.uname().machine in ("x86_64", "amd64")
    assert ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) == ctypes.sizeof(ctypes.c_uint64) == 8
    raw, parsed = admitted_library_bytes(graph)
    descriptor = os.memfd_create("ext2-typed-openat-v1-host", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        seals, write_errno = seal_descriptor(descriptor, raw)
        audit.allowed_library = "/proc/self/fd/" + str(descriptor)
        audit.phase = "native"
        report["library_load_attempts"] += 1
        save(output / "report.json", report)
        library = ctypes.CDLL(audit.allowed_library, mode=os.RTLD_NOW | os.RTLD_LOCAL)
        report["new_library_loads"] += 1
        save(output / "report.json", report)
        function = getattr(library, EXPORT)
        function.argtypes = ABI_ARGUMENTS
        function.restype = ctypes.c_uint64
        symbols = parsed["symbols"]
        bases, function_addresses = set(), {}
        bound_exports = graph["binding"]["composition"]["exports"]
        for name in bound_exports:
            address = ctypes.cast(getattr(library, name), ctypes.c_void_p).value
            assert address is not None
            bases.add(address - symbols[name]["value"])
            function_addresses[name] = hex(address)
        assert len(bases) == 1
        base = bases.pop()
        text = parsed["sections"][".text"]
        address = base + text["address"]
        mappings = mapped_text(address, text["size"], descriptor)
        loaded = ctypes.string_at(address, text["size"])
        assert loaded == text["data"]
        (output / "loaded-text.bin").write_bytes(loaded)
        receipt = dict(original=identity(graph["graph"]["linked"]["path"]),
                       required_seals=seals, actual_seals=seals, write_rejection_errno=write_errno,
                       complete_file_readback=True, fd_open_during_calls=True,
                       bound_exports=bound_exports, called_exports=[EXPORT],
                       mapped_text=mappings, loaded_text_base=hex(address),
                       memfd_inode=os.fstat(descriptor).st_ino, load_base=hex(base),
                       function_addresses=function_addresses,
                       loaded_text=identity(output / "loaded-text.bin"),
                       complete_text_unchanged_after_calls=False)
        save(output / "loaded-library.json", receipt)
        report["admitted_library_loads"] += 1
        save(output / "report.json", report)
        yield function
        mapped_text(address, text["size"], descriptor)
        loaded_after = ctypes.string_at(address, text["size"])
        assert loaded_after == loaded and os.pread(descriptor, len(raw) + 1, 0) == raw
        assert admitted_library_bytes(graph)[0] == raw
        (output / "loaded-text-after.bin").write_bytes(loaded_after)
        receipt.update(loaded_text_after=identity(output / "loaded-text-after.bin"),
                       complete_text_unchanged_after_calls=True)
        save(output / "loaded-library.json", receipt)
    finally:
        audit.allowed_library = None
        audit.phase = "source"
        os.close(descriptor)


def verify_loaded_binding(graph, output):
    _raw, parsed = admitted_library_bytes(graph)
    receipt = read_json(output / "loaded-library.json")
    assert receipt["original"] == identity(graph["graph"]["linked"]["path"])
    assert receipt["bound_exports"] == graph["binding"]["composition"]["exports"]
    assert receipt["called_exports"] == [EXPORT]
    text = parsed["sections"][".text"]
    address, base = int(receipt["loaded_text_base"], 16), int(receipt["load_base"], 16)
    assert hex(address) == receipt["loaded_text_base"] and hex(base) == receipt["load_base"]
    assert 0 < base <= address < address + text["size"] < 1 << 64
    assert address == base + text["address"]
    assert type(receipt["memfd_inode"]) is int and receipt["memfd_inode"] > 0
    assert receipt["function_addresses"] == {name: hex(base + parsed["symbols"][name]["value"])
        for name in graph["binding"]["composition"]["exports"]}
    assert type(receipt["mapped_text"]) is list and len(receipt["mapped_text"]) == 1
    fields = receipt["mapped_text"][0].split()
    assert len(fields) == 7 and fields[1] == "r-xp" and fields[3] == "00:01"
    assert fields[5:] == ["/memfd:ext2-typed-openat-v1-host", "(deleted)"]
    start, end = (int(value, 16) for value in fields[0].split("-"))
    assert 0 < start <= address < address + text["size"] <= end < 1 << 64
    assert start % 4096 == end % 4096 == 0
    assert int(fields[4]) == receipt["memfd_inode"]
    assert int(fields[2], 16) + address - start == text["offset"]
    for key, filename in (("loaded_text", "loaded-text.bin"), ("loaded_text_after", "loaded-text-after.bin")):
        assert receipt[key]["path"] == str(output / filename)
        assert checked(receipt[key]) == parsed["sections"][".text"]["data"]
    seals = snapshots.ALL_SEALS
    assert receipt["required_seals"] == receipt["actual_seals"] == seals
    assert receipt["write_rejection_errno"] == errno.EPERM
    assert receipt["complete_file_readback"] is True and receipt["fd_open_during_calls"] is True
    assert receipt["complete_text_unchanged_after_calls"] is True
    return receipt


def qualification():
    return dict(export=EXPORT, parameter_codes=[6, 7, 6], register_words=6,
                context_bytes=reference.CONTEXT, captured_path_bytes=reference.PATH_BYTES,
                required_cases=EXPECTED_CASES, positive=103, negative=122,
                directory_query_refusals=7, independent_model_setup=True,
                native_setup_calls=0, ordinary_host_only=True, root_order=list(ROOT_NAMES),
                complete_root_comparison=True, guard_bytes_each_side=GUARD_BYTES,
                actual_usercopy_or_syscall_capture_qualified=False,
                physical_grants_or_allocator_transitions_qualified=False,
                default_runtime_adopted=False, guest_executions=0, full_linux_acceptance="HOLD")
