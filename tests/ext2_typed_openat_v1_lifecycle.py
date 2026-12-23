#!/usr/bin/env python3
"""Retained native descriptor lifetimes composed with captured ext2 openat."""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
import json
import os
import struct
import sys
import time
import traceback
from collections import Counter
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_host_support as host
import ext2_regular_fd_read_dispatch_v1_reference as dispatch

cases, reference, owner, build = host.cases, host.reference, host.reference.owner, host.build
INIT, OPENAT, DISPATCH = dispatch.INIT, reference.EXPORT, dispatch.DISPATCH
EXPORTS = (INIT, OPENAT, DISPATCH)
SCHEMA = "heptakernel.ext2-typed-openat-v1-lifecycle.v1"
ROOT_NAMES = ("image", "context", "captured_path", "output")
OPS = {INIT: (0, 1, 3), OPENAT: (0, 1, 2), DISPATCH: (0, 1, 3)}
PARAMETER_CODES = {INIT: [6, 7, 7], OPENAT: [6, 7, 6], DISPATCH: [6, 7, 7]}
INPUT_FILES = (
    "tests/ext2_typed_openat_v1_lifecycle.py",
    "tests/test_ext2_typed_openat_v1_lifecycle_controls.py",
    "docs/native-ext2-typed-openat-v1-lifecycle.md",
)
BLOCK_SIZES = (1024, 2048, 4096)
STEPS_PER_FLOW = 35
EXPECTED_CALLS = 105
EXPECTED_ENTRIES = {INIT: 3, OPENAT: 30, DISPATCH: 72}
MASK = reference.MASK


def specs():
    return tuple(dict(name="retained-openat-" + str(size), block_size=size) for size in BLOCK_SIZES)


def plan():
    def opened(name, path, result, *, descriptor=0, start=3, flags=0, error=None):
        return dict(name=name, exported=OPENAT, prefix=path, descriptor=descriptor,
                    start=start, flags=flags, error=error, result=result)

    def operation(name, number, descriptor, result, *, argument=MASK, count=0, offset=0):
        return dict(name=name, exported=DISPATCH, number=number, descriptor=descriptor,
                    argument=argument, count=count, offset=offset, result=result)

    return (
        dict(name="native-init", exported=INIT, result=0),
        opened("path-open-directory", b"/dir", 0, descriptor=reference.AT_FDCWD,
               start=2, flags=reference.O_DIRECTORY | reference.O_CLOEXEC),
        opened("relative-open-file", b"leaf", 1, flags=reference.O_CLOEXEC),
        operation("read-file-prefix", 0, 1, 7, count=7),
        operation("dup-file", 32, 1, 2),
        operation("read-shared-cursor", 0, 2, 5, count=5),
        operation("pread-preserves-cursor", 17, 1, 4, count=4, offset=1),
        operation("close-original-file", 3, 1, 0),
        operation("read-closed-file", 0, 1, -9, count=1),
        operation("dup-reuses-closed-fd", 32, 2, 1),
        operation("close-file-alias", 3, 2, 0),
        operation("close-last-file-reference", 3, 1, 0),
        opened("reopen-reuses-fd-and-ofd", b"leaf", 1),
        operation("reopened-cursor-is-zero", 0, 1, 4, count=4),
        operation("dup-directory", 32, 0, 2),
        operation("close-original-directory", 3, 0, 0),
        opened("relative-through-directory-alias", b"leaf", 0, descriptor=2),
        opened("relative-regular-dirfd-rejected", b"leaf", -20, descriptor=1, error=20),
        opened("relative-missing-name-rejected", b"missing", -2, descriptor=2, error=2),
        operation("dup2-replaces-independent-open", 33, 0, 1, argument=1),
        operation("read-replacement-alias", 0, 1, 6, count=6),
        operation("read-replacement-shared-cursor", 0, 0, 5, count=5),
        operation("close-replacement-source", 3, 0, 0),
        operation("close-replacement-last-reference", 3, 1, 0),
        opened("relative-open-nested-directory", b"nested", 0, descriptor=2,
               flags=reference.O_DIRECTORY),
        opened("relative-dot-keeps-directory", b".", 1, start=4),
        operation("close-nested-directory", 3, 0, 0),
        operation("close-dot-directory", 3, 1, 0),
        operation("close-last-directory-reference", 3, 2, 0),
        opened("closed-dirfd-rejected", b"leaf", -9, descriptor=2, error=9),
        opened("absolute-path-ignores-invalid-dirfd", b"/file", 0, descriptor=MASK, start=2),
        operation("read-file-to-eof", 0, 0, len(cases.nodes_for_tree()[5]["data"]), count=4096),
        operation("read-eof", 0, 0, 0, count=1),
        operation("close-final-file", 3, 0, 0),
        operation("double-close-rejected", 3, 0, -9),
    )


def initial_buffers(spec):
    fixture = cases.fixture(spec["block_size"])
    context = owner.context()
    state = owner.decode(context[owner.STATE:owner.STATE + owner.STATE_BYTES])
    assert owner.valid_state(context[owner.STATE:owner.STATE + owner.STATE_BYTES])
    assert all(not row[1] for row in state["fd"] + state["ofd"])
    assert context[owner.HEADER:owner.STATE] == bytes(owner.STATE - owner.HEADER)
    assert context[owner.MIRROR:owner.MIRROR + owner.STATE_BYTES] == bytes(owner.STATE_BYTES)
    assert not reference.regular.bound(context)
    return fixture["image"], context, reference.captured(b"/unused"), owner.poison(owner.OUTPUT, 211)


def patches_for(step):
    exported = step["exported"]
    if exported == INIT:
        return ()
    if exported == OPENAT:
        words = (step["descriptor"], MASK, step["flags"], MASK)
        return ((1, 0, struct.pack("<Q", 257)), (1, 24, struct.pack("<4Q", *words)),
                (2, 0, reference.captured(step["prefix"])))
    assert exported == DISPATCH
    words = (step["descriptor"], step["argument"], step["count"])
    if step["number"] in (0, 17):
        words += (step["offset"],)
    return ((1, 0, struct.pack("<Q", step["number"])),
            (1, 24, struct.pack("<" + "Q" * len(words), *words)))


def apply_patches(before, patches, exported):
    assert len(before) == 4 and exported in EXPORTS
    shape = [(index, at, len(data)) for index, at, data in patches]
    if exported == INIT:
        assert shape == []
    elif exported == OPENAT:
        assert shape == [(1, 0, 8), (1, 24, 32), (2, 0, reference.PATH_BYTES)]
        assert struct.unpack("<Q", patches[0][2])[0] == 257
    else:
        assert len(patches) == 2
        number = struct.unpack("<Q", patches[0][2])[0]
        assert number in (0, 17, 3, 32, 33)
        assert shape == [(1, 0, 8), (1, 24, 32 if number in (0, 17) else 24)]
    after = list(before)
    for index, at, data in patches:
        assert isinstance(data, bytes) and len(data) <= len(after[index]) - at
        raw = bytearray(after[index])
        raw[at:at + len(data)] = data
        after[index] = bytes(raw)
    assert after[0] == before[0] and after[3] == before[3]
    assert after[1][8:24] == before[1][8:24] and after[1][56:] == before[1][56:]
    return tuple(after)


def descriptors(context):
    state = owner.decode(context[owner.STATE:owner.STATE + owner.STATE_BYTES])
    rows = []
    for fd, slot in enumerate(state["fd"]):
        record = dict(fd=fd, fd_generation=slot[0], live=bool(slot[1]))
        if slot[1]:
            index = slot[1] - 1
            target = state["ofd"][index]
            at = owner.ROWS + 64 * index
            record.update(ofd=index, generation=target[0], cursor=target[2], references=target[5],
                          kind=owner.get(context, at), inode=owner.get(context, at + 24),
                          size=owner.get(context, at + 32), cloexec=state["flags"][fd][1])
        rows.append(record)
    return rows


def expected_step(fixture, step, inputs):
    image, context, path, output = inputs
    if step["exported"] == OPENAT:
        row = cases.row(step["name"], fixture, step["prefix"], before=context, path=path,
                        dirfd=step["descriptor"], flags=step["flags"], start=step["start"],
                        errno=step["error"])
        assert (row["image"], row["context"], row["path"]) == (image, context, path)
        code, roots = cases.expected(row)
        parsed_code, parsed_context = reference.oracle(image, context, path)
        assert (code, roots) == (parsed_code, (image, parsed_context, path))
        after = (*roots, output)
        fact = {key: value for key, value in row["fact"].items() if key != "payload"}
    else:
        code, context_after, output_after = dispatch.oracle(step["exported"], image, context, output)
        after = (image, context_after, path, output_after)
        fact = dict(number=step.get("number"), expected_signed_result=step["result"])
        if step.get("number") in (0, 17) and code < 1 << 63:
            descriptor = descriptors(context)[step["descriptor"]]
            assert descriptor["live"] and descriptor["kind"] == 3
            start = descriptor["cursor"] if step["number"] == 0 else step["offset"]
            logical = fixture["nodes"][descriptor["inode"]]["data"]
            golden = logical[start:start + step["count"]]
            assert code == len(golden) and output_after == golden + output[len(golden):]
            fact.update(logical_inode=descriptor["inode"], logical_offset=start, read_hex=golden.hex())
            if step["number"] == 17:
                assert context_after == context
    assert code == (step["result"] & MASK), (step["name"], code, step["result"])
    assert tuple(map(len, inputs)) == tuple(map(len, after))
    assert after[0] == image and after[2] == path and after[1][:128] == context[:128]
    assert dispatch.bound(after[1])
    return code, after, fact


def semantic_checks(step, before, after):
    rows = descriptors(after[1])
    name = step["name"]
    if name in ("dup-file", "dup-reuses-closed-fd", "dup-directory", "dup2-replaces-independent-open"):
        source, target = rows[step["descriptor"]], rows[step["result"]]
        assert source["ofd"] == target["ofd"] and source["cursor"] == target["cursor"]
        assert source["generation"] == target["generation"] and source["references"] == target["references"] == 2
        assert target["cloexec"] == 0
        old = descriptors(before[1])[step["result"]]
        assert target["fd_generation"] > old["fd_generation"]
    if name == "reopen-reuses-fd-and-ofd":
        current = rows[1]
        prior = owner.decode(before[1][owner.STATE:owner.STATE + owner.STATE_BYTES])
        assert (current["ofd"], current["kind"], current["inode"], current["cursor"], current["references"]) == (1, 3, 5, 0, 1)
        assert current["generation"] > prior["ofd"][1][0]
    if name == "relative-through-directory-alias":
        assert rows[0]["kind"] == 3 and rows[0]["inode"] == 5
        assert rows[2]["kind"] == 2 and rows[2]["inode"] == 3 and rows[2]["references"] == 1
    if name == "relative-dot-keeps-directory":
        assert rows[0]["inode"] == rows[1]["inode"] == 4 and rows[0]["ofd"] != rows[1]["ofd"]
    if name in ("close-last-directory-reference", "close-final-file", "double-close-rejected"):
        assert not any(row["live"] for row in rows)
        assert after[1][owner.ROWS:owner.STATE] == bytes(owner.STATE - owner.ROWS)
    if name in ("relative-regular-dirfd-rejected", "relative-missing-name-rejected", "closed-dirfd-rejected", "read-closed-file"):
        assert after == before
    return rows


def trace(spec):
    fixture = cases.fixture(spec["block_size"])
    state = initial_buffers(spec)
    steps = plan()
    assert len(steps) == STEPS_PER_FLOW and len({step["name"] for step in steps}) == STEPS_PER_FLOW
    for index, step in enumerate(steps, 1):
        before = state
        patches = patches_for(step)
        inputs = apply_patches(before, patches, step["exported"])
        code, after, fact = expected_step(fixture, step, inputs)
        descriptor_rows = semantic_checks(step, inputs, after)
        yield dict(flow=spec["name"], index=index, name=step["name"], exported=step["exported"],
                   before=before, inputs=inputs, patches=patches, expected_result=code,
                   expected_after=after, fact=fact, descriptors_after=descriptor_rows)
        state = after


def model_summary():
    for name, wanted in host.MODEL_PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), host.sha(raw)) == wanted, name
    assert cases.model is reference and dispatch.owner is owner
    entries, names, inventory = Counter(), set(), []
    for spec in specs():
        for row in trace(spec):
            name = (row["flow"], row["name"])
            assert name not in names
            names.add(name)
            entries[row["exported"]] += 1
            inventory.append(dict(flow=row["flow"], step=row["index"], name=row["name"],
                                  exported=row["exported"], result=str(row["expected_result"]),
                                  after_sha256=list(map(host.sha, row["expected_after"]))))
    assert len(inventory) == EXPECTED_CALLS and dict(entries) == EXPECTED_ENTRIES
    return dict(flows=len(specs()), steps_per_flow=STEPS_PER_FLOW, cases=EXPECTED_CALLS,
                entries=dict(entries), inventory=inventory, model_calls_are_native_calls=False,
                established_live_descriptors_by_model=0, native_calls=0)


def source_paths():
    return sorted(build.local_imports({ROOT / name for name in INPUT_FILES}))


def snapshot_sources(output):
    rows = {}
    for path in source_paths():
        name = path.relative_to(ROOT).as_posix()
        row = host.identity(path)
        saved = output / "inputs" / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(host.checked(row))
        saved.chmod(row["mode"])
        rows[name] = row
    return rows


def verify_sources(rows, output):
    assert set(rows) == {path.relative_to(ROOT).as_posix() for path in source_paths()}
    for name, row in rows.items():
        assert row["path"] == str(ROOT / name)
        saved = output / "inputs" / name
        assert host.checked(row) == saved.read_bytes() and saved.stat().st_mode & 0o777 == row["mode"]


def validate_abi(graph):
    exports = graph["binding"]["composition"]["exports"]
    assert len(exports) == len(set(exports)) == 12 and set(EXPORTS) <= set(exports)
    rows = {record[0]: record for role in build.LINK_ORDER for record in build.ROLE_RECORDS[role] if record[1] == 2}
    for name in EXPORTS:
        assert rows[name] == [name, 2, PARAMETER_CODES[name], 1, 14, 6, 0, 1]
        proof = graph["stack"]["exports"][name]
        assert proof["complete_graph_analyzed"] is True and proof["policy_passed"] is True
        assert proof["status"] == "PASS" and proof["required_stack_bytes"] <= 65536
    return {name: dict(parameter_codes=PARAMETER_CODES[name], root_indices=list(OPS[name]),
                       register_words=6, result="u64", effects=14, contract=1) for name in EXPORTS}


@contextlib.contextmanager
def frozen_functions(graph, output, report, audit):
    assert sys.platform == "linux" and os.uname().machine in ("x86_64", "amd64")
    assert ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) == ctypes.sizeof(ctypes.c_uint64) == 8
    abi = validate_abi(graph)
    raw, parsed = host.admitted_library_bytes(graph)
    descriptor = os.memfd_create("ext2-typed-openat-v1-host", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        seals, write_errno = host.seal_descriptor(descriptor, raw)
        audit.allowed_library = "/proc/self/fd/" + str(descriptor)
        audit.phase = "native"
        report["library_load_attempts"] += 1
        host.save(output / "report.json", report)
        library = ctypes.CDLL(audit.allowed_library, mode=os.RTLD_NOW | os.RTLD_LOCAL)
        report["new_library_loads"] += 1
        functions = {name: getattr(library, name) for name in EXPORTS}
        for function in functions.values():
            function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
            function.restype = ctypes.c_uint64
        bound_exports = graph["binding"]["composition"]["exports"]
        function_addresses = {name: ctypes.cast(getattr(library, name), ctypes.c_void_p).value for name in bound_exports}
        assert all(type(address) is int and address > 0 for address in function_addresses.values())
        bases = {function_addresses[name] - parsed["symbols"][name]["value"] for name in bound_exports}
        assert len(bases) == 1
        base = bases.pop()
        address = base + parsed["sections"][".text"]["address"]
        text = parsed["sections"][".text"]["data"]
        mappings = host.mapped_text(address, len(text), descriptor)

        def check_text():
            assert ctypes.string_at(address, len(text)) == text

        check_text()
        (output / "loaded-text.bin").write_bytes(text)
        receipt = dict(original=host.identity(graph["graph"]["linked"]["path"]),
                       required_seals=seals, actual_seals=seals, write_rejection_errno=write_errno,
                       complete_file_readback=True, fd_open_during_calls=True,
                       bound_exports=bound_exports, called_exports=list(EXPORTS), abi=abi,
                       mapped_text=mappings, loaded_text_base=hex(address),
                       memfd_inode=os.fstat(descriptor).st_ino, load_base=hex(base),
                       function_addresses={name: hex(value) for name, value in function_addresses.items()},
                       loaded_text=host.identity(output / "loaded-text.bin"),
                       complete_text_unchanged_after_calls=False)
        host.save(output / "loaded-library.json", receipt)
        report["admitted_library_loads"] += 1
        host.save(output / "report.json", report)
        yield functions, check_text
        check_text()
        host.mapped_text(address, len(text), descriptor)
        assert os.pread(descriptor, len(raw) + 1, 0) == raw == host.admitted_library_bytes(graph)[0]
        (output / "loaded-text-after.bin").write_bytes(text)
        receipt.update(loaded_text_after=host.identity(output / "loaded-text-after.bin"),
                       complete_text_unchanged_after_calls=True)
        host.save(output / "loaded-library.json", receipt)
    finally:
        audit.allowed_library = None
        audit.phase = "source"
        os.close(descriptor)


def verify_loaded_binding(graph, output):
    _raw, parsed = host.admitted_library_bytes(graph)
    receipt = host.read_json(output / "loaded-library.json")
    assert receipt["original"] == host.identity(graph["graph"]["linked"]["path"])
    assert receipt["bound_exports"] == graph["binding"]["composition"]["exports"]
    assert receipt["called_exports"] == list(EXPORTS) and receipt["abi"] == validate_abi(graph)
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
    assert receipt["required_seals"] == receipt["actual_seals"] == host.snapshots.ALL_SEALS
    assert receipt["write_rejection_errno"] == errno.EPERM
    for name in ("complete_file_readback", "fd_open_during_calls", "complete_text_unchanged_after_calls"):
        assert receipt[name] is True
    for key, name in (("loaded_text", "loaded-text.bin"), ("loaded_text_after", "loaded-text-after.bin")):
        assert receipt[key]["path"] == str(output / name)
        assert host.checked(receipt[key]) == parsed["sections"][".text"]["data"]
    return receipt


def allocation_names(flow):
    return [flow + "/" + name for name in ROOT_NAMES]


def verify_allocations(allocations, before):
    assert len(allocations) == len(before) == 4
    spans = []
    for name, row, raw in zip(ROOT_NAMES, allocations, before, strict=True):
        assert set(row) == {"root", "address", "bytes", "guard_bytes"}
        assert row["root"] == name and row["guard_bytes"] == host.GUARD_BYTES
        address = int(row["address"], 16)
        assert hex(address) == row["address"] and type(row["bytes"]) is int
        assert row["bytes"] == len(raw) and 0 <= len(raw) <= host.MAX_BUFFER
        assert host.GUARD_BYTES <= address and address + len(raw) + host.GUARD_BYTES < 1 << 64
        span = address - host.GUARD_BYTES, address + len(raw) + host.GUARD_BYTES
        assert all(span[1] <= begin or end <= span[0] for begin, end in spans)
        spans.append(span)


def allocations_for(buffers, flow):
    assert len(buffers) == 4
    assert [buffer.name for buffer in buffers] == allocation_names(flow)
    rows = []
    for name, buffer in zip(ROOT_NAMES, buffers, strict=True):
        assert type(buffer) is host.Buffer
        assert buffer.address == ctypes.addressof(buffer.storage) + host.GUARD_BYTES
        assert ctypes.sizeof(buffer.storage) == buffer.size + 2 * host.GUARD_BYTES
        rows.append(dict(root=name, address=hex(buffer.address), bytes=buffer.size, guard_bytes=host.GUARD_BYTES))
    verify_allocations(rows, tuple(buffer.body() for buffer in buffers))
    return rows


def patch_live(buffers, row):
    before = tuple(buffer.body() for buffer in buffers)
    assert before == row["before"], "Live state diverged before caller writes"
    assert apply_patches(before, row["patches"], row["exported"]) == row["inputs"]
    for index, at, raw in row["patches"]:
        ctypes.memmove(buffers[index].address + at, raw, len(raw))
    assert tuple(buffer.body() for buffer in buffers) == row["inputs"]


def guards_for(flow):
    return [host.guard_for(name).hex() for name in allocation_names(flow)]


def verify_observation(row, result, after, before_guards, after_guards):
    assert type(result) is int and 0 <= result <= MASK and result == row["expected_result"]
    assert tuple(after) == row["expected_after"], (row["flow"], row["name"], "complete roots differ")
    assert before_guards == after_guards == guards_for(row["flow"])
    assert descriptors(after[1]) == row["descriptors_after"]


def encoded_patches(row):
    return [dict(root=index, offset=at, hex=raw.hex()) for index, at, raw in row["patches"]]


def observation_identity(row, sequence, allocations):
    indices = OPS[row["exported"]]
    return dict(sequence=sequence, flow=row["flow"], index=row["index"], name=row["name"],
                exported=row["exported"], caller_patches=encoded_patches(row),
                expected_result=str(row["expected_result"]), fact=row["fact"],
                allocation_ids=allocation_names(row["flow"]), allocations=allocations,
                root_indices=list(indices), arguments=[value for index in indices
                    for value in (allocations[index]["address"], allocations[index]["bytes"])],
                state_origin="unbound caller bytes before native init" if row["index"] == 1
                else "retained actual native state; declared caller patches only")


def observation_header(row, sequence, allocations, store):
    return dict(observation_identity(row, sequence, allocations),
                caller_before=[store.put(raw) for raw in row["before"]],
                before=[store.put(raw) for raw in row["inputs"]])


def event(kind, row, sequence, result=None):
    value = dict(event=kind, sequence=sequence, flow=row["flow"], index=row["index"],
                 name=row["name"], exported=row["exported"])
    if kind == "return":
        value["result"] = str(result)
    return value


def flow_receipt(spec, allocation, final, steps):
    return dict(name=spec["name"], block_size=spec["block_size"], allocations=allocation,
                actual_native_calls=steps, final_roots_sha256=list(map(host.sha, final)),
                final_descriptors=descriptors(final[1]), native_init_calls=1,
                same_allocations_retained=True, caller_owner_resets=0,
                raw_image_setup_native=False, initial_allocator_bytes_native=False)


def run_calls(functions, check_text, output, report):
    assert set(functions) == set(EXPORTS)
    store = host.Store(output, create=True)
    counts = report["calls"]
    flows = []
    with (output / "calls.jsonl").open("x") as journal, (output / "observations.jsonl").open("x") as observations:
        for spec in specs():
            buffers = [host.Buffer(name, raw) for name, raw in zip(allocation_names(spec["name"]), initial_buffers(spec), strict=True)]
            allocation = allocations_for(buffers, spec["name"])
            steps = 0
            for row in trace(spec):
                caller_before = tuple(buffer.body() for buffer in buffers)
                patch_live(buffers, row)
                assert allocations_for(buffers, spec["name"]) == allocation
                guards_before = [buffer.guards().hex() for buffer in buffers]
                assert guards_before == guards_for(spec["name"])
                sequence = counts["attempted"] + 1
                observed = dict(observation_identity(row, sequence, allocation),
                                caller_before=[store.put(raw) for raw in caller_before],
                                before=[store.put(buffer.body()) for buffer in buffers])
                observed["guards_before"] = guards_before
                indices = OPS[row["exported"]]
                argv = [value for index in indices for value in (buffers[index].address, buffers[index].size)]
                check_text()
                counts["attempted"] += 1
                journal.write(json.dumps(event("begin", row, sequence), sort_keys=True) + "\n")
                journal.flush()
                host.save(output / "call-progress.json", dict(status="AT_CALL_BOUNDARY", calls=counts, pending=observed))
                result = int(functions[row["exported"]](*argv))
                counts["returned"] += 1
                counts["entries"][row["exported"]] = counts["entries"].get(row["exported"], 0) + 1
                journal.write(json.dumps(event("return", row, sequence, result), sort_keys=True) + "\n")
                journal.flush()
                after = tuple(buffer.body() for buffer in buffers)
                guards_after = [buffer.guards().hex() for buffer in buffers]
                observed.update(actual_result=str(result), after=[store.put(raw) for raw in after],
                                guards_after=guards_after, complete_text_checked=False)
                try:
                    check_text()
                    observed["complete_text_checked"] = True
                    observed["descriptors_after"] = descriptors(after[1])
                finally:
                    observations.write(json.dumps(observed, sort_keys=True) + "\n")
                    observations.flush()
                    host.save(output / "call-progress.json", dict(status="RETURNED", calls=counts, pending=None))
                verify_observation(row, result, after, guards_before, guards_after)
                assert allocations_for(buffers, spec["name"]) == allocation
                steps += 1
            assert steps == STEPS_PER_FLOW
            flows.append(flow_receipt(spec, allocation, after, steps))
    assert counts == dict(attempted=EXPECTED_CALLS, returned=EXPECTED_CALLS, entries=EXPECTED_ENTRIES)
    report["flows"] = flows


def verify_saved_observation(observed, row, sequence, store, allocation, previous):
    assert observed["sequence"] == sequence
    before = tuple(store.get(item) for item in observed["caller_before"])
    inputs = tuple(store.get(item) for item in observed["before"])
    after = tuple(store.get(item) for item in observed["after"])
    assert before == row["before"] and inputs == row["inputs"]
    assert previous is None or before == previous, "Broken native state continuity"
    assert apply_patches(before, row["patches"], row["exported"]) == inputs
    verify_allocations(observed["allocations"], before)
    assert allocation is None or observed["allocations"] == allocation, "Live allocations changed"
    wanted = observation_identity(row, sequence, observed["allocations"])
    for key, value in wanted.items():
        assert observed[key] == value, (row["name"], key)
    assert observed["complete_text_checked"] is True
    assert observed["actual_result"] == str(row["expected_result"])
    result = int(observed["actual_result"])
    verify_observation(row, result, after, observed["guards_before"], observed["guards_after"])
    assert observed["descriptors_after"] == row["descriptors_after"]
    return result, after


def replay_observations(report):
    output = Path(report["output"])
    store = host.Store(output)
    count, entries, flows = 0, Counter(), []
    with (output / "observations.jsonl").open() as observations, (output / "calls.jsonl").open() as journal:
        for spec in specs():
            allocation, previous, steps = None, None, 0
            for row in trace(spec):
                count += 1
                observed = host.read_line(observations)
                result, after = verify_saved_observation(observed, row, count, store, allocation, previous)
                assert host.read_line(journal) == event("begin", row, count)
                assert host.read_line(journal) == event("return", row, count, result)
                allocation = observed["allocations"]
                previous = after
                steps += 1
                entries[row["exported"]] += 1
            assert steps == STEPS_PER_FLOW
            flows.append(flow_receipt(spec, allocation, previous, steps))
        assert observations.read(1) == journal.read(1) == "", "Extra observation or call event"
    assert count == EXPECTED_CALLS and dict(entries) == EXPECTED_ENTRIES
    assert report["calls"] == dict(attempted=count, returned=count, entries=dict(entries))
    assert report["flows"] == flows
    assert host.read_json(output / "call-progress.json") == dict(status="RETURNED", calls=report["calls"], pending=None)
    return dict(status="SAVED_OBSERVATIONS_PASS", original_native_returns=count,
                retained_allocation_flows=len(flows), full_roots_and_guards=True,
                exact_caller_patches=True, no_owner_resets=True, new_native_calls=0, new_library_loads=0)


def qualification():
    return dict(exports=list(EXPORTS), root_order=list(ROOT_NAMES), flows=3, calls=EXPECTED_CALLS,
                native_init_required=True, retained_allocations=True, complete_root_comparison=True,
                caller_owner_resets=0, guard_bytes_each_side=host.GUARD_BYTES,
                image_origin="original independent authored logical-tree serialization",
                initial_state="raw unbound empty canonical table; no model init/open",
                caller_patches="request[0:8], request[24:48 or 56], captured_path[0:4096]",
                subject_call_unit="one returned invocation of one of the three exported entries",
                internal_import_calls_counted=False, ordinary_host_only=True,
                actual_syscall_or_usercopy_qualified=False, guest_executions=0,
                default_runtime_adopted=False, full_linux_acceptance="HOLD")


def verify_original(report):
    assert report["schema"] == SCHEMA and report["mode"] == "native" and report["status"] == "PASS"
    assert report.get("synthetic", False) is False and report["calls_finalized"] is True
    assert report["qualification"] == qualification()
    assert report["calls"] == dict(attempted=EXPECTED_CALLS, returned=EXPECTED_CALLS, entries=EXPECTED_ENTRIES)
    assert report["new_native_calls"] == EXPECTED_CALLS and report["native_call_count_bounds"] == [EXPECTED_CALLS] * 2
    assert (report["library_load_attempts"], report["new_library_loads"], report["admitted_library_loads"]) == (1, 1, 1)
    for key in ("new_hia_compiles", "new_gate_calls", "privileged_calls", "guest_executions"):
        assert report[key] == 0
    assert report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD"
    audit = report["source_audit"]
    assert len(audit["library_events"]) == 1 and audit["new_decoder_processes"] == len(audit["processes"]) == 2
    load = audit["library_events"][0]
    assert load["phase"] == "native" and load["path"].startswith("/proc/self/fd/")
    number = load["path"].removeprefix("/proc/self/fd/")
    assert number.isdecimal() and str(int(number)) == number
    host.checked(audit["decoder"])
    for process in audit["processes"]:
        assert process["phase"] == "graph-verification" and process["executable"] == audit["decoder"]["path"]


def run(args):
    input_path = Path(args.verify_only or args.graph_report).resolve() if not args.source_only else None
    protected = [] if input_path is None else [input_path.parent]
    if args.verify_only:
        protected.append(Path(host.read_json(input_path)["graph_report"]["path"]).parent)
    output = host.fresh_output(args.output, *protected)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output),
                  mode="saved" if args.verify_only else "source-only" if args.source_only else "native",
                  qualification=qualification(), calls=dict(attempted=0, returned=0, entries={}),
                  calls_finalized=False, library_load_attempts=0, new_library_loads=0, admitted_library_loads=0,
                  new_hia_compiles=0, new_gate_calls=0, privileged_calls=0, guest_executions=0,
                  default_runtime_adopted=False, full_linux_acceptance="HOLD", argv=sys.argv,
                  python=sys.version, started_unix_ns=time.time_ns())
    audit = host.ExecutionAudit()
    graph = None
    try:
        with audit:
            report["private_temporary_directory"] = host.private_temporary_directory()
            report["source_inputs"] = snapshot_sources(output)
            report["model"] = model_summary()
            if args.verify_only:
                original_identity = host.identity(input_path)
                original = json.loads(host.checked(original_identity))
                verify_original(original)
                host.verify_artifacts(original)
                host.checked(original["graph_report"])
                graph, graph_identity = host.verify_graph(original["graph_report"]["path"], audit)
                assert graph_identity == original["graph_report"]
                assert original["abi"] == validate_abi(graph)
                assert set(original["source_audit"]["project_reads"]) <= set(original["source_inputs"]) | set(graph["source_inputs"])
                assert report["source_inputs"] == original["source_inputs"] and report["model"] == original["model"]
                verify_sources(original["source_inputs"], Path(original["output"]))
                verify_loaded_binding(graph, Path(original["output"]))
                report["replay"] = replay_observations(original)
                report.update(original_report=original_identity, graph_report=graph_identity, abi=validate_abi(graph))
                host.verify_graph(graph_identity["path"], audit)
                host.checked(original_identity)
                host.verify_artifacts(original)
                assert not audit.loads and len(audit.processes) == 2
            elif args.graph_report:
                graph, graph_identity = host.verify_graph(input_path, audit)
                report.update(graph_report=graph_identity, abi=validate_abi(graph))
                host.save(output / "report.json", report)
                with frozen_functions(graph, output, report, audit) as (functions, check_text):
                    run_calls(functions, check_text, output, report)
                report["replay"] = replay_observations(report)
                verify_loaded_binding(graph, output)
                host.verify_graph(input_path, audit)
                host.checked(graph_identity)
                assert len(audit.loads) == 1 and len(audit.processes) == 2
            else:
                assert not audit.loads and not audit.processes
            verify_sources(report["source_inputs"], output)
            allowed = set(report["source_inputs"]) | set(host.MODEL_PINS)
            if graph is not None:
                allowed.update(graph["source_inputs"])
                assert validate_abi(graph) == report["abi"]
            assert not audit.project_reads - allowed, sorted(audit.project_reads - allowed)
            report.update(status="PASS", calls_finalized=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        report.update(finished_unix_ns=time.time_ns(), source_audit=audit.receipt())
        returned, attempted = report["calls"]["returned"], report["calls"]["attempted"]
        report.update(new_native_calls=returned if returned == attempted else None,
                      native_call_count_bounds=[returned, attempted], output_files=host.artifact_inventory(output))
        host.save(output / "report.json", report)
        print(json.dumps({key: report.get(key) for key in (
            "status", "mode", "calls", "new_native_calls", "new_library_loads", "new_hia_compiles", "error")}, sort_keys=True))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--graph-report")
    mode.add_argument("--verify-only", metavar="NATIVE_REPORT")
    mode.add_argument("--source-only", action="store_true")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    run(args)


if __name__ == "__main__":
    main()
