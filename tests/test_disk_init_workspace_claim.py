#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise physical-claim HIA on private ordinary roots.

These host calls prove the byte and sequencing contract, not physical address
authority. The guest campaign supplies that separate evidence. Deliberate
fault probes run only in forked children over this harness's own mappings.
"""
from __future__ import annotations
import argparse, ctypes as C, gzip, json, mmap, os, resource, signal, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Workspace claim behavior requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_workspace_claim_build_support as native
import default_task_workspace_memory_oracle as ram
MASK = (1 << 64) - 1
SIZES = (16384, 24640, 1048576)
GUARD = 4096
sha, identity, write_json = native.sha, native.identity, native.write_json


def word(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value & MASK)


def pattern(size, salt):
    row = bytes(((i * 29 + salt) % 255) + 1 for i in range(256))
    return (row * ((size + 255) // 256))[:size]


def predict(before, lengths):
    boot, initial_control, payload = before
    if tuple(lengths) != SIZES:
        return (-22 & MASK), before
    if any(initial_control[:64]):
        return (-16 & MASK), before
    control = bytearray(initial_control)
    put(control, 0, 1)
    put(control, 16, 1)
    status, after, info = ram.predict("admit", (boot, bytes(control[64:])))
    assert after[0] == boot
    control[64:] = after[1]
    put(control, 24, status)
    if status:
        put(control, 0, 4)
        return status, (boot, bytes(control), payload)
    for at, value in ((0,3),(8,1),(32,1048576),(40,0x620000),(48,1048576),(56,1)):
        put(control, at, value)
    return 0, (boot, bytes(control), bytes(1048576))


class Root:
    def __init__(self, payload, salt):
        self.size = len(payload)
        self.left, self.right = pattern(GUARD, salt), pattern(GUARD, salt + 37)
        initial = self.left + payload + self.right
        self.array = C.create_string_buffer(initial, len(initial))
        self.address = C.addressof(self.array) + GUARD

    def payload(self):
        return C.string_at(self.address, self.size)

    def check_guards(self):
        assert C.string_at(self.address - GUARD, GUARD) == self.left
        assert C.string_at(self.address + self.size, GUARD) == self.right


def load_library(path):
    raw = Path(path).read_bytes()
    parsed = native.elf(raw)
    library = C.CDLL(str(Path(path).resolve()))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][native.EXPORT]["value"]
    section = parsed["sections"][".text"]
    def reread():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
        assert Path(path).read_bytes() == raw
    reread()
    return library, function, reread


def fixtures():
    good = ram.boot_fixture()
    control = bytes(64) + pattern(24576, 11)
    payload = pattern(1048576, 31)
    yield "valid/full-zero", (good, control, payload), SIZES
    boot_rows = [
        ("coverage/exact-reservation", ram.boot_fixture(rows=((0x61f000,0x102000,1,1),))),
        ("coverage/uncovered-left-guard", ram.boot_fixture(rows=((0x620000,0x101000,1,1),))),
        ("coverage/uncovered-right-guard", ram.boot_fixture(rows=((0x61f000,0x101000,1,1),))),
        ("coverage/one-page-hole", ram.boot_fixture(rows=((0x61f000,0x81000,1,1),(0x6a1000,0x80000,1,1)))),
        ("coverage/overlapping-nonram", ram.boot_fixture(rows=((0x100000,0x3f00000,1,1),(0x6a0000,4096,2,1)))),
        ("coverage/disabled", ram.boot_fixture(rows=((0x100000,0x3f00000,1,0),))),
        ("module/left-guard", ram.boot_fixture(reservations=((0x61f000,4096),))),
        ("module/payload", ram.boot_fixture(reservations=((0x680000,4096),))),
        ("module/right-guard", ram.boot_fixture(reservations=((0x720000,4096),))),
        ("module/adjacent-before", ram.boot_fixture(reservations=((0x61e000,4096),))),
        ("module/adjacent-after", ram.boot_fixture(reservations=((0x721000,4096),))),
    ]
    for name, boot in boot_rows:
        yield name, (boot, control, payload), SIZES
    for at in (0,16,24,32,40,48,56,10008,10016,11096,11112):
        boot = bytearray(good)
        put(boot, at, word(boot, at) ^ (1 << 32))
        yield "boot/high-word-" + str(at), (bytes(boot), control, payload), SIZES
    for index, size in enumerate(SIZES):
        for length in (0, size-1, size+1, (1 << 32)|size, 1 << 32, 1 << 63, MASK):
            lengths = list(SIZES)
            lengths[index] = length
            yield f"shape/{index}-{length}", (good, control, payload), tuple(lengths)
    for index in range(64):
        c = bytearray(control)
        c[index] = 0x80
        yield "header/byte-" + str(index), (good, bytes(c), payload), SIZES
    for at in range(0,64,8):
        for value in (1, 1 << 32, 1 << 63, MASK):
            c = bytearray(control)
            put(c, at, value)
            yield f"header/word-{at}-{value}", (good, bytes(c), payload), SIZES


def call_and_record(function, roots, lengths, label, trace):
    before = tuple(root.payload() for root in roots)
    expected, after = predict(before, lengths)
    args = []
    for root, length in zip(roots, lengths, strict=True):
        args += [root.address, length]
    status = function(*args)
    observed = tuple(root.payload() for root in roots)
    assert (status, observed) == (expected, after), (label, status, expected)
    for root in roots:
        root.check_guards()
    trace.write(json.dumps(dict(label=label, lengths=list(lengths), result=status,
        before=[raw.hex() for raw in before], after=[raw.hex() for raw in observed],
        complete_roots_equal=True, guard_bytes=6*GUARD), sort_keys=True) + "\n")
    return status, observed


def protected_probe(function, kind, trace):
    """Independent child faults do not authorize physical-memory claims."""
    libc = C.CDLL(None)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    boot = ram.boot_fixture()
    control = bytes(64) + pattern(24576, 11)
    if kind == "busy-no-read":
        changed = bytearray(control)
        put(changed, 8, 1 << 32)
        control = bytes(changed)
    before = (boot, control, pattern(1048576, 31))
    mappings, addresses, offsets = [], [], []
    for index, raw in enumerate(before):
        # For busy rejection the 64-byte control header ends exactly at a
        # page boundary; the complete 24576-byte record can be inaccessible.
        offset = GUARD - 64 if kind == "busy-no-read" and index == 1 else GUARD
        size = ((offset + len(raw) + GUARD + 4095) // 4096) * 4096
        memory = mmap.mmap(-1, size, flags=mmap.MAP_SHARED,
            prot=mmap.PROT_READ | mmap.PROT_WRITE)
        memory[:] = pattern(size, 47 + index)
        memory[offset:offset + len(raw)] = raw
        mappings.append(memory)
        offsets.append(offset)
        addresses.append(C.addressof(C.c_char.from_buffer(memory)) + offset)
    complete_before = [bytes(memory) for memory in mappings]
    read_end, write_end = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read_end)
        resource.setrlimit(resource.RLIMIT_CORE, (0,0))
        try:
            def protect(address, size):
                assert libc.mprotect(address, size, 0) == 0
            lengths = list(SIZES)
            if kind.startswith("zero-fault-"):
                at = int(kind.rsplit("-", 1)[1])
                protect(addresses[2] + at, 1048576 - at)
            elif kind == "shape-no-read":
                lengths[0] = (1 << 32) | SIZES[0]
                for index in range(3):
                    protect(addresses[index], ((SIZES[index] + 4095) // 4096) * 4096)
            else:
                assert kind == "busy-no-read"
                protect(addresses[0], 16384)
                protect(addresses[1] + 64, 24576)
                protect(addresses[2], 1048576)
            arguments = []
            for address, length in zip(addresses, lengths, strict=True):
                arguments += [address, length]
            value = function(*arguments)
            os.write(write_end, struct.pack("<Q", value))
            os._exit(0)
        except BaseException:
            os._exit(97)
    os.close(write_end)
    _, status = os.waitpid(child, 0)
    returned = os.read(read_end, 8)
    os.close(read_end)
    after = tuple(bytes(memory[offset:offset + size]) for memory,offset,size
        in zip(mappings, offsets, SIZES, strict=True))
    for index, memory in enumerate(mappings):
        first, end = offsets[index], offsets[index] + SIZES[index]
        assert bytes(memory[:first]) == complete_before[index][:first]
        assert bytes(memory[end:]) == complete_before[index][end:]
    if kind.startswith("zero-fault-"):
        at = int(kind.rsplit("-", 1)[1])
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
        assert returned == b"" and after[0] == before[0]
        result, original_after, _ = ram.predict("admit", (before[0], before[1][64:]))
        assert result == 0
        wanted = bytearray(before[1])
        wanted[64:] = original_after[1]
        put(wanted, 0, 2)
        put(wanted, 16, 1)
        put(wanted, 24, 0)
        assert after[1] == bytes(wanted)
        assert after[2] == bytes(at) + before[2][at:]
        assert all(word(after[1], at) == 0 for at in (8,32,40,48,56))
        outcome = dict(signal="SIGSEGV", completely_zeroed_prefix_bytes=at,
            retained=0, generation=0, phase=2, normally_returned=False)
    else:
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
        expected = (-22 if kind == "shape-no-read" else -16) & MASK
        assert returned == struct.pack("<Q", expected) and after == before
        outcome = dict(result=expected, inaccessible_roots_not_read=True,
            normally_returned=True)
    trace.write(json.dumps(dict(label=kind, before=[raw.hex() for raw in before],
        after=[raw.hex() for raw in after], complete_allocation_guards_unchanged=True,
        **outcome), sort_keys=True) + "\n")
    for memory in mappings:
        memory.close()
    return dict(label=kind, **outcome)


def status_probe(function, built, output, trace):
    """Separate substituted-provider graph; never original-provider credit."""
    lines = [
        "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf",
        "exports(native_default_task_workspace_admit)",
        "fn native_default_task_workspace_admit(boot:readbuf,record:mutbuf) -> (u64) effects(read,write,trap) entry(start)",
        "block start(boot:readbuf,record:mutbuf)",
        '  sum0:u64 = const() {"value":0}']
    for i in range(8):
        lines += [f'  at{i}:usize = const() {{"value":{i}}}',
            f'  byte{i}:u8 = buffer.load(boot,at{i})',
            f'  wide{i}:u64 = int.cast(byte{i}) {{"mode":"wrap"}}',
            f'  bits{i}:u64 = const() {{"value":{8*i}}}',
            f'  term{i}:u64 = int.shl.checked(wide{i},bits{i})',
            f'  sum{i+1}:u64 = int.add.wrap(sum{i},term{i})']
    lines += ["  ret(sum8)", "end", ""]
    raw = "\n".join(lines).encode()
    objects = output / "status-probe-objects"
    objects.mkdir()
    row = native.compile_source(objects, Path(built["compilers"]["views"]["path"]),
        raw, name="explicit-u64-status-substitute")
    admission = output / "status-probe-admission"
    admission.mkdir()
    graph = native.unified.admit_and_link(Path(built["compilers"]["core"]["path"]),
        admission, [Path(built["claim"]["path"]), Path(row["path"])],
        exported=native.EXPORT,
        expected_object_sha256=[built["claim"]["object_sha256"], row["object_sha256"]])
    gate = graph["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"]) == (2,3,1)
    held, probe, reread = load_library(graph["linked"]["path"])
    results = []
    for value in (0, 1, 1 << 32, 1 << 63, MASK, 0xffffffff00000000):
        boot = bytearray(16384)
        put(boot, 0, value)
        before = (bytes(boot), bytes(64) + pattern(24576, 11), pattern(1048576, 31))
        roots = [Root(raw, 73+i) for i,raw in enumerate(before)]
        arguments = []
        for root,size in zip(roots,SIZES,strict=True):
            arguments += [root.address,size]
        result = probe(*arguments)
        after = tuple(root.payload() for root in roots)
        for root in roots:
            root.check_guards()
        expected = bytearray(before[1])
        put(expected, 0, 4 if value else 3)
        put(expected, 16, 1)
        put(expected, 24, value)
        if value == 0:
            for at,v in ((8,1),(32,1048576),(40,0x620000),(48,1048576),(56,1)):
                put(expected, at, v)
        assert result == value
        assert after == (before[0], bytes(expected), before[2] if value else bytes(1048576))
        trace.write(json.dumps(dict(label="substituted-full-u64-" + str(value),
            before=[raw.hex() for raw in before], after=[raw.hex() for raw in after],
            result=result, original_ram_provider_used=False,
            complete_roots_equal=True, guard_bytes=6*GUARD), sort_keys=True) + "\n")
        results.append(dict(imported_status=value, exact_return=result,
            payload_unchanged=bool(value), substituted_provider=True))
    reread()
    return dict(graph=graph, compiled_substitute=row, source_sha256=sha(raw),
        native_subject_compiles=2, native_gate_calls=1, native_entries=len(results),
        original_provider_behavior_qualification=False, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    path = args.native_report.resolve()
    built = native.verify(json.loads(path.read_bytes()))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.disk-init-workspace-claim-host.v1", status="FAIL",
        native_report=identity(path), argv=sys.argv, physical_address_authority_qualified=False,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        model_inputs = ram.verify_source_files(ROOT)
        paths = set(native.source_paths()) | {Path(__file__).resolve(),
            Path(ram.__file__).resolve(), Path(ram.boot_model.__file__).resolve()}
        sources = {str(p.relative_to(ROOT)): identity(p) for p in sorted(paths)}
        for name,row in sources.items():
            p = output / "inputs" / name
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT/name).read_bytes()
            assert sha(raw) == row["sha256"]
            p.write_bytes(raw)
        report.update(source_inputs=sources, model_inputs=model_inputs)
        library, function, reread = load_library(built["graph"]["linked"]["path"])
        reports, statuses = [], {}
        count = 0
        with gzip.open(output / "complete-calls.jsonl.gz", "wt", encoding="utf-8") as trace:
            for name,before,lengths in fixtures():
                roots = [Root(raw, 73+i) for i,raw in enumerate(before)]
                value, after = call_and_record(function, roots, lengths, name, trace)
                count += 1
                statuses[str(value)] = statuses.get(str(value),0) + 1
            assert count == 140
            roots = [Root(raw, 73+i) for i,raw in enumerate(
                (ram.boot_fixture(), bytes(64)+pattern(24576,11), pattern(1048576,31)))]
            for label in ("retained/first", "retained/reentry"):
                call_and_record(function, roots, SIZES, label, trace)
                count += 1
            C.memset(roots[2].address + 777, 0x77, 1)
            call_and_record(function, roots, SIZES, "retained/does-not-rezero", trace)
            count += 1
            for kind in ("shape-no-read", "busy-no-read", "zero-fault-0", "zero-fault-524288"):
                reports.append(protected_probe(function, kind, trace))
            substituted = status_probe(function, built, output, trace)
        reread()
        native.verify(json.loads(path.read_bytes()))
        assert identity(path) == report["native_report"]
        for name,row in sources.items():
            assert identity(ROOT/name) == row
            assert sha((output/"inputs"/name).read_bytes()) == row["sha256"]
        assert ram.verify_source_files(ROOT) == model_inputs
        report.update(status="PASS", ordinary_four_object_calls=count,
            protected_four_object_calls=len(reports), four_object_native_entries=count+len(reports),
            normally_returned_four_object_calls=count+2, terminated_zeroing_calls=2,
            substituted_provider_native_entries=substituted["native_entries"],
            total_native_entries=count+len(reports)+substituted["native_entries"],
            fixture_statuses=statuses, protected_probes=reports, full_u64_status_probe=substituted,
            whole_loaded_text_unchanged=True, all_regular_roots_and_guards_compared=True,
            header_each_byte_refused=64, header_full_width_word_refusals=32,
            shape_full_width_refusals=21, retained_root_reuses=2,
            stopped_zeroing_never_published_generation_or_retained=True,
            trace=identity(output/"complete-calls.jsonl.gz"))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output/"report.json", report)
    print(json.dumps({name: report[name] for name in ("status", "four_object_native_entries",
        "normally_returned_four_object_calls", "terminated_zeroing_calls",
        "substituted_provider_native_entries", "total_native_entries")}))


if __name__ == "__main__":
    main()
