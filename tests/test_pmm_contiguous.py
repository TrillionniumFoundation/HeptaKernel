#!/usr/bin/env python3
"""Compile and execute the HIA contiguous PMM against an independent bitmap oracle.

All request, reply, state and surrounding guard bytes are checked. The native
worker runs in a child process. A passing campaign covers this serialized
single-arena component; it does not install it in a running kernel.
"""
from __future__ import annotations

import argparse
import ctypes
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/pmm_contiguous.hepta"
LOCK = ROOT / "compatibility/hia-toolchain-lock.json"
MAGIC = 0x314D4D504B484941
PAGE = 4096
LIMIT = 1 << 52
MAX_PAGES = 65536
U64 = (1 << 64) - 1
GUARD = 32


def digest(data):
    return hashlib.sha256(data).hexdigest()


def request(op, a, b, reserved=0):
    return struct.pack("<4Q", op, a, b, reserved)


def state_for(bits, prefix=0, base=0x601000, trailer=b"\x96\x69\xde\xad"):
    bits = list(bits)
    bitmap = bytearray((len(bits) + 7) // 8)
    for i, allocated in enumerate(bits):
        if allocated:
            bitmap[i // 8] |= 1 << (i % 8)
    return (struct.pack("<5Q", MAGIC, len(bits), base, prefix, bits.count(False))
            + bytes(24) + bytes(bitmap) + trailer)


def decode_state(state):
    """Reject malformed geometry and return an ordinary list of allocation bits."""
    if len(state) < 64:
        return None
    magic, pages, base, prefix, free = struct.unpack_from("<5Q", state)
    if (magic != MAGIC or not 1 <= pages <= MAX_PAGES or prefix > pages
            or base % PAGE or not 0 <= base < LIMIT
            or base + pages * PAGE > LIMIT or free > pages - prefix
            or len(state) < 64 + (pages + 7) // 8 or any(state[40:64])):
        return None
    bits = [bool(state[64 + i // 8] & (1 << (i % 8))) for i in range(pages)]
    if not all(bits[:prefix]) or bits.count(False) != free:
        return None
    if pages % 8 and state[64 + pages // 8] >> (pages % 8):
        return None
    return pages, base, prefix, free, bits


def oracle(req, reply, state):
    """Select ranges by whole-list predicates, independently of the HIA scan."""
    if len(reply) != 24:
        return 1, reply, state

    def failure(code):
        return code, struct.pack("<3Q", code, U64, 0), state

    if len(req) != 32:
        return failure(2)
    op, a, b, reserved = struct.unpack("<4Q", req)
    if op not in (0, 1):
        return failure(3)
    if reserved:
        return failure(4)
    if op == 0:
        if not (1 <= a <= MAX_PAGES and 1 <= b <= 1 << 40 and b & (b - 1) == 0):
            return failure(4)
    elif not (a < LIMIT and a % PAGE == 0 and 1 <= b <= MAX_PAGES):
        return failure(4)
    decoded = decode_state(state)
    if decoded is None:
        return failure(5)
    pages, base, prefix, free, bits = decoded
    if op == 0:
        count = a
        candidates = (i for i in range(prefix, pages - count + 1)
                      if (base + i * PAGE) % (b * PAGE) == 0
                      and not any(bits[i:i + count]))
        start = next(candidates, None)
        if start is None:
            return failure(6)
        allocated = True
    else:
        count = b
        start = (a - base) // PAGE
        if not (prefix <= start and start + count <= pages
                and all(bits[start:start + count])):
            return failure(7)
        allocated = False
    changed = bytearray(state)
    for index in range(start, start + count):
        mask = 1 << (index % 8)
        if allocated:
            changed[64 + index // 8] |= mask
        else:
            changed[64 + index // 8] &= 255 ^ mask
    new_free = free + (-count if allocated else count)
    struct.pack_into("<Q", changed, 32, new_free)
    return 0, struct.pack("<3Q", 0, base + start * PAGE, count), bytes(changed)


class Native:
    def __init__(self, library, trace):
        self.library = ctypes.CDLL(str(Path(library).resolve()))
        self.function = self.library.f0
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.function.restype = ctypes.c_uint32
        self.trace = trace
        self.calls = 0
        self.statuses = {str(i): 0 for i in range(8)}
        self.checked_bytes = 0
        self.checked_guard_bytes = 0

    def check(self, name, req, state, reply=bytes([0x5A]) * 24):
        expected, expected_reply, expected_state = oracle(req, reply, state)
        allocations = []
        for data, pattern in ((req, 0xC3), (reply, 0xA5), (state, 0xB7)):
            memory = (ctypes.c_ubyte * (len(data) + 2 * GUARD))()
            ctypes.memset(ctypes.addressof(memory), pattern, len(memory))
            ctypes.memmove(ctypes.addressof(memory) + GUARD, data, len(data))
            allocations.append((memory, bytes(memory), len(data)))
        args = []
        for memory, _, length in allocations:
            args.extend((ctypes.addressof(memory) + GUARD, length))
        actual = self.function(*args)
        complete = [bytes(item[0]) for item in allocations]
        roots = [data[GUARD:-GUARD] for data in complete]
        guards_ok = all(after[:GUARD] == before[:GUARD]
                        and after[-GUARD:] == before[-GUARD:]
                        for after, (_, before, _) in zip(complete, allocations))
        passed = (actual == expected and roots == [req, expected_reply, expected_state]
                  and guards_ok)
        record = {"index": self.calls, "name": name, "status": actual,
                  "expected_status": expected, "request": req.hex(),
                  "reply_before": reply.hex(), "state_before": state.hex(),
                  "request_after": roots[0].hex(), "reply_after": roots[1].hex(),
                  "state_after": roots[2].hex(), "guards_ok": guards_ok,
                  "guards_before": [(before[:GUARD] + before[-GUARD:]).hex()
                                    for _, before, _ in allocations],
                  "guards_after": [(after[:GUARD] + after[-GUARD:]).hex()
                                   for after in complete],
                  "pass": passed}
        self.trace.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        self.calls += 1
        self.checked_bytes += len(req) + len(reply) + len(state)
        self.checked_guard_bytes += 6 * GUARD
        if actual in range(8):
            self.statuses[str(actual)] += 1
        assert passed, (name, actual, expected, "whole-buffer or guard mismatch")
        return roots[1], roots[2]


def campaign(subject):
    # Enumerate every small allocation bitmap and every legal reserved prefix.
    for pages in range(1, 8):
        for bitmap in range(1 << pages):
            bits = [bool(bitmap & (1 << i)) for i in range(pages)]
            for prefix in range(pages + 1):
                if not all(bits[:prefix]):
                    continue
                state = state_for(bits, prefix)
                for count in range(1, pages + 2):
                    for alignment in (1, 2, 4, 8):
                        subject.check(f"small-claim-{pages}-{bitmap}-{prefix}-{count}-{alignment}",
                                      request(0, count, alignment), state)
                for start in range(pages):
                    for count in range(1, pages - start + 1):
                        subject.check(f"small-release-{pages}-{bitmap}-{prefix}-{start}-{count}",
                                      request(1, 0x601000 + start * PAGE, count), state)
    rng = random.Random(0xC01716)
    for number in range(300):
        pages = rng.choice((9, 17, 31, 64, 65, 127, 255, 256, 1024))
        prefix = rng.randrange(pages + 1)
        bits = [i < prefix or rng.randrange(4) == 0 for i in range(pages)]
        base = rng.choice((0, PAGE, 0x601000, LIMIT - pages * PAGE))
        state = state_for(bits, prefix, base, rng.randbytes(rng.randrange(12)))
        for count in (1, 2, 7, pages, pages + 1):
            subject.check(f"random-claim-{number}-{count}",
                          request(0, count, 1 << rng.randrange(0, 41)), state)
        for _ in range(5):
            start = rng.randrange(pages)
            count = rng.randrange(1, pages - start + 2)
            subject.check(f"random-release-{number}-{start}-{count}",
                          request(1, base + start * PAGE, count), state)

    normal = state_for([True, True] + [False] * 15, 2)
    good = request(0, 4, 1)
    for length in (0, 1, 7, 8, 16, 23, 25, 32):
        subject.check(f"reply-shape-{length}", good, normal, bytes([0x7D]) * length)
    for length in (0, 1, 7, 8, 16, 24, 31, 33, 40):
        subject.check(f"request-shape-{length}", (good + bytes(40))[:length], normal)
    for length in (0, 1, 8, 39, 40, 63, 64, 65, 66):
        subject.check(f"state-shape-{length}", good, normal[:length])
    for op in (2, 3, 1 << 32, U64):
        subject.check(f"operation-{op}", request(op, 0, 0, 1), normal)
    for op in (0, 1):
        subject.check(f"reserved-{op}", request(op, 1, 1, 1), normal)
    for count in (0, MAX_PAGES + 1, 1 << 32, U64):
        subject.check(f"claim-count-{count}", request(0, count, 1), normal)
        subject.check(f"release-count-{count}", request(1, 0x603000, count), normal)
    for alignment in (0, 3, 6, 65535, (1 << 40) + 1, 1 << 41, U64):
        subject.check(f"alignment-{alignment}", request(0, 1, alignment), normal)
    for address in (1, PAGE - 1, 0x600000, 0x601000, 0x602000, 0x601001,
                    LIMIT - PAGE, LIMIT, U64):
        subject.check(f"release-address-{address}", request(1, address, 1), normal)
    for offset in range(64):
        changed = bytearray(normal)
        changed[offset] ^= 1 << (offset % 8)
        subject.check(f"header-bit-{offset}", good, bytes(changed))
    for offset, bit in ((64, 1), (64, 2), (66, 2), (66, 128)):
        changed = bytearray(normal)
        changed[offset] ^= bit
        subject.check(f"bitmap-bit-{offset}-{bit}", good, bytes(changed))
    for field, value in ((8, 0), (8, MAX_PAGES + 1), (8, U64),
                         (16, LIMIT - PAGE), (16, LIMIT), (16, U64),
                         (24, 18), (24, U64), (32, 16), (32, U64)):
        changed = bytearray(normal)
        struct.pack_into("<Q", changed, field, value)
        subject.check(f"geometry-{field}-{value}", good, bytes(changed))
    # A physically misaligned arena start must not turn index alignment into PFN alignment.
    for base in (0, PAGE, 0x601000, LIMIT - 16 * PAGE):
        state = state_for([False] * 16, base=base)
        for alignment in (1, 2, 4, 8, 16, 32, 1 << 40):
            subject.check(f"physical-alignment-{base}-{alignment}", request(0, 3, alignment), state)
    for pages in (65535, 65536):
        state = state_for([False] * pages, base=LIMIT - pages * PAGE)
        answer, used = subject.check(f"maximum-claim-{pages}", request(0, pages, 1), state)
        _, address, count = struct.unpack("<3Q", answer)
        subject.check(f"maximum-release-{pages}", request(1, address, count), used)
    # Stateful fragmentation, all-or-nothing refusal, free-order variation and reuse.
    for sequence in range(16):
        base = (0x701 + sequence) * PAGE
        state = state_for([True] * 3 + [False] * 126, 3, base)
        allocated = []
        for step in range(70):
            count, alignment = rng.randrange(1, 12), 1 << rng.randrange(5)
            answer, state = subject.check(f"sequence-{sequence}-claim-{step}",
                                          request(0, count, alignment), state)
            code, address, actual_count = struct.unpack("<3Q", answer)
            if code == 0:
                allocated.append((address, actual_count))
        rng.shuffle(allocated)
        for step, (address, count) in enumerate(allocated):
            _, state = subject.check(f"sequence-{sequence}-release-{step}",
                                     request(1, address, count), state)
            subject.check(f"sequence-{sequence}-double-release-{step}",
                          request(1, address, count), state)
        _, state = subject.check(f"sequence-{sequence}-full-reuse", request(0, 126, 1), state)
        assert struct.unpack_from("<Q", state, 32)[0] == 0


def worker(library, trace_path):
    with gzip.open(trace_path, "wt", encoding="utf-8") as trace:
        subject = Native(library, trace)
        campaign(subject)
    assert all(subject.statuses[str(i)] > 0 for i in range(8))
    print(json.dumps({"status": "PASS", "native_calls": subject.calls,
                      "statuses": subject.statuses, "whole_root_bytes": subject.checked_bytes,
                      "guard_bytes": subject.checked_guard_bytes}, sort_keys=True))


def replay_trace(trace):
    """Recheck all saved roots and actual guard bytes without loading any ELF."""
    count, root_bytes, guard_bytes = 0, 0, 0
    statuses = {str(i): 0 for i in range(8)}
    with gzip.open(trace, "rt", encoding="utf-8") as stream:
        for line in stream:
            item = json.loads(line)
            req = bytes.fromhex(item["request"])
            reply = bytes.fromhex(item["reply_before"])
            state = bytes.fromhex(item["state_before"])
            expected = oracle(req, reply, state)
            assert item["index"] == count
            assert expected == (item["status"], bytes.fromhex(item["reply_after"]),
                                bytes.fromhex(item["state_after"]))
            assert item["expected_status"] == expected[0]
            assert item["request_after"] == item["request"] and item["guards_ok"] and item["pass"]
            assert len(item["guards_before"]) == len(item["guards_after"]) == 3
            before_guards = [bytes.fromhex(value) for value in item["guards_before"]]
            after_guards = [bytes.fromhex(value) for value in item["guards_after"]]
            assert before_guards == after_guards
            assert all(len(value) == 2 * GUARD for value in before_guards)
            statuses[str(expected[0])] += 1
            root_bytes += len(req) + len(reply) + len(state)
            guard_bytes += sum(map(len, before_guards))
            count += 1
    return {"status": "PASS", "native_calls": count, "statuses": statuses,
            "whole_root_bytes": root_bytes, "guard_bytes": guard_bytes}


def verify_saved(output):
    """Verify retained inputs, executable artifacts, trace and reported counts."""
    report = json.loads((output / "report.json").read_text())
    assert report["schema"] == "heptakernel.pmm-contiguous-native.v1"
    assert report["status"] == "PASS"
    assert digest((output / "pmm_contiguous.hepta").read_bytes()) == report["source_sha256"]
    assert digest((output / "test_pmm_contiguous.py").read_bytes()) == report["harness_sha256"]
    assert digest((output / "hia-toolchain-lock.json").read_bytes()) == report["toolchain_lock_sha256"]
    assert digest((output / "pmm-contiguous.o").read_bytes()) == report["object_sha256"]
    assert digest((output / "pmm-contiguous.so").read_bytes()) == report["library_sha256"]
    saved_lock = json.loads((output / "hia-toolchain-lock.json").read_text())
    assert saved_lock["compiler_sha256"] == report["compiler_sha256"]
    trace = output / "pmm-contiguous.trace.jsonl.gz"
    assert digest(trace.read_bytes()) == report["trace_sha256"]
    rechecked = replay_trace(trace)
    assert rechecked == report["execution"]
    assert rechecked["native_calls"] == report["saved_cases_rechecked"]
    assert report["saved_replay_new_native_calls"] == 0
    print(json.dumps({"status": "PASS", "saved_cases_rechecked": rechecked["native_calls"],
                      "new_native_calls": 0, "trace_sha256": report["trace_sha256"]}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    compiler, output = args.compiler.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    harness = Path(__file__).read_bytes()
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    assert digest(compiler.read_bytes()) == lock["compiler_sha256"]
    (output / SOURCE.name).write_bytes(source)
    (output / "test_pmm_contiguous.py").write_bytes(harness)
    (output / "hia-toolchain-lock.json").write_bytes(lock_bytes)

    def build(label, data):
        objects = []
        for generation in (1, 2):
            result = subprocess.run([str(compiler)], input=data, capture_output=True,
                                    env={"PATH": ""}, timeout=60)
            (output / f"{label}-{generation}.stderr").write_bytes(result.stderr)
            assert result.returncode == 0 and not result.stderr
            assert result.stdout.startswith(b"\x7fELF")
            objects.append(result.stdout)
        assert objects[0] == objects[1]
        obj, library = output / (label + ".o"), output / (label + ".so")
        obj.write_bytes(objects[0])
        undefined = subprocess.run(["nm", "-u", str(obj)], capture_output=True, check=True)
        assert not undefined.stdout and not undefined.stderr
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", str(library), str(obj)], check=True)
        return obj, library

    def execute(label, library):
        trace = output / (label + ".trace.jsonl.gz")
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker",
                                 str(library), str(trace)], capture_output=True, text=True, timeout=180)
        (output / (label + ".stdout")).write_text(result.stdout)
        (output / (label + ".stderr")).write_text(result.stderr)
        return result, trace

    obj, library = build("pmm-contiguous", source)
    result, trace = execute("pmm-contiguous", library)
    assert result.returncode == 0, result.stderr
    controls = {}
    mutations = (
        ("inverted-bit-publication", b"select(cb_alloc,cb_set,cb_cleared)", b"select(cb_alloc,cb_cleared,cb_set)"),
        ("reserved-release-admitted", b"compare.ge(ustart,u_prefix)", b"compare.ge(u_pages,u_prefix)"),
        ("relative-instead-of-physical-alignment", b"bit.and(eframe,e_mask)", b"bit.and(e_i,e_mask)"),
    )
    for label, before, after in mutations:
        assert source.count(before) == 1
        mutant_obj, mutant_library = build(label, source.replace(before, after))
        assert mutant_obj.read_bytes() != obj.read_bytes()
        observed, mutant_trace = execute(label, mutant_library)
        assert observed.returncode == 1 and "AssertionError" in observed.stderr
        controls[label] = {"status": "DETECTED", "returncode": observed.returncode,
                           "object_sha256": digest(mutant_obj.read_bytes()),
                           "trace_sha256": digest(mutant_trace.read_bytes())}
    # A saved readback recomputes the independent oracle and all outcomes.
    replayed = replay_trace(trace)
    execution = json.loads(result.stdout)
    assert replayed == execution
    assert SOURCE.read_bytes() == source and LOCK.read_bytes() == lock_bytes
    assert Path(__file__).read_bytes() == harness
    assert digest(compiler.read_bytes()) == lock["compiler_sha256"]
    report = {"schema": "heptakernel.pmm-contiguous-native.v1", "status": "PASS",
              "source_sha256": digest(source), "compiler_sha256": lock["compiler_sha256"],
              "harness_sha256": digest(harness), "toolchain_lock_sha256": digest(lock_bytes),
              "object_sha256": digest(obj.read_bytes()), "object_bytes": obj.stat().st_size,
              "library_sha256": digest(library.read_bytes()), "execution": execution,
              "trace_sha256": digest(trace.read_bytes()), "saved_cases_rechecked": replayed["native_calls"],
              "saved_replay_new_native_calls": 0, "controls": controls,
              "requires_exclusive_pmm_lock": True, "default_kernel_installed": False,
              "guest_execution": False, "full_linux_acceptance": "HOLD"}
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(Path(sys.argv[2]), Path(sys.argv[3]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-saved":
        verify_saved(Path(sys.argv[2]))
    else:
        main()
