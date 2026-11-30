#!/usr/bin/env python3
"""Exercise HIA's capped fallback allocation through the native six-register ABI."""
import argparse
import collections
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile

from test_native import Native, Model, PAGE, LIMIT
from test_pmm_largest_run import COMPILER_SHA, ROOT, compile_hia, digest, expected

PARENT_SOURCE = "b05960b552bcd6db62b8fda30a145b7bbfe684dd74bc79976f9b636699be50e0"


def extended(native, command, length=24):
    request = struct.pack("<4Q", *command)
    q = ctypes.create_string_buffer(b"\x8b" * 32 + request + b"\x8b" * 32)
    r = ctypes.create_string_buffer(b"\x85" * (length + 64))
    before_q, before_r = bytes(q), bytes(r)
    result = native.entry(ctypes.addressof(q) + 32, 32, ctypes.addressof(r) + 32,
                          length, native.state_ptr, native.capacity)
    after = bytes(r)
    assert bytes(q) == before_q
    native.guards()
    if length < 16:
        assert result == 1 and before_r == after
        return result, 0, 0
    status, value = struct.unpack_from("<QQ", after, 32)
    assert status == result
    if result == 0:
        assert length >= 24
        pages, = struct.unpack_from("<Q", after, 48)
        wrote = 24
    else:
        assert value == 0
        pages, wrote = 0, 16
    assert before_r[:32] == after[:32] and before_r[32+wrote:] == after[32+wrote:]
    return status, value, pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "parent-source", "report"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert digest(compiler.read_bytes()) == COMPILER_SHA
    parent_src = args.parent_source.read_bytes()
    assert digest(parent_src) == PARENT_SOURCE
    candidate_src = (ROOT / "src/kernel.hepta").read_bytes()
    stats = collections.Counter()
    with tempfile.TemporaryDirectory(prefix="hepta-largest-allocate-") as directory:
        tmp = Path(directory)
        parent_lib, parent_obj = compile_hia(compiler, tmp, parent_src, "parent")
        candidate_lib, candidate_obj = compile_hia(compiler, tmp, candidate_src, "candidate")
        old, new = Native(parent_lib), Native(candidate_lib)
        model = Model()

        def replay(command):
            assert old.call(command) == new.call(command) == model.call(command)
            assert old.snapshot() == new.snapshot()
            stats["legacy_replay"] += 1

        def alloc(cap):
            original = new.snapshot()
            size = min(cap, expected(model))
            if size:
                command = (4, size, size, 0)
                want = model.call(command)
                assert want[0] == 0 and old.call(command) == want
                assert extended(new, (11, cap, 0, 0), length=29) == (*want, size)
                assert old.snapshot() == new.snapshot()
                stats["allocated"] += 1
                stats["lower_order"] += size < cap
                stats["physical_zero"] += want[1] == 0
                return want[1], size
            assert extended(new, (11, cap, 0, 0)) == (5, 0, 0)
            assert original == old.snapshot() == new.snapshot()
            stats["empty"] += 1
            return None

        assert extended(new, (11, 1, 0, 0)) == (4, 0, 0)
        stats["rejections"] += 1
        for n in range(1, 9):
            for pfn in (0, 3, LIMIT // PAGE - n):
                for mask in range(1 << n):
                    replay((0, n, pfn * PAGE, 0))
                    for i in range(n):
                        if mask & (1 << i):
                            replay((6, (pfn + i) * PAGE, 1, 0))
                    for orders in (1, 4, 8, 65536):
                        pair = alloc(orders)
                        if pair:
                            replay((5, *pair, 0))
        rng = random.Random(3428)
        for case in range(36):
            n, pfn = (65536, 0) if case == 0 else (rng.randint(1, 97), rng.randrange(1 << 20))
            reserved = 0 if case == 0 else rng.randrange(n + 1)
            replay((0, n, pfn * PAGE, reserved))
            owned = []
            for _ in range(1 if case == 0 else 64):
                if owned and rng.random() < .42:
                    addr, size = owned.pop(rng.randrange(len(owned)))
                    replay((5, addr, size, 0))
                else:
                    pair = alloc(65536 if case == 0 else 1 << rng.randrange(17))
                    if pair:
                        owned.append(pair)
            for addr, size in owned:
                replay((5, addr, size, 0))
            replay((3, 0, 0, 0))
        before = new.snapshot()
        for cap, x, y in ((0,0,0),(3,0,0),(131072,0,0),(1<<63,0,0),(1,1,0),(1,0,1)):
            assert extended(new, (11, cap, x, y)) == (6, 0, 0)
            assert new.snapshot() == before
            stats["rejections"] += 1
        for length in range(24):
            assert extended(new, (11, 1, 0, 0), length) == (1, 0, 0)
            assert new.snapshot() == before
            stats["rejections"] += 1
        new.state_storage[64] ^= 1
        invalid = new.snapshot()
        assert extended(new, (11, 1, 0, 0)) == (4, 0, 0)
        assert new.snapshot() == invalid
        stats["rejections"] += 1
        for name, a, b in (
            ("ignore-cap", b"select(fc_fit,fc_best,fccap)", b"select(fc_fit,fc_best,fc_best)"),
            ("read-only", b"fk_mode:u64 = const() {\"value\":0}", b"fk_mode:u64 = const() {\"value\":1}"),
        ):
            assert candidate_src.count(a) == 1
            lib, _ = compile_hia(compiler, tmp, candidate_src.replace(a, b), name)
            obj = Native(lib)
            assert obj.call((0, 8, 0, 0)) == (0, 8)
            reply = extended(obj, (11, 4, 0, 0))
            remaining = obj.call((3, 0, 0, 0))
            assert (reply, remaining) != ((0, 0, 4), (0, 4)), name
            stats["compiled_mutants_detected"] += 1
    report = {"scope": "native HIA single-owner capped fallback allocation", "acceptance": "HOLD",
              "parent_object_sha256": parent_obj, "candidate_object_sha256": candidate_obj,
              "compiler_sha256": COMPILER_SHA, "candidate_source_sha256": digest(candidate_src),
              "counts": dict(stats)}
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
