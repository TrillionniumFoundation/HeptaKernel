#!/usr/bin/env python3
"""Pair the native byte-order PMM entry against its exact predecessor."""
import argparse
import collections
import json
from pathlib import Path
import random
import tempfile

from test_alloc_order import COMPILER_SHA, MAX, PAGE, ROOT, digest, linux_oracle, native
from test_native import Model, Native

PARENT_SHA = "5096789c956e4ff00e7fcdf23a3f498be82cad04db9ee86e9f9d5882e5644c6c"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("compiler", "linux-getorder", "parent-source"):
        p.add_argument("--" + arg, type=Path, required=True)
    args = p.parse_args()
    compiler = args.compiler.resolve()
    assert digest(compiler.read_bytes()) == COMPILER_SHA
    parent = args.parent_source.read_bytes()
    assert digest(parent) == PARENT_SHA
    current = (ROOT / "src/kernel.hepta").read_bytes()
    counters = collections.Counter()
    with tempfile.TemporaryDirectory(prefix="hepta-alloc-bytes-") as tmp:
        out = Path(tmp)
        c_order = linux_oracle(args.linux_getorder, out)
        _, parent_id = native(compiler, parent, out, "parent")
        _, current_id = native(compiler, current, out, "current")
        rng = random.Random(54013)
        geometries = [(0, 128, 0), (0x503000, 83, 5), ((1 << 52) - 71 * PAGE, 71, 2),
                      (0x721000, 1, 1), (0x800000, 65536, 65535)]
        for i in range(24):
            n = rng.randint(9, 150)
            geometries.append((rng.randrange(1 << 20) * PAGE, n, rng.randrange(n)))
        for base, n, prefix in geometries:
            capacity = 64 + (n + 7) // 8
            a, b = (Native(out / (k + ".so"), capacity) for k in ("parent", "current"))
            model = Model(capacity)

            def unchanged(command):
                assert a.call(command) == b.call(command) == model.call(command)
                assert a.snapshot() == b.snapshot()
                counters["existing_ops"] += 1

            def by_bytes(size):
                order = ((size + PAGE - 1) // PAGE - 1).bit_length()
                assert order == c_order(size)
                run = 1 << order
                before = b.snapshot()
                expected = model.call((4, run, run, 0))
                assert a.call((4, run, run, 0)) == b.call((9, size, 0, 0)) == expected
                assert a.snapshot() == b.snapshot()
                if expected[0]:
                    assert before == b.snapshot()
                counters["paired_bytes"] += 1
                counters[f"bytes_status_{expected[0]}"] += 1
                return (expected[1], run) if expected[0] == 0 else None

            assert by_bytes(1) is None
            unchanged((0, n, base, prefix))
            owned = []
            for i in range(220 if n < 1000 else 22):
                if owned and rng.random() < .45:
                    adr, run = owned.pop(rng.randrange(len(owned)))
                    unchanged((5, adr, run, 0))
                size = [1, PAGE, PAGE + 1, MAX, n * PAGE, n * PAGE + 1,
                        rng.randint(1, 15 * PAGE)][i % 7]
                attempted = by_bytes(size)
                if attempted is not None:
                    addr, run = attempted
                    assert (addr // PAGE) % run == 0 and run * PAGE >= size
                    owned.append(attempted)
                unchanged((3, 0, 0, 0))
            for adr, run in owned:
                unchanged((5, adr, run, 0))
            assert b.call((3, 0, 0, 0)) == (0, n - prefix)
            for invalid in ((9, 0, 0, 0), (9, PAGE, 1, 0), (9, PAGE, 0, 1)):
                before = b.snapshot()
                assert b.call(invalid) == (6, 0) and before == b.snapshot()
                counters["invalid_args"] += 1
            for reply_len in range(16):
                before = b.snapshot()
                assert b.call((9, 1, 0, 0), reply_len=reply_len) == (1, 0)
                assert before == b.snapshot()
                counters["short_replies"] += 1
            # An ordinary metadata-validation refusal must still precede commitment.
            a.state_storage[32] ^= 1
            b.state_storage[32] ^= 1
            before = b.snapshot()
            assert a.call((4, 2, 2, 0)) == b.call((9, PAGE + 1, 0, 0)) == (4, 0)
            assert before == b.snapshot() == a.snapshot()
            counters["invalid_state"] += 1
        assert all(counters[f"bytes_status_{status}"] > 0 for status in (0, 4, 5))
        mutant = current.replace(b'bo_shift:u64 = const() {"value":12}',
                                 b'bo_shift:u64 = const() {"value":13}', 1)
        assert mutant != current
        _, mutant_id = native(compiler, mutant, out, "mutant")
        mut = Native(out / "mutant.so", 66)
        assert mut.call((0, 16, 0, 0)) == (0, 16)
        assert mut.call((9, PAGE + 1, 0, 0)) == (0, 0)
        assert mut.call((3, 0, 0, 0)) == (0, 15)  # this mutant allocates just one page
        real = Native(out / "current.so", 66)
        assert real.call((0, 16, 0, 0)) == (0, 16)
        assert real.call((9, PAGE + 1, 0, 0)) == (0, 0)
        assert real.call((3, 0, 0, 0)) == (0, 14)
    print(json.dumps({"status": "PASS", "arenas": len(geometries), "counts": counters,
                      "current": current_id, "parent": parent_id, "mutant": mutant_id,
                      "semantic_mutants_rejected": 1}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
