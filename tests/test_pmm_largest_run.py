#!/usr/bin/env python3
"""Exercise the real HIA PMM's naturally aligned read-only run query."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import random
import subprocess
import tempfile

from test_native import Native, Model, PAGE, LIMIT

COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_hia(compiler, work, content, name):
    obj, shared = (work / (name + suffix) for suffix in (".o", ".so"))
    obj.write_bytes(subprocess.check_output([compiler], input=content))
    assert not subprocess.check_output(["nm", "-u", obj])
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", shared, obj], check=True)
    return shared, digest(obj.read_bytes())


def expected(model):
    frame = {address // PAGE for address in model.free}
    # Enumerate each possible size independently, then naturally aligned starts.
    # Run membership is tested as a subset, not through a bitmap or free suffix loop.
    for order in range(16, -1, -1):
        k = 1 << order
        if k <= len(frame):
            start = min(frame)
            first = (start + k - 1) // k * k
            if any(set(range(p, p + k)) <= frame for p in range(first, max(frame) + 2 - k, k)):
                return k
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert digest(compiler.read_bytes()) == COMPILER_SHA
    source = (ROOT / "src/kernel.hepta").read_bytes()
    counters = collections.Counter()
    with tempfile.TemporaryDirectory(prefix="hepta-pmm-largest-") as root:
        work = Path(root)
        library, obj_hash = compile_hia(compiler, work, source, "pmm")
        native = Native(library)

        def pair(model, command):
            assert native.call(command) == model.call(command), command
            counters["legacy_calls"] += 1

        def query(model):
            state = native.snapshot()
            size = expected(model)
            assert native.call((10, 0, 0, 0), reply_len=23) == (0, size)
            assert native.snapshot() == state
            if size > 0:
                assert native.call((8, size, size, 0))[0] == 0
            assert native.call((8, max(1, 2 * size), max(1, 2 * size), 0)) == (5, 0)
            assert native.snapshot() == state
            counters["largest_queries"] += 1
            counters["legacy_probe_calls"] += 1 + bool(size)
            counters[f"size_{size}"] += 1

        assert native.call((10, 0, 0, 0)) == (4, 0)
        counters["rejections"] += 1
        for n in range(1, 10):
            for pfn in (0, 1, 3, 17, LIMIT // PAGE - n):
                for mask in range(1 << n):
                    model = Model()
                    pair(model, (0, n, pfn * PAGE, 0))
                    for i in range(n):
                        if mask & (1 << i):
                            pair(model, (6, (pfn + i) * PAGE, 1, 0))
                    query(model)

        rng = random.Random(615328)
        for n, pfn, reserved in [(65536, 0, 0), (65536, 1, 0),
                                  (65536, LIMIT // PAGE - 65536, 65535)]:
            model = Model()
            pair(model, (0, n, pfn * PAGE, reserved))
            query(model)
            if model.free:
                pair(model, (6, (pfn + reserved) * PAGE, 1, 0))
                query(model)
        for _ in range(32):
            n, pfn = rng.randint(1, 320), rng.randrange(1 << 20)
            model = Model()
            pair(model, (0, n, pfn * PAGE, rng.randint(0, n)))
            for _ in range(40):
                command = rng.choice((4, 5, 6))
                size = rng.randint(1, 9)
                if command == 4:
                    pair(model, (command, size, 1 << rng.randrange(5), 0))
                else:
                    pair(model, (command, (pfn + rng.randrange(n + 1)) * PAGE, size, 0))
                query(model)

        state = native.snapshot()
        for bad in ((10, 1, 0, 0), (10, 0, 1, 0), (10, 0, 0, 1)):
            assert native.call(bad) == (6, 0)
            assert native.snapshot() == state
            counters["rejections"] += 1
        for length in range(16):
            assert native.call((10, 0, 0, 0), reply_len=length) == (1, 0)
            assert native.snapshot() == state
            counters["rejections"] += 1
        for extent in (0, 31, 33):
            assert native.call((10, 0, 0, 0), raw=b"\0" * extent) == (2, 0)
            assert native.snapshot() == state
            counters["rejections"] += 1
        native.state_storage[32 + 32] ^= 1
        invalid = native.snapshot()
        assert native.call((10, 0, 0, 0)) == (4, 0)
        assert native.snapshot() == invalid
        counters["rejections"] += 1

        mutants = (
            ("ignore-base", b"int.add.wrap(lfpfn,lfi)", b"int.add.wrap(lf_zero,lfi)", 1, 2, 1),
            ("skip-complete", b"compare.ge(lf_len,lfwant)", b"compare.gt(lf_len,lfwant)", 0, 2, 2),
        )
        for name, old, new, base, pages, size in mutants:
            assert source.count(old) == 1
            path, _ = compile_hia(compiler, work, source.replace(old, new), name)
            broken = Native(path)
            assert broken.call((0, pages, base * PAGE, 0)) == (0, pages)
            assert broken.call((10, 0, 0, 0)) != (0, size), name
            counters["compiled_mutants_detected"] += 1
    report = {"component": "native HIA PMM largest aligned run", "acceptance": "HOLD",
              "compiler_sha256": COMPILER_SHA, "source_sha256": digest(source),
              "object_sha256": obj_hash, "counts": dict(counters)}
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
