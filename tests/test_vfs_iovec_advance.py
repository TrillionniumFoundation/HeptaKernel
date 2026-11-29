#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA iovec advancement tests against the pinned Linux helper body."""

import argparse
import ctypes
import hashlib
import itertools
import json
import random
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/vfs_iovec_advance.hepta"
LINUX_SHA = "4b647bc1df4e0e6c35a748cf8b35d9d6c014140098e63183749594f2b8c60cf8"
LINUX_BLOB = "56c59a2b589d384e3c0ee987c5866cd540284986"
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
MAX_COUNT = 0x7ffff000
MASK = (1 << 64) - 1


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def compile_oracle(linux_source, work):
    raw = linux_source.read_bytes()
    assert sha(raw) == LINUX_SHA, "unexpected Linux lib/iov_iter.c"
    assert hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest() == LINUX_BLOB
    source = raw.decode()
    start = source.index("static void iov_iter_iovec_advance(")
    body = source[start : source.index("\n}", start) + 2]
    code = work / "oracle.c"
    code.write_text(
        """
#include <stdint.h>
#include <stddef.h>
#define likely(x) (x)
struct iovec { void *iov_base; size_t iov_len; };
struct iov_iter { size_t count, iov_offset, nr_segs; const struct iovec *__iov; };
static const struct iovec *iter_iov(const struct iov_iter *i) { return i->__iov; }
"""
        + body
        + """
void observe(uint64_t n, uint64_t offset, uint64_t count, uint64_t size,
             const uint64_t *lengths, uint64_t *reply) {
    struct iovec v[1024] = {{0}};
    for (size_t j = 0; j < n; ++j)
        v[j].iov_len = lengths[j];
    struct iov_iter i = {count, offset, n, v};
    /* The public iov_iter_advance clamps before dispatching to this arm. */
    iov_iter_iovec_advance(&i, size < count ? size : count);
    reply[0] = n - i.nr_segs;
    reply[1] = i.iov_offset;
    reply[2] = i.count;
    reply[3] = count - i.count;
}
"""
    )
    lib_path = work / "oracle.so"
    run(["cc", "-std=gnu11", "-O2", "-fPIC", "-shared", str(code), "-o", str(lib_path)])
    lib = ctypes.CDLL(str(lib_path))
    observe = lib.observe
    observe.argtypes = [ctypes.c_uint64] * 4 + [ctypes.POINTER(ctypes.c_uint64)] * 2
    observe.restype = None

    def oracle(lengths, offset, count, size):
        reply = (ctypes.c_uint64 * 4)()
        observe(len(lengths), offset, count, size, (ctypes.c_uint64 * len(lengths))(*lengths), reply)
        return tuple(reply)

    return oracle


def compile_native(compiler, work):
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    source = SOURCE.read_bytes()
    first, second = (run([str(compiler)], input=source, env={"PATH": ""}) for _ in range(2))
    assert first == second and first.startswith(b"\x7fELF\x02\x01")
    obj = work / "native.o"
    obj.write_bytes(first)
    assert not run(["nm", "-u", str(obj)])
    so = work / "native.so"
    run(["ld", "-shared", "-z", "noexecstack", str(obj), "-o", str(so)])
    text = []
    for binary in (obj, so):
        section = work / (binary.name + ".text")
        run(["objcopy", "--dump-section", f".text={section}", str(binary), str(work / "extract.o")])
        text.append(section.read_bytes())
    assert text[0] == text[1]
    lib = ctypes.CDLL(str(so))
    f0 = lib.f0
    f0.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    f0.restype = ctypes.c_uint32

    def native(request, capacity=48):
        pad = b"\xd3" * 13
        original = pad + request + pad
        src = ctypes.create_string_buffer(original)
        target = pad + b"\x87" * capacity + pad
        dst = ctypes.create_string_buffer(target)
        scratch = ctypes.create_string_buffer(b"\x29" * 16)
        raw = bytes(scratch)
        rc = f0(ctypes.byref(src, len(pad)), len(request), ctypes.byref(dst, len(pad)), capacity, scratch, 16)
        assert src.raw[:-1] == original
        assert bytes(scratch) == raw
        written = dst.raw[:-1]
        if rc == 1:
            assert written == target
            return rc, None
        assert written[: len(pad)] == pad
        assert written[len(pad) + 32 :] == target[len(pad) + 32 :]
        return rc, struct.unpack_from("<4Q", written, len(pad))

    return native, {"object_sha256": sha(first), "source_sha256": sha(source), "text_bytes": len(text[0])}


def model(lengths, offset, count, size):
    if count == 0:
        return 0, offset, 0, 0
    moved = min(count, size)
    cursor = offset + moved
    boundary = 0
    for index, length in enumerate(lengths):
        boundary += length
        if cursor < boundary:
            return index, cursor - (boundary - length), count - moved, moved
    assert cursor == boundary
    return len(lengths), 0, count - moved, moved


def wire(lengths, offset, count, size, *, segments=None):
    nr = len(lengths) if segments is None else segments
    return struct.pack(f"<{4 + len(lengths)}Q", nr, offset, count, size, *lengths)


def exercise(native, oracle):
    cases = 0

    def verify(lengths, offset, count, size):
        nonlocal cases
        row = lengths, offset, count, size
        answer = oracle(*row)
        assert model(*row) == answer, (row, answer)
        assert native(wire(*row)) == (0, answer), (row, answer)
        cases += 1
        return answer

    for nr in range(5):
        for lengths in itertools.product([0, 1, 2, 4], repeat=nr):
            for offset in range((lengths[0] if lengths else 0) + 1):
                for count in range(sum(lengths) - offset + 1):
                    for size in (0, 1, 2, 4, count, count + 1, MASK):
                        verify(lengths, offset, count, size)

    rng = random.Random(0x285ECC)
    for _ in range(5000):
        lens = [rng.choice([0, 1, 2, rng.randrange(1 << 16)]) for _ in range(rng.randrange(65))]
        off = rng.randint(0, lens[0]) if lens else 0
        cnt = rng.randint(0, sum(lens) - off)
        move = rng.choice([0, 1, rng.randrange(cnt + 1), cnt, cnt + 1, MASK])
        verify(lens, off, cnt, move)

    verify([0] * 1023 + [MAX_COUNT], 0, MAX_COUNT, MASK)
    verify([MAX_COUNT], MAX_COUNT - 1, 1, 1)
    verify([MAX_COUNT], MAX_COUNT, 0, 0)

    lens, off, cnt = [0, 4, 0, 2, 5, 0], 0, 11
    for move in (0, 3, 1, 0, 2, 6, MASK):
        dropped, off, cnt, _ = verify(lens, off, cnt, move)
        lens = lens[dropped:]
    assert (lens, off, cnt) == ([], 0, 0)

    good = wire([0, 4], 0, 4, 1)
    for capacity in range(32):
        assert native(good, capacity) == (1, None)
        assert native(b"", capacity) == (1, None)
    assert native(good, 32) == (0, (1, 1, 3, 1))
    bad = [b"\0" * n for n in range(32)] + [good[:-1], good + b"\0"]
    bad += [
        wire([], 0, 0, 0, segments=1025),
        wire([], 0, 0, 0, segments=MASK),
        wire([], 1, 0, 0),
        wire([], 0, 1, 0),
        wire([1, 32], 2, 1, 0),
        wire([3, 4], 1, 7, 0),
        wire([MAX_COUNT, 1], 0, 0, 0),
        wire([MAX_COUNT + 1], 0, 0, 0),
        wire([MASK], 0, 0, 0),
        wire([MAX_COUNT], 0, MAX_COUNT + 1, 0),
    ]
    for req in bad:
        assert native(req) == (2, (0, 0, 0, 0))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--linux-source", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hepta-vfs-iovec-") as td:
        work = Path(td)
        oracle = compile_oracle(args.linux_source, work)
        native, evidence = compile_native(args.compiler.resolve(strict=True), work)
        evidence["differential_calls"] = exercise(native, oracle)
    evidence.update(compiler_sha256=COMPILER_SHA, linux_git_blob=LINUX_BLOB, status="PASS")
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
