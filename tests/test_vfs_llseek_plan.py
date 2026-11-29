#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA llseek snapshot tests against the pinned Linux helper bodies."""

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
SOURCE = ROOT / "src/vfs_llseek_plan.hepta"
LINUX_SHA = "3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23"
LINUX_BLOB = "ccaaa454dce0240a38c1cb0fa88896dd347b541f"
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
MAX = (1 << 63) - 1
MASK = (1 << 64) - 1
OFFSETS = [-(1 << 63), -(1 << 63) + 1, -4096, -2, -1, 0, 1, 2, 4096, MAX - 1, MAX]
POSITIONS = [0, 1, 2, 17, 4096, MAX - 1, MAX]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def compile_oracle(linux_source, work):
    raw = linux_source.read_bytes()
    assert sha(raw) == LINUX_SHA, "unexpected Linux fs/read_write.c"
    assert hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest() == LINUX_BLOB
    source = raw.decode()
    signatures = [
        "static inline bool unsigned_offsets(",
        "static loff_t vfs_setpos_cookie(",
        "loff_t vfs_setpos(",
        "static int must_set_pos(",
        "loff_t\ngeneric_file_llseek_size(",
    ]
    bodies = []
    for signature in signatures:
        start = source.index(signature)
        bodies.append(source[start : source.index("\n}", start) + 2])
    code = work / "oracle.c"
    code.write_text(
        """
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint64_t u64;
typedef int64_t loff_t;
#define EINVAL 22
#define ENXIO 6
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define SEEK_DATA 3
#define SEEK_HOLE 4
#define FOP_UNSIGNED_OFFSET 1
#define guard(kind) (void)
struct file_operations { unsigned fop_flags; };
struct file { loff_t f_pos; const struct file_operations *f_op; int f_lock; };
static bool file_seek_cur_needs_f_lock(struct file *file) { (void)file; return false; }
"""
        + "\n".join(bodies)
        + """
void observe(uint64_t w, int64_t offset, int64_t pos, int64_t max, int64_t eof,
             int64_t *reply) {
    struct file_operations ops = {0};
    struct file file = {pos, &ops, 0};
    loff_t value = w > SEEK_HOLE ? -EINVAL : generic_file_llseek_size(&file, offset, (int)w, max, eof);
    reply[0] = value < 0 ? value : 0;
    reply[1] = file.f_pos;
    reply[2] = file.f_pos != pos;
}
"""
    )
    lib_path = work / "oracle.so"
    run(["cc", "-std=gnu11", "-O2", "-fwrapv", "-fPIC", "-shared", str(code), "-o", str(lib_path)])
    lib = ctypes.CDLL(str(lib_path))
    observe = lib.observe
    observe.argtypes = [ctypes.c_uint64] + [ctypes.c_int64] * 4 + [ctypes.POINTER(ctypes.c_int64)]
    observe.restype = None

    def oracle(row):
        reply = (ctypes.c_int64 * 3)()
        observe(*row, reply)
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

    def native(request, capacity=32):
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
        assert written[len(pad) + 24 :] == target[len(pad) + 24 :]
        return rc, struct.unpack_from("<qqq", written, len(pad))

    return native, {"object_sha256": sha(first), "source_sha256": sha(source), "text_bytes": len(text[0])}


def model(row):
    whence, offset, position, maxsize, eof = row
    if whence == 1 and offset == 0:
        return 0, position, 0
    if whence in (3, 4):
        if not 0 <= offset < eof:
            return -6, position, 0
        candidate = offset if whence == 3 else eof
    elif whence in (0, 1, 2):
        candidate = offset + (0, position, eof)[whence]
    else:
        return -22, position, 0
    if not 0 <= candidate <= maxsize:
        return -22, position, 0
    return 0, candidate, int(candidate != position)


def wire(row):
    return struct.pack("<5Q", *(value & MASK for value in row))


def exercise(native, oracle):
    rng = random.Random(0x185EEC)
    matrix = itertools.product([0, 1, 2, 3, 4, 5, 1 << 32, MASK], OFFSETS, POSITIONS, POSITIONS, POSITIONS)
    generated = (
        (rng.randrange(7), ctypes.c_int64(rng.getrandbits(64)).value,
         rng.getrandbits(63), rng.getrandbits(63), rng.getrandbits(63))
        for _ in range(12_000)
    )
    count = 0
    for row in itertools.chain(matrix, generated):
        expected = oracle(row)
        assert model(row) == expected, (row, model(row), expected)
        assert native(wire(row)) == (0, expected), (row, expected)
        count += 1

    # Apply an ordered sequence of returned proposals to a caller-owned snapshot.
    # The native slice itself never writes the request or live f_pos.
    pos = 0
    for whence, offset in [(0, 17), (1, 8), (1, 0), (2, -1), (4, 0), (3, -1), (0, 256), (5, 0)]:
        row = (whence, offset, pos, 127, 80)
        expected = oracle(row)
        assert native(wire(row)) == (0, expected)
        pos = expected[1]
        count += 1
    assert pos == 80

    good = wire((0, 10, 0, 100, 50))
    for capacity in range(24):
        assert native(good, capacity) == (1, None)
        assert native(b"", capacity) == (1, None)
    assert native(good, 24) == (0, (0, 10, 1))
    for size in [*range(40), 41, 48, 1024]:
        assert native(b"\0" * size) == (2, (0, 0, 0))
    for index in (2, 3, 4):
        for bad in (1 << 63, MASK):
            row = [0, 0, 0, 100, 50]
            row[index] = bad
            assert native(wire(row)) == (2, (0, 0, 0))
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--linux-source", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hepta-vfs-llseek-") as td:
        work = Path(td)
        oracle = compile_oracle(args.linux_source, work)
        native, evidence = compile_native(args.compiler.resolve(strict=True), work)
        evidence["differential_calls"] = exercise(native, oracle)
    evidence.update(compiler_sha256=COMPILER_SHA, linux_git_blob=LINUX_BLOB, status="PASS")
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
