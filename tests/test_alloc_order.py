#!/usr/bin/env python3
"""Execute the real HIA order planner, Linux get_order, and HIA PMM."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
LINUX_SHA = "286af683661cae7dc76c4dea4bdb275deff3ef96b1011c46394b6cac08e2e9da"
LINUX_BLOB = "875ccae19683205a098103035eb6b9d0c60bba38"
PAGE = 4096
MAX = (1 << 64) - 1
MARK = b"\xa5"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def native(compiler, source, out, name):
    obj, so = out / (name + ".o"), out / (name + ".so")
    for _ in range(2):
        generated = subprocess.run([compiler], input=source, capture_output=True,
                                   check=True, env={"PATH": ""}).stdout
        assert generated.startswith(b"\x7fELF")
        if obj.exists():
            assert obj.read_bytes() == generated
        obj.write_bytes(generated)
    assert not subprocess.check_output(["nm", "-u", obj]).strip()
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", so, obj], check=True)
    sections = []
    for binary in (obj, so):
        section = out / (binary.name + ".text")
        subprocess.run(["objcopy", "--dump-section", f".text={section}", binary], check=True)
        sections.append(section.read_bytes())
    assert sections[0] == sections[1] and sections[0]
    lib = ctypes.CDLL(str(so))
    entry = lib.f0
    entry.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    entry.restype = ctypes.c_uint32
    return entry, {"source_sha256": digest(source), "object_sha256": digest(generated),
                   "text_sha256": digest(sections[0])}


def linux_oracle(header, out):
    data = header.read_bytes()
    assert digest(data) == LINUX_SHA
    assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == LINUX_BLOB
    (out / "getorder.h").write_bytes(data)
    (out / "linux").mkdir()
    (out / "linux/compiler.h").write_text(
        "#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n"
        "#define __attribute_const__ __attribute__((const))\n")
    (out / "linux/log2.h").write_text(
        "static inline int fls64(unsigned long long v) { return v ? 64-__builtin_clzll(v) : 0; }\n"
        "#define ilog2(v) (fls64(v)-1)\n")
    src = out / "oracle.c"
    src.write_text("#define PAGE_SHIFT 12\n#define BITS_PER_LONG 64\n"
                   "_Static_assert(sizeof(unsigned long)==8,\"x86-64 ABI only\");\n"
                   "#include \"getorder.h\"\n"
                   "int linux_order(unsigned long n) { return get_order(n); }\n"
                   "int linux_const_order(unsigned n) { switch(n) {"
                   "case 0: return get_order(1UL); case 1: return get_order(4097UL);"
                   "case 2: return get_order(~0UL); default: return -1; } }\n")
    so = out / "oracle.so"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-shared",
                    "-fPIC", "-I", out, "-o", so, src], check=True)
    lib = ctypes.CDLL(str(so))
    lib.linux_order.argtypes = [ctypes.c_uint64]
    lib.linux_order.restype = ctypes.c_int
    assert [lib.linux_const_order(i) for i in range(3)] == [0, 1, 52]
    return lib.linux_order


def call(entry, wire, reply_size, memory=None):
    req = ctypes.create_string_buffer(MARK * 16 + wire + MARK * 16)
    reply = ctypes.create_string_buffer(MARK * (32 + reply_size))
    state = memory if memory is not None else ctypes.create_string_buffer(MARK * 48)
    before = bytes(req)
    ret = entry(ctypes.addressof(req) + 16, len(wire),
                ctypes.addressof(reply) + 16, reply_size,
                ctypes.addressof(state) + 16, len(state) - (32 if memory is not None else 33))
    assert bytes(req) == before
    assert bytes(reply)[:16] == MARK * 16 and bytes(reply)[16 + reply_size:] == MARK * 16 + b"\0"
    assert bytes(state)[:16] == MARK * 16
    if memory is None:
        assert bytes(state) == MARK * 48 + b"\0"
    else:
        assert bytes(state)[-16:] == MARK * 16
    return ret, bytes(reply)[16:16 + reply_size]


def execute(order, cap, size, reply_size=32):
    ret, raw = call(order, struct.pack("<2Q", size, cap), reply_size)
    if reply_size < 24:
        assert ret == 1 and raw == MARK * reply_size
        return 1, 0, 0
    status, count, pages = struct.unpack_from("<3Q", raw)
    assert ret == status and raw[24:] == MARK * (reply_size - 24)
    return status, count, pages


def check_pmm(order, pmm):
    count = 0
    for base, pages, prefix in ((0, 64, 0), (0x503000, 83, 5), (0x291000, 49, 17),
                                 ((1 << 52) - 71 * PAGE, 71, 2)):
        state = (ctypes.c_ubyte * (64 + (pages + 7) // 8 + 32))()
        ctypes.memset(ctypes.addressof(state), MARK[0], len(state))

        def invoke(op, a=0, b=0, c=0):
            nonlocal count
            count += 1
            ret, reply = call(pmm, struct.pack("<4Q", op, a, b, c), 16, state)
            assert struct.unpack_from("<Q", reply)[0] == ret
            return ret, struct.unpack_from("<Q", reply, 8)[0]

        assert invoke(0, pages, base, prefix) == (0, pages - prefix)
        live = set(range(prefix, pages))
        claims = []
        for size in [1, PAGE + 1, 5 * PAGE, 20 * PAGE, PAGE, 51 * PAGE, PAGE + 3] * 3:
            status, _, run = execute(order, pages, size)
            if status == 3:
                continue
            assert status == 0
            start = next((i for i in sorted(live)
                          if (base // PAGE + i) % run == 0
                          and all(i + p in live for p in range(run))), None)
            before = bytes(state)
            actual = invoke(4, run, run)
            if start is None:
                assert actual == (5, 0) and bytes(state) == before
            else:
                assert actual == (0, base + start * PAGE)
                claims.append((start, run))
                live.difference_update(range(start, start + run))
            assert invoke(3) == (0, len(live))
        for start, run in reversed(claims):
            assert invoke(5, base + start * PAGE, run) == (0, 0)
            live.update(range(start, start + run))
        assert invoke(3) == (0, pages - prefix)
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", required=True, type=Path)
    p.add_argument("--linux-getorder", required=True, type=Path)
    args = p.parse_args()
    compiler = args.compiler.resolve()
    assert digest(compiler.read_bytes()) == COMPILER_SHA
    with tempfile.TemporaryDirectory(prefix="hepta-alloc-order-") as tmp:
        out = Path(tmp)
        oracle = linux_oracle(args.linux_getorder, out)
        source = (ROOT / "src/alloc_order.hepta").read_bytes()
        entry, identity = native(compiler, source, out, "order")
        pmm, pmm_id = native(compiler, (ROOT / "src/kernel.hepta").read_bytes(), out, "pmm")
        rng = random.Random(199228)
        edge = sorted({n for j in range(65) for d in (-2, -1, 0, 1, 2)
                       if 1 <= (n := (1 << j) + d) <= MAX})
        goals = [(n, cap) for n in edge for cap in (1, 3, 1023, 1024, 65535, 65536)]
        goals += [(rng.randrange(1, MAX + 1), rng.randint(1, 65536)) for _ in range(4000)]
        goals += [(rng.randrange(1, 1 << 28), rng.randint(1, 65536)) for _ in range(4000)]
        for size, cap in goals:
            expected = ((size + PAGE - 1) // PAGE - 1).bit_length()
            assert oracle(size) == expected
            pages = 1 << expected
            assert execute(entry, cap, size) == (0 if pages <= cap else 3, expected, pages)
        for short in range(24):
            assert execute(entry, 1, 1, short) == (1, 0, 0)
        bad = [b"x" * n for n in range(40) if n != 16]
        bad.extend(struct.pack("<2Q", size, cap) for size, cap in
                   [(0, 1), (1, 0), (1, 65537), (1, MAX)])
        for wire in bad:
            code, data = call(entry, wire, 32)
            assert code == 2 and data == struct.pack("<3Q", 2, 0, 0) + MARK * 8
        mutant = source.replace(b'const() {"value":12}', b'const() {"value":13}', 1)
        assert mutant != source
        bad_entry, mutant_id = native(compiler, mutant, out, "mutant")
        assert execute(entry, 4, 4097) == (0, oracle(4097), 2)
        assert execute(bad_entry, 4, 4097) != (0, oracle(4097), 2)
        pmm_calls = check_pmm(entry, pmm)
    print(json.dumps({"status": "PASS", "compiler_sha256": COMPILER_SHA,
                      "linux_header_sha256": LINUX_SHA, "linux_header_git_blob": LINUX_BLOB,
                      "native": identity, "pmm": pmm_id, "mutant": mutant_id,
                      "native_oracle_cases": len(goals), "constant_oracle_cases": 3,
                      "short_reply_cases": 24, "malformed_cases": len(bad),
                      "pmm_calls": pmm_calls, "semantic_mutants_rejected": 1}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
