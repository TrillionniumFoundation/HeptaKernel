#!/usr/bin/env python3
"""Run the actual freestanding HIA checksum arithmetic against pinned Linux inline functions."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_net_checksum.hepta"
COMPILER = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
INVALID = (1 << 64) - 1
WORD_MASK = (1 << 32) - 1
U64 = ctypes.c_uint64


def digest(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=30, **kwargs)


def compile_hia(compiler, data, directory, name):
    obj = directory / (name + ".o")
    lib = directory / (name + ".so")
    with obj.open("xb") as stream:
        run(compiler, input=data, stdout=stream, env={"PATH": ""})
    need(obj.read_bytes().startswith(b"\x7fELF"), "compiler did not emit ELF")
    need(not run("nm", "-u", obj, capture_output=True).stdout, "unresolved native symbols")
    run("ld", "-shared", "-z", "noexecstack", "-o", lib, obj)
    text = []
    for artifact in (obj, lib):
        original = artifact.read_bytes()
        raw = directory / (artifact.name + ".text")
        inspected = directory / (artifact.name + ".inspected")
        run("objcopy", "--dump-section", f".text={raw}", artifact, inspected)
        need(artifact.read_bytes() == original, "text extraction changed native artifact")
        text.append(raw.read_bytes())
    need(text[0] and text[0] == text[1], "linked text differs from native HIA object")
    return lib, obj.read_bytes(), text[0]


PINS = (
    ("include/net/checksum.h",
     "4251ff74db367041713098ed0723713532bfe1436a380fd0a4ad05a8ed16a38a",
     "3cbab35de5abef6ee3534a8620e3f745e78be9fb"),
    ("arch/x86/include/asm/checksum_64.h",
     "45fb4f1f8d52a455ea00521cc0eda7253f663c1e71982599c740e777fcb2560d",
     "da0182a2a4cec4cac5431bbcd80707323de950c3"),
    ("include/linux/bitops.h",
     "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
     "657eab2725ceff50516fd807458620c5ea5a1b86"),
)


def exact_function(data, name):
    results = re.findall(
        rf"^static\s+[^;{{}}]+?\b{name}\([^;{{}}]*\)\s*\{{\n[^{{}}]+?^\}}",
        data.decode(), flags=re.MULTILINE,
    )
    need(len(results) == 1, "did not find one exact body: " + name)
    return results[0]


def oracle_source(headers):
    generic, x86, bitops = headers
    return "\n".join((
        "#include <stdint.h>",
        "#define __force",
        "#undef __always_inline",
        "#define __always_inline inline __attribute__((always_inline))",
        "typedef uint32_t __u32, u32, __wsum;",
        "typedef uint16_t __sum16;",
        exact_function(x86, "csum_fold"),
        exact_function(x86, "add32_with_carry"),
        exact_function(x86, "csum_add"),
        exact_function(bitops, "ror32"),
        exact_function(generic, "csum_shift"),
        exact_function(generic, "csum_block_add"),
        """uint64_t fold(uint64_t v) {
            return v <= UINT32_MAX ? csum_fold(v) : UINT64_MAX;
        }
        uint64_t block_add(uint64_t a, uint64_t b, uint64_t odd) {
            return a <= UINT32_MAX && b <= UINT32_MAX && odd <= 1
                 ? csum_block_add(a, b, odd) : UINT64_MAX;
        }""",
    ))


def functions(path, prefix):
    lib = ctypes.CDLL(str(path))
    f = getattr(lib, prefix + "fold")
    c = getattr(lib, prefix + "block_add")
    f.argtypes, f.restype = [U64], U64
    c.argtypes, c.restype = [U64] * 3, U64
    return f, c


def word_sum(raw):
    padded = raw + b"\0" * (len(raw) % 2)
    return sum(int.from_bytes(padded[i:i + 2], "little") for i in range(0, len(padded), 2))


def verify(compiler, headers, directory):
    data = SOURCE.read_bytes()
    lib, obj, machine = compile_hia(compiler, data, directory, "candidate")
    _, obj2, machine2 = compile_hia(compiler, data, directory, "rebuild")
    need(obj == obj2 and machine == machine2, "nonreproducible compiler output")
    c_source = directory / "oracle.c"
    c_source.write_text(oracle_source(headers))
    oracle = directory / "oracle.so"
    run("cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        "-o", oracle, c_source)
    f, c = functions(lib, "linux_x86_csum_")
    rf, rc = functions(oracle, "")
    folds = combines = fragment_checks = 0

    def check_fold(value):
        nonlocal folds
        actual, expected = f(value), rf(value)
        need(actual == expected, f"fold {value:#x}: {actual:#x} != {expected:#x}")
        folds += 1

    def check_combine(left, right, parity):
        nonlocal combines
        args = (left, right, parity)
        actual, expected = c(*args), rc(*args)
        need(actual == expected, f"combine {args}: {actual:#x} != {expected:#x}")
        combines += 1

    need(f(0) == 65535 and f(WORD_MASK) == 0, "ones-complement zero signs differ")
    need(c(WORD_MASK, 1, 0) == 1, "carry is not fed back")
    need(c(0, 0x12345678, 1) == 0x78123456, "odd fragment must rotate clockwise")
    for k in range(1 << 16):
        check_fold(k * 0x10001)
        check_fold((65535 - k) << 16 | k)
    rng = random.Random(0x4353554D)
    directed = [0, 1, 0xFF, 0x100, 0xFFFF, 0x10000, 0x80000000, WORD_MASK,
                WORD_MASK + 1, INVALID, *(1 << k for k in range(64))]
    for a in directed:
        check_fold(a)
        for b in directed:
            for p in (0, 1, 2, INVALID):
                check_combine(a, b, p)
    for _ in range(32768):
        a, b = rng.getrandbits(32), rng.getrandbits(32)
        check_fold(a)
        check_combine(a, b, 0)
        check_combine(a, b, 1)
    for length in (0, 1, 2, 3, 7, 19, 20, 59, 60, 1472, 1500):
        for _ in range(24):
            payload = rng.randbytes(length)
            whole = rf(word_sum(payload))
            for offset in (0, length, length // 2, rng.randrange(length + 1)):
                a, b = word_sum(payload[:offset]), word_sum(payload[offset:])
                need(f(c(a, b, offset % 2)) == whole, "fragment join checksum mismatch")
                fragment_checks += 1

    mutants = (
        (b'int.add.wrap(wrapped,carry)', b'int.add.wrap(wrapped,wrapped)',
         lambda ff, _: ff(WORD_MASK), rf(WORD_MASK)),
        (b'{"value":24}', b'{"value":23}', lambda _, cc: cc(0, 0x12345678, 1), rc(0, 0x12345678, 1)),
        (b'int.add.wrap(low32,carry32)', b'int.add.wrap(low32,low32)',
         lambda _, cc: cc(WORD_MASK, 1, 0), rc(WORD_MASK, 1, 0)),
        (b'compare.le(p1,one)', b'compare.le(one,p1)', lambda _, cc: cc(1, 2, 2), INVALID),
    )
    for i, (before, after, probe, expected) in enumerate(mutants):
        need(before in data, f"mutant {i} did not match source")
        mutated, _, _ = compile_hia(compiler, data.replace(before, after, 1), directory, f"mutant{i}")
        mf, mc = functions(mutated, "linux_x86_csum_")
        need(probe(mf, mc) != expected, f"semantic mutation {i} escaped oracle")
    return {
        "status": "PASS", "fold_comparisons": folds, "combine_comparisons": combines,
        "fragment_join_comparisons": fragment_checks, "semantic_mutations_rejected": len(mutants),
        "compiler_sha256": COMPILER, "source_sha256": digest(data),
        "object_sha256": digest(obj), "text_sha256": digest(machine),
        "upstream_headers": {p: {"sha256": s, "git_blob": g} for p, s, g in PINS},
        "packet_parser_or_transport": False, "full_linux_acceptance": "HOLD",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--linux-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    need(digest(compiler.read_bytes()) == COMPILER, "wrong pinned compiler")
    headers = []
    for path, sha, git in PINS:
        raw = (args.linux_root / path).read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        need(digest(raw) == sha and blob == git, "wrong pinned Linux header: " + path)
        headers.append(raw)
    with tempfile.TemporaryDirectory(prefix="hia-x86-checksum-") as temp:
        report = verify(compiler, headers, Path(temp))
    with args.report.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
