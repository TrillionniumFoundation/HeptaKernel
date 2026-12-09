#!/usr/bin/env python3
"""Build native HIA, then compare its f0 ABI with whole-buffer network sums."""
import argparse
import ctypes
import hashlib
import json
import pathlib
import random
import struct
import subprocess
import tempfile

COMPILER = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/net_checksum_stream.hepta"
BAD = 0xFFFFFFFF


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(argv):
    return subprocess.run(argv, check=True, capture_output=True).stdout


def build(tmp, compiler, source, label):
    obj, so = (tmp / (label + suffix) for suffix in (".o", ".so"))
    binary = subprocess.run([compiler], input=source, check=True, capture_output=True).stdout
    obj.write_bytes(binary)
    assert not command(["nm", "-u", obj])
    command(["ld", "-shared", "-z", "noexecstack", "-o", so, obj])
    shared = so.read_bytes()
    obj_text, so_text = tmp / (label + ".objtext"), tmp / (label + ".sotext")
    # Without an explicit output, objcopy rewrites its input even for a dump.
    command(["objcopy", "--dump-section", f".text={obj_text}", obj, "/dev/null"])
    command(["objcopy", "--dump-section", f".text={so_text}", so, "/dev/null"])
    assert obj.read_bytes() == binary and so.read_bytes() == shared
    assert obj_text.read_bytes() == so_text.read_bytes()
    f = ctypes.CDLL(str(so)).f0
    f.argtypes = (ctypes.c_void_p, ctypes.c_size_t) * 3
    f.restype = ctypes.c_uint32
    return f, sha(binary), sha(obj_text.read_bytes())


def call(f, wire):
    a = ctypes.create_string_buffer(b"R" + wire + b"Z")
    reply = ctypes.create_string_buffer(b"guard reply")
    state = ctypes.create_string_buffer(b"guard state")
    files = (a, reply, state)
    before = [x.raw for x in files]
    result = f(ctypes.addressof(a) + 1, len(wire), reply, 11, state, 11)
    assert [x.raw for x in files] == before, "mutated input or guard"
    return result


def encode(part, op=0, payload=b""):
    return struct.pack("<HHB", part & 0xFFFF, part >> 16, op) + payload


def sum_words(raw):
    assert len(raw) % 2 == 0
    words = struct.unpack(f">{len(raw)//2}H", raw)
    total = sum(words)
    # Distinguish the two one's-complement representations of zero.
    return 1 + (total - 1) % 65535 if total else 0


def prefix_state(prefix):
    odd = len(prefix) % 2
    return sum_words(prefix[:len(prefix)-odd]) | ((prefix[-1] + 1) << 16 if odd else 0)


def groups(f, payload, cuts, stats):
    part = 0
    for start, end in zip(cuts, cuts[1:]):
        part = call(f, encode(part, payload=payload[start:end]))
        assert part == prefix_state(payload[:end]), ("prefix", len(payload), end, part)
        stats["prefix"] += 1
    checksum = call(f, encode(part, 1))
    expected = sum_words(payload + b"\0" * (len(payload) % 2)) ^ 0xFFFF
    assert checksum == expected, ("final", len(payload), checksum, expected)
    stats["finalize"] += 1
    return checksum


def exercise(f):
    rng = random.Random(20261130)
    stats = {"prefix": 0, "finalize": 0, "refusals": 0}
    for n in range(65):
        payload = rng.randbytes(n)
        for cut in range(n+1):
            groups(f, payload, [0, cut, n], stats)
    for n in (0, 1, 2, 3, 5, 19, 100, 577, 1500, 4095, 4096, 65534, 65535):
        payload = rng.randbytes(n)
        for _ in range(20):
            cuts = [0] + sorted(rng.randrange(n+1) for _ in range(15)) + [n]
            groups(f, payload, cuts, stats)
        groups(f, payload, [0,n], stats)
    cases = {
        "": 0xffff,
        "ff": 0x00ff,
        "ffff": 0x0000,
        "0001f203f4f5f6f7": 0x220d,  # RFC 1071 numerical example.
        "450000730000400040110000c0a80001c0a800c7": 0xb861,
    }
    for payload, checksum in cases.items():
        b = bytes.fromhex(payload)
        assert groups(f, b, list(range(len(b)+1)), stats) == checksum
    bad = [bytes(n) for n in range(5)]
    bad += [encode(0, 1, b"Y"), encode(0, 2), encode(0, 255), encode(257<<16),
            encode(65535<<16), encode(0, payload=b"Z"*65536)]
    for wire in bad:
        assert call(f, wire) == BAD, ("accept bad request", len(wire))
        stats["refusals"] += 1
    for pending in range(257):
        for sum_ in (0, 1, 0xFFFF):
            v = pending<<16 | sum_
            assert call(f, encode(v)) == v
            stats["prefix"] += 1
    return stats


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=pathlib.Path, required=True)
    args = p.parse_args()
    compiler = args.compiler.resolve()
    if sha(compiler.read_bytes()) != COMPILER:
        raise ValueError("compiler lock mismatch")
    source = SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as base:
        tmp = pathlib.Path(base)
        f, obj_sha, text_sha = build(tmp, compiler, source, "primary")
        counts = exercise(f)
        mutants = (
            (b"bit.or(p_bits,lo)", b"bit.or(p_hi,lo)"),
            (b"fpending,f0)", b"fpending,f1)"),
            (b"compare.le(rp,bound)", b"compare.le(rp,rs)"),
        )
        for i, (old, new) in enumerate(mutants):
            assert source.count(old) == 1
            mf, _, _ = build(tmp, compiler, source.replace(old, new), f"mutant_{i}")
            try:
                exercise(mf)
            except AssertionError as e:
                assert isinstance(e.args[0], tuple) and e.args[0][0] in ("prefix", "final", "accept bad request")
            else:
                raise AssertionError("mutation escaped")
    print(json.dumps({"compiler": COMPILER, "source": sha(source), "object": obj_sha,
                      "text": text_sha, "tests": counts, "mutations": len(mutants),
                      "live_network": False, "linux_full_acceptance": "HOLD"}, sort_keys=True))


if __name__ == "__main__":
    main()
