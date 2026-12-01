#!/usr/bin/env python3
"""Native fixed-fixture admission oracle; not the general Linux read ABI."""
import ctypes
import hashlib
import itertools
import json
import pathlib
import random
import subprocess
import sys
import tempfile

MASK = (1 << 64) - 1
SLOT = 0x600019

def expect(nr, fd, buf, count):
    if nr != 0:
        return -38
    if fd != 0:
        return -9
    if count == 0:
        return 0
    if count != 1:
        return -22
    return 1 if buf == SLOT else -14

def open_fn(path):
    fn = ctypes.CDLL(str(path.resolve())).guest_read_admit
    fn.argtypes = [ctypes.c_uint64] * 4
    fn.restype = ctypes.c_int64
    return fn

def main(compiler):
    src = pathlib.Path("src/x86_guest_read_admit.hepta")
    raw = pathlib.Path("build/guest-pit-fd-admit.raw.o")
    lib = pathlib.Path("build/guest-pit-fd-admit.so")
    fn = open_fn(lib)
    values = [0, 1, 2, SLOT - 1, SLOT, SLOT + 1, 1 << 63, MASK]
    counts = {}
    cases = list(itertools.product(values, repeat=4))
    rng = random.Random(20261130)
    for _ in range(4096):
        cases.append(tuple(rng.choice(values + [rng.getrandbits(64)]) for _ in range(4)))
    for case in cases:
        wanted = expect(*case)
        assert fn(*case) == wanted, (case, wanted, fn(*case))
        counts[str(wanted)] = counts.get(str(wanted), 0) + 1
    assert set(counts) == {"-38", "-9", "-22", "-14", "0", "1"}
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        def text_hash(path, label):
            out = d / label
            subprocess.run(["objcopy", "--only-section=.text", "-O", "binary",
                            str(path), str(out)], check=True)
            data = out.read_bytes()
            assert data
            return hashlib.sha256(data).hexdigest()
        h = text_hash(raw, "raw")
        assert h == text_hash(lib, "shared")
        # Independent compiled mutation: invalid length falsely returns zero.
        text = src.read_text()
        assert text.count("18446744073709551594") == 1
        mutation = text.replace("18446744073709551594", "0").encode()
        obj = d / "mutant.o"
        with obj.open("wb") as f:
            subprocess.run([compiler], input=mutation, stdout=f, check=True)
        so = d / "mutant.so"
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", str(so), str(obj)], check=True)
        mutant = open_fn(so)
        test = (0, 0, SLOT, 2)
        assert mutant(*test) == 0 and mutant(*test) != expect(*test)
        assert fn(*test) == -22
        assert h != text_hash(obj, "mutant")
    report = {"scope": "fixed read admission, no general Linux ABI",
              "cases": len(cases), "by_result": counts, "native_text_sha256": h,
              "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
              "object_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
              "compiled_invalid_length_mutant_detected": True, "full_acceptance": "HOLD"}
    pathlib.Path("build/guest-pit-fd-native-admit-host-report.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main(sys.argv[1])
