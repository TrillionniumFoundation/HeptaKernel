#!/usr/bin/env python3
"""Independent byte-copy and shape oracle for the fixed guest read fixture."""
import ctypes
import hashlib
import json
import pathlib
import subprocess
import tempfile

root = pathlib.Path("build")
def bind(name):
    fn = ctypes.CDLL(str((root / name).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_uint32
    return fn

def check(fn, value, sl, dl, corruption=None, bypass=False):
    src = (ctypes.c_uint8 * 35)(*([0xA7] * 35))
    dst = (ctypes.c_uint8 * 3)(0x3D, 0xCC, 0x5A)
    src[1:17] = bytes(8) + bytes([1]) + bytes(7)
    if corruption is not None:
        i, b = corruption
        src[1+i] = b
    src[33] = value
    before = bytes(src)
    scratch = (ctypes.c_uint8 * 1)(0xB6)
    rc = fn(ctypes.byref(src, 1), sl, ctypes.byref(dst, 1), dl, scratch, 0)
    assert scratch[0] == 0xB6
    good = sl == 33 and dl == 1 and (corruption is None or bypass or bytes(src[1:17]) == bytes(8)+bytes([1])+bytes(7))
    assert rc == int(good)
    expected = value if good else 0xCC
    assert bytes(dst) == bytes((0x3D, expected, 0x5A)), (value, sl, dl, bytes(dst))
    assert bytes(src) == before

def text_hash(path):
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "text"
        subprocess.run(["objcopy", "--only-section=.text", "-O", "binary", str(path), str(out)], check=True)
        return hashlib.sha256(out.read_bytes()).hexdigest()

def main():
    fn = bind("guest-pit-fd-checked-copy.so")
    mutant = bind("guest-pit-fd-checked-copy-mutant.so")
    cases = 0
    for value in range(256):
        for sl in (0, 1, 32, 33, 34, (1 << 64)-1):
            for dl in (0, 1, 2, (1 << 64)-1):
                check(fn, value, sl, dl)
                cases += 1
    malformed = 0
    for i in range(16):
        for b in range(256):
            check(fn, 97, 33, 1, corruption=(i,b))
            malformed += 1
    check(mutant, 97, 33, 1, corruption=(8,2), bypass=True)
    check(mutant, 97, 33, 1, corruption=(7,1), bypass=True)
    h = text_hash(root / "guest-pit-fd-checked-copy.raw.o")
    assert h == text_hash(root / "guest-pit-fd-checked-copy.o") == text_hash(root / "guest-pit-fd-checked-copy.so")
    assert h != text_hash(root / "guest-pit-fd-checked-copy-mutant.o")
    report = {"cases": cases, "native_text_sha256": h,
              "header_byte_cases": malformed, "compiled_header_bypass_mutant_detected": True, "full_acceptance": "HOLD",
              "scope": "fixed one-byte copy with native status/count header validation"}
    (root / "guest-pit-fd-checked-copy-host-report.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report))

if __name__ == "__main__":
    main()
