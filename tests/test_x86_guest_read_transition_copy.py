#!/usr/bin/env python3
"""Independent host oracle for the fixed positive-read transition and copy."""
import ctypes
import hashlib
import json
import pathlib
import struct
import subprocess
import tempfile

root = pathlib.Path("build")
U64 = (1 << 64) - 1

def bind(name):
    fn = ctypes.CDLL(str((root / name).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    fn.restype = ctypes.c_uint32
    return fn

def check(fn, reply, snap, shapes=(33,1,49), bypass=False, payload_bypass=False):
    src = (ctypes.c_uint8 * 35).from_buffer_copy(b"\xa7"+reply+b"\xa8")
    dst = (ctypes.c_uint8 * 3)(0x3D, 0xCC, 0x5A)
    scratch = (ctypes.c_uint8 * 51).from_buffer_copy(b"\xb6"+snap+b"\xb7")
    rb, sb = bytes(src), bytes(scratch)
    status, count, rp, rg = struct.unpack("<4Q", reply[:32])
    op, og, os, np, ng, ns = struct.unpack("<6Q", snap[:48])
    transition = (0 <= op < os <= 4096 and os == ns and
                  np == op + 1 and ng == og + 1 and rp == np and rg == ng)
    good = shapes == (33,1,49) and status == 0 and count == 1 and (transition or bypass) and (reply[32] == snap[48] or payload_bypass)
    rc = fn(ctypes.byref(src,1), shapes[0], ctypes.byref(dst,1), shapes[1],
            ctypes.byref(scratch,1), shapes[2])
    assert rc == int(good), (rc, good, reply.hex(), snap.hex(), shapes)
    assert bytes(src) == rb and bytes(scratch) == sb
    assert bytes(dst) == bytes((0x3D, reply[32] if good else 0xCC, 0x5A))
    return good

def wires(p=0,g=1000,s=2,value=97):
    n, h = (p+1)&U64, (g+1)&U64
    return struct.pack("<4QB",0,1,n,h,value), struct.pack("<6QB",p,g,s,n,h,s,value)

def text_hash(path):
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "text"
        subprocess.run(["objcopy","--only-section=.text","-O","binary",str(path),str(out)],check=True)
        return hashlib.sha256(out.read_bytes()).hexdigest()

def main():
    fn = bind("guest-pit-fd-transition-copy.so")
    mutant = bind("guest-pit-fd-transition-copy-mutant.so")
    payload_mutant = bind("guest-pit-fd-transition-copy-payload-mutant.so")
    r, s = wires()
    shape_cases = 0
    for a in (0,1,32,33,34,U64):
        for b in (0,1,2,U64):
            for c in (0,1,47,48,49,50,U64):
                check(fn,r,s,(a,b,c))
                shape_cases += 1
    byte_cases = 0
    for value in range(256):
        rr, ss = wires(value=value)
        assert check(fn,rr,ss)
        byte_cases += 1
    header_cases = snapshot_cases = 0
    for i in range(32):
        for b in range(256):
            q = bytearray(r); q[i]=b
            check(fn,bytes(q),s)
            header_cases += 1
    for i in range(49):
        for b in range(256):
            q = bytearray(s); q[i]=b
            check(fn,r,bytes(q))
            snapshot_cases += 1
    boundary_cases = 0
    for p in (0,1,255,256,4094,4095,4096,U64):
        for g in (0,1,255,256,U64-1,U64):
            for z in (0,1,2,255,256,4095,4096,4097,U64):
                rr,ss=wires(p,g,z)
                check(fn,rr,ss)
                boundary_cases += 1
    bad=bytearray(r); bad[16]=2
    assert not check(fn,bytes(bad),s)
    assert check(mutant,bytes(bad),s,bypass=True)
    bad2=bytearray(r); bad2[24]^=1
    assert check(mutant,bytes(bad2),s,bypass=True)
    bad3=bytearray(r); bad3[0]=1
    assert not check(mutant,bytes(bad3),s,bypass=True)
    payload_mismatch_cases = 0
    for expected in range(256):
        rr, ss = wires(value=expected)
        for actual in range(256):
            q = rr[:32] + bytes((actual,))
            assert check(fn,q,ss) == (expected == actual)
            payload_mismatch_cases += 1
    bad_payload = r[:32] + b"q"
    assert not check(fn,bad_payload,s)
    assert check(payload_mutant,bad_payload,s,payload_bypass=True)
    assert not check(payload_mutant,bytes(bad),s,payload_bypass=True)
    assert not check(payload_mutant,bytes(bad3),s,payload_bypass=True)
    h=text_hash(root/"guest-pit-fd-transition-copy.raw.o")
    assert h == text_hash(root/"guest-pit-fd-transition-copy.o") == text_hash(root/"guest-pit-fd-transition-copy.so")
    assert h != text_hash(root/"guest-pit-fd-transition-copy-mutant.o")
    assert h != text_hash(root/"guest-pit-fd-transition-copy-payload-mutant.o")
    report={"payload_pairs":payload_mismatch_cases,"payload_mutant_cases":3,"shape_cases":shape_cases,"payload_cases":byte_cases,"header_cases":header_cases,
            "snapshot_cases":snapshot_cases,"boundary_cases":boundary_cases,"mutant_cases":3,
            "native_text_sha256":h,"full_acceptance":"HOLD"}
    (root/"guest-pit-fd-transition-copy-host-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report))

if __name__=="__main__":
    main()
