#!/usr/bin/env python3
"""Independent fixed 32-byte file / 49-byte pre-read snapshot oracle."""
import ctypes as C
import hashlib
import itertools
import json
import mmap
import pathlib
import struct
import subprocess
import tempfile

B = pathlib.Path("build")
MAX = (1 << 64) - 1

def bind(name):
    f = C.CDLL(str((B / name).resolve())).f0
    f.argtypes = [C.c_void_p, C.c_size_t] * 3
    f.restype = C.c_uint32
    return f

def check(f, g, size, pos, data, shape=(0,49,32), mutant=False):
    file = struct.pack("<3Q8s", g, size, pos, data)
    src = (C.c_uint8 * 34).from_buffer_copy(b"\x91"+file+b"\x92")
    initial = bytes((i * 17 + 3) & 255 for i in range(49))
    dst = (C.c_uint8 * 51).from_buffer_copy(b"\x61"+initial+b"\x62")
    valid = shape == (0,49,32) and pos < size and (size <= 8 or mutant) and g < MAX
    if valid:
        assert pos < 8, "unsafe mutation fixture"
    got = f(None, shape[0], C.byref(dst,1), shape[1], C.byref(src,1), shape[2])
    expected = struct.pack("<3Q",pos,g,size) + initial[24:48] + data[pos:pos+1] if valid else initial
    assert got == int(valid), (g,size,pos,shape,got,valid)
    assert bytes(src) == b"\x91"+file+b"\x92"
    assert bytes(dst) == b"\x61"+expected+b"\x62"
    return valid

def text_digest(p):
    with tempfile.TemporaryDirectory() as tmp:
        out=pathlib.Path(tmp)/"text"
        subprocess.run(["objcopy","--only-section=.text","-O","binary",str(p),str(out)],check=True)
        return hashlib.sha256(out.read_bytes()).hexdigest()

def protected_probe(f):
    p=mmap.PAGESIZE
    libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
    libc.mprotect.restype=C.c_int
    a=mmap.mmap(-1,2*p,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    b=mmap.mmap(-1,2*p,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    ap=C.addressof(C.c_char.from_buffer(a)); bp=C.addressof(C.c_char.from_buffer(b))
    a[p-32:p]=struct.pack("<3Q8s",MAX-1,8,7,b"ABCDEFGH")
    b[p-49:p]=b"\xA5"*49
    assert libc.mprotect(ap,p,1)==0
    assert libc.mprotect(ap+p,p,0)==0
    assert libc.mprotect(bp+p,p,0)==0
    try:
        assert f(None,0,bp+p-49,49,ap+p-32,32)==1
        assert b[p-49:p]==struct.pack("<3Q",7,MAX-1,8)+b"\xA5"*24+b"H"
        # malformed shapes must refuse before dereferencing even inaccessible buffers
        assert f(None,0,bp+p,48,ap+p,32)==0
        assert f(None,0,bp+p,49,ap+p,31)==0
        assert f(None,1,bp+p,49,ap+p,32)==0
    finally:
        assert libc.mprotect(ap,2*p,3)==0
        assert libc.mprotect(bp,2*p,3)==0
        a.close(); b.close()

def main():
    f=bind("guest-pit-fd-snapshot.so")
    m=bind("guest-pit-fd-snapshot-mutant.so")
    payload=b"abcdefgh"
    bounds=shapes=values=0
    for g,size,pos in itertools.product((0,1,255,256,MAX-1,MAX),(*range(11),MAX),(*range(11),MAX)):
        check(f,g,size,pos,payload)
        bounds+=1
    for shape in itertools.product((0,1,MAX),(0,1,48,49,50,MAX),(0,1,31,32,33,MAX)):
        check(f,42,8,7,payload,shape)
        shapes+=1
    for pos,val in itertools.product(range(8),range(256)):
        data=bytearray(payload); data[pos]=val
        assert check(f,0x102030405060708,8,pos,bytes(data))
        values+=1
    assert not check(f,1000,9,0,payload)
    assert check(m,1000,9,0,payload,mutant=True)
    assert not check(m,MAX,8,0,payload,mutant=True)
    assert not check(m,1000,8,8,payload,mutant=True)
    protected_probe(f)
    h=text_digest(B/"guest-pit-fd-snapshot.raw.o")
    assert h==text_digest(B/"guest-pit-fd-snapshot.o")==text_digest(B/"guest-pit-fd-snapshot.so")
    assert h!=text_digest(B/"guest-pit-fd-snapshot-mutant.o")
    report={"bounds":bounds,"shapes":shapes,"payload_values":values,"mutant_controls":3,
            "protected_probes":4,"native_text_sha256":h,"full_acceptance":"HOLD"}
    (B/"guest-pit-fd-snapshot-host-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report))

if __name__=="__main__":
    main()
