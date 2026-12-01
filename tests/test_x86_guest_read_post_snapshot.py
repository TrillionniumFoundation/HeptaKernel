#!/usr/bin/env python3
"""Native raw post-state capture, independent byte and bounds oracle."""
import ctypes as C
import hashlib
import itertools
import json
import mmap
import pathlib
import struct
import subprocess
import tempfile
B=pathlib.Path("build")
MAX=(1<<64)-1
def bind(name):
    f=C.CDLL(str((B/name).resolve())).f0
    f.argtypes=[C.c_void_p,C.c_size_t]*3
    f.restype=C.c_uint32
    return f
def check(f,g,size,pos,shape=(0,49,32),mutant=False):
    raw=struct.pack("<3Q8s",g,size,pos,b"AbCdEfGh")
    src=(C.c_uint8*34).from_buffer_copy(b"\x91"+raw+b"\x92")
    initial=bytes((i*17+3)&255 for i in range(49))
    dst=(C.c_uint8*51).from_buffer_copy(b"\x61"+initial+b"\x62")
    good=shape==(0,49,32)
    expected=initial[:24]+struct.pack("<3Q",size if mutant else pos,g,size)+initial[48:] if good else initial
    assert f(None,shape[0],C.byref(dst,1),shape[1],C.byref(src,1),shape[2])==int(good)
    assert bytes(src)==b"\x91"+raw+b"\x92"
    assert bytes(dst)==b"\x61"+expected+b"\x62"
def main():
    f=bind("guest-pit-fd-post-snapshot.so")
    m=bind("guest-pit-fd-post-snapshot-mutant.so")
    values=(0,1,2,7,8,9,255,256,0x102030405060708,MAX-1,MAX)
    for g,size,pos in itertools.product(values,repeat=3): check(f,g,size,pos)
    shapes=list(itertools.product((0,1,MAX),(0,48,49,50,MAX),(0,31,32,33,MAX)))
    for shape in shapes: check(f,42,3,1,shape)
    check(m,1001,2,1,mutant=True)
    try: check(m,1001,2,1)
    except AssertionError: pass
    else: raise AssertionError("wrong cursor mutant escaped")
    p=mmap.PAGESIZE
    libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
    a=mmap.mmap(-1,2*p,prot=3); b=mmap.mmap(-1,2*p,prot=3)
    ap=C.addressof(C.c_char.from_buffer(a)); bp=C.addressof(C.c_char.from_buffer(b))
    a[p-32:p]=struct.pack("<3Q8s",MAX,9,MAX-1,b"abcdefgh")
    b[p-49:p]=b"\xa5"*49
    assert libc.mprotect(ap,p,1)==0 and libc.mprotect(ap+p,p,0)==0 and libc.mprotect(bp+p,p,0)==0
    try:
        assert f(None,0,bp+p-49,49,ap+p-32,32)==1
        assert b[p-49:p]==b"\xa5"*24+struct.pack("<3Q",MAX-1,MAX,9)+b"\xa5"
        assert f(None,0,bp+p,48,ap+p,32)==0
        assert f(None,0,bp+p,49,ap+p,31)==0
        assert f(None,1,bp+p,49,ap+p,32)==0
    finally:
        assert libc.mprotect(ap,2*p,3)==0 and libc.mprotect(bp,2*p,3)==0
        a.close(); b.close()
    def digest(name):
        with tempfile.TemporaryDirectory() as tmp:
            out=pathlib.Path(tmp)/"text"
            subprocess.run(["objcopy","--only-section=.text","-O","binary",str(B/name),str(out)],check=True)
            return hashlib.sha256(out.read_bytes()).hexdigest()
    h=digest("guest-pit-fd-post-snapshot.raw.o")
    assert h==digest("guest-pit-fd-post-snapshot.o")==digest("guest-pit-fd-post-snapshot.so")
    assert h!=digest("guest-pit-fd-post-snapshot-mutant.raw.o")
    r={"raw_post_state_cases":len(values)**3,"shape_cases":len(shapes),"mutant_detected":True,"protected_probes":4,"native_text_sha256":h,"full_acceptance":"HOLD"}
    (B/"guest-pit-fd-post-snapshot-host-report.json").write_text(json.dumps(r,indent=2)+"\n")
    print(json.dumps(r))
if __name__=="__main__":main()
