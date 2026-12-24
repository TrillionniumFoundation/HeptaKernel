#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact LP64 original C / real ordinary HIA machine code / Python modular power."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess as S
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/linux_int_pow_v1.hepta"
LOCK = ROOT / "compatibility/native-linux-int-pow-v1-linux-source-lock.json"
REFERENCE = ROOT / "tests/linux_reference/int_pow_locked"
PIN = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M = 1 << 64
ERR = M - 22

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(cmd, **kwargs):
    return S.run([str(x) for x in cmd], capture_output=True, check=True, **kwargs).stdout

def compile_hia(compiler, source, out):
    obj = out.with_suffix(".o")
    obj.write_bytes(run([compiler], input=source, env={"PATH": ""}))
    assert not run(["nm", "-u", obj]).strip()
    h = run(["readelf", "-Wh", obj]).decode()
    assert "REL (Relocatable file)" in h and "Advanced Micro Devices X86-64" in h
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "--no-undefined", "-o", out, obj])
    assert "(NEEDED)" not in run(["readelf", "-Wd", out]).decode()
    lib = C.CDLL(str(out))
    f = lib.native_linux_int_pow_v1
    f.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    f.restype = C.c_uint64
    scalar = lib.native_linux_int_pow_scalar_v1
    scalar.argtypes = [C.c_uint64, C.c_uint32]
    scalar.restype = C.c_uint64
    return f, scalar, sha(obj.read_bytes()), sha(out.read_bytes())

def call(fn,b,e,il=16,ol=8,skew=0):
    payload = struct.pack("<QQ", b, e)
    a = C.create_string_buffer(b"\x82"*16 + payload + b"\x8b"*16)
    sentinel = b"\xd3"*40
    o = C.create_string_buffer(sentinel)
    saved = a.raw
    pos = 8 + skew
    status = fn(C.addressof(a)+16, il, C.addressof(o)+pos, ol)
    assert a.raw == saved
    if status != 0:
        assert o.raw == sentinel + b"\0"
        return status, None
    assert o.raw[:pos] == sentinel[:pos] and o.raw[pos+8:] == sentinel[pos+8:] + b"\0"
    return status, struct.unpack_from("<Q", o.raw, pos)[0]

def reference_build(b):
    headers = b / "linux"
    headers.mkdir()
    (headers/"types.h").write_text("#include <stdint.h>\ntypedef uint64_t u64;\n_Static_assert(sizeof(unsigned int)==4, \"u32 ABI\");\n")
    (headers/"export.h").write_text("#define EXPORT_SYMBOL_GPL(x)\n")
    (headers/"math.h").write_text("/* Declaration is in locked include/linux/math.h; dependency-free shim. */\n")
    original = REFERENCE / "lib/math/int_pow.c"
    result = []
    for name, flags in [("O0",["-O0"]),("O2",["-O2"]),("ubsan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])]:
        p = b / (name+".so")
        run(["gcc","-std=gnu11","-fPIC","-shared",*flags,"-I",b,original,"-o",p])
        lib = C.CDLL(str(p))
        f = lib.int_pow
        f.argtypes = [C.c_uint64, C.c_uint32]
        f.restype = C.c_uint64
        result.append(f)
    return result

def verify_locks():
    lock = json.loads(LOCK.read_text())
    assert lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for item in lock["files"]:
        data = (REFERENCE/item["path"]).read_bytes()
        assert sha(data) == item["sha256"]
        assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest() == item["git_blob"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--build",required=True,type=Path)
    a = ap.parse_args()
    compiler = a.compiler.resolve()
    assert sha(compiler.read_bytes()) == PIN
    verify_locks()
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as td:
        t=Path(td)
        source=SRC.read_bytes()
        f,g,obj,so=compile_hia(compiler,source,t/"hia.so")
        f2,g2,obj2,so2=compile_hia(compiler,source,t/"cold.so")
        assert obj==obj2 and so==so2
        refs=reference_build(t)
        rng=random.Random(0x1A91C)
        base_set={0,1,2,3,7,10,255,256,65535,65536,M-1,M-2,M-3}
        for k in range(64):
            base_set.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<M)
        exp_set={0,1,2,3,4,5,7,8,9,31,32,33,63,64,65,255,256,257,(1<<32)-1}
        for k in range(32):
            exp_set.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<1<<32)
        rows=[(b,e) for b in sorted(base_set) for e in sorted(exp_set)]
        rows.extend((rng.getrandbits(64),rng.getrandbits(32)) for _ in range(20000))
        # Include odd bases and large exponents: otherwise many random even bases collapse to 0.
        rows.extend((rng.getrandbits(64)|1,rng.getrandbits(32)) for _ in range(10000))
        digest=hashlib.sha256()
        for i,(b,e) in enumerate(rows):
            expected=pow(b,e,M)
            assert all(ref(b,e)==expected for ref in refs),(b,e)
            assert g(b,e)==g2(b,e)==expected,(b,e)
            assert call(f,b,e,skew=i%8)==call(f2,b,e,skew=i%8)==(0,expected),(b,e)
            digest.update(struct.pack("<QIQ",b,e,expected))
        refusals=0
        for fn in (f,f2):
            for il in (0,1,12,15,16,17,32):
                for ol in (0,1,7,8,9,16,32):
                    if (il,ol)==(16,8):continue
                    assert call(fn,17,33,il,ol)==(ERR,None)
                    refusals+=1
            for e in ((1<<32),(1<<32)+1,1<<63,M-1):
                assert call(fn,7,e)==(ERR,None)
                refusals+=1
        mutants=[
            (b"int.mul.wrap(sb,sb)", b"int.add.wrap(sb,sb)", (3,2), (3,1)),
            (b"compare.eq(low,mask)",b"compare.ne(low,mask)",(3,1),(3,0)),
            (b'one:u64 = const() {"value":1}',b'one:u64 = const() {"value":0}',(7,0),None),
        ]
        for i,(old,new,fail,ok) in enumerate(mutants):
            assert source.count(old)==1 or i==2
            mutated=source.replace(old,new,1)
            assert mutated!=source
            bad,sg,_,_=compile_hia(compiler,mutated,t/("mutant"+str(i)+".so"))
            assert sg(*fail)!=pow(*fail,M)
            assert call(bad,*fail)!=(0,pow(*fail,M))
            if ok:
                assert sg(*ok)==pow(*ok,M)
                assert call(bad,*ok)==(0,pow(*ok,M))
        rec={"status":"PASS","scope":"ordinary unsigned int_pow LP64 scalar and checked buffer adapter",
             "compiler_sha256":PIN,"source_sha256":sha(source),"object_sha256":obj,"shared_object_sha256":so,
             "cold_objects_identical":True,"valid_rows":len(rows),"original_c_profiles":["GCC O0","GCC O2","GCC O2 UBSan"],
             "independent_model":"Python modular exponentiation mod 2^64","no_write_refusal_calls":refusals,
             "compiled_mutants_detected":len(mutants),"transcript_sha256":digest.hexdigest(),"production_integration":False}
    (a.build/"receipt.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n")
    print(json.dumps(rec,sort_keys=True))

if __name__=="__main__":
    main()
