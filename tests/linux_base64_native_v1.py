#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact three generic Linux Base64 variants, bounded ordinary buffers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import argparse,hashlib,json,random,re,struct,tempfile,base64
from pathlib import Path
BASE=ROOT/"tests/linux_reference/base64_locked"
ORIGINAL=BASE/"lib/base64.c";ORIGINAL_SHA="832166e9b148438a27b56c92fd8c77814b5ac33ae0aefa6f73221df6f3b6f2aa";ORIGINAL_BLOB="325c7332b049288421bb8d059bfbe09c6e210492"
HEADER=BASE/"include/linux/base64.h";HEADER_SHA="6f30e5758d432e2fc11db2ebf3eedaee9ec23a29414d37038adc6dc94371247b";HEADER_BLOB="a2c6c9222da36a308c4f91267e9c70a4c48c2e5b"
SOURCE=ROOT/"src/linux_base64_v1.hepta"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OPS=("base64_encode","base64_decode")
TABLES=(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);locked(HEADER,HEADER_SHA,HEADER_BLOB)
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t u8;typedef uint32_t u32;typedef int8_t s8;typedef int32_t s32;\n")
    (shim/"kernel.h").write_text("#define likely(x) (x)\n#define unlikely(x) (x)\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL_GPL(x)\n")
    (shim/"string.h").write_text("#include <string.h>\n")
    c=d/"original.c";c.write_text("#define base64_encode original_base64_encode\n#define base64_decode original_base64_decode\n"+raw)
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,C.c_int,P,C.c_bool,C.c_int];f.restype=C.c_int;refs[-1][op]=f
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);sec=elf_sections(raw)
    records=abi_records(sec[".hia.abi"][1],2)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[7,6,1,1],"result":1,"effects":14} for op in OPS]
    obj=d/"base64.o";obj.write_bytes(raw)
    assert not re.findall(r"\bR_X86_64_\w+",run("readelf","-Wr",str(obj)).decode())
    so=link(d,[obj],"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,U,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":sha(raw),"linked_sha256":sha(so.read_bytes()),"abi":records,"linked_relocations":0}

def model(op,src,old,pad,variant):
    if variant not in range(3):return INVALID,old,0
    if op==OPS[0]:
        if len(src)>65536:return INVALID,old,0
        text=base64.b64encode(src)
        if variant==1:text=text.translate(bytes.maketrans(b"+/",b"-_"))
        elif variant==2:text=text.replace(b"/",b",")
        if not pad:text=text.rstrip(b"=")
        if len(text)>len(old):return INVALID,old,0
        return len(text),text+old[len(text):],len(text)
    if len(src)>262144:return INVALID,old,0
    table=TABLES[variant]
    output=bytearray();off=0;ok=True
    # Separate bytes+integer model: split into validated four-character
    # blocks, and canonical trailing bit rules. The C routine returns -1
    # after preserving any complete successful earlier groups.
    while len(src)-off>=4:
        chunk=src[off:off+4]
        if all(c in table for c in chunk):
            out=base64.b64decode(chunk.translate(bytes.maketrans(table,TABLES[0])),validate=True)
            output.extend(out);off+=4
        elif pad and len(src)-off==4 and chunk[-1:]==b"=":
            tail=chunk[:2] if chunk[2:3]==b"=" else chunk[:3]
            pad=False;off=len(src);break
        else:ok=False;off=len(src);break
    else:tail=src[off:]
    if ok and 'tail' in locals() and tail:
        if pad or len(tail)==1 or any(c not in table for c in tail):ok=False
        else:
            idx=table.index(tail[-1])
            if (len(tail)==2 and idx%16) or (len(tail)==3 and idx%4):ok=False
            else:
                normalized=tail.translate(bytes.maketrans(table,TABLES[0]))+b"="*(4-len(tail))
                output.extend(base64.b64decode(normalized,validate=True))
    if len(output)>len(old):return INVALID,old,0
    return len(output) if ok else MASK,bytes(output)+old[len(output):],len(output)

def check(fns,refs,op,src,old,pad,variant,end,align):
    sg=Guard(src,end,align);dg=WriteGuard(old,not end,align)
    try:
        rc,want,written=model(op,src,old,pad,variant);assert rc!=INVALID
        got=fns[op](dg.pointer,len(old),sg.pointer,len(src),int(pad),variant)
        assert got==rc,(op,src[:12],pad,variant,len(old),got,rc);dg.check(want)
        for fs in refs:
            rd=WriteGuard(old,not end,align)
            try:
                got=fs[op](sg.pointer,len(src),rd.pointer,pad,variant)&MASK
                assert got==rc,(op,src[:12],pad,variant,got,rc)
                rd.check(want)
            finally:rd.close()
        return rc,want,written
    finally:sg.close();dg.close()

def corpus():
    # All byte values and all pairs; each pair gets a deterministic
    # distribution over three variants and both padding modes.
    for n in range(65536):
        raw=n.to_bytes(2,"big");variant=n%3;pad=bool((n//3)%2)
        rc,out,_=model(OPS[0],raw,b"\x91"*4,pad,variant)
        yield OPS[0],raw,b"\x91"*4,pad,variant,True,0
        yield OPS[1],out[:rc],b"\x91"*3,pad,variant,True,0
    for variant in range(3):
        table=TABLES[variant]
        for pad in (False,True):
            for x in range(256):
                raw=bytes([x]);rc,reformat,_=model(OPS[0],raw,b"\x91"*4,pad,variant)
                yield OPS[0],raw,b"\x91"*4,pad,variant,True,0
                yield OPS[1],reformat[:rc],b"\x91"*3,pad,variant,True,0
            for x in table:
                for y in table:
                    pair=bytes([x,y])
                    for tail in (pair,pair+b"=="):
                        yield OPS[1],tail,b"\x91"*3,pad,variant,True,0
                    # Every second/third symbol low-bit pair; first
                    # symbol fixed, with and without '=' tail.
                    triplet=bytes([table[1],x,y])
                    for suffix in (b"",b"="):
                        yield OPS[1],triplet+suffix,b"\x91"*3,pad,variant,True,0
            for pos in range(8):
                for x in range(256):
                    raw=b"QUJDREVG";raw=raw[:pos]+bytes([x])+raw[pos+1:]
                    yield OPS[1],raw,b"\x91"*9,pad,variant,True,0
            for raw in (b"",b"A",b"AAAAA",b"AA==",b"A===",b"====",b"AA=A",b"AA==AA==",b"AAAAAA==",b"AAAAA===",b"AAA=\0"):
                yield OPS[1],raw,b"\x91"*12,pad,variant,False,1
            yield OPS[0],b"",b"",pad,variant,True,0
    rng=random.Random(24122531)
    for i in range(4096):
        n=i%513;raw=rng.randbytes(n);variant=i%3;pad=bool(i&1)
        old=b"\x91"*((n+2)//3*4+3)
        rc,reformat,_=model(OPS[0],raw,old,pad,variant)
        yield OPS[0],raw,old,pad,variant,bool(i&2),i%8
        yield OPS[1],reformat[:rc],b"\x91"*(n+3),pad,variant,bool(i&2),i%8
        if rc:
            j=i%rc;bad=reformat[:j]+bytes([i%256])+reformat[j+1:rc]
            yield OPS[1],bad,b"\x91"*(n+3),pad,variant,bool(i&2),i%8
    for n in (127,128,129,4095,4096,4097,65534,65535,65536):
        raw=rng.randbytes(n)
        for variant in range(3):
            for pad in (False,True):
                old=b"\x91"*((n+2)//3*4+3)
                rc,out,_=model(OPS[0],raw,old,pad,variant)
                yield OPS[0],raw,old,pad,variant,True,0
                yield OPS[1],out[:rc],b"\x91"*(n+3),pad,variant,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert all((n*43691)>>17==n//3 for n in range(65537))
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};partial=bad=0;streams={op:hashlib.sha256() for op in OPS}
        for row in corpus():
            op=row[0];rc,want,written=check(fns,refs,*row)
            counts[op]+=1;bad+=int(rc==MASK);partial+=int(rc==MASK and written>0)
            streams[op].update(struct.pack("<QQQ",rc,len(want),written));streams[op].update(want)
        invalid=0
        for op,data,old,pad,var in ((OPS[0],b"abc",b"\x91"*3,True,0),(OPS[1],b"QUJD!!!!",b"\x91"*2,True,0),
              (OPS[0],b"a",b"\x91"*4,True,3),(OPS[1],b"AA==",b"\x91",True,3),
              (OPS[0],b"x"*65537,b"\x91",False,0),(OPS[1],b"x"*262145,b"\x91",False,0)):
            g=Guard(data,True);dg=WriteGuard(old,True)
            try:
                assert fns[op](dg.pointer,len(old),g.pointer,len(data),int(pad),var)==INVALID;dg.check(old);invalid+=1
            finally:g.close();dg.close()
        dead=Guard(b"",True)
        try:
            for op in OPS:
                for v in range(3):
                    for pad in (0,1):
                        assert fns[op](dead.base,0,dead.base,0,pad,v)==0
                        assert all(r[op](dead.base,0,dead.base,bool(pad),v)==0 for r in refs)
        finally:dead.close()
        # Bad canonical tail mask makes AB== pass despite nonzero ignored
        # bits. The exact original C rejects it and leaves buffer intact.
        needle=b'tt_mask:u64 = const() {"value":15}';assert src.count(needle)==1
        md=d/"wrong-tail";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'tt_mask:u64 = const() {"value":14}'),md)
        assert mb["object_sha256"]!=build["object_sha256"]
        g=Guard(b"AB==",True);dg=WriteGuard(b"\x91"*1,True)
        try:
            assert mf[OPS[1]](dg.pointer,1,g.pointer,4,1,0)==1;dg.check(b"\0")
            assert model(OPS[1],g.data,dg.data,True,0)==(MASK,dg.data,0)
            for r in refs:
                rd=WriteGuard(dg.data,True)
                try:assert r[OPS[1]](g.pointer,4,rd.pointer,True,0)==-1;rd.check(rd.data)
                finally:rd.close()
        finally:g.close();dg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary generic three-variant Base64 conversion only","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),
                "c_rejected_rows":bad,"c_rejected_after_partial_output_rows":partial,"malformed_unchanged_rows":invalid,
                "zero_access_original_controls":12,"all_bounded_reciprocal_sizes_verified":65537,
                "compiled_wrong_tail_rejected":True,"wrong_tail_object_sha256":mb["object_sha256"],
                "result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"partial_invalid":partial}))
if __name__=="__main__":main()
