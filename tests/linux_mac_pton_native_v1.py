#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact generic MAC text parse in ordinary disjoint bounded buffers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,extract
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
import linux_string_native_v1 as strings
import linux_hex_native_v1 as hexlib
import linux_ctype_native_v1 as ctype
import linux_string_search_native_v1 as search
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path
BASE=ROOT/"tests/linux_reference/mac_pton_locked"
ORIGINAL=BASE/"lib/net_utils.c"
ORIGINAL_SHA="d93cf5dcd0a1a14c77d0a0d49e177a7c1871bece1b17711217101361850ec30e"
ORIGINAL_BLOB="215cda672fee1b5a029c2b61529c6813c0edab11"
HEADER=BASE/"include/linux/if_ether.h";HEADER_SHA="671b53b2ac40ce16f146a55dac21ddf4c2c2186490b7b0ffff4e7ddb97122734";HEADER_BLOB="ca9afa824aa4faf832658043bda6fb430633e476"
UAPI=BASE/"include/uapi/linux/if_ether.h";UAPI_SHA="3b8e80de0d836b872edf92a63e1c9cf3db0a6faf65637c56fb3210ce0afc895b";UAPI_BLOB="1ffac52c39df654d6ddbc2b33f682152bfa760e4"
SOURCE=ROOT/"src/linux_mac_pton_v1.hepta"
COMPILER_SHA=strings.COMPILER_SHA
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    h=locked(HEADER,HEADER_SHA,HEADER_BLOB);u=locked(UAPI,UAPI_SHA,UAPI_BLOB)
    s=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    hexraw=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB)
    locked(search.CTYPE,search.CTYPE_SHA,search.CTYPE_BLOB);locked(search.TABLE,search.TABLE_SHA,search.TABLE_BLOB)
    defs=[extract(s,"strnlen")]
    for text,name,typ in ((hexraw,"hex_to_bin","int "),(raw,"mac_pton","bool ")):
        at=text.index(typ+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    # Retain exact constants, not reconstructed Ethernet layouts.
    defines=[re.search(r"^#define ETH_ALEN\s+[^\n]+",u,re.M).group(0),
             re.search(r"^#define MAC_ADDR_STR_LEN\s+[^\n]+",h,re.M).group(0)]
    c=d/"original.c";c.write_text("#include <stddef.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <linux/ctype.h>\ntypedef uint8_t u8;\n"
      "#define strnlen original_strnlen\n#define hex_to_bin original_hex_to_bin\n#define mac_pton original_mac_pton\n"+"\n".join(defines+defs)+"\n")
    shim=d/"linux";shim.mkdir();(shim/"compiler.h").write_text("/* no annotations */\n");(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(search.BASE/"include"),str(c),str(search.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));f=lib.original_mac_pton;f.argtypes=[P,P];f.restype=C.c_bool
        refs.append(f);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d,ctype_src=None):
    selected=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v4.json").read_text())
    pins={r["module"]:r["object_sha256"] for r in selected["selected_modules"]}
    sources={"linux_mac_pton_v1":src,"linux_string_v1":strings.SOURCE.read_bytes(),"linux_hex_digit_v1":hexlib.DIGIT.read_bytes(),
             "linux_ctype_v1":ctype.SOURCE.read_bytes() if ctype_src is None else ctype_src}
    objs={};hashes={}
    for n,s in sources.items():
        raw=native(comp,s);p=d/(n+".o");p.write_bytes(raw);objs[n]=p;hashes[n]=sha(raw)
        if n in pins and (n!="linux_ctype_v1" or ctype_src is None):assert hashes[n]==pins[n]
    caller=objs["linux_mac_pton_v1"];ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),4)
    assert records==[
        {"kind":2,"name":"native_linux_mac_pton_v1","parameters":[6,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strnlen_v1","parameters":[6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isxdigit_v1","parameters":[1],"result":1,"effects":8},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_strnlen_v1"]+["native_linux_isxdigit_v1"]*2+["native_linux_hex_to_bin_v1"]*2
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==5
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));f=lib.native_linux_mac_pton_v1
    f.argtypes=[P,U,P,U];f.restype=U
    return f,{"object_sha256":hashes,"abi":records,"actual_import_relocations":targets,"linked_relocations":0,
              "missing_provider_modules_refused":3,"linked_sha256":sha(so.read_bytes())}

def model(src,old):
    data=src[:17]
    if b"\0" in data:return 0,old
    if len(data)<17:return INVALID,old
    digits=b"0123456789abcdefABCDEF"
    for i in range(6):
        if data[i*3] not in digits or data[i*3+1] not in digits:return 0,old
        if i!=5 and data[i*3+2]!=ord(":"):return 0,old
    if len(old)<6:return INVALID,old
    return 1,bytes(int(data[3*i:3*i+2],16) for i in range(6))+old[6:]

def check(fn,refs,src,old,end,pad):
    g=Guard(src,end,pad);dg=WriteGuard(old,not end,pad)
    try:
        rc,want=model(src,old);assert rc!=INVALID
        got=fn(g.pointer,len(src),dg.pointer,len(old));assert got==rc;dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,not end,pad)
            try:
                got=ref(g.pointer,rd.pointer)
                assert got==bool(rc);rd.check(want)
            finally:rd.close()
        return rc,want
    finally:g.close();dg.close()

def corpus():
    base=b"01:23:45:67:89:ab"
    for pos in range(17):
        for x in range(256):
            data=base[:pos]+bytes([x])+base[pos+1:]
            for suffix in (b"",b"\0",b"ignored"):
                yield data+suffix,b"\x91"*9,True,0
    for n in range(17):
        for trailing in (b"",b"tail"):
            yield base[:n]+b"\0"+trailing,b"",True,0
    rng=random.Random(24122530)
    for i in range(4096):
        vals=rng.randbytes(6);data=b":".join((f"{v:02X}" if (i+j)%2 else f"{v:02x}").encode() for j,v in enumerate(vals))
        yield data+rng.randbytes(i%6),b"\x91"*(6+i%9),bool(i&1),i%8
    for i in range(4096):
        data=rng.randbytes(17)
        yield data,b"\x91"*6,bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        count=success=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fn,refs,*row);count+=1;success+=int(rc==1)
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        invalid=0
        for data,old in ((b"",b"\x91"*6),(b"01:2",b"\x91"*6),(b"01:23:45:67:89:ab",b"\x91"*5)):
            g=Guard(data,True);dg=WriteGuard(old,True)
            try:assert fn(g.pointer,len(data),dg.pointer,len(old))==INVALID;dg.check(old);invalid+=1
            finally:g.close();dg.close()
        g=Guard(b"00:11:22:33:44:zz",True);dead=Guard(b"",True)
        try:
            assert fn(g.pointer,len(g.data),dead.base,0)==0
            assert all(not r(g.pointer,dead.base) for r in refs)
        finally:g.close();dead.close()
        prov=ctype.SOURCE.read_bytes();table=ctype.data_table();word=int.from_bytes(table[64:72],"little")
        needle=f't8_9_word:u64 = const() {{"value":{word}}}'.encode();assert prov.count(needle)==1
        mutated=prov.replace(needle,f't8_9_word:u64 = const() {{"value":{word^(64<<8)}}}'.encode())
        md=d/"wrong-ctype";md.mkdir();mf,mb=hbuild(comp,src,md,mutated)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["linux_ctype_v1"]
        g=Guard(b"AA:11:22:33:44:55",True);dg=WriteGuard(b"\x91"*6,True)
        try:
            assert mf(g.pointer,17,dg.pointer,6)==0;dg.check(dg.data)
            assert fn(g.pointer,17,dg.pointer,6)==1;dg.check(b"\xaa\x11\x22\x33\x44\x55")
        finally:g.close();dg.close()
        report={"status":"PASS","scope":"ordinary bounded generic MAC-address text parsing, no networking", "full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "uapi_sha256":UAPI_SHA,"original_c_extraction_sha256":csha,"original_references":creports,"build":build,
                "valid_rows":count,"accepted_rows":success,"rejected_unchanged_rows":count-success,
                "original_c_comparisons":count*len(refs),"malformed_unchanged_rows":invalid,"original_rejection_noaccess":True,
                "compiled_wrong_ctype_provider_rejected":True,"wrong_provider_sha256":mb["object_sha256"]["linux_ctype_v1"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs),"accepted":success}))
if __name__=="__main__":main()
