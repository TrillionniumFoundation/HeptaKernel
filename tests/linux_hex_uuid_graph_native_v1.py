#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One ordinary native graph for the exact hex and UUID/GUID providers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
import linux_hex_native_v1 as hexlib
import linux_uuid_parse_native_v1 as uuidlib
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

HEX_REPORT=ROOT/"validation/native-linux-hex-v1-20261224/report.json"
UUID_REPORT=ROOT/"validation/native-linux-uuid-parse-v1-20261224/report.json"
H=json.loads(HEX_REPORT.read_text());Q=json.loads(UUID_REPORT.read_text())
assert __debug__

def graph(comp,sources,d,pins=True):
    expected=[
        (H["digit_source_sha256"],H["build"]["digit_object_sha256"]),
        (H["buffer_source_sha256"],H["build"]["buffer_object_sha256"]),
        (Q["source_sha256"],Q["build"]["caller_object_sha256"])]
    paths=[];exports={};imports=[];rows=[]
    for i,(name,source) in enumerate(zip(("digit","buffer","uuid"),sources)):
        raw=native(comp,source)
        if pins:assert (sha(source),sha(raw))==expected[i]
        obj=d/(name+".o");obj.write_bytes(raw);paths.append(obj)
        ap=d/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(ap),str(obj),str(d/(name+"-abi-readback.o")))
        assert obj.read_bytes()==raw
        abi=ap.read_bytes()
        records=abi_records(abi,struct.unpack_from("<Q",abi,16)[0])
        imported=[]
        for record in records:
            sym=record["name"]
            signature=(record["parameters"],record["result"],record["effects"])
            if record["kind"]==2:
                assert sym not in exports;exports[sym]=(name,signature)
            else:
                assert record["kind"]==1
                imports.append((name,sym,signature));imported.append(sym)
        reloc=run("readelf","-Wr",str(obj)).decode()
        targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
        assert len(targets)==len(re.findall(r"\bR_X86_64_\w+",reloc)) and set(targets)==set(imported)
        rows.append({"module":name,"source_sha256":sha(source),"object_sha256":sha(raw),
                     "object_bytes":len(raw),"abi":records,"import_relocation_targets":targets})
    assert len(exports)==6
    for consumer,sym,sig in imports:
        assert exports[sym]==("digit",sig)
    assert len(imports)==2
    if pins:
        missing=subprocess.run(["ld","-shared","--no-undefined",str(paths[1]),str(paths[2]),"-o",str(d/"missing.so")],
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        assert missing.returncode and b"native_linux_hex_to_bin_v1" in missing.stderr
    so=link(d,paths,"all-hex-uuid.so")
    replay=link(d,paths,"all-hex-uuid-replay.so")
    assert so.read_bytes()==replay.read_bytes()
    assert {x.split()[-1] for x in run("nm","-D","--defined-only",str(so)).decode().splitlines()}==set(exports)
    lib=C.CDLL(str(so));fns={}
    for sym,(_,signature) in exports.items():
        params,result,effects=signature
        assert result==1
        argtypes=[]
        for p in params:
            if p in (6,7):argtypes += [P,U]
            else:
                assert p==1;argtypes.append(U)
        fn=getattr(lib,sym);fn.argtypes=argtypes;fn.restype=U
        fns[sym.removeprefix("native_linux_").removesuffix("_v1")]=fn
    return fns,{"modules":rows,"exports":sorted(exports),"native_import_relocations":sum(len(r["import_relocation_targets"]) for r in rows),
                "linked_relocations":0,"linked_sha256":sha(so.read_bytes()),"duplicate_link_byte_identical":True,
                "shared_import_provider":"native_linux_hex_to_bin_v1"}

def replay_hex(fns,refs):
    counts={"hex_to_bin":0,"hex2bin":0,"bin2hex":0};partial=0
    stream=hashlib.sha256()
    def result(rc,out):stream.update(struct.pack("<QQ",rc,len(out)));stream.update(out)
    for x in range(256):
        for high in (0,1<<32,0xffffffffffffff00):
            raw=high|x
            value=fns["hex_to_bin"](raw);want=hexlib.digit_model(raw)
            assert value==want and all(r[0](x)&MASK==want for r in refs)
            counts["hex_to_bin"]+=1;stream.update(struct.pack("<Q",value))
        for y in range(256):
            rc,out=hexlib.check_buffer(fns["hex2bin"],refs,"hex2bin",bytes([x,y]),b"\x91\x91",1,True,0)
            counts["hex2bin"]+=1;result(rc,out)
        rc,out=hexlib.check_buffer(fns["bin2hex"],refs,"bin2hex",bytes([x]),b"\x91"*3,1,True,0)
        counts["bin2hex"]+=1;result(rc,out)
    rng=random.Random(243629)
    for n in (0,1,7,8,9,15,16,17,63,64,65,4095,4096,4097,32767,32768):
        data=rng.randbytes(n)
        for end in (True,False):
            rc,out=hexlib.check_buffer(fns["bin2hex"],refs,"bin2hex",data,b"\x91"*(2*n+3),n,end,0)
            counts["bin2hex"]+=1;result(rc,out)
            enc=data.hex().encode()
            rc,out=hexlib.check_buffer(fns["hex2bin"],refs,"hex2bin",enc,b"\x91"*(n+3),n,end,0)
            counts["hex2bin"]+=1;result(rc,out)
            if n:
                for pos in sorted({0,n//2,n-1}):
                    for side in (0,1):
                        broken=bytearray(enc);broken[2*pos+side]=ord("g")
                        rc,out=hexlib.check_buffer(fns["hex2bin"],refs,"hex2bin",bytes(broken),b"\x91"*(n+3),n,end,0)
                        assert rc==hexlib.EINVALID and out[:pos]==data[:pos] and out[pos:]==b"\x91"*(n+3-pos)
                        counts["hex2bin"]+=1;partial+=1;result(rc,out)
    for i in range(1000):
        n=rng.randrange(257);src=rng.randbytes(n);enc=src.hex().encode()
        op="hex2bin" if i&1 else "bin2hex"
        raw=enc if op=="hex2bin" else src
        old=b"\xa7"*((n if op=="hex2bin" else n*2)+i%8)
        rc,out=hexlib.check_buffer(fns[op],refs,op,raw,old,n,bool(i&1),i%8)
        counts[op]+=1;result(rc,out)
    assert counts==H["valid_rows_by_export"] and partial==H["invalid_digit_partial_prefix_rows"]
    assert stream.hexdigest()==H["result_stream_sha256"]
    return {"calls":sum(counts.values()),"counts":counts,"original_c_comparisons":H["original_c_comparisons"],
            "partial_prefix_rows":partial,"result_stream_sha256":stream.hexdigest()}

def replay_uuid(fns,refs):
    stream=hashlib.sha256();rows=valid_rows=invalid_rows=0
    calls=(fns["uuid_is_valid"],fns["uuid_parse"],fns["guid_parse"])
    for row in uuidlib.corpus():
        valid,ucode,uout,gcode,gout=uuidlib.check(calls,refs,*row)
        rows+=1
        if valid:valid_rows+=1
        else:invalid_rows+=1
        stream.update(struct.pack("<QQQ",valid,ucode,gcode)+uout+gout)
    assert (rows,valid_rows,invalid_rows)==(Q["text_rows"],Q["valid_uuid_rows"],Q["invalid_uuid_text_rows"])
    assert stream.hexdigest()==Q["result_stream_sha256"]
    return {"calls":rows*3,"text_rows":rows,"valid_uuid_rows":valid_rows,"invalid_uuid_text_rows":invalid_rows,
            "original_c_comparisons":Q["original_c_comparisons"],"result_stream_sha256":stream.hexdigest()}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==hexlib.COMPILER_SHA
    sources=[hexlib.DIGIT.read_bytes(),hexlib.BUFFER.read_bytes(),uuidlib.SOURCE.read_bytes()]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=graph(comp,sources,d)
        hd=d/"hex";hd.mkdir();hrefs,_,_=hexlib.cbuild(hd)
        ud=d/"uuid";ud.mkdir();urefs,_,_=uuidlib.cbuild(ud)
        hr=replay_hex(fns,hrefs);ur=replay_uuid(fns,urefs)
        g=Guard(b"",True)
        try:
            p=g.base
            assert fns["hex_to_bin"](0)==MASK
            assert fns["hex2bin"](p,0,p,0,0)==0
            assert fns["bin2hex"](p,0,p,0,0)==0
            assert fns["uuid_is_valid"](p,0)==INVALID
            assert fns["uuid_parse"](p,0,p,0)==INVALID
            assert fns["guid_parse"](p,0,p,0)==INVALID
        finally:g.close()
        # Both linked consumers must use the identical shared digit provider.
        before=sources[0]
        needle=b'upper_mask:u64 = const() {"value":223}'
        assert before.count(needle)==1
        bad=before.replace(needle,b'upper_mask:u64 = const() {"value":255}')
        neg=d/"negative";neg.mkdir()
        mutant,mb=graph(comp,[bad,*sources[1:]],neg,False)
        for i in (1,2):assert mb["modules"][i]["object_sha256"]==build["modules"][i]["object_sha256"]
        assert mb["modules"][0]["object_sha256"]!=build["modules"][0]["object_sha256"]
        sg=Guard(b"0a",True);dg=WriteGuard(b"\x91",True)
        ug=Guard(b"01234567-89ab-cdef-0123-456789abcdef",True);udst=WriteGuard(b"\x91"*16,True)
        try:
            assert fns["hex_to_bin"](97)==10 and mutant["hex_to_bin"](97)==MASK
            assert mutant["hex2bin"](dg.pointer,1,sg.pointer,2,1)==hexlib.EINVALID
            dg.check(dg.data)
            assert mutant["uuid_is_valid"](ug.pointer,36)==0
            assert mutant["uuid_parse"](ug.pointer,36,udst.pointer,16)==uuidlib.EINVALID
            udst.check(udst.data)
        finally:dg.close();sg.close();udst.close();ug.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary shared native hex and UUID parse provider graph",
                "compiler_sha256":hexlib.COMPILER_SHA,"build":build,"hex_replay":hr,"uuid_replay":ur,
                "native_calls":hr["calls"]+ur["calls"],"original_c_comparisons":hr["original_c_comparisons"]+ur["original_c_comparisons"],
                "both_prior_result_streams_identical":True,"boundary_exports":6,"missing_provider_link_rejected":True,
                "shared_wrong_provider_detected_in_both_consumers":True,"wrong_provider_sha256":mb["modules"][0]["object_sha256"],
                "random_generator_calls":0,"timing_side_channel_qualification":False,"production_kernel_dispatch":"HOLD"}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
