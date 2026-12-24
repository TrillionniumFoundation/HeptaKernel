#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Historical match_token ABI now uses the shared real native numeric end scanner."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
import linux_match_token_native_v1 as token
import linux_match_signed_native_v1 as signed
import linux_string_compare_native_v1 as strlen_provider
import linux_hex_native_v1 as hexlib
import argparse,hashlib,json,re,struct,subprocess,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_match_token_simple_link_v2.hepta";COMPILER_SHA=token.COMPILER_SHA
assert __debug__

def hbuild(comp,src,simple,d,pin=True):
    sources={"match_token":src,"simple":simple,"length":strlen_provider.LENGTH.read_bytes(),"hex":hexlib.DIGIT.read_bytes()}
    objs={};hashes={}
    for name,s in sources.items():
        raw=native(comp,s);p=d/(name+".o");p.write_bytes(raw);objs[name]=p;hashes[name]=sha(raw)
    old=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-token.json").read_text())
    assert [hashes["length"],hashes["hex"]]==old["build"]["provider_object_sha256"]
    previous=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-signed.json").read_text())
    if pin:assert hashes["simple"]==previous["build"]["object_sha256"]["simple"]
    caller=objs["match_token"];ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),3)
    assert records==[
        {"kind":2,"name":"native_linux_match_token_v1","parameters":[7,6,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_simple_number_end_v1","parameters":[6,1,1],"result":1,"effects":10}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_strlen_v1","native_linux_strlen_v1","native_linux_simple_number_end_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==3
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));f=lib.native_linux_match_token_v1
    f.argtypes=[P,U,P,U,P,U];f.restype=U
    return f,{"object_sha256":hashes,"abi":records,"actual_import_relocations":targets,"missing_providers_refused":3,
              "linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes();simple=signed.SIMPLE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,simple,d);refs,creports,csha=token.cbuild(d)
        count=fallback=0;stream=hashlib.sha256()
        for row in token.corpus():
            rc,want=token.check(fn,refs,*row);count+=1
            fallback+=int(rc==(row[1][-1][0]&MASK) and want!=row[2]);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        old=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-token.json").read_text())
        assert (count,fallback,stream.hexdigest())==(old["valid_rows"],old["fallback_rows_with_partial_capture"],old["result_stream_sha256"])
        ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);table=token.pack_table([(1,b"%1sX\0"),(-1,None)])
        later=bytearray(table);struct.pack_into("<Q",later,40,1)
        malformed=[b"",struct.pack("<Q",0),struct.pack("<Q",129),table[:10],token.pack_table([(1,b"%s")]),
                   bytes(later),token.pack_table([(1,b"no\0")]),token.pack_table([(1,b"\0"+b"x"*4096),(-1,None)])]
        invalid=0
        for bad in malformed:
            sg=Guard(b"abc\0",True);tg=Guard(bad,True);dg=WriteGuard(ini,True)
            try:assert fn(dg.pointer,48,sg.pointer,4,tg.pointer,len(bad))==INVALID;dg.check(ini);invalid+=1
            finally:sg.close();tg.close();dg.close()
        for s,oldbuf in ((b"unterminated",ini),(b"abc\0",ini[:47])):
            sg=Guard(s,True);tg=Guard(table,True);dg=WriteGuard(oldbuf,True)
            try:assert fn(dg.pointer,len(oldbuf),sg.pointer,len(s),tg.pointer,len(table))==INVALID;dg.check(oldbuf);invalid+=1
            finally:sg.close();tg.close();dg.close()
        early=bytearray(token.pack_table([(7,b"%s\0"),(-1,None)]));struct.pack_into("<Q",early,40,1)
        sg=Guard(b"abc\0",True);tg=Guard(bytes(early),True);dg=WriteGuard(ini,True)
        try:assert fn(dg.pointer,48,sg.pointer,4,tg.pointer,len(early))==7;dg.check(struct.pack("<6Q",0,3,MASK,0,MASK,0))
        finally:sg.close();tg.close();dg.close()
        # The selected shared provider is actually used for a minus-only
        # d conversion; change it, not the table caller.
        needle=b's_skip:bool = bool.and(s_signed,s_neg)';assert simple.count(needle)==1
        md=d/"wrong-minus";md.mkdir();mf,mb=hbuild(comp,src,simple.replace(needle,b's_skip:bool = const() {"value":false}'),md,False)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["simple"]
        rows=[(7,b"%d\0"),(-1,None)];sg=Guard(b"-\0",True);tg=Guard(token.pack_table(rows),True);dg=WriteGuard(ini,True)
        try:
            assert mf(dg.pointer,48,sg.pointer,2,tg.pointer,len(tg.data))==MASK;dg.check(struct.pack("<6Q",0,0,MASK,0,MASK,0))
            assert token.model(sg.data,rows,ini)[0]==7
            assert fn(dg.pointer,48,sg.pointer,2,tg.pointer,len(tg.data))==7;dg.check(struct.pack("<6Q",0,1,MASK,0,MASK,0))
        finally:sg.close();tg.close();dg.close()
        report={"status":"PASS","scope":"selected ordinary match_token shared native numeric end linkage","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"historical_source_sha256":old["source_sha256"],"compiler_sha256":COMPILER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,"valid_rows":count,
                "original_c_comparisons":count*len(refs),"fallback_rows_with_partial_capture":fallback,
                "all_historical_result_bytes_identical":True,"result_stream_sha256":stream.hexdigest(),
                "malformed_unchanged_rows":invalid,"first_match_ignores_unreached_malformed_record":True,
                "compiled_wrong_shared_numeric_provider_rejected":True,"wrong_simple_object_sha256":mb["object_sha256"]["simple"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs),"old_stream_equal":True}))
if __name__=="__main__":main()
