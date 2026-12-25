#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small all-inventory typed link and per-export smoke in both object orders."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import link
from linux_ordinary_graph_builder_v2 import build_graph
from linux_ordinary_lib_graph_v8 import v2,strings,bcd,ctype,escape,match,dump,token,unsigned,signed,strict,scaled,narrow,alias,getopts
import linux_unaligned_fixed_native_v1 as unaligned
import linux_bsearch_fixed64_native_v1 as bsearch
import linux_seq_buf_append_native_v1 as seq
import argparse,json,hashlib,struct,tempfile
from pathlib import Path
assert __debug__
INVENTORY=ROOT/"compatibility/native-linux-ordinary-post-v8-coverage-v1.json"
def smoke(fns):
    seen=set();stream=hashlib.sha256();calls=0
    def track(n,fn):
        def wrapped(*args):
            nonlocal calls
            result=fn(*args);seen.add(n);calls+=1
            stream.update(n.encode()+b"\0"+struct.pack("<Q",result&MASK))
            return result
        return wrapped
    fns={n:track(n,f) for n,f in fns.items()}
    name=lambda op:fns["native_linux_"+op+"_v1"]
    string_names={sym for module in v2.STR["build"]["modules"] for sym in module["exports"]}
    assert set(strings.graph_boundary({k:fns[k] for k in string_names}))==string_names
    conv={op:name(op) for op in ("hex_to_bin","hex2bin","bin2hex","uuid_is_valid","uuid_parse","guid_parse")}
    bf={op:name(op) for op in bcd.OPS};cf={op:name(op) for op in ctype.OPS}
    g=Guard(b"",True);z=Guard(b"\0",True);w=WriteGuard(b"\0",True)
    cfg=Guard(escape.config(0,None),True);tab=Guard(struct.pack("<Q",0),True)
    try:
        p=g.base
        assert conv["hex_to_bin"](0)==MASK and conv["hex2bin"](p,0,p,0,0)==0 and conv["bin2hex"](p,0,p,0,0)==0
        assert conv["uuid_is_valid"](p,0)==INVALID and conv["uuid_parse"](p,0,p,0)==INVALID and conv["guid_parse"](p,0,p,0)==INVALID
        assert name("skip_spaces")(p,0)==INVALID and name("strim")(p,0)==INVALID
        assert name("sysfs_streq")(p,0,z.pointer,1)==INVALID and name("strreplace")(p,0,1,2)==INVALID
        assert name("memcpy_and_pad")(p,0,p,0,MASK,0)==0
        assert name("string_upper")(p,0,z.pointer,1)==INVALID and name("string_lower")(p,0,z.pointer,1)==INVALID
        assert name("string_is_terminated")(p,0,0)==0
        assert name("string_unescape")(w.pointer,1,z.pointer,1,1,0)==0
        assert name("string_unescape_inplace")(w.pointer,1,1,0)==0;w.check(w.data)
        assert name("string_escape_mem")(p,0,p,0,cfg.pointer,len(cfg.data))==0
        assert name("string_get_size")(p,0,0,0,0)==3
        assert name("hex_dump_to_buffer")(p,0,p,0,dump.shape(16,1),0)==MASK
        assert name("string_unescape_any")(w.pointer,1,z.pointer,1,0)==0
        assert name("string_unescape_any_inplace")(w.pointer,1)==0
        assert name("string_escape_str")(p,0,z.pointer,1,cfg.pointer,len(cfg.data))==0
        assert name("string_escape_mem_any_np")(p,0,p,0,p,0)==0
        assert name("string_escape_str_any_np")(p,0,z.pointer,1,p,0)==0
        assert name("mac_pton")(p,0,p,0)==INVALID
        assert name("base64_encode")(p,0,p,0,1,0)==0 and name("base64_decode")(p,0,p,0,1,0)==0
        assert name("match_wildcard")(z.pointer,1,z.pointer,1)==1 and name("match_strlcpy")(p,0,p,0)==0
        ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);tg=Guard(token.pack_table([(-1,None)]),True);td=WriteGuard(ini,True)
        try:assert name("match_token")(td.pointer,48,z.pointer,1,tg.pointer,len(tg.data))==MASK;td.check(ini)
        finally:tg.close();td.close()
        assert name("simple_number_end")(z.pointer,1,0,0)==0
        value=WriteGuard(b"\x91"*8,True)
        try:assert name("simple_number_value")(z.pointer,1,0,0,value.pointer,8)==0;value.check(b"\0"*8)
        finally:value.close()
        for op in (*unsigned.OPS,*signed.OPS):
            wg=WriteGuard(b"\x91"*32,True)
            try:
                assert name(op)(p,0,p,0,wg.pointer,32)==(-22)&MASK
                wg.check(b"\0"+b"\x91"*23+(b"\0"*8 if op in signed.OPS else b"\x91"*8))
            finally:wg.close()
        zero=Guard(b"0\0",True)
        try:
            for op in strict.OPS:
                width=8 if op=="kstrtoull" else 4;res=WriteGuard(b"\x91"*width,True)
                try:assert name(op)(zero.pointer,2,10,res.pointer,width)==0;res.check(b"\0"*width)
                finally:res.close()
        finally:zero.close()
        zero=Guard(b"0\0",True)
        try:
            for op in scaled.OPS:
                res=WriteGuard(b"\x91"*8,True)
                try:assert name(op)(zero.pointer,2,0,res.pointer,8)==0;res.check(b"\0"*8)
                finally:res.close()
            cfg2=Guard(narrow.pack(zero.data,10),True)
            try:
                for op in narrow.OPS:
                    w2=narrow.WIDTH[op];res=WriteGuard(b"\x91"*w2,True);scr=WriteGuard(b"\x91"*8,True)
                    try:assert name(op)(cfg2.pointer,len(cfg2.data),res.pointer,w2,scr.pointer,8)==0;res.check(b"\0"*w2);scr.check(b"\0"*8)
                    finally:res.close();scr.close()
            finally:cfg2.close()
            for op in (*alias.OPS,"kstrtoll"):
                w2=alias.WIDTH[op] if op in alias.OPS else 8;res=WriteGuard(b"\x91"*w2,True)
                try:assert name(op)(zero.pointer,2,10,res.pointer,w2)==0;res.check(b"\0"*w2)
                finally:res.close()
            res=WriteGuard(b"\x91",True)
            try:assert name("kstrtobool")(zero.pointer,2,res.pointer,1)==0;res.check(b"\0")
            finally:res.close()
        finally:zero.close()
        assert name("hex_nibble_lower")(10)==97 and name("hex_nibble_upper")(15)==70
        for op,expected_pack in (("hex_byte_pack",b"ab"),("hex_byte_pack_upper",b"AB")):
            dest=WriteGuard(b"\x91"*2,True)
            try:assert name(op)(dest.pointer,2,0xab)==2;dest.check(expected_pack)
            finally:dest.close()
        assert name("glob_match")(z.pointer,1,z.pointer,1)==1 and name("glob_match_len")(z.pointer,1,p,0)==1
        zero=Guard(b"0\0",True);value=WriteGuard(b"\x91"*8,True)
        try:assert name("memparse")(zero.pointer,2,value.pointer,8)==1;value.check(b"\0"*8)
        finally:zero.close();value.close()
        assert name("get_option")(p,0,p,0,p,0)==0
        cfg3=Guard(getopts.pack(b"",0),True);dest=WriteGuard(b"\x91"*4,True);ws=WriteGuard(b"\x83"*8,True)
        try:assert name("get_options")(cfg3.pointer,len(cfg3.data),dest.pointer,4,ws.pointer,8)==0;dest.check(b"\0"*4);ws.check(ws.data)
        finally:cfg3.close();dest.close();ws.close()
        assert name("parse_option_str")(z.pointer,1,p,0)==0
        buf=WriteGuard(b"\0",True);offsets=WriteGuard(b"\x91"*16,True)
        try:assert name("next_arg")(buf.pointer,1,offsets.pointer,16)==0;buf.check(b"\0");offsets.check(struct.pack("<QQ",0,MASK))
        finally:buf.close();offsets.close()
        assert name("match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
        assert name("sysfs_match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
    finally:g.close();z.close();w.close();cfg.close();tab.close()
    assert bf["bcd2bin"](0x99)==99 and bf["bin2bcd"](99)==0x99 and bf["bcd_is_valid_u8"](0xff)==0
    table=ctype.data_table()
    for op in ctype.OPS:assert cf[op](65)==ctype.model(op,65,table)
    # Distinguish the later independent profiles and selected shared
    # variants from their older implementations. All bytes are synthetic.
    g=Guard(b"1.2\0",True);out=WriteGuard(b"\x91"*8,True)
    try:
        assert name("kstrtoudec64")(g.pointer,4,2,out.pointer,8)==0;out.check((120).to_bytes(8,"little"))
    finally:g.close();out.close()
    g=Guard(b"0xF\0",True);out=WriteGuard(b"\x00"*4,True)
    try:
        assert name("parse_radix_token")(g.pointer,4,0,0)==(2<<32)|16
        assert name("parse_integer_fixup_radix")(g.pointer,4,out.pointer,4)==2;out.check(struct.pack("<I",16))
    finally:g.close();out.close()
    g=Guard(b"9",True);out=WriteGuard(b"\x91"*8,True)
    try:
        assert name("parse_integer_limit")(g.pointer,1,out.pointer,8,(1<<32)|10,MASK)==0x80000001;out.check(struct.pack("<Q",MASK))
    finally:g.close();out.close()
    assert name("int_pow_scalar")(3,5)==243
    g=Guard(struct.pack("<QQ",3,5),True);out=WriteGuard(b"\x91"*8,True)
    try:
        assert name("int_pow")(g.pointer,16,out.pointer,8)==0;out.check(struct.pack("<Q",243))
    finally:g.close();out.close()
    out=WriteGuard(b"\x91"*5,True)
    try:assert name("errname")((-5)&MASK,out.pointer,5)==4;out.check(b"-EIO\0")
    finally:out.close()
    for sign in (False,True):
        suffix=("s" if sign else "u")+"64"
        vals=[MASK,1,1,1<<63,0];ordered=sorted(vals,key=lambda x:bsearch.order(x,sign));old=struct.pack("<5Q",*vals);want=struct.pack("<5Q",*ordered);off=bsearch.model(ordered,1,sign)
        g=Guard(want,True);out=WriteGuard(old,True);pair=WriteGuard(old,True)
        try:
            assert name("bsearch_"+suffix)(g.pointer,40,5,1)==off
            assert name("sort_"+suffix)(out.pointer,40,5)==0;out.check(want)
            assert name("sort_bsearch_"+suffix)(pair.pointer,40,5,1)==off;pair.check(want)
        finally:g.close();out.close();pair.close()
    for endian,width in unaligned.PROFILES:
        tag=endian+str(width);size=width//8;order="little" if endian=="le" else "big";value=1<<(width-1);data=b"!"+value.to_bytes(size,order)
        g=Guard(data,True);out=WriteGuard(data,True)
        try:
            assert name("get_unaligned_"+tag)(g.pointer,len(data),1)==value
            assert name("put_unaligned_"+tag)(out.pointer,len(data),1,value|1)==0;out.check(b"!"+(value|1).to_bytes(size,order))
            if width==64:
                checked=WriteGuard(b"\x91"*8,True)
                try:assert name("get_unaligned_"+tag+"_checked")(g.pointer,len(data),1,checked.pointer,8)==0;checked.check(value.to_bytes(8,"little"))
                finally:checked.close()
        finally:g.close();out.close()
    out=WriteGuard(b"\x91"*8,True)
    try:
        assert name("seq_buf_init")(out.pointer,8)==0;out.check(b"\0"+b"\x91"*7)
        assert name("seq_buf_clear")(out.pointer,8)==0;out.check(b"\0"+b"\x91"*7)
        text=Guard(b"ab\0",True)
        try:assert name("seq_buf_puts")(out.pointer,8,text.pointer,3,0)==seq.packed(2,0);out.check(b"ab\0"+b"\x91"*5)
        finally:text.close()
        assert name("seq_buf_putc")(out.pointer,8,2,0x80)==seq.packed(3,0);out.check(b"ab\x80"+b"\x91"*5)
        assert name("seq_buf_pop")(out.pointer,8,3)==seq.packed(2,-128);out.check(b"ab\x80"+b"\x91"*5)
        g=Guard(b"XY",True)
        try:assert name("seq_buf_putmem")(out.pointer,8,g.pointer,2,2,2)==seq.packed(4,0);out.check(b"abXY"+b"\x91"*4)
        finally:g.close()
        assert name("seq_buf_get_buf")(8,4)==(4<<32)|4
        assert name("seq_buf_commit")(8,4,0)==4
        assert name("seq_buf_str")(out.pointer,8,4)==0;out.check(b"abXY\0"+b"\x91"*3)
        assert name("seq_buf_has_overflowed")(8,9)==1 and name("seq_buf_set_overflow")(8)==9
        assert name("seq_buf_buffer_left")(8,4)==4 and name("seq_buf_used")(8,9)==8
        g=Guard(b"\xab",True)
        try:assert name("seq_buf_putmem_hex")(out.pointer,8,g.pointer,1,4,1)==seq.packed(7,0);out.check(b"abXYab "+b"\x91")
        finally:g.close()
    finally:out.close()
    assert seen==set(fns),sorted(set(fns)-seen)
    return dict(unique_exports_exercised=len(seen),calls=calls,call_result_stream_sha256=stream.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    inv=json.loads(INVENTORY.read_text());pins=inv["selected_inventory"]["modules_and_object_pins"]
    rows=[dict(module=r["module"],source=(ROOT/"src"/(r["module"]+".hepta")).read_bytes(),source_sha256=r["source_sha256"],object_sha256=r["object_sha256"]) for r in pins]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);f,b=build_graph(comp,rows,d,171,121)
        forward=smoke(f)
        paths=[d/(r["module"]+".o") for r in rows];rso=link(d,list(reversed(paths)),"reverse-order.so");rso2=link(d,list(reversed(paths)),"reverse-order-replay.so")
        assert rso.read_bytes()==rso2.read_bytes()
        assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(rso)).decode().splitlines()}==set(f)
        lib=C.CDLL(str(rso));rf={}
        for n,fn in f.items():
            rfn=getattr(lib,n);rfn.argtypes=fn.argtypes;rfn.restype=fn.restype;rf[n]=rfn
        reverse=smoke(rf);assert forward==reverse
        report={"status":"PASS","scope":"full selected ordinary object link and per-export smoke in both orders only; complete aggregate original-C corpus NOT_RUN","compiler_sha256":COMPILER_SHA,"inventory_sha256":sha(INVENTORY.read_bytes()),"graph":b,"forward_smoke":forward,"reverse_linked_sha256":sha(rso.read_bytes()),"reverse_linked_bytes":rso.stat().st_size,"reverse_linked_relocations":0,"reverse_duplicate_link_byte_identical":True,"reverse_smoke":reverse,"actual_both_link_orders_same_observations":True,"complete_selected_original_c_corpus":"NOT_RUN","production_symbols_replaced":0,"full_linux":"HOLD"}
        a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({"status":"PASS","modules":len(b["modules"]),"exports":b["unique_exports"],"relocations":b["native_import_relocations"],"smoke":forward,"reverse_sha256":report["reverse_linked_sha256"]}))
if __name__=="__main__":main()
