#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay existing main strict signed64 original case roster in ordinary native image."""
from linux_string_native_v1 import C,P,U,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
import linux_kstrto_narrow_native_v1 as narrow
import linux_kstrto_alias_lp64_native_v1 as alias
import linux_kstrtoll_v1_cases as cases
import hashlib,struct

def replay(fn,d):
    narrow.cbuild(d);refs=[]
    for i in range(3):
        lib=C.CDLL(str(d/(f"narrow{i}.so")))
        f=lib.original_kstrtoll;f.argtypes=[P,C.c_uint,P];f.restype=C.c_int;refs.append(f)
    count=c_count=adapter=0;stream=hashlib.sha256()
    for i,c in enumerate(cases.selected_cases()):
        data,base,old=c.captured,c.raw_base,c.output
        rc,want,c_valid=alias.model("kstrtol",data,base,old)
        sg=Guard(data,bool(i&1),i%8);dg=WriteGuard(old,not bool(i&1),i%8)
        try:
            got=fn(sg.pointer,len(data),base,dg.pointer,len(old))
            assert got==rc,(c.name,got,rc);dg.check(want);count+=1
            if c_valid:
                for f in refs:
                    rd=WriteGuard(old,not bool(i&1),i%8)
                    try:assert f(sg.pointer,base&0xffffffff,rd.pointer)&MASK==rc;rd.check(want);c_count+=1
                    finally:rd.close()
            else:adapter+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        finally:sg.close();dg.close()
    return {"existing_main_case_rows":count,"native_calls":count,"original_c_comparisons":c_count,"adapter_only_rows":adapter,"result_stream_sha256":stream.hexdigest()}
