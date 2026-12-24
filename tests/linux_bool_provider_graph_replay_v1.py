#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay existing main ordinary boolean prefix case roster."""
from linux_string_native_v1 import C,P,U,MASK,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
import linux_match_token_native_v1 as token
import linux_kstrtobool_v1_cases as cases
import hashlib,struct
SOURCE=ROOT/"src/linux_kstrtobool_v1.hepta"
SOURCE_SHA="dede57a061cdf4c350c0653606da81cc36dc40af3957dee323368099e38e4234"
EINVAL=(-22)&MASK

def replay(fn,d):
    raw=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB);at=raw.index("int kstrtobool(");end=raw.index("\n}",at)+2
    c=d/"original.c";c.write_text("#include <stdbool.h>\n#include <errno.h>\n#define kstrtobool original_kstrtobool\n"+raw[at:end])
    refs=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"bool{len(refs)}.so");run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(p))
        lib=C.CDLL(str(p));f=lib.original_kstrtobool;f.argtypes=[P,P];f.restype=C.c_int;refs.append(f)
    count=c_count=adapter=0;stream=hashlib.sha256()
    for i,row in enumerate(cases.selected_cases()):
        data,old=row["captured"],row["output"]
        valid_c=len(old)==1 and (not data or len(data)>1 or data[0] not in b"oO")
        value=None
        if len(old)==1 and data:
            if data[0] in b"eEyYtT1":value=1
            elif data[0] in b"dDnNfF0":value=0
            elif data[0] in b"oO" and len(data)>1:
                if data[1] in b"nN":value=1
                elif data[1] in b"fF":value=0
        rc,want=(0,bytes([value])) if value is not None else (EINVAL,old)
        sg=Guard(data,bool(i&1),i%8);dg=WriteGuard(old,not bool(i&1),i%8)
        try:
            assert fn(sg.pointer,len(data),dg.pointer,len(old))==rc;dg.check(want);count+=1
            if valid_c:
                for f in refs:
                    rd=WriteGuard(old,not bool(i&1),i%8)
                    try:assert f(sg.pointer if data else None,rd.pointer)&MASK==rc;rd.check(want);c_count+=1
                    finally:rd.close()
            else:adapter+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        finally:sg.close();dg.close()
    return {"existing_main_case_rows":count,"native_calls":count,"original_c_comparisons":c_count,"adapter_only_rows":adapter,"result_stream_sha256":stream.hexdigest()}
