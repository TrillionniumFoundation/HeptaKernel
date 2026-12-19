#!/usr/bin/env python3
"""New bounded raw-data capture only. Never imports or executes an input."""
import hashlib
import json
import os
import resource
import stat
import struct
import sys
from pathlib import Path

ROOT = Path("/tmp/heptakernel-8180-f10-wrapper-raw-inventory-l-01")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()}

def status(s):
    return {"dev":s.st_dev,"ino":s.st_ino,"mode":stat.S_IMODE(s.st_mode),
            "size":s.st_size,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns,
            "links":s.st_nlink}

def read(path,pin=None):
    p=Path(path)
    need(p.is_absolute(),"absolute path")
    for q in [p,*p.parents]:
        need(not stat.S_ISLNK(os.lstat(q).st_mode),"symlink path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1,"regular single link")
        need(stat.S_IMODE(a.st_mode)==0o600,"input mode0600")
        need(0<=a.st_size<=1048576,"file bound")
        chunks=[]
        while True:
            b=os.read(fd,65536)
            if not b:
                break
            chunks.append(b)
        raw=b"".join(chunks)
        z=os.fstat(fd)
    finally:
        os.close(fd)
    y=os.stat(p,follow_symlinks=False)
    need(status(a)==status(z)==status(y),"unstable read")
    got=ident(raw)
    need(len(raw)==a.st_size,"short read")
    if pin is not None:
        need(got==pin,"whole identity "+str(p))
    return raw,{"path":str(p),"identity":got,"stat":status(y)}

def pairs(items):
    d={}
    for k,v in items:
        need(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def js(raw):
    return json.loads(raw.decode("ascii"),object_pairs_hook=pairs,
                      parse_constant=lambda v: (_ for _ in ()).throw(ValueError(v)))

def elf(b, row):
    need(len(b)>=64,"ELF header")
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",b,0)
    need(h[0]==b"\x7fELF\x02\x01\x01"+b"\0"*9,"ELF ident")
    need((h[1],h[2],h[3],h[4],h[5],h[7],h[8],h[9],h[10],h[11],h[12],h[13])==
         (1,62,1,0,0,0,64,0,0,64,7,4),"ELF profile")
    shoff=h[6]
    need(shoff+7*64==len(b),"section table bound")
    sh=[struct.unpack_from("<IIQQQQIIQQ",b,shoff+i*64) for i in range(7)]
    need(sh[0]==(0,)*10,"null section")
    for s in sh[1:]:
        need(s[3]==0 and s[4]<=len(b) and s[5]<=len(b)-s[4],"section bounds")
    names=b[sh[4][4]:sh[4][4]+sh[4][5]]
    need(names==b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0","names")
    need(sh[1]==(1,1,6,0,64,row["text_identity"]["bytes"],0,0,16,0),"text descriptor")
    text=b[64:64+sh[1][5]]
    need(ident(text)==row["text_identity"],"whole text")
    sy=sh[2]
    need(sy[0]==7 and sy[1]==2 and sy[2]==0 and sy[5]==72 and sy[6:]==(3,2,8,24),"symbol descriptor")
    st=b[sh[3][4]:sh[3][4]+sh[3][5]]
    need(st==b"\0f0\0","symbol names")
    symbols=[struct.unpack_from("<IBBHQQ",b,sy[4]+24*i) for i in range(3)]
    need(symbols[0]==(0,0,0,0,0,0),"null symbol")
    need(symbols[1]==(0,3,0,1,0,0),"section symbol")
    e=row["export"]
    need(symbols[2]==(1,18,0,1,e["offset"],e["bytes"]),"f0 export")
    need(e["offset"]+e["bytes"]==len(text) and e["bytes"] in (89,99),"exact suffix")
    need(sh[5][0:3]==(33,1,0) and sh[5][5]==0,"GNU stack note")
    need(sh[6][0:3]==(49,4,0) and sh[6][5]==0 and sh[6][6:]==(2,1,8,24),"no relocation records")
    raw=text[e["offset"]:e["offset"]+e["bytes"]]
    return {"module":row["name"],"whole_object":ident(b),"whole_text":ident(text),
            "text_file_offset":64,"public_symbol":{"name":"f0","type":"STT_FUNC","binding":"GLOBAL",
            "text_start":e["offset"],"text_end":len(text),"bytes":len(raw)},
            "raw_hex":raw.hex(),"raw_identity":ident(raw),"raw_byte_count":len(raw),
            "instruction_decode_performed":False,"private_f0_entry_bound":False,
            "public_ABI_or_normal_return_proved":False}

def write(path, value):
    data=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")
    need(len(data)<=1048576,"output bound")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(data);f.flush();os.fsync(fd)
    finally:
        os.close(fd)
    got,receipt=read(path,ident(data))
    need(got==data,"output readback")
    return receipt["identity"]

def main():
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    need(sys.argv==[str(ROOT/"capture-wrapper-raw.py")],"exact invocation")
    before={}
    raw,p=read(ROOT/"plan.json");before["plan"]=p
    plan=js(raw)
    need(plan["schema"]=="heptakernel.public-wrapper-raw-capture-plan.v1" and plan["root"]==str(ROOT),"plan")
    need(plan["expected_modules"]==9 and plan["expected_object_bytes"]==476296 and plan["expected_wrapper_bytes"]==881,"totals")
    need([r["name"] for r in plan["modules"]]==sorted(set(r["name"] for r in plan["modules"])),"unique names")
    need(not os.path.lexists(ROOT/plan["output"]) and not os.path.lexists(ROOT/"failure.json"),"fresh outputs")
    _,before["method"]=read(__file__)
    result=[]
    total=0
    for row in plan["modules"]:
        b,p=read(row["path"],row["identity"]);before[row["name"]]=p
        result.append(elf(b,row));total+=len(b)
    need(total==476296 and sum(x["raw_byte_count"] for x in result)==881,"captured totals")
    after={}
    for role,receipt in before.items():
        _,after[role]=read(receipt["path"],receipt["identity"])
        need(receipt==after[role],"complete stable afterread "+role)
    report={"schema":"heptakernel.public-wrapper-raw-inventory.v1",
            "status":"COMPLETE_RAW_BYTES_CAPTURED_NO_ABI_PROOF",
            "scope":"nine fixed ordinary ELF data files; no instruction decoding or producer call",
            "modules":result,"module_count":9,"whole_object_bytes":total,"wrapper_bytes":881,
            "whole_before":before,"whole_after":after,"all_eleven_afterreads_equal":True,
            "decoder_calls":0,"wrapper_checker_calls":0,"compiler_calls":0,"target_calls":0}
    out=write(ROOT/plan["output"],report)
    print(json.dumps({"status":report["status"],"output":out,"modules":9,"wrapper_bytes":881,
                      "whole_afterreads":len(after)},sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except BaseException as e:
        try:
            write(ROOT/"failure.json",{"status":"FAILED_RAW_CAPTURE","type":type(e).__name__,
                                       "message":str(e),"rerun_allowed":False})
        except BaseException:
            pass
        raise
