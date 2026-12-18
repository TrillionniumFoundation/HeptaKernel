#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the ordinary supplied-nanosecond interval adapter as text only."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Supplied-interval author requires Python without -O or -OO")

TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS / "author_task_rusage_values.py"
DEPENDENCY_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError("Supplied-interval text helper identity mismatch")
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

MASK = (1 << 64) - 1
INVALID, STALE, CLOSED, EXHAUSTED = MASK - 21, MASK - 10, MASK - 113, MASK - 74
EXPORTS = (
    "native_task_accounting_supplied_interval_init",
    "native_task_accounting_supplied_interval_advance",
)
IMPORTS = (
    "native_task_accounting_owned_group_init",
    "native_task_accounting_owned_group_apply",
)

class IntervalFunction(Function):
    def read(self, root, offset, mutable=False):
        at = self.const(offset) if type(offset) is int else offset
        return self.call("si_read_mut64" if mutable else "si_read64", "u64", root, at)

    def write(self, root, offset, value):
        at = self.const(offset) if type(offset) is int else offset
        return self.call("si_write64", "u32", root, at, value)

    def eq(self, a, b):
        return self.op("compare.eq", "bool", (a, b))

    def either(self, a, b):
        return self.op("bool.or", "bool", (a, b))

    def failure(self, label, code):
        self.block(label)
        self.ret(self.const(code))

def borrow(f, root, offset, length, mutable):
    at = f.const(offset, "usize") if type(offset) is int else f.op(
        "int.cast", "usize", (offset,), {"mode": "wrap"})
    return f.op("borrow.mut_range" if mutable else "borrow.read_range",
                "mutbuf" if mutable else "readbuf",
                (root, at, f.const(length, "usize")))

def end(f, view):
    f.lines.append("  _ = loan.end(" + view + ")")

def copy_between(f, source, source_offset, destination, destination_offset, length):
    incoming = borrow(f, source, source_offset, length, False)
    outgoing = borrow(f, destination, destination_offset, length, True)
    f.call("si_copy", "u32", incoming, outgoing)
    end(f, outgoing)
    end(f, incoming)

def accept(f, status, block, arguments):
    good = f.eq(status, f.const(0))
    f.branch(good, block, arguments, "refused", (status,))

def names(params):
    return tuple(x[0] for x in params)

def roots(prefix, incoming="request"):
    return ((prefix+"_"+incoming, "readbuf"),
            (prefix+"_owner", "mutbuf"), (prefix+"_work", "mutbuf"))

def nonzero(f, value):
    return f.op("compare.lt", "bool", (f.const(0), value))

def id_domain(f, value):
    return f.all((nonzero(f, value),
                  f.op("compare.le", "bool", (value, f.const((1 << 31)-1)))))

def header_valid():
    f = IntervalFunction("si_header_valid", (("start_prefix","readbuf"),), "bool", ("read","trap"))
    size = f.op("buffer.len","usize",("start_prefix",))
    f.branch(f.eq(size,f.const(96,"usize")), "fields", ("start_prefix",), "bad")
    f.block("fields", (("fields_prefix","readbuf"),))
    p = [f.read("fields_prefix", i*8) for i in range(12)]
    f.ret(f.all((
        f.eq(p[0],f.const(1)), nonzero(f,p[1]), nonzero(f,p[2]),
        f.op("compare.ne","bool",(p[4],p[5])),
        f.op("compare.le","bool",(p[6],f.const(1))),
        f.op("compare.le","bool",(p[8],f.const(1))),
        f.eq(p[11],f.const(1)),
    )))
    f.block("bad")
    f.ret(f.const(False,"bool"))
    return f.finish()

def init_preflight():
    f = IntervalFunction("si_init_preflight",
        (("start_config","readbuf"),("start_owner","readbuf")), "u64", ("read","trap"))
    prefix = borrow(f,"start_config",0,96,False)
    good = f.call("si_header_valid","bool",prefix)
    end(f,prefix)
    token = f.read("start_config",80)
    f.branch(f.all((good,f.eq(token,f.const(0)))), "blank",
             ("start_owner",), "invalid")
    f.block("blank", (("blank_owner","readbuf"),))
    empty = f.call("si_all_zero","bool","blank_owner")
    f.branch(empty,"done",(),"closed")
    f.block("done")
    f.ret(f.const(0))
    f.failure("invalid",INVALID)
    f.failure("closed",CLOSED)
    return f.finish()

def request_valid():
    f = IntervalFunction("si_request_valid", (("start_request","readbuf"),),
                         "bool", ("read","trap"))
    p = {offset:f.read("start_request",offset) for offset in
         (0,8,16,40,64,72,80,88,96,104,128,152)}
    f.ret(f.all((
        f.eq(p[0],f.const(1)), nonzero(f,p[8]), nonzero(f,p[16]),
        f.op("compare.le","bool",(p[64],f.const(1))),
        id_domain(f,p[72]),nonzero(f,p[80]),id_domain(f,p[88]),nonzero(f,p[96]),
        f.op("compare.le","bool",(p[40],p[104])),
        f.op("compare.le","bool",(p[128],f.const(1))),
        f.eq(p[152],f.const(1)),
    )))
    return f.finish()

def owner_valid():
    f = IntervalFunction("si_owner_valid", (("start_owner","readbuf"),),
                         "bool", ("read","trap"))
    prefix = borrow(f,"start_owner",0,96,False)
    header = f.call("si_header_valid","bool",prefix)
    end(f,prefix)
    phase0=f.read("start_owner",168)
    phase1=f.read("start_owner",328)
    seq0=f.read("start_owner",208)
    seq1=f.read("start_owner",368)
    token=f.read("start_owner",80)
    total=f.op("int.add.wrap","u64",(seq0,seq1))
    no_wrap=f.op("compare.ge","bool",(total,seq0))
    f.ret(f.all((header,f.eq(phase0,f.const(1)),f.eq(phase1,f.const(1)),
                 no_wrap,f.eq(token,total))))
    return f.finish()

def advance_preflight():
    params=(("start_request","readbuf"),("start_owner","readbuf"))
    f=IntervalFunction("si_advance_preflight",params,"u64",("read","trap"))
    request=f.call("si_request_valid","bool","start_request")
    f.branch(request,"owner",names(params),"invalid")
    f.block("owner",(("owner_request","readbuf"),("owner_owner","readbuf")))
    canonical=f.call("si_owner_valid","bool","owner_owner")
    f.branch(canonical,"tags",("owner_request","owner_owner"),"invalid")
    f.block("tags",(("tags_request","readbuf"),("tags_owner","readbuf")))
    same=[]
    for request_offset,owner_offset in ((8,8),(16,16),(24,24),(32,80),(40,72),(56,56),(64,64)):
        same.append(f.eq(f.read("tags_request",request_offset),
                         f.read("tags_owner",owner_offset)))
    current=f.read("tags_owner",48)
    first=f.eq(current,f.const(0))
    selected_tag=f.op("select","u64",(first,f.read("tags_owner",32),f.read("tags_owner",40)))
    same.append(f.eq(f.read("tags_request",48),selected_tag))
    f.branch(f.all(same),"transition",("tags_request","tags_owner"),"stale")
    f.block("transition",(("transition_request","readbuf"),("transition_owner","readbuf")))
    next_tag=f.read("transition_request",112)
    leader=f.read("transition_owner",32)
    worker=f.read("transition_owner",40)
    to_first=f.eq(next_tag,leader)
    mapped=f.either(to_first,f.eq(next_tag,worker))
    target=f.op("select","u64",(to_first,f.const(0),f.const(1)))
    old_member=f.read("transition_owner",48)
    same_member=f.eq(target,old_member)
    old_token=f.read("transition_owner",56)
    new_token=f.read("transition_request",120)
    staying=f.eq(new_token,old_token)
    switching=f.op("compare.gt","bool",(new_token,old_token))
    not_same=f.op("bool.not","bool",(same_member,))
    token_rule=f.either(f.all((same_member,staying)),f.all((not_same,switching)))
    f.branch(f.all((mapped,token_rule)),"capacity",("transition_owner",),"invalid")
    f.block("capacity",(("capacity_owner","readbuf"),))
    available=f.op("compare.lt","bool",(f.read("capacity_owner",80),f.const(MASK)))
    f.branch(available,"done",(),"exhausted")
    f.block("done")
    f.ret(f.const(0))
    for name,code in (("invalid",INVALID),("stale",STALE),("exhausted",EXHAUSTED)):
        f.failure(name,code)
    return f.finish()


def stage_init():
    f=IntervalFunction("si_stage_init",(("start_config","readbuf"),("start_work","mutbuf")),
                       "u32")
    stage=borrow(f,"start_work",0,480,True)
    f.call("si_zero","u32",stage)
    end(f,stage)
    copy_between(f,"start_config",0,"start_work",0,96)
    f.ret(f.const(0,"u32"))
    return f.finish()

def stage_advance():
    f=IntervalFunction("si_stage_advance",
        (("start_request","readbuf"),("start_owner","readbuf"),("start_work","mutbuf")),"u32")
    copy_between(f,"start_owner",0,"start_work",0,480)
    member=f.read("start_owner",48)
    delta=f.op("int.sub.wrap","u64",(f.read("start_request",104),f.read("start_owner",72)))
    user=f.eq(f.read("start_owner",64),f.const(0))
    zero=f.const(0)
    utime=f.op("select","u64",(user,delta,zero))
    stime=f.op("select","u64",(user,zero,delta))
    # Expected lifetime and sequence remain request assertions, checked by real229.
    words=[f.const(1),zero,f.read("start_request",72),f.read("start_request",80),
           f.read("start_request",136),member,f.read("start_request",88),
           f.read("start_request",96),f.read("start_request",144),zero,
           utime,stime,delta]+[zero]*7
    for index,value in enumerate(words):
        f.write("start_work",480+index*8,value)
    f.ret(f.const(0,"u32"))
    return f.finish()

def finish_advance():
    f=IntervalFunction("si_finish_advance",(("start_request","readbuf"),("start_work","mutbuf")),
                       "u32")
    first=f.eq(f.read("start_request",112),f.read("start_work",32,True))
    member=f.op("select","u64",(first,f.const(0),f.const(1)))
    next_interval=f.op("int.add.wrap","u64",(f.read("start_work",80,True),f.const(1)))
    for offset,value in ((48,member),(56,f.read("start_request",120)),
                         (64,f.read("start_request",128)),(72,f.read("start_request",104)),
                         (80,next_interval)):
        f.write("start_work",offset,value)
    f.ret(f.const(0,"u32"))
    return f.finish()

def publish(advance):
    f=IntervalFunction("si_publish_advance" if advance else "si_publish_init",
        (("start_stage","readbuf"),("start_owner","mutbuf")),"u32")
    regions=((96,96,384),(48,48,32),(80,80,8)) if advance else ((8,8,472),(0,0,8))
    for source,destination,length in regions:
        copy_between(f,"start_stage",source,"start_owner",destination,length)
    f.ret(f.const(0,"u32"))
    return f.finish()

def initialize():
    params=roots("start","config")
    f=IntervalFunction(EXPORTS[0],params)
    shape(f,params,(192,480,1416))
    f.block("valid",roots("valid","config"))
    owner=borrow(f,"valid_owner",0,480,False)
    status=f.call("si_init_preflight","u64","valid_config",owner)
    end(f,owner)
    accept(f,status,"stage",names(roots("valid","config")))
    f.block("stage",roots("stage","config"))
    f.call("si_stage_init","u32","stage_config","stage_work")
    cfg=borrow(f,"stage_config",96,96,False)
    group=borrow(f,"stage_work",96,384,True)
    work=borrow(f,"stage_work",640,776,True)
    result=f.call(IMPORTS[0],"u64",cfg,group,work)
    end(f,work);end(f,group);end(f,cfg)
    accept(f,result,"commit",("stage_owner","stage_work"))
    f.block("commit",(("commit_owner","mutbuf"),("commit_work","mutbuf")))
    stage=borrow(f,"commit_work",0,480,False)
    f.call("si_publish_init","u32",stage,"commit_owner")
    end(f,stage)
    f.ret(f.const(0))
    f.block("refused",(("refused_status","u64"),))
    f.ret("refused_status")
    f.failure("invalid",INVALID)
    return f.finish()

def advance():
    params=roots("start")
    f=IntervalFunction(EXPORTS[1],params)
    shape(f,params,(160,480,1416))
    f.block("valid",roots("valid"))
    owner=borrow(f,"valid_owner",0,480,False)
    status=f.call("si_advance_preflight","u64","valid_request",owner)
    end(f,owner)
    accept(f,status,"stage",names(roots("valid")))
    f.block("stage",roots("stage"))
    owner=borrow(f,"stage_owner",0,480,False)
    f.call("si_stage_advance","u32","stage_request",owner,"stage_work")
    end(f,owner)
    request=borrow(f,"stage_work",480,160,False)
    group=borrow(f,"stage_work",96,384,True)
    work=borrow(f,"stage_work",640,776,True)
    result=f.call(IMPORTS[1],"u64",request,group,work)
    end(f,work);end(f,group);end(f,request)
    accept(f,result,"commit",names(roots("stage")))
    f.block("commit",roots("commit"))
    f.call("si_finish_advance","u32","commit_request","commit_work")
    stage=borrow(f,"commit_work",0,480,False)
    f.call("si_publish_advance","u32",stage,"commit_owner")
    end(f,stage)
    f.ret(f.const(0))
    f.block("refused",(("refused_status","u64"),))
    f.ret("refused_status")
    f.failure("invalid",INVALID)
    return f.finish()

# COPY and zero_helper are copied from frozen229 with symbol-only si_ renaming.
COPY = 'fn si_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(start_source:readbuf,start_destination:mutbuf)\n  start_length_usize:usize = buffer.len(start_source)\n  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}\n  start_index:u64 = const() {"value":0}\n  jump loop(start_source,start_destination,start_length,start_index)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)\n  loop_more:bool = compare.lt(loop_index,loop_length)\n  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()\nblock byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)\n  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}\n  byte_value:u8 = buffer.load(byte_source,byte_at)\n  _ = buffer.store(byte_destination,byte_at,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump loop(byte_source,byte_destination,byte_length,byte_next)\nblock done()\n  done_status:u32 = const() {"value":0}\n  ret(done_status)\nend\n'

def zero_helper(check_only):
    typ = "readbuf" if check_only else "mutbuf"
    f = IntervalFunction("si_all_zero" if check_only else "si_zero",
                      (("start_buffer", typ),), "bool" if check_only else "u32",
                      ("read", "trap") if check_only else ("write", "trap"))
    length = f.op("buffer.len", "usize", ("start_buffer",))
    length64 = f.op("int.cast", "u64", (length,), {"mode": "wrap"})
    index = f.const(0)
    f.lines.append("  jump loop(start_buffer," + length64 + "," + index + ")")
    params = (("loop_buffer", typ), ("loop_length", "u64"), ("loop_index", "u64"))
    f.block("loop", params)
    more = f.op("compare.lt", "bool", ("loop_index", "loop_length"))
    f.branch(more, "byte", ("loop_buffer", "loop_length", "loop_index"), "done")
    f.block("byte", (("byte_buffer", typ), ("byte_length", "u64"), ("byte_index", "u64")))
    at = f.op("int.cast", "usize", ("byte_index",), {"mode": "wrap"})
    zero = f.const(0, "u8")
    if check_only:
        value = f.op("buffer.load", "u8", ("byte_buffer", at))
        empty = f.eq(value, zero)
        f.branch(empty, "advance", ("byte_buffer", "byte_length", "byte_index"), "bad")
    else:
        f.lines.append("  _ = buffer.store(byte_buffer," + at + "," + zero + ")")
        f.lines.append("  jump advance(byte_buffer,byte_length,byte_index)")
    f.block("advance", (("advance_buffer", typ), ("advance_length", "u64"), ("advance_index", "u64")))
    successor = f.op("int.add.wrap", "u64", ("advance_index", f.const(1)))
    f.lines.append("  jump loop(advance_buffer,advance_length," + successor + ")")
    f.block("done")
    f.ret(f.const(True, "bool") if check_only else f.const(0, "u32"))
    if check_only:
        f.block("bad")
        f.ret(f.const(False, "bool"))
    return f.finish()


def render():
    helpers=HELPERS.replace("rr_read64","si_read64").replace("rr_write64","si_write64")
    reading=helpers[:helpers.index("fn si_write64(")]
    mutable=reading.replace("si_read64","si_read_mut64").replace(":readbuf",":mutbuf")
    return (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        +"exports("+",".join(EXPORTS)+")\n"
        +"".join("import "+name+"(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n" for name in IMPORTS)
        +initialize()+advance()+header_valid()+init_preflight()+request_valid()+owner_valid()
        +advance_preflight()+stage_init()+stage_advance()+finish_advance()+publish(False)+publish(True)
        +helpers+mutable+COPY+zero_helper(True)+zero_helper(False)
    )

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to",type=Path)
    group.add_argument("--check",type=Path)
    args=parser.parse_args()
    raw=render().encode("ascii")
    if args.write_to:
        args.write_to.parent.mkdir(parents=True,exist_ok=True)
        with args.write_to.open("xb") as f:f.write(raw)
        if args.write_to.read_bytes()!=raw:raise RuntimeError("Source readback mismatch")
    elif args.check.read_bytes()!=raw:
        raise RuntimeError("Source differs from deterministic supplied-interval author")
    print(json.dumps(dict(status="SOURCE_TEXT_MATCH",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        exports=list(EXPORTS),imports=list(IMPORTS),compiler_invocations=0,HIA_executed=False,native_executed=False),
        sort_keys=True))

if __name__=="__main__":
    main()

