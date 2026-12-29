#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate resident signed/unsigned 64-bit HIA heapsort primitives."""
from pathlib import Path
import argparse, hashlib, json, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_sort_words_v1.hepta"
ABI = ROOT / "compatibility/native-linux-sort-words-v1-abi.json"
MASK64 = (1 << 64) - 1
EXPORTS = ("native_linux_sort_u64_v1", "native_linux_sort_i64_v1")
VARIANTS = (None, "signed-as-unsigned", "truncate-key32", "omit-final-swap")

class Function:
    def __init__(self, name, params, effects="read,write,trap"):
        self.lines = [f"fn {name}({params}) -> (u64) effects({effects}) entry(start)"]
        self.number = 0
    def block(self, name, params):
        self.lines.append(f"block {name}({params})")
    def op(self, typ, instruction, args=(), attrs=None):
        name = "v" + str(self.number); self.number += 1
        line = f"  {name}:{typ} = {instruction}(" + ",".join(args) + ")"
        if attrs is not None:
            line += " " + json.dumps(attrs, separators=(",", ":"))
        self.lines.append(line)
        return name
    def const(self, value):
        return self.op("u64", "const", attrs={"value": value})
    def binary(self, op, left, right, typ="u64"):
        return self.op(typ, op, (left, right))
    def call(self, name, *args):
        return self.op("u64", "call", args, {"function": name})
    def jump(self, name, *args):
        self.lines.append("  jump " + name + "(" + ",".join(args) + ")")
    def branch(self, condition, left, la, right, ra):
        self.lines.append("  branch " + condition + " " + left + "(" + ",".join(la) +
                          ") " + right + "(" + ",".join(ra) + ")")
    def ret(self, value):
        self.lines.append("  ret(" + value + ")")
    def store(self, root, at, value):
        self.lines.append("  _ = buffer.store(" + ",".join((root, at, value)) + ")")
    def finish(self):
        return "\n".join(self.lines + ["end"])

def generate(variant=None):
    if variant not in VARIANTS:
        raise ValueError("Unknown qualification variant")
    functions = []
    for name, sign_mask in zip(EXPORTS, (0, 1 << 63)):
        f = Function(name, "root:mutbuf,offset:u64,count:u64")
        f.block("start", "root:mutbuf,offset:u64,count:u64")
        if variant == "signed-as-unsigned":
            sign_mask = 0
        mask = f.const(sign_mask)
        result = f.call("sw_admit", "root", "offset", "count", mask)
        f.ret(result); functions.append(f.finish())

    f = Function("sw_admit", "root:mutbuf,offset:u64,count:u64,mask:u64")
    f.block("start", "root:mutbuf,offset:u64,count:u64,mask:u64")
    length = f.op("usize", "buffer.len", ("root",))
    length = f.op("u64", "int.cast", (length,), {"mode":"wrap"})
    maximum = f.const((1 << 63) - 1)
    shape = f.binary("compare.le", length, maximum, "bool")
    fits_offset = f.binary("compare.le", "offset", length, "bool")
    available = f.binary("int.sub.wrap", length, "offset")
    three = f.const(3)
    words = f.binary("int.shr.checked", available, three)
    fits_count = f.binary("compare.le", "count", words, "bool")
    valid = f.binary("bool.and", shape, fits_offset, "bool")
    valid = f.binary("bool.and", valid, fits_count, "bool")
    f.branch(valid, "admitted", ("root","offset","count","mask"), "invalid", ())
    f.block("admitted", "ar:mutbuf,ao:u64,an:u64,am:u64")
    two = f.const(2); work = f.binary("compare.ge", "an", two, "bool")
    f.branch(work, "sort", ("ar","ao","an","am"), "success", ())
    f.block("sort", "sr:mutbuf,so:u64,sn:u64,sm:u64")
    result = f.call("sw_sort", "sr","so","sn","sm"); f.ret(result)
    f.block("success", ""); zero = f.const(0); f.ret(zero)
    f.block("invalid", ""); bad = f.const((1 << 64) - 256); f.ret(bad)
    functions.append(f.finish())

    f = Function("sw_sort", "root:mutbuf,base:u64,count:u64,mask:u64")
    f.block("start", "root:mutbuf,base:u64,count:u64,mask:u64")
    one = f.const(1); a = f.binary("int.shr.checked", "count", one); shift = f.const(0)
    f.jump("next", "root","base",a,"count",shift,"mask")
    f.block("next", "nr:mutbuf,nb:u64,na:u64,nn:u64,ns:u64,nm:u64")
    zero = f.const(0); building = f.binary("compare.ne", "na", zero, "bool")
    f.branch(building, "build", ("nr","nb","na","nn","ns","nm"),
             "sorting", ("nr","nb","nn","nm"))
    f.block("build", "br:mutbuf,bb:u64,ba:u64,bn:u64,bs:u64,bm:u64")
    one = f.const(1); step = f.binary("int.shl.checked", one, "bs")
    next_a = f.binary("int.sub.wrap", "ba", step)
    f.call("sw_sift", "br","bb",next_a,"bn","bm")
    f.jump("next", "br","bb",next_a,"bn","bs","bm")
    f.block("sorting", "tr:mutbuf,tb:u64,tn:u64,tm:u64")
    three = f.const(3); more = f.binary("compare.gt", "tn", three, "bool")
    f.branch(more, "extract", ("tr","tb","tn","tm"), "finish", ("tr","tb","tn","tm"))
    f.block("extract", "er:mutbuf,eb:u64,en:u64,em:u64")
    one = f.const(1); zero = f.const(0); two = f.const(2)
    n1 = f.binary("int.sub.wrap", "en", one)
    f.call("sw_swap", "er","eb",zero,n1)
    comparison = f.call("sw_compare", "er","eb",one,two,"em")
    choose_right = f.binary("compare.le", comparison, one, "bool")
    shift = f.op("u64", "select", (choose_right,one,zero))
    a = f.binary("int.shl.checked", one, shift)
    n2 = f.binary("int.sub.wrap", n1, one)
    f.call("sw_swap", "er","eb",a,n2)
    f.call("sw_sift", "er","eb",a,n2,"em")
    f.jump("next", "er","eb",a,n2,shift,"em")
    f.block("finish", "fr:mutbuf,fb:u64,fc:u64,fm:u64")
    one = f.const(1); zero = f.const(0); two = f.const(2)
    end = f.binary("int.sub.wrap", "fc", one)
    if variant != "omit-final-swap":
        f.call("sw_swap", "fr","fb",zero,end)
    has_two = f.binary("compare.eq", end, two, "bool")
    f.branch(has_two, "last_compare", ("fr","fb","fm"), "done", ())
    f.block("last_compare", "lr:mutbuf,lb:u64,lm:u64")
    zero = f.const(0); one = f.const(1); two = f.const(2)
    relation = f.call("sw_compare", "lr","lb",zero,one,"lm")
    reverse = f.binary("compare.eq", relation, two, "bool")
    f.branch(reverse, "last_swap", ("lr","lb"), "done", ())
    f.block("last_swap", "xr:mutbuf,xb:u64")
    zero = f.const(0); one = f.const(1)
    f.call("sw_swap", "xr","xb",zero,one); f.jump("done")
    f.block("done", ""); zero = f.const(0); f.ret(zero)
    functions.append(f.finish())

    f = Function("sw_sift", "root:mutbuf,base:u64,a:u64,n:u64,mask:u64")
    f.block("start", "root:mutbuf,base:u64,a:u64,n:u64,mask:u64")
    f.jump("descend", "root","base","a","n","mask","a")
    f.block("descend", "dr:mutbuf,db:u64,da:u64,dn:u64,dm:u64,di:u64")
    one = f.const(1); twice = f.binary("int.shl.checked", "di", one)
    left = f.binary("int.add.wrap", twice, one)
    right = f.binary("int.add.wrap", left, one)
    has_pair = f.binary("compare.lt", right, "dn", "bool")
    f.branch(has_pair, "siblings", ("dr","db","da","dn","dm",left,right),
             "leaf", ("dr","db","da","dn","dm","di",left,right))
    f.block("siblings", "sr:mutbuf,sb:u64,sa:u64,sn:u64,sm:u64,sl:u64,sd:u64")
    relation = f.call("sw_compare", "sr","sb","sl","sd","sm")
    two = f.const(2); prefer_left = f.binary("compare.eq", relation, two, "bool")
    child = f.op("u64", "select", (prefer_left,"sl","sd"))
    f.jump("descend", "sr","sb","sa","sn","sm",child)
    f.block("leaf", "lr:mutbuf,lb:u64,la:u64,ln:u64,lm:u64,li:u64,ll:u64,ld:u64")
    single = f.binary("compare.eq", "ld", "ln", "bool")
    child = f.op("u64", "select", (single,"ll","li"))
    f.jump("backtrack", "lr","lb","la",child,"lm")
    f.block("backtrack", "kr:mutbuf,kb:u64,ka:u64,ki:u64,km:u64")
    differs = f.binary("compare.ne", "ki", "ka", "bool")
    f.branch(differs, "test", ("kr","kb","ka","ki","km"),
             "place", ("kr","kb","ka","ki"))
    f.block("test", "tr:mutbuf,tb:u64,ta:u64,ti:u64,tm:u64")
    relation = f.call("sw_compare", "tr","tb","ta","ti","tm")
    one = f.const(1); climb = f.binary("compare.ge", relation, one, "bool")
    f.branch(climb, "parent", ("tr","tb","ta","ti","tm"), "place", ("tr","tb","ta","ti"))
    f.block("parent", "pr:mutbuf,pb:u64,pa:u64,pi:u64,pm:u64")
    one = f.const(1); minus_one = f.binary("int.sub.wrap", "pi", one)
    parent = f.binary("int.shr.checked", minus_one, one)
    f.jump("backtrack", "pr","pb","pa",parent,"pm")
    f.block("place", "vr:mutbuf,vb:u64,va:u64,vi:u64")
    f.jump("promote", "vr","vb","va","vi","vi")
    f.block("promote", "ur:mutbuf,ub:u64,ua:u64,ui:u64,uc:u64")
    differs = f.binary("compare.ne", "ui", "ua", "bool")
    f.branch(differs, "move", ("ur","ub","ua","ui","uc"), "done", ())
    f.block("move", "mr:mutbuf,mb:u64,ma:u64,mi:u64,mc:u64")
    one = f.const(1); minus_one = f.binary("int.sub.wrap", "mi", one)
    parent = f.binary("int.shr.checked", minus_one, one)
    f.call("sw_swap", "mr","mb",parent,"mc")
    f.jump("promote", "mr","mb","ma",parent,"mc")
    f.block("done", ""); zero = f.const(0); f.ret(zero)
    functions.append(f.finish())

    f = Function("sw_compare", "root:mutbuf,base:u64,left:u64,right:u64,mask:u64", "read,trap")
    f.block("start", "root:mutbuf,base:u64,left:u64,right:u64,mask:u64")
    left = f.call("sw_load", "root","base","left")
    right = f.call("sw_load", "root","base","right")
    if variant == "truncate-key32":
        narrow = f.const((1 << 32) - 1)
        left = f.binary("bit.and", left, narrow); right = f.binary("bit.and", right, narrow)
    left = f.binary("bit.xor", left, "mask"); right = f.binary("bit.xor", right, "mask")
    less = f.binary("compare.lt", left, right, "bool")
    greater = f.binary("compare.gt", left, right, "bool")
    zero = f.const(0); one = f.const(1); two = f.const(2)
    not_less = f.op("u64", "select", (greater,two,one))
    result = f.op("u64", "select", (less,zero,not_less))
    f.ret(result); functions.append(f.finish())

    f = Function("sw_load", "root:mutbuf,base:u64,index:u64", "read,trap")
    f.block("start", "root:mutbuf,base:u64,index:u64")
    three = f.const(3); byte_index = f.binary("int.shl.checked", "index", three)
    address = f.binary("int.add.wrap", "base", byte_index); zero = f.const(0)
    f.jump("loop", "root",address,zero,zero)
    f.block("loop", "lr:mutbuf,lb:u64,li:u64,la:u64")
    eight = f.const(8); more = f.binary("compare.lt", "li", eight, "bool")
    f.branch(more, "byte", ("lr","lb","li","la"), "done", ("la",))
    f.block("byte", "br:mutbuf,bb:u64,bi:u64,ba:u64")
    at = f.binary("int.add.wrap", "bb", "bi")
    at = f.op("usize","int.cast",(at,),{"mode":"wrap"})
    byte = f.op("u8","buffer.load",("br",at))
    value = f.op("u64","int.cast",(byte,),{"mode":"wrap"})
    three = f.const(3); shift = f.binary("int.shl.checked","bi",three)
    value = f.binary("int.shl.checked",value,shift)
    value = f.binary("bit.or","ba",value)
    one = f.const(1); nxt = f.binary("int.add.wrap","bi",one)
    f.jump("loop","br","bb",nxt,value)
    f.block("done","result:u64");f.ret("result");functions.append(f.finish())

    f = Function("sw_swap","root:mutbuf,base:u64,left:u64,right:u64")
    f.block("start","root:mutbuf,base:u64,left:u64,right:u64")
    three=f.const(3)
    left=f.binary("int.shl.checked","left",three);right=f.binary("int.shl.checked","right",three)
    left=f.binary("int.add.wrap","base",left);right=f.binary("int.add.wrap","base",right)
    eight=f.const(8);f.jump("loop","root",left,right,eight)
    f.block("loop","lr:mutbuf,ll:u64,ld:u64,ln:u64")
    zero=f.const(0);more=f.binary("compare.ne","ln",zero,"bool")
    f.branch(more,"byte",("lr","ll","ld","ln"),"done",())
    f.block("byte","br:mutbuf,bl:u64,bd:u64,bn:u64")
    one=f.const(1);k=f.binary("int.sub.wrap","bn",one)
    left=f.binary("int.add.wrap","bl",k);right=f.binary("int.add.wrap","bd",k)
    left=f.op("usize","int.cast",(left,),{"mode":"wrap"})
    right=f.op("usize","int.cast",(right,),{"mode":"wrap"})
    a=f.op("u8","buffer.load",("br",left));b=f.op("u8","buffer.load",("br",right))
    f.store("br",left,b);f.store("br",right,a);f.jump("loop","br","bl","bd",k)
    f.block("done","");zero=f.const(0);f.ret(zero);functions.append(f.finish())
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+
            ",".join(EXPORTS)+")\n"+"\n".join(functions)+"\n").encode("ascii")

def contract(source):
    return {
      "schema":"heptakernel.native-linux-sort-words-abi.v1",
      "source":"src/linux_sort_words_v1.hepta",
      "source_sha256":hashlib.sha256(source).hexdigest(),
      "profile":"hepta.hia.program.disjoint.v1",
      "exports":{name:{"parameters":[7,1,1],"effects":14} for name in EXPORTS},
      "arguments":["root:mutbuf","offset:u64","count:u64"],
      "register_words":4,"word_bytes":8,"byte_order":"little",
      "orders":{"native_linux_sort_u64_v1":"unsigned ascending",
                "native_linux_sort_i64_v1":"signed two's-complement ascending"},
      "admission":{"maximum_view_bytes":(1<<63)-1,
                   "offset":"offset <= view.length",
                   "count":"count <= floor((view.length-offset)/8)",
                   "before_any_data_access":True},
      "result":{"success":0,"invalid_shape_u64":(1<<64)-256,
                "invalid_shape_name":"HIA_BAD_SHAPE; not a Linux sort return value"},
      "mutation":"Only [offset, offset+8*count); every other root byte is preserved.",
      "small_counts":"Counts zero and one perform no root loads or stores.",
      "preconditions":["Exclusive stable resident mutable root; no concurrent access or unmapping.",
                       "Borrowed view pointer/length describe the owned allocation."],
      "algorithm":"Nonrecursive bottom-up heapsort with the pinned Linux two-maximum extraction order.",
      "reference":{"repository":"gregkh/linux",
                   "commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
                   "path":"lib/sort.c","function":"__sort_r with size=8 and may_schedule=false"},
      "qualification_variants":list(VARIANTS[1:]),
      "scope":"Ordinary 64-bit integer-array specialization; Linux raw-pointer callback ABI, custom swaps, record types, scheduling and concurrent callers remain separate.",
      "default_runtime_adopted":False,"guest_calls":0,"full_linux_acceptance":"HOLD"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write",action="store_true")
    p.add_argument("--check",action="store_true")
    p.add_argument("--report",type=Path,required=True)
    a=p.parse_args()
    if a.write==a.check:raise ValueError("Choose exactly --write or --check")
    data=generate();abi=(json.dumps(contract(data),indent=2,sort_keys=True)+"\n").encode()
    if a.report.exists():raise ValueError("Fresh report required")
    if a.write:
        for path,raw in ((SOURCE,data),(ABI,abi)):
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as stream:stream.write(raw)
    if SOURCE.read_bytes()!=data or ABI.read_bytes()!=abi:
        raise ValueError("Authored source or ABI differs")
    result={"schema":"heptakernel.linux-sort-words-author.v1","status":"PASS",
            "source_bytes":len(data),"source_sha256":hashlib.sha256(data).hexdigest(),
            "abi_sha256":hashlib.sha256(abi).hexdigest(),
            "exports":list(EXPORTS),"functions":data.count(b"\nfn "),
            "compiler_calls":0,"native_calls":0,"guest_calls":0}
    a.report.parent.mkdir(parents=True,exist_ok=True)
    with a.report.open("x") as out:out.write(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
