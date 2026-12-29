#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded readonly HIA binary search for signed/unsigned 64-bit words."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_bsearch_words_v1.hepta"
ABI=ROOT/"compatibility/native-linux-bsearch-words-v1-abi.json"
EXPORTS=("native_linux_bsearch_u64_v1","native_linux_bsearch_i64_v1")
VARIANTS=("correct","signed-as-unsigned","truncate-key32","skip-single")
TEMPLATE="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bsearch_u64_v1,native_linux_bsearch_i64_v1)\nfn native_linux_bsearch_u64_v1(key:u64,root:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)\nblock start(key:u64,root:readbuf,offset:u64,count:u64)\n  v0:u64 = const() {\"value\":0}\n  v1:u64 = call(key,root,offset,count,v0) {\"function\":\"bs_admit\"}\n  ret(v1)\nend\nfn native_linux_bsearch_i64_v1(key:u64,root:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)\nblock start(key:u64,root:readbuf,offset:u64,count:u64)\n  v0:u64 = const() {\"value\":SIGNED_MASK}\n  v1:u64 = call(key,root,offset,count,v0) {\"function\":\"bs_admit\"}\n  ret(v1)\nend\nfn bs_admit(key:u64,root:readbuf,offset:u64,count:u64,mask:u64) -> (u64) effects(read,trap) entry(start)\nblock start(key:u64,root:readbuf,offset:u64,count:u64,mask:u64)\n  v0:usize = buffer.len(root)\n  v1:u64 = int.cast(v0) {\"mode\":\"wrap\"}\n  v2:u64 = const() {\"value\":9223372036854775807}\n  v3:bool = compare.le(v1,v2)\n  v4:bool = compare.le(offset,v1)\n  v5:u64 = int.sub.wrap(v1,offset)\n  v6:u64 = const() {\"value\":3}\n  v7:u64 = int.shr.checked(v5,v6)\n  v8:bool = compare.le(count,v7)\n  v9:bool = bool.and(v3,v4)\n  v10:bool = bool.and(v9,v8)\n  branch v10 admitted(key,root,offset,count,mask) invalid()\nblock admitted(ak:u64,ar:readbuf,ao:u64,an:u64,am:u64)\n  v11:u64 = call(ak,ar,ao,an,am) {\"function\":\"bs_search\"}\n  ret(v11)\nblock invalid()\n  v12:u64 = const() {\"value\":18446744073709551360}\n  ret(v12)\nend\nfn bs_search(key:u64,root:readbuf,base:u64,count:u64,mask:u64) -> (u64) effects(read,trap) entry(start)\nblock start(key:u64,root:readbuf,base:u64,count:u64,mask:u64)\n  v0:u64 = const() {\"value\":KEY_FILTER}\n  v1:u64 = bit.and(key,v0)\n  v2:u64 = bit.xor(v1,mask)\n  v3:u64 = const() {\"value\":0}\n  jump loop(root,base,v3,count,v2,mask)\nblock loop(lr:readbuf,lb:u64,ll:u64,ln:u64,lk:u64,lm:u64)\n  v4:u64 = const() {\"value\":LOOP_MIN}\n  v5:bool = compare.gt(ln,v4)\n  branch v5 choose(lr,lb,ll,ln,lk,lm) absent()\nblock choose(cr:readbuf,cb:u64,cl:u64,cn:u64,ck:u64,cm:u64)\n  v6:u64 = const() {\"value\":1}\n  v7:u64 = int.shr.checked(cn,v6)\n  v8:u64 = int.add.wrap(cl,v7)\n  v9:u64 = call(cr,cb,v8) {\"function\":\"bs_load\"}\n  v10:u64 = const() {\"value\":KEY_FILTER}\n  v11:u64 = bit.and(v9,v10)\n  v12:u64 = bit.xor(v11,cm)\n  v13:bool = compare.eq(ck,v12)\n  branch v13 found(v8) direction(cr,cb,cl,cn,ck,cm,v12)\nblock direction(dr:readbuf,db:u64,dl:u64,dn:u64,dk:u64,dm:u64,dv:u64)\n  v14:bool = compare.gt(dk,dv)\n  branch v14 right(dr,db,dl,dn,dk,dm) left(dr,db,dl,dn,dk,dm)\nblock left(er:readbuf,eb:u64,el:u64,en:u64,ek:u64,em:u64)\n  v15:u64 = const() {\"value\":1}\n  v16:u64 = int.shr.checked(en,v15)\n  jump loop(er,eb,el,v16,ek,em)\nblock right(rr:readbuf,rb:u64,rl:u64,rn:u64,rk:u64,rm:u64)\n  v17:u64 = const() {\"value\":1}\n  v18:u64 = int.shr.checked(rn,v17)\n  v19:u64 = int.add.wrap(rl,v18)\n  v20:u64 = int.add.wrap(v19,v17)\n  v21:u64 = int.sub.wrap(rn,v17)\n  v22:u64 = int.shr.checked(v21,v17)\n  jump loop(rr,rb,v20,v22,rk,rm)\nblock found(index:u64)\n  ret(index)\nblock absent()\n  v23:u64 = const() {\"value\":18446744073709551615}\n  ret(v23)\nend\nfn bs_load(root:readbuf,base:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(root:readbuf,base:u64,index:u64)\n  v0:u64 = const() {\"value\":3}\n  v1:u64 = int.shl.checked(index,v0)\n  v2:u64 = int.add.wrap(base,v1)\n  v3:u64 = const() {\"value\":0}\n  jump loop(root,v2,v3,v3)\nblock loop(lr:readbuf,lb:u64,li:u64,la:u64)\n  v4:u64 = const() {\"value\":8}\n  v5:bool = compare.lt(li,v4)\n  branch v5 byte(lr,lb,li,la) done(la)\nblock byte(br:readbuf,bb:u64,bi:u64,ba:u64)\n  v6:u64 = int.add.wrap(bb,bi)\n  v7:usize = int.cast(v6) {\"mode\":\"wrap\"}\n  v8:u8 = buffer.load(br,v7)\n  v9:u64 = int.cast(v8) {\"mode\":\"wrap\"}\n  v10:u64 = const() {\"value\":3}\n  v11:u64 = int.shl.checked(bi,v10)\n  v12:u64 = int.shl.checked(v9,v11)\n  v13:u64 = bit.or(ba,v12)\n  v14:u64 = const() {\"value\":1}\n  v15:u64 = int.add.wrap(bi,v14)\n  jump loop(br,bb,v15,v13)\nblock done(result:u64)\n  ret(result)\nend\n"
def generate(variant="correct"):
    if variant not in VARIANTS:raise ValueError("Unknown variant")
    text=TEMPLATE.replace("SIGNED_MASK",str(0 if variant=="signed-as-unsigned" else 1<<63))
    text=text.replace("KEY_FILTER",str((1<<32)-1 if variant=="truncate-key32" else (1<<64)-1))
    text=text.replace("LOOP_MIN","1" if variant=="skip-single" else "0")
    for function in text.split("\nfn ")[1:]:
        ids=[int(x) for x in re.findall(r"(?m)^  v(\d+):",function)]
        assert ids==list(range(len(ids))),"Non-dense SSA identifiers"
    return text.encode()
def contract(raw):
    return dict(schema="heptakernel.native-linux-bsearch-words-abi.v1",
      source="src/linux_bsearch_words_v1.hepta",source_sha256=hashlib.sha256(raw).hexdigest(),
      profile="hepta.hia.program.disjoint.v1",
      exports={name:dict(parameters=[1,6,1,1],effects=10) for name in EXPORTS},
      arguments=["key:u64","root:readbuf","offset:u64","count:u64"],register_words=5,
      word_bytes=8,byte_order="little",external_imports=0,
      orders={EXPORTS[0]:"unsigned ascending",EXPORTS[1]:"signed two's-complement ascending"},
      admission=dict(maximum_view_bytes=(1<<63)-1,offset="offset <= view.length",
                     count="count <= floor((view.length-offset)/8)",before_any_data_access=True),
      result=dict(found="zero-based element index relative to the admitted subrange",
                  not_found_u64=(1<<64)-1,invalid_shape_u64=(1<<64)-256,
                  invalid_shape_name="HIA_BAD_SHAPE; not the Linux pointer ABI"),
      mutation="No stores; the entire root and guards remain unchanged.",
      empty_count="Admitted zero count returns not-found without data access.",
      preconditions=["Stable resident readonly view with no concurrent writes or unmapping.",
                     "The admitted word subrange is already sorted under the selected order."],
      duplicate_keys="The specialization follows the fixed Linux pivot sequence; general bsearch permits any equal element.",
      reference=dict(repository="gregkh/linux",commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
                     paths=["lib/bsearch.c","include/linux/bsearch.h"],function="bsearch -> __inline_bsearch, element size 8"),
      qualification_variants=list(VARIANTS[1:]),
      scope="Resident 64-bit integer-array specialization; general heterogeneous callback comparators and raw-pointer return ABI remain separate.",
      default_runtime_adopted=False,guest_calls=0,full_linux_acceptance="HOLD")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write",action="store_true");p.add_argument("--check",action="store_true")
    p.add_argument("--report",type=Path,required=True);a=p.parse_args()
    if a.write==a.check:raise ValueError("Choose exactly --write or --check")
    raw=generate();abi=(json.dumps(contract(raw),indent=2,sort_keys=True)+"\n").encode()
    if a.report.exists():raise ValueError("Fresh report required")
    if a.write:
        for path,data in ((SOURCE,raw),(ABI,abi)):
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as out:out.write(data)
    if SOURCE.read_bytes()!=raw or ABI.read_bytes()!=abi:raise ValueError("Source or ABI differs")
    result=dict(schema="heptakernel.linux-bsearch-words-author.v1",status="PASS",source_bytes=len(raw),
                source_sha256=hashlib.sha256(raw).hexdigest(),abi_sha256=hashlib.sha256(abi).hexdigest(),
                functions=raw.count(b"\nfn "),exports=list(EXPORTS),compiler_calls=0,native_calls=0,guest_calls=0)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    with a.report.open("x") as out:out.write(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
