#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author five bounded, read-only Linux string operations in native HIA."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_string_search_v2.hepta"
CONTRACT = ROOT / "compatibility/native-linux-string-search-v2-abi.json"
MAXIMUM = (1 << 63) - 1
MASK = (1 << 64) - 1
INVALID = (-256) & MASK
SIGNATURES = {"strcmp": [6, 6], "strncmp": [6, 6, 1],
              "strchr": [6, 1], "strchrnul": [6, 1], "strrchr": [6, 1]}
EXPORTS = {"native_linux_" + name + "_v2": dict(parameters=params, effects=10)
           for name, params in SIGNATURES.items()}


def compare_function(name):
    bounded = name == "strncmp"
    params = "left:readbuf,right:readbuf" + (",count:u64" if bounded else "")
    count_setup = "" if bounded else f'  count:u64 = const() {{"value":{MASK}}}\n'
    return f'''fn native_linux_{name}_v2({params}) -> (u64) effects(read,trap) entry(start)
block start({params})
  le:usize = buffer.len(left)
  re:usize = buffer.len(right)
  ll:u64 = int.cast(le) {{"mode":"wrap"}}
  rl:u64 = int.cast(re) {{"mode":"wrap"}}
  maximum:u64 = const() {{"value":{MAXIMUM}}}
  left_ok:bool = compare.le(ll,maximum)
  right_ok:bool = compare.le(rl,maximum)
  valid:bool = bool.and(left_ok,right_ok)
  initial:u64 = const() {{"value":0}}
{count_setup}  branch valid loop(left,right,count,initial) invalid()
block loop(a:readbuf,b:readbuf,n:u64,i:u64)
  more:bool = compare.lt(i,n)
  branch more bounds(a,b,n,i) equal()
block bounds(ba:readbuf,bb:readbuf,bn:u64,bi:u64)
  bale:usize = buffer.len(ba)
  bble:usize = buffer.len(bb)
  bal:u64 = int.cast(bale) {{"mode":"wrap"}}
  bbl:u64 = int.cast(bble) {{"mode":"wrap"}}
  ina:bool = compare.lt(bi,bal)
  inb:bool = compare.lt(bi,bbl)
  inboth:bool = bool.and(ina,inb)
  branch inboth observe(ba,bb,bn,bi) invalid()
block observe(oa:readbuf,ob:readbuf,on:u64,oi:u64)
  at:usize = int.cast(oi) {{"mode":"wrap"}}
  abyte:u8 = buffer.load(oa,at)
  bbyte:u8 = buffer.load(ob,at)
  same:bool = compare.eq(abyte,bbyte)
  branch same terminator(oa,ob,on,oi,abyte) different(abyte,bbyte)
block terminator(ta:readbuf,tb:readbuf,tn:u64,ti:u64,tbyte:u8)
  zero:u8 = const() {{"value":0}}
  ended:bool = compare.eq(tbyte,zero)
  one:u64 = const() {{"value":1}}
  next:u64 = int.add.wrap(ti,one)
  branch ended equal() loop(ta,tb,tn,next)
block different(da:u8,db:u8)
  less:bool = compare.lt(da,db)
  negative:u64 = const() {{"value":{MASK}}}
  positive:u64 = const() {{"value":1}}
  result:u64 = select(less,negative,positive)
  ret(result)
block equal()
  equal_result:u64 = const() {{"value":0}}
  ret(equal_result)
block invalid()
  invalid_result:u64 = const() {{"value":{INVALID}}}
  ret(invalid_result)
end
'''


def search_function(name):
    if name == "strrchr":
        return f'''fn native_linux_strrchr_v2(root:readbuf,value:u64) -> (u64) effects(read,trap) entry(start)
block start(root:readbuf,value:u64)
  extent:usize = buffer.len(root)
  length:u64 = int.cast(extent) {{"mode":"wrap"}}
  maximum:u64 = const() {{"value":{MAXIMUM}}}
  valid:bool = compare.le(length,maximum)
  byte:u8 = int.cast(value) {{"mode":"wrap"}}
  initial:u64 = const() {{"value":0}}
  missing:u64 = const() {{"value":{MASK}}}
  branch valid loop(root,byte,initial,missing) invalid()
block loop(a:readbuf,c:u8,i:u64,last:u64)
  ae:usize = buffer.len(a)
  al:u64 = int.cast(ae) {{"mode":"wrap"}}
  inside:bool = compare.lt(i,al)
  branch inside observe(a,c,i,last) invalid()
block observe(oa:readbuf,oc:u8,oi:u64,olast:u64)
  at:usize = int.cast(oi) {{"mode":"wrap"}}
  observed:u8 = buffer.load(oa,at)
  matched:bool = compare.eq(observed,oc)
  newest:u64 = select(matched,oi,olast)
  zero:u8 = const() {{"value":0}}
  ended:bool = compare.eq(observed,zero)
  one:u64 = const() {{"value":1}}
  next:u64 = int.add.wrap(oi,one)
  branch ended returned(newest) loop(oa,oc,next,newest)
block returned(result:u64)
  ret(result)
block invalid()
  invalid_result:u64 = const() {{"value":{INVALID}}}
  ret(invalid_result)
end
'''
    missing = "ti" if name == "strchrnul" else "missing"
    return f'''fn native_linux_{name}_v2(root:readbuf,value:u64) -> (u64) effects(read,trap) entry(start)
block start(root:readbuf,value:u64)
  extent:usize = buffer.len(root)
  length:u64 = int.cast(extent) {{"mode":"wrap"}}
  maximum:u64 = const() {{"value":{MAXIMUM}}}
  valid:bool = compare.le(length,maximum)
  byte:u8 = int.cast(value) {{"mode":"wrap"}}
  initial:u64 = const() {{"value":0}}
  branch valid loop(root,byte,initial) invalid()
block loop(a:readbuf,c:u8,i:u64)
  ae:usize = buffer.len(a)
  al:u64 = int.cast(ae) {{"mode":"wrap"}}
  inside:bool = compare.lt(i,al)
  branch inside observe(a,c,i) invalid()
block observe(oa:readbuf,oc:u8,oi:u64)
  at:usize = int.cast(oi) {{"mode":"wrap"}}
  observed:u8 = buffer.load(oa,at)
  matched:bool = compare.eq(observed,oc)
  branch matched returned(oi) terminator(oa,oc,oi,observed)
block terminator(ta:readbuf,tc:u8,ti:u64,tbyte:u8)
  zero:u8 = const() {{"value":0}}
  ended:bool = compare.eq(tbyte,zero)
  missing:u64 = const() {{"value":{MASK}}}
  one:u64 = const() {{"value":1}}
  next:u64 = int.add.wrap(ti,one)
  branch ended returned({missing}) loop(ta,tc,next)
block returned(result:u64)
  ret(result)
block invalid()
  invalid_result:u64 = const() {{"value":{INVALID}}}
  ret(invalid_result)
end
'''


def source():
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" +
            ",".join(EXPORTS) + ")\n" +
            "".join(compare_function(name) if name in ("strcmp", "strncmp") else
                    search_function(name) for name in SIGNATURES))


def contract():
    return dict(schema="heptakernel.native-linux-string-search-v2-abi.v1",
        profile="hepta.hia.program.disjoint.v1", source="src/linux_string_search_v2.hepta",
        exports=EXPORTS, word_bits=64, maximum_root_bytes=MAXIMUM,
        invalid_result=INVALID, invalid_result_signed=-256, search_not_found=MASK,
        compare_result="Linux generic exact -1/0/1, negative sign extended to u64",
        search_result="byte offset, UINT64_MAX for Linux NULL; strchrnul returns NUL offset when absent",
        character_conversion="low 8 bits of the complete u64 carrier",
        root_access="stable accessible read-only borrowed buffers; readonly roots may alias",
        admission="reject every root extent above INT64_MAX before payload access; check each required byte before load",
        early_return="return on first differing byte, NUL or first match without requiring unused suffix bytes",
        strncmp_count="complete u64 count; zero count touches no payload after shape admission",
        unterminated="reject only if a required next read escapes its view; strrchr requires a terminating NUL",
        linux_reference="tests/linux_reference/bitmap_replace_locked/lib/string.c",
        linux_reference_lock="compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json",
        mmio_supported=False, default_runtime_integrated=False, full_linux_acceptance="HOLD")


def check():
    if SOURCE.read_text() != source():
        raise ValueError("HIA source differs from author")
    if CONTRACT.read_text() != json.dumps(contract(), sort_keys=True, indent=2) + "\n":
        raise ValueError("ABI contract differs from author")
    body = source()
    if any(token in body for token in ("buffer.store", "buffer.fill", "buffer.copy", "import ", " = call(")):
        raise ValueError("String search module must be closed and read-only")
    return dict(status="PASS", exports=len(EXPORTS), source_bytes=len(body.encode()),
                subject_calls=0, subject_compiler_invocations=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps(check()))
    else:
        SOURCE.write_text(source())
        CONTRACT.write_text(json.dumps(contract(), sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
