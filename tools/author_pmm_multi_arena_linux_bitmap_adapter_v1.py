#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a multi-arena ABI adapter around the unchanged Linux-bitmap PMM leaf."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "src/pmm_multi_arena.hepta"
ORIGINAL_SHA256 = "d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
LEAF = ROOT / "src/pmm_contiguous_linux_bitmap_v2.hepta"
SOURCE = ROOT / "src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta"
ABI = ROOT / "compatibility/pmm-multi-arena-linux-bitmap-adapter-v1-abi.json"
EXPORT = "native_disk_init_pmm_pages_linux_bitmap_v2"
RETAINED = ("validate_state", "validate_zone", "validate_bitmap", "disjoint_prior",
            "bitmap_used", "arena_offset", "read_req", "read_state", "write_word",
            "fail_reply", "write_reply")

MAIN = r'''fn SYMBOL(request:readbuf,io:mutbuf,state:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(request:readbuf,io:mutbuf,state:mutbuf)
  prepared:u32 = call(request,io,state) {"function":"pmma_prepare"}
  zero:u32 = const() {"value":0}
  ready:bool = compare.eq(prepared,zero)
  branch ready begin(io,state) completed(prepared)
block completed(done_code:u32)
  done_one:u32 = const() {"value":1}
  done_result:u32 = int.sub.wrap(done_code,done_one)
  ret(done_result)
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def functions(raw):
    result = {}
    for match in re.finditer(rb"^fn ([A-Za-z_0-9]+)\([^\n]*\n.*?^end\n", raw, re.M | re.S):
        name = match.group(1).decode()
        assert name not in result
        result[name] = match.group()
    return result


SCAN = r'''block begin(be_io:mutbuf,be_state:mutbuf)
  be_zero:u64 = const() {"value":0}
  jump scan(be_io,be_state,be_zero)
block scan(sc_io:mutbuf,sc_state:mutbuf,sc_i:u64)
  sc_at:usize = const() {"value":16}
  sc_n:u64 = call(sc_state,sc_at) {"function":"read_state"}
  sc_more:bool = compare.lt(sc_i,sc_n)
  branch sc_more select_arena(sc_io,sc_state,sc_i) not_found(sc_io)
block select_arena(se_io:mutbuf,se_state:mutbuf,se_i:u64)
  se_first:u64 = call(se_state,se_i) {"function":"arena_offset"}
  se_selected:bool = call(se_io,se_state,se_first) {"function":"pmma_selected"}
  branch se_selected invoke(se_io,se_state,se_i,se_first) next_arena(se_io,se_state,se_i)
block invoke(in_io:mutbuf,in_state:mutbuf,in_i:u64,in_first:u64)
  in_one:u64 = const() {"value":1}
  in_next:u64 = int.add.wrap(in_i,in_one)
  in_last:u64 = call(in_state,in_next) {"function":"arena_offset"}
  in_extent:u64 = int.sub.wrap(in_last,in_first)
  in_arena_at:usize = int.cast(in_first) {"mode":"wrap"}
  in_arena_bytes:usize = int.cast(in_extent) {"mode":"wrap"}
  in_zero:usize = const() {"value":0}
  in_size24:usize = const() {"value":24}
  in_at32:usize = const() {"value":32}
  in_size32:usize = const() {"value":32}
  in_request:readbuf = borrow.read_range(in_io,in_at32,in_size32)
  in_reply:mutbuf = borrow.mut_range(in_io,in_zero,in_size24)
  in_arena:mutbuf = borrow.mut_range(in_state,in_arena_at,in_arena_bytes)
  in_result:u32 = call(in_request,in_reply,in_arena) {"function":"pmm_contiguous"}
  _ = loan.end(in_arena)
  _ = loan.end(in_reply)
  _ = loan.end(in_request)
  in_success:u32 = const() {"value":0}
  in_ok:bool = compare.eq(in_result,in_success)
  branch in_ok success(in_io,in_i) refused(in_io,in_state,in_i,in_result)
block refused(re_io:mutbuf,re_state:mutbuf,re_i:u64,re_code:u32)
  re_continue:bool = call(re_io,re_code) {"function":"pmma_retry"}
  branch re_continue next_arena(re_io,re_state,re_i) leaf_error(re_io,re_code)
block next_arena(ne_io:mutbuf,ne_state:mutbuf,ne_i:u64)
  ne_one:u64 = const() {"value":1}
  ne_next:u64 = int.add.wrap(ne_i,ne_one)
  jump scan(ne_io,ne_state,ne_next)
block success(su_io:mutbuf,su_i:u64)
  su_result:u32 = call(su_io,su_i) {"function":"pmma_success"}
  ret(su_result)
block leaf_error(er_io:mutbuf,er_code:u32)
  er_result:u32 = call(er_io,er_code) {"function":"pmma_error"}
  ret(er_result)
block not_found(nf_io:mutbuf)
  nf_result:u32 = call(nf_io) {"function":"pmma_not_found"}
  ret(nf_result)
end
'''

HELPERS = r'''fn pmma_prepare(request:readbuf,io:mutbuf,state:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(request:readbuf,io:mutbuf,state:mutbuf)
  io_bytes:usize = buffer.len(io)
  io_expected:usize = const() {"value":64}
  io_ok:bool = compare.eq(io_bytes,io_expected)
  branch io_ok preflight(request,io,state) short_io()
block short_io()
  short_code:u32 = const() {"value":2}
  ret(short_code)
block preflight(pr_request:readbuf,pr_io:mutbuf,pr_state:mutbuf)
  pr_packed:u64 = call(pr_request,pr_state) {"function":"pmma_preflight"}
  pr_shift:u64 = const() {"value":32}
  pr_code_word:u64 = int.shr.checked(pr_packed,pr_shift)
  pr_code:u32 = int.cast(pr_code_word) {"mode":"wrap"}
  pr_zero:u32 = const() {"value":0}
  pr_ok:bool = compare.eq(pr_code,pr_zero)
  branch pr_ok decode(pr_request,pr_io,pr_packed) rejected(pr_io,pr_code)
block decode(de_request:readbuf,de_io:mutbuf,de_free:u64)
  de_zero:usize = const() {"value":0}
  de_eight:usize = const() {"value":8}
  de_op:u64 = call(de_request,de_zero) {"function":"read_req"}
  de_arg:u64 = call(de_request,de_eight) {"function":"read_req"}
  de_two:u64 = const() {"value":2}
  de_count:bool = compare.eq(de_op,de_two)
  branch de_count count_reply(de_io,de_free) ready(de_io,de_op,de_arg)
block count_reply(co_io:mutbuf,co_free:u64)
  co_zero:u32 = const() {"value":0}
  co_none:u64 = const() {"value":18446744073709551615}
  co_result:u32 = call(co_io,co_zero,co_free,co_none) {"function":"write_reply"}
  co_done:u32 = const() {"value":1}
  ret(co_done)
block ready(rd_io:mutbuf,rd_op:u64,rd_arg:u64)
  rd_result:u32 = call(rd_io,rd_op,rd_arg) {"function":"pmma_request"}
  ret(rd_result)
block rejected(re_io:mutbuf,re_code:u32)
  re_result:u32 = call(re_io,re_code) {"function":"fail_reply"}
  re_one:u32 = const() {"value":1}
  re_done:u32 = int.add.wrap(re_result,re_one)
  ret(re_done)
end
fn pmma_request(io:mutbuf,operation:u64,argument:u64) -> (u32) effects(write,trap) entry(start)
block start(io:mutbuf,operation:u64,argument:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  claim:bool = compare.eq(operation,zero)
  first:u64 = select(claim,one,argument)
  second:u64 = select(claim,argument,one)
  at32:usize = const() {"value":32}
  at40:usize = const() {"value":40}
  at48:usize = const() {"value":48}
  at56:usize = const() {"value":56}
  a:u32 = call(io,at32,operation) {"function":"write_word"}
  b:u32 = call(io,at40,first) {"function":"write_word"}
  c:u32 = call(io,at48,second) {"function":"write_word"}
  d:u32 = call(io,at56,zero) {"function":"write_word"}
  ret(d)
end
fn pmma_selected(io:mutbuf,state:mutbuf,first:u64) -> (bool) effects(read,trap) entry(start)
block start(io:mutbuf,state:mutbuf,first:u64)
  at32:usize = const() {"value":32}
  operation:u64 = call(io,at32) {"function":"read_state"}
  zero:u64 = const() {"value":0}
  claim:bool = compare.eq(operation,zero)
  branch claim yes() address(io,state,first)
block yes()
  accepted:bool = const() {"value":true}
  ret(accepted)
block address(ad_io:mutbuf,ad_state:mutbuf,ad_first:u64)
  ad_at40:usize = const() {"value":40}
  ad_argument:u64 = call(ad_io,ad_at40) {"function":"read_state"}
  ad_eight:u64 = const() {"value":8}
  ad_sixteen:u64 = const() {"value":16}
  ad_page:u64 = const() {"value":4096}
  ad_p:u64 = int.add.wrap(ad_first,ad_eight)
  ad_b:u64 = int.add.wrap(ad_first,ad_sixteen)
  ad_pa:usize = int.cast(ad_p) {"mode":"wrap"}
  ad_ba:usize = int.cast(ad_b) {"mode":"wrap"}
  ad_pages:u64 = call(ad_state,ad_pa) {"function":"read_state"}
  ad_base:u64 = call(ad_state,ad_ba) {"function":"read_state"}
  ad_span:u64 = int.mul.wrap(ad_pages,ad_page)
  ad_end:u64 = int.add.wrap(ad_base,ad_span)
  ad_lo:bool = compare.ge(ad_argument,ad_base)
  ad_hi:bool = compare.lt(ad_argument,ad_end)
  ad_contains:bool = bool.and(ad_lo,ad_hi)
  ret(ad_contains)
end
fn pmma_retry(io:mutbuf,code:u32) -> (bool) effects(read,trap) entry(start)
block start(io:mutbuf,code:u32)
  at32:usize = const() {"value":32}
  operation:u64 = call(io,at32) {"function":"read_state"}
  zero:u64 = const() {"value":0}
  six:u32 = const() {"value":6}
  claim:bool = compare.eq(operation,zero)
  exhausted:bool = compare.eq(code,six)
  retry:bool = bool.and(claim,exhausted)
  ret(retry)
end
fn pmma_success(io:mutbuf,index:u64) -> (u32) effects(read,write,trap) entry(start)
block start(io:mutbuf,index:u64)
  eight:usize = const() {"value":8}
  address:u64 = call(io,eight) {"function":"read_state"}
  zero:u32 = const() {"value":0}
  result:u32 = call(io,zero,address,index) {"function":"write_reply"}
  ret(result)
end
fn pmma_error(io:mutbuf,code:u32) -> (u32) effects(write,trap) entry(start)
block start(io:mutbuf,code:u32)
  four:u32 = const() {"value":4}
  five:u32 = const() {"value":5}
  six:u32 = const() {"value":6}
  seven:u32 = const() {"value":7}
  arguments:bool = compare.eq(code,four)
  state:bool = compare.eq(code,five)
  full:bool = compare.eq(code,six)
  known:bool = compare.le(code,seven)
  a:u32 = select(arguments,six,code)
  b:u32 = select(state,four,a)
  c:u32 = select(full,five,b)
  legacy:u32 = select(known,c,four)
  result:u32 = call(io,legacy) {"function":"fail_reply"}
  ret(result)
end
fn pmma_not_found(io:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(io:mutbuf)
  at32:usize = const() {"value":32}
  operation:u64 = call(io,at32) {"function":"read_state"}
  zero:u64 = const() {"value":0}
  five:u32 = const() {"value":5}
  seven:u32 = const() {"value":7}
  claim:bool = compare.eq(operation,zero)
  code:u32 = select(claim,five,seven)
  result:u32 = call(io,code) {"function":"fail_reply"}
  ret(result)
end
'''


def generated():
    original = ORIGINAL.read_bytes()
    assert sha(original) == ORIGINAL_SHA256
    bodies = functions(original)
    entry = bodies["pmm_multi_arena"]
    # Preserve the original request-validation control flow, but return its
    # decision before entering the leaf. Its temporary frame therefore ends
    # before the allocator's frame is needed by real runtime callers.
    preflight = entry[entry.index(b"block request_size("):entry.index(b"block dispatch(")]
    for name in set(re.findall(rb"\bpmm_multi_arena__[a-z_]+__reply\b", preflight)):
        preflight = preflight.replace(name + b":mutbuf,", b"")
        preflight = preflight.replace(name + b",", b"").replace(b"," + name, b"").replace(name, b"")
    preflight_header = (b"fn pmma_preflight(pmm_multi_arena__request_size__req:readbuf,"
                        b"pmm_multi_arena__request_size__state:mutbuf) -> (u64) "
                        b"effects(read,trap) entry(request_size)\n")
    preflight += (b"block dispatch(pf_state:mutbuf,pf_op:u64,pf_arg:u64,pf_free:u64)\n"
                  b"  ret(pf_free)\n")
    for label, code in (("bad_request", 2), ("unknown", 3), ("bad_state", 4),
                        ("bad_args", 6), ("bad_release", 7)):
        preflight += (f"block {label}()\n  pf_{label}:u64 = const() {{\"value\":{code << 32}}}\n"
                      f"  ret(pf_{label})\n").encode()
    preflight = preflight_header + preflight + b"end\n"
    header = ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
              + "exports(" + EXPORT + ")\n"
              + "import pmm_contiguous(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n")
    return (header.encode() + MAIN.replace("SYMBOL", EXPORT).encode() + SCAN.encode()
            + HELPERS.encode() + preflight + b"".join(bodies[name] for name in RETAINED))


def contract(source):
    bodies = functions(ORIGINAL.read_bytes())
    return dict(schema="heptakernel.pmm-multi-arena-linux-bitmap-adapter.v1",
                source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
                export=EXPORT, parameters=["readbuf", "mutbuf", "mutbuf"], result="u32", effects=14,
                exact_request_bytes=32, exact_io_bytes=64,
                io_regions=dict(legacy_reply=[0, 24], preserved=[24, 8], leaf_request=[32, 32]),
                state="original exact-used HKMA0001 multi-arena root",
                legacy_source=dict(path=str(ORIGINAL.relative_to(ROOT)), sha256=ORIGINAL_SHA256),
                leaf_source=dict(path=str(LEAF.relative_to(ROOT)), sha256=sha(LEAF.read_bytes()), export="pmm_contiguous"),
                retained_function_sha256={name: sha(bodies[name]) for name in RETAINED},
                validation_before_every_leaf_call="complete original all-arena metadata and non-overlap validation",
                operations=dict(allocate=[0, "alignment", 0, 0], release=[1, "address", 0, 0], count=[2, 0, 0, 0]),
                successful_reply=[0, "address-or-free-count", "arena-index-or-UINT64_MAX"],
                error_reply=["legacy-status", 0, "UINT64_MAX"],
                statuses=dict(success=0, io_shape=1, request_shape=2, operation=3, state=4,
                              exhausted=5, arguments=6, release=7),
                leaf_calls_for_count=0, guest_executions=0, default_runtime_integrated=False,
                full_linux_acceptance="HOLD")


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def check():
    source = generated()
    assert SOURCE.read_bytes() == source
    assert ABI.read_bytes() == encoded(contract(source))
    return contract(source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    source = generated()
    if args.check:
        check()
    else:
        SOURCE.write_bytes(source)
        ABI.write_bytes(encoded(contract(source)))
    print(json.dumps(dict(status="PASS", source_sha256=sha(source), preserved_functions=len(RETAINED))))


if __name__ == "__main__":
    main()
