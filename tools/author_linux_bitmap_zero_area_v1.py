#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate Linux zero-area search and its existing contiguous-PMM borrower."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PMM_SOURCE_SHA256 = "6b4159b9f6b2716b9c04745be32fd3f22e81ef14195dd2e504be9c4dcbd0936d"
PMM_TEST_SHA256 = "1b207c5191afbfcd450f1af76e9c0aef4460286cd078eb640e5b1d90345a50de"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORTS = tuple(f"native_linux_bitmap_find_next_zero_area_off{width}_v1" for width in (32, 64))
PMM_EXPORT = "pmm_contiguous"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def search_blocks(carry, bitmap, size, nr, mask, offset, base, fail, win):
    """One shared checked-domain search body, instantiated into both callers.

    It implements the pinned for_each_clear_bit_from plus last-set-bit skip.
    Inspecting only [candidate,end), instead of [round_down(candidate,W),end),
    is equivalent because upstream accepts a last set bit below candidate.
    """
    lines = []
    current = ""
    names = {}
    def begin(name, extra):
        nonlocal current, names
        current = "za_" + name
        params = carry + extra
        names = {name: f"{current}_{name}" for name, _ in params}
        lines.append("block " + current + "(" + ",".join(names[n] + ":" + t for n, t in params) + ")")
    def v(name):
        return names.get(name, current + "_" + name)
    def emit(name, typ, expr):
        names[name] = current + "_" + name
        lines.append(f"  {v(name)}:{typ} = {expr}")
        return v(name)
    def const(name, value, typ="u64"):
        return emit(name, typ, 'const() {"value":' + str(value) + "}")
    def target(name, *extra):
        return "za_" + name + "(" + ",".join([v(n) for n, _ in carry] + list(extra)) + ")"
    def bit(position):
        const("three", 3); const("seven", 7); const("one", 1)
        emit("byte", "u64", f"int.shr.checked({position},{v('three')})")
        const("base", base)
        emit("absolute", "u64", f"int.add.wrap({v('base')},{v('byte')})")
        emit("at", "usize", f"int.cast({v('absolute')}) " + '{"mode":"wrap"}')
        emit("octet", "u8", f"buffer.load({v(bitmap)},{v('at')})")
        emit("word", "u64", f"int.cast({v('octet')}) " + '{"mode":"wrap"}')
        emit("shift", "u64", f"bit.and({position},{v('seven')})")
        emit("bitmask", "u64", f"int.shl.checked({v('one')},{v('shift')})")
        emit("selected", "u64", f"bit.and({v('word')},{v('bitmask')})")
        const("zero", 0)
        emit("used", "bool", f"compare.ne({v('selected')},{v('zero')})")

    begin("seek", [("pos", "u64")])
    emit("more", "bool", f"compare.lt({v('pos')},{v(size)})")
    lines.append(f"  branch {v('more')} {target('test',v('pos'))} {fail(v)}")
    begin("test", [("pos", "u64")])
    bit(v("pos"))
    lines.append(f"  branch {v('used')} {target('advance',v('pos'))} {target('align',v('pos'))}")
    begin("advance", [("pos", "u64")])
    const("one", 1)
    emit("next", "u64", f"int.add.wrap({v('pos')},{v('one')})")
    lines.append("  jump " + target("seek", v("next")))
    begin("align", [("pos", "u64")])
    emit("absolute", "u64", f"int.add.wrap({v('pos')},{v(offset)})")
    emit("biased", "u64", f"int.add.wrap({v('absolute')},{v(mask)})")
    emit("inverse", "u64", f"bit.not({v(mask)})")
    emit("rounded", "u64", f"bit.and({v('biased')},{v('inverse')})")
    emit("first", "u64", f"int.sub.wrap({v('rounded')},{v(offset)})")
    emit("end", "u64", f"int.add.wrap({v('first')},{v(nr)})")
    emit("fits", "bool", f"compare.le({v('end')},{v(size)})")
    lines.append(f"  branch {v('fits')} {target('back',v('first'),v('end'),v('end'))} {fail(v)}")
    begin("back", [("first", "u64"), ("end", "u64"), ("cursor", "u64")])
    emit("more", "bool", f"compare.gt({v('cursor')},{v('first')})")
    lines.append(f"  branch {v('more')} {target('back_bit',v('first'),v('end'),v('cursor'))} {win(v)}")
    begin("back_bit", [("first", "u64"), ("end", "u64"), ("cursor", "u64")])
    const("unit", 1)
    emit("index", "u64", f"int.sub.wrap({v('cursor')},{v('unit')})")
    bit(v("index"))
    # Upstream assigns start=i, then the for-each increment makes it i+1.
    lines.append(f"  branch {v('used')} {target('seek',v('cursor'))} {target('back',v('first'),v('end'),v('index'))}")
    return "\n".join(lines) + "\n"

HELPERS = r"""
fn lza_read(bytes:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(bytes:readbuf,offset:u64)
  initial:u64 = const() {"value":0}
  jump loop(bytes,offset,initial,initial)
block loop(lp_bytes:readbuf,lp_offset:u64,lp_index:u64,lp_value:u64)
  lp_eight:u64 = const() {"value":8}
  lp_more:bool = compare.lt(lp_index,lp_eight)
  branch lp_more byte(lp_bytes,lp_offset,lp_index,lp_value) done(lp_value)
block byte(by_bytes:readbuf,by_offset:u64,by_index:u64,by_value:u64)
  by_absolute:u64 = int.add.wrap(by_offset,by_index)
  by_at:usize = int.cast(by_absolute) {"mode":"wrap"}
  by_octet:u8 = buffer.load(by_bytes,by_at)
  by_word:u64 = int.cast(by_octet) {"mode":"wrap"}
  by_eight:u64 = const() {"value":8}
  by_shift:u64 = int.mul.wrap(by_index,by_eight)
  by_part:u64 = int.shl.checked(by_word,by_shift)
  by_result:u64 = bit.or(by_value,by_part)
  by_one:u64 = const() {"value":1}
  by_next:u64 = int.add.wrap(by_index,by_one)
  jump loop(by_bytes,by_offset,by_next,by_result)
block done(done_value:u64)
  ret(done_value)
end
fn lza_publish(output:mutbuf,value:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,value:u64)
  initial:u64 = const() {"value":0}
  jump loop(output,value,initial)
block loop(lp_output:mutbuf,lp_value:u64,lp_index:u64)
  lp_eight:u64 = const() {"value":8}
  lp_more:bool = compare.lt(lp_index,lp_eight)
  branch lp_more byte(lp_output,lp_value,lp_index) done()
block byte(by_output:mutbuf,by_value:u64,by_index:u64)
  by_at:usize = int.cast(by_index) {"mode":"wrap"}
  by_eight:u64 = const() {"value":8}
  by_shift:u64 = int.mul.wrap(by_index,by_eight)
  by_part:u64 = int.shr.checked(by_value,by_shift)
  by_octet:u8 = int.cast(by_part) {"mode":"wrap"}
  _ = buffer.store(by_output,by_at,by_octet)
  by_one:u64 = const() {"value":1}
  by_next:u64 = int.add.wrap(by_index,by_one)
  jump loop(by_output,by_value,by_next)
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
end
"""

def primitive(width):
    maximum = (1 << width) - 1
    head = r"""
fn SYMBOL(map:readbuf,request:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(map:readbuf,request:readbuf,output:mutbuf)
  output_len:usize = buffer.len(output)
  eight:usize = const() {"value":8}
  output_ok:bool = compare.eq(output_len,eight)
  branch output_ok shape(map,request,output) invalid()
block shape(sh_map:readbuf,sh_request:readbuf,sh_output:mutbuf)
  sh_request_len:usize = buffer.len(sh_request)
  sh_map_len:usize = buffer.len(sh_map)
  sh_forty:usize = const() {"value":40}
  sh_cap:usize = const() {"value":8192}
  sh_req_ok:bool = compare.eq(sh_request_len,sh_forty)
  sh_map_ok:bool = compare.le(sh_map_len,sh_cap)
  sh_ok:bool = bool.and(sh_req_ok,sh_map_ok)
  branch sh_ok decode(sh_map,sh_request,sh_output) invalid()
block decode(de_map:readbuf,de_request:readbuf,de_output:mutbuf)
  de_o0:u64 = const() {"value":0}
  de_o8:u64 = const() {"value":8}
  de_o16:u64 = const() {"value":16}
  de_o24:u64 = const() {"value":24}
  de_o32:u64 = const() {"value":32}
  de_size_raw:u64 = call(de_request,de_o0) {"function":"lza_read"}
  de_start_raw:u64 = call(de_request,de_o8) {"function":"lza_read"}
  de_nr_raw:u64 = call(de_request,de_o16) {"function":"lza_read"}
  de_mask_raw:u64 = call(de_request,de_o24) {"function":"lza_read"}
  de_offset_raw:u64 = call(de_request,de_o32) {"function":"lza_read"}
  de_word_mask:u64 = const() {"value":MAXIMUM}
  de_nr_mask:u64 = const() {"value":4294967295}
  de_size:u64 = bit.and(de_size_raw,de_word_mask)
  de_start:u64 = bit.and(de_start_raw,de_word_mask)
  de_nr:u64 = bit.and(de_nr_raw,de_nr_mask)
  de_mask:u64 = bit.and(de_mask_raw,de_word_mask)
  de_offset:u64 = bit.and(de_offset_raw,de_word_mask)
  de_limit:u64 = const() {"value":65536}
  de_bound:bool = compare.le(de_size,de_limit)
  branch de_bound empty(de_map,de_output,de_size,de_start,de_nr,de_mask,de_offset) invalid()
block empty(em_map:readbuf,em_output:mutbuf,em_size:u64,em_start:u64,em_nr:u64,em_mask:u64,em_offset:u64)
  em_done:bool = compare.ge(em_start,em_size)
  branch em_done publish(em_output,em_size) mask(em_map,em_output,em_size,em_start,em_nr,em_mask,em_offset)
block mask(ma_map:readbuf,ma_output:mutbuf,ma_size:u64,ma_start:u64,ma_nr:u64,ma_mask:u64,ma_offset:u64)
  ma_one:u64 = const() {"value":1}
  ma_zero:u64 = const() {"value":0}
  ma_max:u64 = const() {"value":MAXIMUM}
  ma_step:u64 = int.add.wrap(ma_mask,ma_one)
  ma_bits:u64 = bit.and(ma_mask,ma_step)
  ma_power:bool = compare.eq(ma_bits,ma_zero)
  ma_nonwrap:bool = compare.lt(ma_mask,ma_max)
  ma_valid:bool = bool.and(ma_power,ma_nonwrap)
  branch ma_valid room(ma_map,ma_output,ma_size,ma_start,ma_nr,ma_mask,ma_offset) invalid()
block room(ro_map:readbuf,ro_output:mutbuf,ro_size:u64,ro_start:u64,ro_nr:u64,ro_mask:u64,ro_offset:u64)
  ro_max:u64 = const() {"value":MAXIMUM}
  ro_available:u64 = int.sub.wrap(ro_max,ro_size)
  ro_valid:bool = compare.le(ro_mask,ro_available)
  branch ro_valid arithmetic(ro_map,ro_output,ro_size,ro_start,ro_nr,ro_mask,ro_offset,ro_available) invalid()
block arithmetic(ar_map:readbuf,ar_output:mutbuf,ar_size:u64,ar_start:u64,ar_nr:u64,ar_mask:u64,ar_offset:u64,ar_available:u64)
  ar_room:u64 = int.sub.wrap(ar_available,ar_mask)
  ar_offset_ok:bool = compare.le(ar_offset,ar_room)
  ar_nr_ok:bool = compare.le(ar_nr,ar_room)
  ar_ok:bool = bool.and(ar_offset_ok,ar_nr_ok)
  branch ar_ok extent(ar_map,ar_output,ar_size,ar_start,ar_nr,ar_mask,ar_offset) invalid()
block extent(ex_map:readbuf,ex_output:mutbuf,ex_size:u64,ex_start:u64,ex_nr:u64,ex_mask:u64,ex_offset:u64)
  ex_seven:u64 = const() {"value":7}
  ex_three:u64 = const() {"value":3}
  ex_rounded:u64 = int.add.wrap(ex_size,ex_seven)
  ex_required:u64 = int.shr.checked(ex_rounded,ex_three)
  ex_length:usize = buffer.len(ex_map)
  ex_length64:u64 = int.cast(ex_length) {"mode":"wrap"}
  ex_valid:bool = compare.ge(ex_length64,ex_required)
  branch ex_valid za_seek(ex_map,ex_output,ex_size,ex_nr,ex_mask,ex_offset,ex_start) invalid()
"""
    head = head.replace("SYMBOL", f"native_linux_bitmap_find_next_zero_area_off{width}_v1").replace("MAXIMUM", str(maximum))
    carry = [("map","readbuf"),("output","mutbuf"),("size","u64"),("nr","u64"),("mask","u64"),("offset","u64")]
    blocks = search_blocks(carry, "map", "size", "nr", "mask", "offset", 0,
                           lambda v: f"publish({v('output')},{v('size')})",
                           lambda v: f"publish({v('output')},{v('first')})")
    tail = r"""
block publish(pub_output:mutbuf,pub_value:u64)
  pub_status:u64 = call(pub_output,pub_value) {"function":"lza_publish"}
  ret(pub_status)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end
"""
    return head + blocks + tail

def donor():
    return clean("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
                 + "exports(" + ",".join(EXPORTS) + ")\n" + HELPERS
                 + "".join(primitive(w) for w in (32, 64)))

def borrower():
    raw = (ROOT / "src/pmm_contiguous.hepta").read_bytes()
    if sha(raw) != PMM_SOURCE_SHA256:
        raise ValueError("Frozen PMM source changed")
    if sha((ROOT / "tests/test_pmm_contiguous.py").read_bytes()) != PMM_TEST_SHA256:
        raise ValueError("Frozen independent PMM oracle changed")
    text = raw.decode()
    first, last = text.index("block claim_begin("), text.index("block claim_commit(")
    admission = text[first:text.index("block scan(", first)]
    old = "branch benough scan(b_reply,b_state,b_want,bmask,b_pages,bpfn,b_free,b_prefix,bz,bz) exhausted(b_reply)"
    new = "branch benough za_seek(b_reply,b_state,b_want,bmask,b_pages,bpfn,b_free,b_prefix) exhausted(b_reply)"
    if admission.count(old) != 1:
        raise ValueError("Frozen PMM search entry changed")
    carry = [("reply","mutbuf"),("state","mutbuf"),("want","u64"),("mask","u64"),
             ("pages","u64"),("pfn","u64"),("free","u64")]
    blocks = search_blocks(carry, "state", "pages", "want", "mask", "pfn", 64,
                           lambda v: f"exhausted({v('reply')})",
                           lambda v: f"claim_commit({v('reply')},{v('state')},{v('want')},{v('pfn')},{v('free')},{v('first')},{v('end')})")
    result = text[:first] + admission.replace(old, new) + blocks + text[last:]
    result = result.replace("hia-asm.v1 hepta.hia.program.v8 selfhost_elf",
                            "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(pmm_contiguous)", 1)
    return clean(result)

def clean(text):
    return "\n".join(line for line in text.splitlines() if line) + "\n"

def abi(donor_source, pmm_source):
    shared = dict(linux_commit=LINUX_COMMIT, linux_source_lock="compatibility/native-linux-bitmap-zero-area-v1-linux-source-lock.json",
                  default_runtime_integrated=False, guest_execution=False, full_linux_acceptance="HOLD",
                  ordinary_user_mode_only=True, generator="tools/author_linux_bitmap_zero_area_v1.py")
    primitive_abi = dict(**shared, schema="heptakernel.native-linux-bitmap-zero-area-v1-abi.v1",
        source="src/linux_bitmap_zero_area_v1.hepta", source_sha256=sha(donor_source.encode()),
        exports=[dict(name=name, parameters=["map:readbuf","request:readbuf","output:mutbuf"], result="u64",
                      effects=["read","write","trap"], unsigned_long_bits=width, unsigned_int_bits=32)
                 for width, name in zip((32,64), EXPORTS)],
        request=dict(bytes=40, little_endian_u64_fields=["size","start","nr","align_mask","align_offset"]),
        output=dict(bytes=8, little_endian="position; pinned Linux returns size on failure to find"),
        storage="At most 8192 resident bytes; complete ceil(size/8) logical bitmap bytes when searching, least significant bit first. Padding bits are ignored.",
        admission=["Output length is exactly 8 before other loads; request is exactly 40 bytes and captured map length is <=8192.",
                   "Normalize size/start/mask/offset modulo 2^W and nr modulo 2^32; require size <=65536.",
                   "start >= size returns size without map loads, before mask/arithmetic/extent checks.",
                   "Searching requires mask+1 to be a nonwrapping power of two; size+mask+offset and size+mask+nr must not exceed ULONG_MAX.",
                   "Searching requires a complete logical bitmap. Invalid calls return u64(-22) and preserve all output bytes.",
                   "nr=0 follows upstream: find a clear bit, then align it; an entirely full bitmap still returns size."],
        ownership="The two input views are stable and read-only; output is a disjoint mutable allocation. No allocator, concurrency, atomic publication or live-memory access claim.",
        search_equivalence="One template scans the next clear bit, aligns its index plus offset, and skips to one beyond the last occupied bit in the prospective interval. No physical page is allocated or released.")
    pmm_abi = dict(**shared, schema="heptakernel.pmm-contiguous-linux-bitmap-v2-abi.v1",
        source="src/pmm_contiguous_linux_bitmap_v2.hepta", source_sha256=sha(pmm_source.encode()),
        export=dict(name=PMM_EXPORT, parameters=["request:readbuf","reply:mutbuf","state:mutbuf"],
                    result="u32", effects=["read","write","trap"]),
        inherited_source=dict(path="src/pmm_contiguous.hepta",sha256=PMM_SOURCE_SHA256),
        inherited_oracle=dict(path="tests/test_pmm_contiguous.py",sha256=PMM_TEST_SHA256),
        original_abi_preserved=dict(request_bytes=32,reply_bytes=24,state_header_bytes=64,
                                   maximum_pages=65536,statuses=list(range(8))),
        mapping=dict(size="validated pages",start="validated reserved prefix",nr="requested contiguous page count",
                     align_mask="validated power-of-two alignment minus one",align_offset="validated physical base >>12",
                     map="state bytes beginning at offset64"),
        replacement="Only claim search blocks are replaced by the shared template. Request/reply/state representation, status precedence, metadata/full-bitmap validation, claim publication and whole-range release validation remain inherited.",
        limitations=["The old source has a free-count bitmap, not per-page reference counts; no new reference counting is claimed.",
                     "The native harness manipulates resident descriptor bytes only; no physical page allocation, unmapping, recycling or guest execution occurs.",
                     "Requires the same exclusive serialized state ownership as the original component.",
                     "Source-level caller adoption is qualified here; default kernel object graph adoption requires a separate image binding."])
    return primitive_abi, pmm_abi


def u32_native_support():
    raw = (ROOT / "tests/hia_primitives_native.py").read_bytes()
    if sha(raw) != "7b8c800b9a9f77d88d7a9f1838a7b6da1833b8dfa41b2a95a50221174f830c25":
        raise ValueError("Frozen ordinary native build helper changed")
    text = raw.decode()
    changes = (
        ("fields = dict(kind=2, result=1, calls=0, contract=1,",
         "fields = dict(kind=2, result=3, calls=0, contract=1,"),
        ("function.restype = ctypes.c_uint64", "function.restype = ctypes.c_uint32"),
    )
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError("u32 native helper adaptation anchor changed")
        text = text.replace(before, after)
    return "# Derived from the pinned ordinary native helper; only u32 result admission/binding differs.\n" + text

def outputs():
    d, p = donor(), borrower()
    da, pa = abi(d, p)
    return {
        "src/linux_bitmap_zero_area_v1.hepta": d,
        "tests/pmm_contiguous_linux_bitmap_v2_native_support.py": u32_native_support(),
        "src/pmm_contiguous_linux_bitmap_v2.hepta": p,
        "compatibility/native-linux-bitmap-zero-area-v1-abi.json": json.dumps(da, sort_keys=True, indent=2) + "\n",
        "compatibility/pmm-contiguous-linux-bitmap-v2-abi.json": json.dumps(pa, sort_keys=True, indent=2) + "\n",
    }

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    for name, content in outputs().items():
        path=ROOT/name
        if args.check:
            if path.read_text() != content:
                raise SystemExit("Generated output differs: "+name)
        else:
            path.write_text(content)
    print("Linux zero-area donor and PMM borrower are reproducible" if args.check else "Generated Linux zero-area donor and PMM borrower")

if __name__=="__main__":
    main()
