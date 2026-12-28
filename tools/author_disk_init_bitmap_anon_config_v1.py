#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the checked HIA header initializer for one bitmap/anonymous lifetime."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_bitmap_anon_config_v1.hepta"
ABI = ROOT / "compatibility/disk-init-bitmap-anon-config-v1.json"
EXPORT = "native_disk_init_bitmap_anon_config"
STATE_BYTES, COUNTERS_AT = 77920, 77888
CLEAR = ((12288, 16384), (20480, 53248))
MASK = (1 << 64) - 1


def word_reader(name, kind):
    return f'''fn {name}(work:{kind},at:usize) -> (u64) effects(read,trap) entry(start)
block start(work:{kind},at:usize)
  index:usize = const() {{"value":0}}
  value:u64 = const() {{"value":0}}
  jump loop(work,at,index,value)
block loop(lwork:{kind},lat:usize,lindex:usize,lvalue:u64)
  width:usize = const() {{"value":8}}
  more:bool = compare.lt(lindex,width)
  branch more byte(lwork,lat,lindex,lvalue) done(lvalue)
block byte(bwork:{kind},bat:usize,bindex:usize,bvalue:u64)
  position:usize = int.add.wrap(bat,bindex)
  eight:usize = const() {{"value":8}}
  shift_index:usize = int.mul.wrap(bindex,eight)
  shift:u64 = int.cast(shift_index) {{"mode":"wrap"}}
  part:u8 = buffer.load(bwork,position)
  wide:u64 = int.cast(part) {{"mode":"wrap"}}
  shifted:u64 = int.shl.checked(wide,shift)
  combined:u64 = bit.or(bvalue,shifted)
  one:usize = const() {{"value":1}}
  next:usize = int.add.wrap(bindex,one)
  jump loop(bwork,bat,next,combined)
block done(result:u64)
  ret(result)
end
'''


HEAD = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_bitmap_anon_config)
fn native_disk_init_bitmap_anon_config(state:mutbuf,phase:readbuf,request:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(state:mutbuf,phase:readbuf,request:readbuf)
  state_size:usize = buffer.len(state)
  state_expected:usize = const() {"value":77920}
  state_ok:bool = compare.eq(state_size,state_expected)
  phase_size:usize = buffer.len(phase)
  phase_expected:usize = const() {"value":8}
  phase_ok:bool = compare.eq(phase_size,phase_expected)
  request_size:usize = buffer.len(request)
  request_expected:usize = const() {"value":32}
  request_ok:bool = compare.eq(request_size,request_expected)
  shapes01:bool = bool.and(state_ok,phase_ok)
  shapes:bool = bool.and(shapes01,request_ok)
  branch shapes phase_check(state,phase,request) invalid()
block phase_check(ps:mutbuf,pp:readbuf,pr:readbuf)
  phase_at:usize = const() {"value":0}
  phase_word:u64 = call(pp,phase_at) {"function":"config_read_word"}
  phase_one:u64 = const() {"value":1}
  phase_ready:bool = compare.eq(phase_word,phase_one)
  branch phase_ready receipt(ps,pr) busy()
block receipt(rs:mutbuf,rr:readbuf)
  pmm_count_at:usize = const() {"value":77888}
  pmm_status_at:usize = const() {"value":77896}
  claim_count_at:usize = const() {"value":77904}
  claim_status_at:usize = const() {"value":77912}
  pmm_count:u64 = call(rs,pmm_count_at) {"function":"config_read_state_word"}
  pmm_status:u64 = call(rs,pmm_status_at) {"function":"config_read_state_word"}
  claim_count:u64 = call(rs,claim_count_at) {"function":"config_read_state_word"}
  claim_status:u64 = call(rs,claim_status_at) {"function":"config_read_state_word"}
  count_one:u64 = const() {"value":1}
  status_zero:u64 = const() {"value":0}
  pmm_count_ok:bool = compare.eq(pmm_count,count_one)
  claim_count_ok:bool = compare.eq(claim_count,count_one)
  pmm_status_ok:bool = compare.eq(pmm_status,status_zero)
  claim_status_ok:bool = compare.eq(claim_status,status_zero)
  counts_ok:bool = bool.and(pmm_count_ok,claim_count_ok)
  statuses_ok:bool = bool.and(pmm_status_ok,claim_status_ok)
  receipt_ok:bool = bool.and(counts_ok,statuses_ok)
  branch receipt_ok request_check(rs,rr) io_error()
block request_check(qs:mutbuf,qr:readbuf)
  base_at:usize = const() {"value":0}
  root_at:usize = const() {"value":8}
  end_at:usize = const() {"value":16}
  version_at:usize = const() {"value":24}
  base:u64 = call(qr,base_at) {"function":"config_read_word"}
  root:u64 = call(qr,root_at) {"function":"config_read_word"}
  end:u64 = call(qr,end_at) {"function":"config_read_word"}
  version:u64 = call(qr,version_at) {"function":"config_read_word"}
  version_one:u64 = const() {"value":1}
  version_ok:bool = compare.eq(version,version_one)
  geometry_ok:bool = call(base,root,end) {"function":"config_geometry"}
  request_valid:bool = bool.and(version_ok,geometry_ok)
  branch request_valid empty(qs,base,root,end) invalid()
block empty(es:mutbuf,eb:u64,er:u64,ee:u64)
  head_start:usize = const() {"value":12288}
  head_end:usize = const() {"value":16384}
  tail_start:usize = const() {"value":20480}
  tail_end:usize = const() {"value":53248}
  head_empty:bool = call(es,head_start,head_end) {"function":"config_empty"}
  tail_empty:bool = call(es,tail_start,tail_end) {"function":"config_empty"}
  both_empty:bool = bool.and(head_empty,tail_empty)
  branch both_empty publish0(es,eb,er,ee) busy()
'''

GEOMETRY = '''fn config_geometry(base:u64,root:u64,end:u64) -> (bool) effects() entry(start)
block start(base:u64,root:u64,end:u64)
  low:u64 = const() {"value":1048576}
  high:u64 = const() {"value":6156288}
  lower:bool = compare.ge(end,low)
  upper:bool = compare.le(end,high)
  bounded:bool = bool.and(lower,upper)
  branch bounded ranges(base,root,end) no()
block ranges(rb:u64,rr:u64,re:u64)
  image_low:u64 = const() {"value":1048576}
  state_bytes:u64 = const() {"value":77920}
  root_bytes:u64 = const() {"value":24576}
  state_limit:u64 = int.sub.wrap(re,state_bytes)
  root_limit:u64 = int.sub.wrap(re,root_bytes)
  state_low_ok:bool = compare.ge(rb,image_low)
  root_low_ok:bool = compare.ge(rr,image_low)
  state_high_ok:bool = compare.le(rb,state_limit)
  root_high_ok:bool = compare.le(rr,root_limit)
  mask:u64 = const() {"value":4095}
  zero:u64 = const() {"value":0}
  state_bits:u64 = bit.and(rb,mask)
  root_bits:u64 = bit.and(rr,mask)
  end_bits:u64 = bit.and(re,mask)
  state_aligned:bool = compare.eq(state_bits,zero)
  root_aligned:bool = compare.eq(root_bits,zero)
  end_aligned:bool = compare.eq(end_bits,zero)
  lows:bool = bool.and(state_low_ok,root_low_ok)
  highs:bool = bool.and(state_high_ok,root_high_ok)
  aligned0:bool = bool.and(state_aligned,root_aligned)
  aligned:bool = bool.and(aligned0,end_aligned)
  extents:bool = bool.and(lows,highs)
  admissible:bool = bool.and(extents,aligned)
  branch admissible disjoint(rb,rr) no()
block disjoint(db:u64,dr:u64)
  state_extent:u64 = const() {"value":77920}
  root_extent:u64 = const() {"value":24576}
  state_end:u64 = int.add.wrap(db,state_extent)
  root_end:u64 = int.add.wrap(dr,root_extent)
  state_first:bool = compare.le(state_end,dr)
  root_first:bool = compare.le(root_end,db)
  apart:bool = bool.or(state_first,root_first)
  ret(apart)
block no()
  refused:bool = const() {"value":false}
  ret(refused)
end
'''

EMPTY = '''fn config_empty(state:mutbuf,begin:usize,end:usize) -> (bool) effects(read,trap) entry(start)
block start(state:mutbuf,begin:usize,end:usize)
  jump loop(state,begin,end)
block loop(ls:mutbuf,li:usize,le:usize)
  more:bool = compare.lt(li,le)
  branch more read(ls,li,le) yes()
block read(rs:mutbuf,ri:usize,re:usize)
  value:u8 = buffer.load(rs,ri)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(ri,one)
  branch empty loop(rs,next,re) no()
block yes()
  accepted:bool = const() {"value":true}
  ret(accepted)
block no()
  refused:bool = const() {"value":false}
  ret(refused)
end
'''

WRITER = '''fn config_write_word(state:mutbuf,at:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(state:mutbuf,at:usize,value:u64)
  zero:usize = const() {"value":0}
  jump loop(state,at,value,zero)
block loop(ls:mutbuf,la:usize,lv:u64,li:usize)
  width:usize = const() {"value":8}
  more:bool = compare.lt(li,width)
  branch more byte(ls,la,lv,li) done()
block byte(bs:mutbuf,ba:usize,bv:u64,bi:usize)
  address:usize = int.add.wrap(ba,bi)
  eight:usize = const() {"value":8}
  shift_index:usize = int.mul.wrap(bi,eight)
  shift:u64 = int.cast(shift_index) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(bv,shift)
  value_byte:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bs,address,value_byte)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(bi,one)
  jump loop(bs,ba,bv,next)
block done()
  success:u32 = const() {"value":0}
  ret(success)
end
'''


def header_words():
    return [3544385972359023432, 1, 1048576, ("end", 0),
            ("root", 0), ("root", 4096), ("root", 8192), ("root", 16384),
            ("base", 12288), 40960, ("base", 45056), ("base", 49152),
            1075838976, 64, 12587008, 67108864,
            ("base", 53248), 12288, ("base", 65600), 12288, 4096, 544, 4096] + [0] * 9


def module():
    lines = [HEAD.rstrip()]
    for group in range(4):
        s, b, r, e = (f"p{group}{name}" for name in ("state", "base", "root", "end"))
        lines.append(f"block publish{group}({s}:mutbuf,{b}:u64,{r}:u64,{e}:u64)")
        for index in range(group * 8, (group + 1) * 8):
            name = f"word{index}"
            value = header_words()[index]
            lines.append(f'  {name}_at:usize = const() {{"value":{12288 + index * 8}}}')
            if isinstance(value, int):
                lines.append(f'  {name}:u64 = const() {{"value":{value}}}')
            else:
                root, offset = value
                actual = {"base": b, "root": r, "end": e}[root]
                lines.append(f'  {name}_delta:u64 = const() {{"value":{offset}}}')
                lines.append(f"  {name}:u64 = int.add.wrap({actual},{name}_delta)")
            lines.append(f'  {name}_written:u32 = call({s},{name}_at,{name}) {{"function":"config_write_word"}}')
        if group < 3:
            lines.append(f"  jump publish{group + 1}({s},{b},{r},{e})")
        else:
            lines.extend(['  success:u64 = const() {"value":0}', '  ret(success)'])
    for block, value in (("invalid", -22), ("busy", -16), ("io_error", -5)):
        lines.extend([f"block {block}()", f'  {block}_result:u64 = const() {{"value":{value & MASK}}}', f"  ret({block}_result)"])
    lines.append("end")
    return ("\n".join(lines) + "\n" + GEOMETRY + EMPTY +
            word_reader("config_read_word", "readbuf") +
            word_reader("config_read_state_word", "mutbuf") + WRITER).encode()


def contract(raw):
    return dict(schema="heptakernel.disk-init-bitmap-anon-config.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=hashlib.sha256(raw).hexdigest(),
        profile="hepta.hia.program.disjoint.v1", export=EXPORT,
        arguments=["state:mutbuf", "phase:readbuf", "request:readbuf"],
        scalar_register_words=6, exact_buffer_bytes=[77920, 8, 32], imports=[],
        request_fields=["actual_state_base", "pml4_base", "kernel_end", "version"],
        request_version=1, phase_required=1, phase_unchanged=True,
        counter_offset=COUNTERS_AT, counter_words=[1, 0, 1, 0],
        initial_empty_intervals=[list(x) for x in CLEAR],
        geometry=dict(image_start=1048576, maximum_kernel_end=6156288,
            address_alignment=4096, state_bytes=77920, original_table_bytes=24576,
            state_and_original_tables_disjoint=True, complete_roots_below_kernel_end=True,
            pointer_identity_is_caller_obligation=True),
        only_write_interval=[12288, 12544], canonical_words=header_words(),
        error_order=["EINVAL shape", "EBUSY phase", "EIO cold receipt", "EINVAL request geometry", "EBUSY initial bytes"],
        all_refusals_preserve_all_roots=True, writes_after_all_admission_checks=True,
        caller_requires_disjoint_roots=True, single_bsp_exclusive_state=True,
        claimed_actual_pointer_introspection=False, native_execution_qualified=False,
        guest_execution_qualified=False, default_runtime_installed=False,
        full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    raw = module()
    abi = (json.dumps(contract(raw), indent=2, sort_keys=True) + "\n").encode()
    if args.check:
        assert SOURCE.read_bytes() == raw and ABI.read_bytes() == abi
    else:
        SOURCE.write_bytes(raw)
        ABI.write_bytes(abi)
    print(json.dumps(dict(status="PASS", source_bytes=len(raw), source_sha256=hashlib.sha256(raw).hexdigest(), words=len(header_words()))))


if __name__ == "__main__":
    main()
