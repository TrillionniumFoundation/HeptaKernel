#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Author bounded single-owner HIA bitmap shifts and the locked C value oracle."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json"
SOURCE = ROOT / "src/linux_bitmap_shift_inplace_v1.hepta"
ABI = ROOT / "compatibility/native-linux-bitmap-shift-inplace-v1-abi.json"
ORACLE = ROOT / "tests/linux_bitmap_shift_inplace_v1_oracle.c"
ENTRIES = tuple("native_linux_bitmap_shift_inplace_" + operation + str(width) + "_v1"
                for operation in ("left", "right") for width in (32, 64))
LOCK_SHA256 = "0a6754851760d8a28829520d766fe9c5ea4116d2b9933fa4ca97cde785643f35"

COMMON = '''fn @ENTRY@(data:mutbuf,raw_shift:u64,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)
block start(data:mutbuf,raw_shift:u64,raw_nbits:u64)
  st_len:usize = buffer.len(data)
  st_cap:usize = const() {"value":4096}
  st_ok:bool = compare.le(st_len,st_cap)
  branch st_ok normalize(data,raw_shift,raw_nbits) invalid()
block normalize(no_d:mutbuf,no_shift:u64,no_count:u64)
  no_mask:u64 = const() {"value":4294967295}
  no_nbits:u64 = bit.and(no_count,no_mask)
  no_sh:u64 = bit.and(no_shift,no_mask)
  no_zero:u64 = const() {"value":0}
  no_empty:bool = compare.eq(no_nbits,no_zero)
  branch no_empty success() bound(no_d,no_sh,no_nbits)
block bound(bo_d:mutbuf,bo_shift:u64,bo_count:u64)
  bo_cap:u64 = const() {"value":32768}
  bo_ok:bool = compare.le(bo_count,bo_cap)
  branch bo_ok extent(bo_d,bo_shift,bo_count) invalid()
block extent(ex_d:mutbuf,ex_shift:u64,ex_count:u64)
  ex_one:u64 = const() {"value":1}
  ex_last:u64 = int.sub.wrap(ex_count,ex_one)
  ex_word_log:u64 = const() {"value":@WORD_LOG@}
  ex_last_word:u64 = int.shr.checked(ex_last,ex_word_log)
  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)
  ex_byte_log:u64 = const() {"value":@BYTE_LOG@}
  ex_required:u64 = int.shl.checked(ex_words,ex_byte_log)
  ex_len:usize = buffer.len(ex_d)
  ex_len64:u64 = int.cast(ex_len) {"mode":"wrap"}
  ex_ok:bool = compare.ge(ex_len64,ex_required)
  branch ex_ok shift_bound(ex_d,ex_shift,ex_count,ex_words,ex_required) invalid()
block shift_bound(sb_d:mutbuf,sb_shift:u64,sb_count:u64,sb_words:u64,sb_required:u64)
  sb_word_log:u64 = const() {"value":@WORD_LOG@}
  sb_off:u64 = int.shr.checked(sb_shift,sb_word_log)
  sb_ok:bool = compare.le(sb_off,sb_words)
  branch sb_ok configure(sb_d,sb_shift,sb_count,sb_required) invalid()
'''

LEFT = '''block configure(cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)
  cf_three:u64 = const() {"value":3}
  cf_bits:u64 = int.shl.checked(cf_required,cf_three)
  cf_all_zero:bool = compare.ge(cf_shift,cf_bits)
  branch cf_all_zero zero_setup(cf_d,cf_required) left_setup(cf_d,cf_shift,cf_required)
block left_setup(ls_d:mutbuf,ls_shift:u64,ls_required:u64)
  ls_seven:u64 = const() {"value":7}
  ls_three:u64 = const() {"value":3}
  ls_eight:u64 = const() {"value":8}
  ls_rem:u64 = bit.and(ls_shift,ls_seven)
  ls_back:u64 = int.sub.wrap(ls_eight,ls_rem)
  ls_off64:u64 = int.shr.checked(ls_shift,ls_three)
  ls_off:usize = int.cast(ls_off64) {"mode":"wrap"}
  ls_limit:usize = int.cast(ls_required) {"mode":"wrap"}
  ls_one:usize = const() {"value":1}
  ls_zero:usize = const() {"value":0}
  ls_copy:usize = int.sub.wrap(ls_limit,ls_off)
  ls_src:usize = int.sub.wrap(ls_copy,ls_one)
  ls_dst:usize = int.sub.wrap(ls_limit,ls_one)
  ls_byte:u8 = buffer.load(ls_d,ls_src)
  ls_current:u64 = int.cast(ls_byte) {"mode":"wrap"}
  jump left_next(ls_d,ls_src,ls_dst,ls_off,ls_one,ls_zero,ls_rem,ls_back,ls_current)
block left_next(ln_d:mutbuf,ln_src:usize,ln_dst:usize,ln_off:usize,ln_one:usize,ln_zero:usize,ln_rem:u64,ln_back:u64,ln_current:u64)
  ln_lower:u64 = const() {"value":0}
  ln_more:bool = compare.ne(ln_src,ln_zero)
  branch ln_more left_peek(ln_d,ln_src,ln_dst,ln_off,ln_one,ln_zero,ln_rem,ln_back,ln_current) left_store(ln_d,ln_src,ln_dst,ln_off,ln_one,ln_zero,ln_rem,ln_back,ln_current,ln_lower)
block left_peek(lp_d:mutbuf,lp_src:usize,lp_dst:usize,lp_off:usize,lp_one:usize,lp_zero:usize,lp_rem:u64,lp_back:u64,lp_current:u64)
  lp_before:usize = int.sub.wrap(lp_src,lp_one)
  lp_byte:u8 = buffer.load(lp_d,lp_before)
  lp_lower:u64 = int.cast(lp_byte) {"mode":"wrap"}
  jump left_store(lp_d,lp_src,lp_dst,lp_off,lp_one,lp_zero,lp_rem,lp_back,lp_current,lp_lower)
block left_store(lw_d:mutbuf,lw_src:usize,lw_dst:usize,lw_off:usize,lw_one:usize,lw_zero:usize,lw_rem:u64,lw_back:u64,lw_current:u64,lw_lower:u64)
  lw_high:u64 = int.shl.checked(lw_current,lw_rem)
  lw_carry:u64 = int.shr.checked(lw_lower,lw_back)
  lw_combined:u64 = bit.or(lw_high,lw_carry)
  lw_out:u8 = int.cast(lw_combined) {"mode":"wrap"}
  _ = buffer.store(lw_d,lw_dst,lw_out)
  lw_snext:usize = int.sub.wrap(lw_src,lw_one)
  lw_dnext:usize = int.sub.wrap(lw_dst,lw_one)
  lw_more:bool = compare.ne(lw_src,lw_zero)
  branch lw_more left_next(lw_d,lw_snext,lw_dnext,lw_off,lw_one,lw_zero,lw_rem,lw_back,lw_lower) left_prefix(lw_d,lw_off,lw_one,lw_zero)
block left_prefix(lf_d:mutbuf,lf_off:usize,lf_one:usize,lf_zero:usize)
  lf_byte:u8 = const() {"value":0}
  lf_done:bool = compare.eq(lf_off,lf_zero)
  branch lf_done success() zero_fill(lf_d,lf_zero,lf_off,lf_one,lf_byte)
'''

RIGHT = '''block configure(cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)
  cf_all_zero:bool = compare.ge(cf_shift,cf_count)
  branch cf_all_zero zero_setup(cf_d,cf_required) right_setup(cf_d,cf_shift,cf_count,cf_required)
block right_setup(rs_d:mutbuf,rs_shift:u64,rs_count:u64,rs_required:u64)
  rs_seven:u64 = const() {"value":7}
  rs_three:u64 = const() {"value":3}
  rs_eight:u64 = const() {"value":8}
  rs_one64:u64 = const() {"value":1}
  rs_full:u64 = const() {"value":255}
  rs_valid_plus:u64 = int.add.wrap(rs_count,rs_seven)
  rs_valid:u64 = int.shr.checked(rs_valid_plus,rs_three)
  rs_last64:u64 = int.sub.wrap(rs_valid,rs_one64)
  rs_off64:u64 = int.shr.checked(rs_shift,rs_three)
  rs_rem:u64 = bit.and(rs_shift,rs_seven)
  rs_back:u64 = int.sub.wrap(rs_eight,rs_rem)
  rs_countlast:u64 = int.sub.wrap(rs_count,rs_one64)
  rs_tailbits:u64 = bit.and(rs_countlast,rs_seven)
  rs_pad:u64 = int.sub.wrap(rs_seven,rs_tailbits)
  rs_mask:u64 = int.shr.checked(rs_full,rs_pad)
  rs_src:usize = int.cast(rs_off64) {"mode":"wrap"}
  rs_last:usize = int.cast(rs_last64) {"mode":"wrap"}
  rs_limit:usize = int.cast(rs_required) {"mode":"wrap"}
  rs_dst:usize = const() {"value":0}
  rs_one:usize = const() {"value":1}
  rs_byte:u8 = buffer.load(rs_d,rs_src)
  rs_current:u64 = int.cast(rs_byte) {"mode":"wrap"}
  rs_istail:bool = compare.eq(rs_src,rs_last)
  branch rs_istail right_first_mask(rs_d,rs_src,rs_dst,rs_last,rs_limit,rs_one,rs_rem,rs_back,rs_mask,rs_current) right_next(rs_d,rs_src,rs_dst,rs_last,rs_limit,rs_one,rs_rem,rs_back,rs_mask,rs_current)
block right_first_mask(rf_d:mutbuf,rf_src:usize,rf_dst:usize,rf_last:usize,rf_limit:usize,rf_one:usize,rf_rem:u64,rf_back:u64,rf_mask:u64,rf_current:u64)
  rf_masked:u64 = bit.and(rf_current,rf_mask)
  jump right_next(rf_d,rf_src,rf_dst,rf_last,rf_limit,rf_one,rf_rem,rf_back,rf_mask,rf_masked)
block right_next(rn_d:mutbuf,rn_src:usize,rn_dst:usize,rn_last:usize,rn_limit:usize,rn_one:usize,rn_rem:u64,rn_back:u64,rn_mask:u64,rn_current:u64)
  rn_upper:u64 = const() {"value":0}
  rn_more:bool = compare.lt(rn_src,rn_last)
  branch rn_more right_peek(rn_d,rn_src,rn_dst,rn_last,rn_limit,rn_one,rn_rem,rn_back,rn_mask,rn_current) right_store(rn_d,rn_src,rn_dst,rn_last,rn_limit,rn_one,rn_rem,rn_back,rn_mask,rn_current,rn_upper)
block right_peek(rp_d:mutbuf,rp_src:usize,rp_dst:usize,rp_last:usize,rp_limit:usize,rp_one:usize,rp_rem:u64,rp_back:u64,rp_mask:u64,rp_current:u64)
  rp_after:usize = int.add.wrap(rp_src,rp_one)
  rp_byte:u8 = buffer.load(rp_d,rp_after)
  rp_upper:u64 = int.cast(rp_byte) {"mode":"wrap"}
  rp_istail:bool = compare.eq(rp_after,rp_last)
  branch rp_istail right_next_mask(rp_d,rp_src,rp_dst,rp_last,rp_limit,rp_one,rp_rem,rp_back,rp_mask,rp_current,rp_upper) right_store(rp_d,rp_src,rp_dst,rp_last,rp_limit,rp_one,rp_rem,rp_back,rp_mask,rp_current,rp_upper)
block right_next_mask(rm_d:mutbuf,rm_src:usize,rm_dst:usize,rm_last:usize,rm_limit:usize,rm_one:usize,rm_rem:u64,rm_back:u64,rm_mask:u64,rm_current:u64,rm_upper:u64)
  rm_masked:u64 = bit.and(rm_upper,rm_mask)
  jump right_store(rm_d,rm_src,rm_dst,rm_last,rm_limit,rm_one,rm_rem,rm_back,rm_mask,rm_current,rm_masked)
block right_store(rw_d:mutbuf,rw_src:usize,rw_dst:usize,rw_last:usize,rw_limit:usize,rw_one:usize,rw_rem:u64,rw_back:u64,rw_mask:u64,rw_current:u64,rw_upper:u64)
  rw_low:u64 = int.shr.checked(rw_current,rw_rem)
  rw_carry:u64 = int.shl.checked(rw_upper,rw_back)
  rw_combined:u64 = bit.or(rw_low,rw_carry)
  rw_out:u8 = int.cast(rw_combined) {"mode":"wrap"}
  _ = buffer.store(rw_d,rw_dst,rw_out)
  rw_snext:usize = int.add.wrap(rw_src,rw_one)
  rw_dnext:usize = int.add.wrap(rw_dst,rw_one)
  rw_more:bool = compare.lt(rw_src,rw_last)
  branch rw_more right_next(rw_d,rw_snext,rw_dnext,rw_last,rw_limit,rw_one,rw_rem,rw_back,rw_mask,rw_upper) right_tail(rw_d,rw_dnext,rw_limit,rw_one)
block right_tail(rt_d:mutbuf,rt_fill:usize,rt_limit:usize,rt_one:usize)
  rt_zero:u8 = const() {"value":0}
  rt_done:bool = compare.eq(rt_fill,rt_limit)
  branch rt_done success() zero_fill(rt_d,rt_fill,rt_limit,rt_one,rt_zero)
'''

TAIL = '''block zero_setup(zs_d:mutbuf,zs_required:u64)
  zs_at:usize = const() {"value":0}
  zs_limit:usize = int.cast(zs_required) {"mode":"wrap"}
  zs_one:usize = const() {"value":1}
  zs_byte:u8 = const() {"value":0}
  jump zero_fill(zs_d,zs_at,zs_limit,zs_one,zs_byte)
block zero_fill(zf_d:mutbuf,zf_at:usize,zf_limit:usize,zf_one:usize,zf_byte:u8)
  _ = buffer.store(zf_d,zf_at,zf_byte)
  zf_next:usize = int.add.wrap(zf_at,zf_one)
  zf_more:bool = compare.lt(zf_next,zf_limit)
  branch zf_more zero_fill(zf_d,zf_next,zf_limit,zf_one,zf_byte) success()
block success()
  success_status:u64 = const() {"value":0}
  ret(success_status)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''


def source_bytes():
    text = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(ENTRIES) + ")\n"
    for entry in ENTRIES:
        width = 32 if "32_v1" in entry else 64
        common = COMMON.replace("@ENTRY@", entry).replace("@WORD_LOG@", str(5 if width == 32 else 6))
        common = common.replace("@BYTE_LOG@", str(2 if width == 32 else 3))
        text += common + (LEFT if "_left" in entry else RIGHT) + TAIL
    return text.encode("ascii")


def locked_definitions():
    raw = LOCK.read_bytes()
    if hashlib.sha256(raw).hexdigest() != LOCK_SHA256:
        raise ValueError("Original generic Linux source lock differs")
    lock = json.loads(raw)
    selected = []
    for operation, wanted in (("left", "6c4a56ab0bea8b153473e13e3ed10ec8de72ddf21d003cdf4944421548196a13"),
                              ("right", "373f9dd7ea8f30b151f03294092cc8e332c95926d7e4d8043af7fc770fb79084")):
        rows = [row for row in lock["definitions"] if row["upstream_path"] == "lib/bitmap.c"
                and row["text"].startswith("void __bitmap_shift_" + operation + "(")]
        if len(rows) != 1:
            raise ValueError("Unique original C generic definition required")
        row = rows[0]
        body = row["text"].encode("ascii")
        blob = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        if row["sha256"] != wanted or hashlib.sha256(body).hexdigest() != wanted or len(body) != row["bytes"] or blob != row["git_blob"]:
            raise ValueError("Locked original C bytes differ")
        selected.append(row)
    return lock, selected


def oracle_bytes():
    _, definitions = locked_definitions()
    text = '''/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Generated from the pinned generic Linux definitions. Test oracle only.
 * uint32_t/uint64_t instantiate unsigned-long numeric profiles on this host.
 * Each invocation passes the same aligned array as dst and src. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
_Static_assert(CHAR_BIT == 8 && sizeof(unsigned int) == 4, "Linux unsigned-int profile");
'''
    for width in (32, 64):
        text += f"\n#define BITS_PER_LONG {width}\n#define BITS_TO_LONGS(n) (((n) + {width - 1}u) / {width}u)\n"
        text += f"#define BITMAP_LAST_WORD_MASK(n) (UINT{width}_MAX >> (-(n) & {width - 1}u))\n"
        for operation, row in zip(("left", "right"), definitions):
            body = row["text"].replace("unsigned long", "uint" + str(width) + "_t")
            text += body.replace("__bitmap_shift_" + operation, "generic_" + operation + str(width))
        text += f'''uint64_t oracle_inplace{width}(unsigned char *data, size_t length,
    uint64_t raw_shift, uint64_t raw_count, unsigned int right)
{{
    unsigned int shift = (unsigned int)raw_shift, count = (unsigned int)raw_count;
    if (length > 4096u) return UINT64_MAX - 21u;
    if (!count) return 0;
    if (count > 32768u) return UINT64_MAX - 21u;
    size_t words = BITS_TO_LONGS(count), extent = words * ({width}u / 8u);
    if (extent > length || shift / {width}u > words) return UINT64_MAX - 21u;
    uint{width}_t values[4096 / ({width}u / 8u)];
    memcpy(values, data, extent);
    if (right) generic_right{width}(values, values, shift, count);
    else generic_left{width}(values, values, shift, count);
    memcpy(data, values, extent);
    return 0;
}}
#undef BITS_PER_LONG
#undef BITS_TO_LONGS
#undef BITMAP_LAST_WORD_MASK
'''
    return text.encode("ascii")


def abi():
    lock, definitions = locked_definitions()
    source = source_bytes()
    return dict(schema="heptakernel.native-linux-bitmap-shift-inplace-v1-abi.v1",
        source_sha256=hashlib.sha256(source).hexdigest(), source_bytes=len(source),
        exports={name: dict(parameters=[7, 1, 1], parameter_types=["mutbuf", "u64", "u64"],
                           effects=14, result_code=1, scalar_register_words=4) for name in ENTRIES},
        import_count=0, internal_calls=0, source_lock=str(LOCK.relative_to(ROOT)),
        source_lock_sha256=LOCK_SHA256, linux_commit=lock["commit"],
        generic_definitions=[dict(upstream_path=row["upstream_path"], sha256=row["sha256"],
                                  git_blob=row["git_blob"], bytes=row["bytes"]) for row in definitions],
        admission_order=["Single stable mutable resident byte view, length <= 4096.",
            "Normalize both u64 carriers to low32; count zero returns without any load or store.",
            "Require count <= 32768, full rounded-word extent <= length, and shift/word_bits <= words.",
            "All admission checks finish before first access; refusal preserves the complete allocation.",
            "Left traverses high to low, reads the next lower byte before each write, then zeros the prefix.",
            "Right traverses low to high, reads the next upper byte before each write, masks original tail bits, then zeros the suffix.",
            "Write exactly the rounded prefix; preserve following bytes and allocation guards."],
        in_place=True, full_buffer_copy=False, arbitrary_partial_overlap=False,
        numeric_word_profiles=[32,64], native_machine_profile="x86_64",
        generic_left_preserves_tail_padding=True, generic_right_masks_original_tail=True,
        stack_capacity_rule="3*(body_bytes+8)+4096 <= 65536; reconstruct from linked text",
        default_runtime_integrated=False, guest_executions=0, full_linux_acceptance="HOLD")


def outputs():
    return {SOURCE: source_bytes(), ORACLE: oracle_bytes(),
            ABI: (json.dumps(abi(), indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, raw in outputs().items():
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        elif path.read_bytes() != raw:
            raise ValueError("Authored output differs: " + str(path))
    print(json.dumps(dict(status="PASS", files=[str(p.relative_to(ROOT)) for p in outputs()]), sort_keys=True))


if __name__ == "__main__":
    main()
