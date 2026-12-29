"""Deterministically author standalone combined bitmap searches and their ABI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_find_combined_bit_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-find-combined-bit-v1-abi.json"
MASK = (1 << 64) - 1
INVALID = (-256) & MASK
MAX_EXTENT = (1 << 63) - 1


def entry(width, operation):
    return f"native_linux_find_next_{operation}_bit{width}_v1"


EXPORTS = {
    entry(width, operation): dict(parameters=[6, 6, 1, 1], effects=10)
    for width in (32, 64) for operation in ("and", "andnot")
}


def function(width, operation):
    word_log, byte_log = (5, 2) if width == 32 else (6, 3)
    combine = "  ob_combined:u64 = bit.and(ob_left,ob_right)"
    if operation == "andnot":
        combine = "\n".join((
            '  ob_all:u64 = const() {"value":255}',
            "  ob_inverted:u64 = bit.xor(ob_right,ob_all)",
            "  ob_combined:u64 = bit.and(ob_left,ob_inverted)",
        ))
    text = '''fn NAME(lhs:readbuf,rhs:readbuf,nbits:u64,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(lhs:readbuf,rhs:readbuf,nbits:u64,offset:u64)
  st_left_extent:usize = buffer.len(lhs)
  st_right_extent:usize = buffer.len(rhs)
  st_left_length:u64 = int.cast(st_left_extent) {"mode":"wrap"}
  st_right_length:u64 = int.cast(st_right_extent) {"mode":"wrap"}
  st_maximum:u64 = const() {"value":9223372036854775807}
  st_left_ok:bool = compare.le(st_left_length,st_maximum)
  st_right_ok:bool = compare.le(st_right_length,st_maximum)
  st_valid:bool = bool.and(st_left_ok,st_right_ok)
  branch st_valid capacity(lhs,rhs,nbits,offset) invalid()
block capacity(cp_lhs:readbuf,cp_rhs:readbuf,cp_nbits:u64,cp_offset:u64)
  cp_word_log:u64 = const() {"value":WORD_LOG}
  cp_word_mask:u64 = const() {"value":WORD_MASK}
  cp_byte_log:u64 = const() {"value":BYTE_LOG}
  cp_zero:u64 = const() {"value":0}
  cp_one:u64 = const() {"value":1}
  cp_quotient:u64 = int.shr.checked(cp_nbits,cp_word_log)
  cp_remainder:u64 = bit.and(cp_nbits,cp_word_mask)
  cp_partial:bool = compare.ne(cp_remainder,cp_zero)
  cp_round:u64 = select(cp_partial,cp_one,cp_zero)
  cp_words:u64 = int.add.wrap(cp_quotient,cp_round)
  cp_required:u64 = int.shl.checked(cp_words,cp_byte_log)
  cp_left_extent:usize = buffer.len(cp_lhs)
  cp_right_extent:usize = buffer.len(cp_rhs)
  cp_left_length:u64 = int.cast(cp_left_extent) {"mode":"wrap"}
  cp_right_length:u64 = int.cast(cp_right_extent) {"mode":"wrap"}
  cp_left_ok:bool = compare.ge(cp_left_length,cp_required)
  cp_right_ok:bool = compare.ge(cp_right_length,cp_required)
  cp_enough:bool = bool.and(cp_left_ok,cp_right_ok)
  branch cp_enough range_check(cp_lhs,cp_rhs,cp_nbits,cp_offset) invalid()
block range_check(rc_lhs:readbuf,rc_rhs:readbuf,rc_nbits:u64,rc_offset:u64)
  rc_done:bool = compare.ge(rc_offset,rc_nbits)
  branch rc_done absent(rc_nbits) initialize(rc_lhs,rc_rhs,rc_nbits,rc_offset)
block initialize(in_lhs:readbuf,in_rhs:readbuf,in_nbits:u64,in_offset:u64)
  in_byte_shift:u64 = const() {"value":3}
  in_bit_mask:u64 = const() {"value":7}
  in_byte_mask:u64 = const() {"value":255}
  in_index:u64 = int.shr.checked(in_offset,in_byte_shift)
  in_skip:u64 = bit.and(in_offset,in_bit_mask)
  in_mask:u64 = int.shl.checked(in_byte_mask,in_skip)
  jump observe(in_lhs,in_rhs,in_nbits,in_index,in_mask)
block observe(ob_lhs:readbuf,ob_rhs:readbuf,ob_nbits:u64,ob_index:u64,ob_mask:u64)
  ob_byte_index:usize = int.cast(ob_index) {"mode":"wrap"}
  ob_left_byte:u8 = buffer.load(ob_lhs,ob_byte_index)
  ob_right_byte:u8 = buffer.load(ob_rhs,ob_byte_index)
  ob_left:u64 = int.cast(ob_left_byte) {"mode":"wrap"}
  ob_right:u64 = int.cast(ob_right_byte) {"mode":"wrap"}
COMBINE
  ob_candidate:u64 = bit.and(ob_combined,ob_mask)
  ob_zero:u64 = const() {"value":0}
  ob_found:bool = compare.ne(ob_candidate,ob_zero)
  branch ob_found scan(ob_nbits,ob_index,ob_candidate,ob_zero) advance(ob_lhs,ob_rhs,ob_nbits,ob_index)
block advance(ad_lhs:readbuf,ad_rhs:readbuf,ad_nbits:u64,ad_index:u64)
  ad_one:u64 = const() {"value":1}
  ad_byte_shift:u64 = const() {"value":3}
  ad_byte_mask:u64 = const() {"value":255}
  ad_next:u64 = int.add.wrap(ad_index,ad_one)
  ad_final_bit:u64 = int.sub.wrap(ad_nbits,ad_one)
  ad_final_byte:u64 = int.shr.checked(ad_final_bit,ad_byte_shift)
  ad_more:bool = compare.le(ad_next,ad_final_byte)
  branch ad_more observe(ad_lhs,ad_rhs,ad_nbits,ad_next,ad_byte_mask) absent(ad_nbits)
block scan(sc_nbits:u64,sc_index:u64,sc_candidate:u64,sc_position:u64)
  sc_one:u64 = const() {"value":1}
  sc_low:u64 = bit.and(sc_candidate,sc_one)
  sc_set:bool = compare.eq(sc_low,sc_one)
  branch sc_set found(sc_nbits,sc_index,sc_position) shift(sc_nbits,sc_index,sc_candidate,sc_position)
block shift(sh_nbits:u64,sh_index:u64,sh_candidate:u64,sh_position:u64)
  sh_one:u64 = const() {"value":1}
  sh_next:u64 = int.shr.checked(sh_candidate,sh_one)
  sh_position_next:u64 = int.add.wrap(sh_position,sh_one)
  jump scan(sh_nbits,sh_index,sh_next,sh_position_next)
block found(rs_nbits:u64,rs_index:u64,rs_bit:u64)
  rs_byte_shift:u64 = const() {"value":3}
  rs_base:u64 = int.shl.checked(rs_index,rs_byte_shift)
  rs_position:u64 = int.add.wrap(rs_base,rs_bit)
  rs_inside:bool = compare.lt(rs_position,rs_nbits)
  rs_result:u64 = select(rs_inside,rs_position,rs_nbits)
  ret(rs_result)
block absent(ab_nbits:u64)
  ret(ab_nbits)
block invalid()
  iv_result:u64 = const() {"value":18446744073709551360}
  ret(iv_result)
end
'''
    for old, new in (("NAME", entry(width, operation)), ("WORD_LOG", word_log),
                     ("WORD_MASK", width - 1), ("BYTE_LOG", byte_log), ("COMBINE", combine)):
        text = text.replace(old, str(new))
    return text


def source():
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            + "exports(" + ",".join(EXPORTS) + ")\n"
            + "".join(function(width, operation) for width in (32, 64) for operation in ("and", "andnot")))


def contract():
    return dict(
        schema="heptakernel.native-linux-find-combined-bit-v1-abi.v1",
        source=str(SOURCE.relative_to(ROOT)), profile="hepta.hia.program.disjoint.v1",
        exports=EXPORTS, register_words=6,
        parameter_order=["lhs:readbuf", "rhs:readbuf", "nbits:u64", "offset:u64"],
        machine_parameter_order=["lhs_address", "lhs_byte_extent", "rhs_address", "rhs_byte_extent", "nbits", "offset"],
        word_layouts={"32": "little-endian 4-byte words", "64": "little-endian 8-byte words"},
        invalid_result=INVALID, maximum_root_bytes=MAX_EXTENT,
        scalar_semantics="Full unsigned 64-bit nbits and offset in both layouts; no narrowing",
        required_bytes="(nbits // word_bits + (nbits % word_bits != 0)) * (word_bits // 8)",
        admission="Both extents must be at most INT64_MAX and contain all required complete words, even when offset >= nbits; admission precedes every load",
        success_result="First bit >= offset and < nbits in lhs & rhs or lhs & ~rhs; nbits if none",
        invalid_marker_collision="A valid full-u64 result can equal the invalid marker; shape validity distinguishes it",
        read_footprint="Only bytes from offset // 8 through (nbits - 1) // 8 until a match; no unused complete bytes, final word padding, or extra words are read",
        unused_tail_bits="Never returned; a tail candidate is clamped to nbits",
        overlapping_read_views_supported=True, input_stability_required=True,
        ordinary_memory_only=True, mmio_supported=False, writes_memory=False,
        linux_reference_lock="compatibility/native-linux-find-bit-v1-linux-source-lock.json",
        linux_definitions=["lib/find_bit.c:FIND_NEXT_BIT", "lib/find_bit.c:_find_next_and_bit",
                           "lib/find_bit.c:_find_next_andnot_bit", "include/linux/find.h:find_next_and_bit",
                           "include/linux/find.h:find_next_andnot_bit", "include/asm-generic/bitops/__ffs.h:generic___ffs"],
        linux_oracle_32="Mechanically specialize unsigned long and ~0UL in exact locked C definitions to uint32_t and UINT32_MAX; retain their search algorithm",
        linux_oracle_domain="Only admitted cases with nbits and offset representable in the selected Linux unsigned-long width",
        default_runtime_integrated=False, guest_executions=0, full_linux_acceptance="HOLD",
    )


def check():
    if SOURCE.read_text() != source() or json.loads(CONTRACT.read_bytes()) != contract():
        raise ValueError("Authored combined-find source or ABI differs")
    return dict(status="PASS", exports=len(EXPORTS), register_words=6, source_bytes=len(source().encode()))


def patch_text():
    parts = ["*** Begin Patch\n"]
    for path, wanted in ((SOURCE, source()), (CONTRACT, json.dumps(contract(), sort_keys=True, indent=2) + "\n")):
        if path.exists() and path.read_text() == wanted:
            continue
        if path.exists():
            parts.append(f"*** Update File: {path}\n@@\n")
            parts.extend("-" + line + "\n" for line in path.read_text().splitlines())
        else:
            parts.append(f"*** Add File: {path}\n")
        parts.extend("+" + line + "\n" for line in wanted.splitlines())
    parts.append("*** End Patch\n")
    return "".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true")
    action.add_argument("--patch", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps(check(), sort_keys=True))
    elif args.patch:
        print(patch_text(), end="")
    else:
        text = patch_text()
        if text != "*** Begin Patch\n*** End Patch\n":
            subprocess.run(["apply_patch"], input=text, text=True, check=True, cwd=ROOT)
        print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
