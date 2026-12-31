#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author fixed LP64 Linux cpumask_next_wrap with its offset-sized fallback.

Only source generation and source readback occur here. Original Linux files,
including notices, are retained complete under tests/linux_reference/.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE = "src/linux_cpumask_next_wrap_v1.hepta"
CONTRACT = "compatibility/native-linux-cpumask-next-wrap-v1-abi.json"
LOCK = "compatibility/native-linux-cpumask-next-wrap-v1-linux-source-lock.json"
U64 = (1 << 64) - 1
U32 = (1 << 32) - 1
MAX_VIEW = (1 << 63) - 1
BAD_VIEW = U64 - 255
C_INT_OVERFLOW = U64 - 256
MASK_EXHAUSTED = U64 - 257
VARIANTS = ("correct", "no_wrap", "include_cursor", "wrap_logical_limit",
            "narrow_cursor_domain", "upper_result")
CONFIGS = (64, 65)
EXPORTS = {
    "native_linux_cpumask_next_wrap_nr64_v1": dict(parameters=[6, 1], effects=10),
    "native_linux_cpumask_next_wrap_nr65_v1": dict(parameters=[6, 1], effects=10),
}
PINS = {
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/cpumask.h": (41066, "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/cpumask_types.h": (2232, "18fed6ff401fc75c739b468ff7ffdbb5342178051e14796b58d6a0c4efbcc636"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/threads.h": (1338, "ac7161de729d183418eee161e1d0bbc2253839139d20e1d8a278510b6108d130"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/find.h": (21149, "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/lib/find_bit.c": (8363, "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/asm-generic/bitops/__ffs.h": (895, "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/bits.h": (2901, "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/minmax.h": (10206, "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/bitops.h": (10494, "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/bitmap.h": (31839, "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/types.h": (7039, "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/asm-generic/bitsperlong.h": (1466, "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/compiler.h": (13352, "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/compiler_types.h": (24182, "879a8d3fe36bcf8b7b4a6de88c17f8297599d9aea5cd9d9336bb87dd4902e535"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/compiler_attributes.h": (16883, "04eed061289a2cd0c88591e581238276443ab31420c6a83471af7e59db3612d0"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/build_bug.h": (3184, "b07d5766598af42aa57e398e9ceb89ee8f73da6efac2b81192426ebf43f46ec9"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/overflow.h": (20051, "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/uapi/linux/const.h": (2185, "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/include/linux/stddef.h": (6009, "be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2"),
    "tests/linux_reference/cpumask_next_wrap_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h": (321, "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"),
    "tools/author_linux_bitmap_complement_dynamic_v2.py": (9113, "a81c0ce7b21fede4eca21899282ce9e46b59d965eb976139ed13159fd143507b"),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_inputs():
    for name, expected in PINS.items():
        path = ROOT / name
        require(path.resolve(strict=True) == path, "Linked source input: " + name)
        raw = path.read_bytes()
        require((len(raw), sha(raw)) == expected, "Pinned source changed: " + name)


def function_class():
    verify_inputs()
    sys.path.insert(0, str(ROOT / "tools"))
    from author_linux_bitmap_complement_dynamic_v2 import Function
    return Function


def body(Function, capacity, variant):
    require(capacity in CONFIGS and variant in VARIANTS, "Unknown author profile")
    name = "native_linux_cpumask_next_wrap_nr%d_v1" % capacity
    extent = (capacity + 63) // 64 * 8
    physical_bits = extent * 8
    entry = [("captured", "readbuf"), ("raw_n", "u64")]
    entry_keys = tuple(name for name, _ in entry)
    f = Function(name, entry, "read,trap")
    f.op("length", "usize", "buffer.len", "captured")
    f.op("available", "u64", "int.cast", "length", attrs={"mode": "wrap"})
    f.c("required", extent)
    f.op("complete", "bool", "compare.le", "required", "available")
    length_args = entry + [("available", "u64")]
    f.branch("complete", "extent_high", entry_keys + ("available",), "bad_view")
    f.block("extent_high", length_args)
    f.c("maximum", MAX_VIEW)
    f.op("bounded", "bool", "compare.le", "available", "maximum")
    f.branch("bounded", "cursor", entry_keys, "bad_view")
    f.block("cursor", entry)
    f.c("u32_mask", U32)
    f.op("low", "u64", "bit.and", "raw_n", "u32_mask")
    f.c("int_max", (1 << 31) - 1)
    f.op("overflow", "bool", "compare.eq", "low", "int_max")
    normalized = [("captured", "readbuf"), ("low", "u64")]
    normalized_keys = ("captured", "low")
    destination = "narrow_sign" if variant == "narrow_cursor_domain" else "normalize"
    f.branch("overflow", "c_int_overflow", (), destination, normalized_keys)
    if variant == "narrow_cursor_domain":
        f.block("narrow_sign", normalized)
        f.c("sign", 1 << 31)
        f.op("negative", "bool", "compare.ge", "low", "sign")
        f.branch("negative", "narrow_negative", normalized_keys, "narrow_positive", normalized_keys)
        f.block("narrow_negative", normalized)
        f.c("minus_one", U32)
        f.op("allowed", "bool", "compare.eq", "low", "minus_one")
        f.branch("allowed", "normalize", normalized_keys, "mask_exhausted")
        f.block("narrow_positive", normalized)
        f.c("capacity", capacity)
        f.op("allowed", "bool", "compare.lt", "low", "capacity")
        f.branch("allowed", "normalize", normalized_keys, "mask_exhausted")
    f.block("normalize", normalized)
    f.c("sign", 1 << 31)
    f.c("upper_ones", U64 ^ U32)
    f.c("one", 1)
    f.c("zero", 0)
    f.c("capacity", capacity)
    f.op("negative", "bool", "compare.ge", "low", "sign")
    f.op("extended", "u64", "bit.or", "low", "upper_ones")
    f.op("signed_n", "u64", "select", "negative", "extended", "low")
    if variant == "include_cursor":
        f.op("offset", "u64", "int.add.wrap", "signed_n", "zero")
    else:
        f.op("offset", "u64", "int.add.wrap", "signed_n", "one")
    loop = [("captured", "readbuf"), ("offset", "u64"), ("position", "u64"),
            ("limit", "u64"), ("phase", "u64")]
    keys = tuple(name for name, _ in loop)
    f.jump("scan", "captured", "offset", "offset", "capacity", "zero")
    f.block("scan", loop)
    f.op("more", "bool", "compare.lt", "position", "limit")
    f.branch("more", "physical_extent", keys, "scan_finished", keys)
    f.block("physical_extent", loop)
    f.c("physical_bits", physical_bits)
    f.op("within", "bool", "compare.lt", "position", "physical_bits")
    f.branch("within", "read_bit", keys, "mask_exhausted")
    f.block("read_bit", loop)
    f.c("byte_shift", 3)
    f.c("bit_mask", 7)
    f.c("one", 1)
    f.c("zero", 0)
    f.op("byte_number", "u64", "int.shr.checked", "position", "byte_shift")
    f.op("at", "usize", "int.cast", "byte_number", attrs={"mode": "wrap"})
    f.op("byte", "u8", "buffer.load", "captured", "at")
    f.op("wide", "u64", "int.cast", "byte", attrs={"mode": "wrap"})
    f.op("bit_number", "u64", "bit.and", "position", "bit_mask")
    f.op("mask", "u64", "int.shl.checked", "one", "bit_number")
    f.op("present", "u64", "bit.and", "wide", "mask")
    f.op("set", "bool", "compare.ne", "present", "zero")
    f.branch("set", "found", ("position",), "advance", keys)
    f.block("advance", loop)
    f.c("one", 1)
    f.op("next", "u64", "int.add.wrap", "position", "one")
    f.jump("scan", "captured", "offset", "next", "limit", "phase")
    f.block("scan_finished", loop)
    f.c("zero", 0)
    f.op("first", "bool", "compare.eq", "phase", "zero")
    f.branch("first", "after_first", ("captured", "offset"), "not_found")
    f.block("after_first", [("captured", "readbuf"), ("offset", "u64")])
    if variant == "no_wrap":
        f.jump("not_found")
    else:
        f.c("zero", 0)
        f.op("from_zero", "bool", "compare.eq", "offset", "zero")
        f.branch("from_zero", "not_found", (), "wrap", ("captured", "offset"))
        f.block("wrap", [("captured", "readbuf"), ("offset", "u64")])
        f.c("zero", 0)
        f.c("one", 1)
        if variant == "wrap_logical_limit":
            f.c("logical_limit", capacity)
            f.jump("scan", "captured", "offset", "zero", "logical_limit", "one")
        else:
            f.jump("scan", "captured", "offset", "zero", "offset", "one")
    f.block("found", [("value", "u64")])
    if variant == "upper_result":
        f.c("upper", 1 << 32)
        f.op("wrong", "u64", "int.add.wrap", "value", "upper")
        f.ret("wrong")
    else:
        f.ret("value")
    f.block("not_found")
    f.c("capacity", capacity)
    f.ret("capacity")
    for label, value in (("bad_view", BAD_VIEW), ("c_int_overflow", C_INT_OVERFLOW),
                         ("mask_exhausted", MASK_EXHAUSTED)):
        f.block(label)
        f.c("value", value)
        f.ret("value")
    return f.finish()


def paths(variant):
    if variant == "correct":
        return SOURCE, CONTRACT
    stem = "tests/negative/linux_cpumask_next_wrap_v1/" + variant
    return stem + ".hepta", stem + ".abi.json"


def render(variant, Function=None):
    if Function is None:
        Function = function_class()
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            + "exports(" + ",".join(EXPORTS) + ")\n"
            + "".join(body(Function, capacity, variant) for capacity in CONFIGS))


def contract(variant, raw):
    source, _ = paths(variant)
    return dict(
        schema="heptakernel.native-linux-cpumask-next-wrap-abi.v1",
        source=source, source_sha256=sha(raw), source_lock=LOCK,
        exports=EXPORTS, imports=[], physical_argument_words=[3, 3],
        profile="hepta.hia.program.disjoint.v1",
        variant=variant, deliberately_incorrect=variant != "correct",
        license="GPL-2.0-only", linux_repository="gregkh/linux", linux_commit=COMMIT,
        original_C_result="unsigned int32",
        original_C_parameters=["signed int32 n", "const struct cpumask *src"],
        C_profiles=[dict(CONFIG_NR_CPUS=n, CONFIG_FORCE_NR_CPUS=True,
                        CONFIG_DEBUG_PER_CPU_MAPS=False, unsigned_long_bits=64,
                        physical_mask_bytes=(n + 63) // 64 * 8) for n in CONFIGS],
        arguments=["captured:readbuf", "raw_n:u64"], hia_alignment=1,
        original_C_alignment=8, raw_cursor_domain=[0, U64],
        cursor_interpretation="Sign extend the low32 as the original signed int32 ABI; retain raw u64 observations",
        INT_MAX="Refuse before any load: n+1 has undefined signed overflow in the original C",
        offset="LP64 unsigned conversion of the defined signed expression n+1",
        first_scan_limit="small_cpumask_bits: 64 or 65",
        wrap_scan_limit="the original offset, including defined out-of-range and negative-cursor early hits",
        normal_result_domain=[0, 127],
        empty_result="64 or 65 only when the original scan completes within the original physical mask",
        logical_tail="First scan stops at N; fallback may observe physical tail bits below offset",
        physical_extent="Original struct array only: 8 or 16 bytes; never extend C object using captured suffix",
        source_reads="Bounded byte reads for tested bits; no source writes",
        owner="Complete declared readonly owner must remain readable and stable throughout the call",
        readonly_owner_unchanged=True, captured_suffix_unchanged=True,
        minimum_capture_bytes=[8, 16], maximum_capture_bytes=MAX_VIEW,
        shape_refusal_precedes_any_load=True,
        refusal_u64=dict(bad_view=BAD_VIEW, c_int_overflow=C_INT_OVERFLOW,
                        original_physical_mask_exhausted=MASK_EXHAUSTED),
        physical_exhaustion="Refuse before the first load outside the original struct; C is not invoked for this path",
        view_extension_for_out_of_bounds_C=False,
        result_observer="Read the entire returned u64; no mask or cast to C unsigned int",
        runtime_nr_cpu_ids=False, concurrent_mutation_qualified=False,
        SMP_integration=False, default_runtime_integrated=False, full_linux_acceptance="HOLD")


def outputs():
    Function = function_class()
    result = {}
    for variant in VARIANTS:
        source, abi = paths(variant)
        raw = render(variant, Function).encode()
        result[source] = raw
        result[abi] = (json.dumps(contract(variant, raw), indent=2, sort_keys=True) + "\n").encode()
    return result


def source_paths():
    return [Path(__file__).resolve(), ROOT / LOCK,
            *(ROOT / name for name in PINS),
            *(ROOT / name for variant in VARIANTS for name in paths(variant))]


def check(expected):
    for name, raw in expected.items():
        require((ROOT / name).read_bytes() == raw, "Generated artifact changed: " + name)
    return dict(status="SOURCE_PASS", configurations=list(CONFIGS), hia_functions=2,
                module_variants=len(VARIANTS), negative_controls=len(VARIANTS) - 1,
                full_int32_defined_path_domain=True, physical_words=[3, 3],
                source_files=len(expected), compiler_calls=0, target_calls=0,
                default_runtime_integrated=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = outputs()
    if args.write:
        for name, raw in expected.items():
            path = ROOT / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps(check(expected), sort_keys=True))


if __name__ == "__main__":
    main()
