#!/usr/bin/env python3
"""Deterministically author checked Linux time64 arithmetic as ordinary HIA."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_time64_arithmetic_v1.hepta"
ABI = "compatibility/native-linux-time64-arithmetic-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-time64-arithmetic-v1-linux-source-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
COMPILER_PIN = "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
STORAGE_SOURCE = "src/linux_dirent64_batch.hepta"
STORAGE_PIN = "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c"
STORAGE_RENAMES = {
    "dirent64_snapshot_word": "lta_read_word_v1",
    "dirent64_write_word": "lta_write_word_v1",
}
EXPORTS = (
    "native_linux_set_normalized_timespec64_v1",
    "native_linux_timespec64_add_v1",
    "native_linux_timespec64_sub_v1",
)
LINUX_PINS = {
    "tests/linux_reference/time64_locked/include/linux/time64.h": {
        "bytes": 4793,
        "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
        "upstream_path": "include/linux/time64.h",
    },
    "tests/linux_reference/time64_locked/include/vdso/time64.h": {
        "bytes": 426,
        "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
        "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
        "upstream_path": "include/vdso/time64.h",
    },
    "tests/linux_reference/time64_locked/kernel/time/time.c": {
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
        "upstream_path": "kernel/time/time.c",
    },
}

NORMALIZE_EXPORT = '''fn native_linux_set_normalized_timespec64_v1(seconds:u64,nanoseconds:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(seconds:u64,nanoseconds:u64,output:mutbuf)
  output_length:usize = buffer.len(output)
  extent:usize = const() {"value":16}
  shape_valid:bool = compare.eq(output_length,extent)
  branch shape_valid admitted(seconds,nanoseconds,output) invalid()
block admitted(admitted_seconds:u64,admitted_nanoseconds:u64,admitted_output:mutbuf)
  status:u64 = call(admitted_seconds,admitted_nanoseconds,admitted_output) {"function":"lta_normalize_v1"}
  ret(status)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''

BINARY_EXPORT = '''fn native_linux_timespec64_OPERATION_v1(lhs:readbuf,rhs:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(lhs:readbuf,rhs:readbuf,output:mutbuf)
  lhs_length:usize = buffer.len(lhs)
  rhs_length:usize = buffer.len(rhs)
  output_length:usize = buffer.len(output)
  extent:usize = const() {"value":16}
  lhs_shape:bool = compare.eq(lhs_length,extent)
  rhs_shape:bool = compare.eq(rhs_length,extent)
  output_shape:bool = compare.eq(output_length,extent)
  inputs_shape:bool = bool.and(lhs_shape,rhs_shape)
  shape_valid:bool = bool.and(inputs_shape,output_shape)
  branch shape_valid decode(lhs,rhs,output) invalid()
block decode(decode_lhs:readbuf,decode_rhs:readbuf,decode_output:mutbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  width:u64 = const() {"value":8}
  lhs_seconds:u64 = call(decode_lhs,sec_offset,width) {"function":"lta_read_word_v1"}
  lhs_nanoseconds:u64 = call(decode_lhs,nsec_offset,width) {"function":"lta_read_word_v1"}
  rhs_seconds:u64 = call(decode_rhs,sec_offset,width) {"function":"lta_read_word_v1"}
  rhs_nanoseconds:u64 = call(decode_rhs,nsec_offset,width) {"function":"lta_read_word_v1"}
  field_seconds:u64 = int.OPERATION.wrap(lhs_seconds,rhs_seconds)
  field_nanoseconds:u64 = int.OPERATION.wrap(lhs_nanoseconds,rhs_nanoseconds)
  seconds_fit:bool = call(lhs_seconds,rhs_seconds,field_seconds) {"function":"lta_OPERATION_fits_v1"}
  nanoseconds_fit:bool = call(lhs_nanoseconds,rhs_nanoseconds,field_nanoseconds) {"function":"lta_OPERATION_fits_v1"}
  fields_fit:bool = bool.and(seconds_fit,nanoseconds_fit)
  branch fields_fit normalize(field_seconds,field_nanoseconds,decode_output) overflow()
block normalize(normalize_seconds:u64,normalize_nanoseconds:u64,normalize_output:mutbuf)
  status:u64 = call(normalize_seconds,normalize_nanoseconds,normalize_output) {"function":"lta_normalize_v1"}
  ret(status)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
block overflow()
  overflow_errno:u64 = const() {"value":18446744073709551541}
  ret(overflow_errno)
end
'''

FITS_HELPER = '''fn lta_OPERATION_fits_v1(lhs:u64,rhs:u64,result:u64) -> (bool) effects() entry(start)
block start(lhs:u64,rhs:u64,result:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  lhs_sign:u64 = bit.and(lhs,sign_bit)
  rhs_sign:u64 = bit.and(rhs,sign_bit)
  result_sign:u64 = bit.and(result,sign_bit)
  same_inputs:bool = compare.eq(lhs_sign,rhs_sign)
  FITS_BRANCH
block check_result(check_lhs_sign:u64,check_result_sign:u64)
  fits:bool = compare.eq(check_lhs_sign,check_result_sign)
  ret(fits)
block valid()
  valid_result:bool = const() {"value":true}
  ret(valid_result)
end
'''

NORMALIZE_HELPER = '''fn lta_normalize_v1(seconds:u64,nanoseconds:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(seconds:u64,nanoseconds:u64,output:mutbuf)
  sign_bit:u64 = const() {"value":9223372036854775808}
  nonnegative:bool = compare.lt(nanoseconds,sign_bit)
  branch nonnegative positive(seconds,nanoseconds,output) negative(seconds,nanoseconds,output)
block positive(positive_seconds:u64,positive_nanoseconds:u64,positive_output:mutbuf)
  positive_quotient:u64 = call(positive_nanoseconds) {"function":"lta_div_nsec_v1"}
  positive_billion:u64 = const() {"value":1000000000}
  positive_whole:u64 = int.mul.wrap(positive_quotient,positive_billion)
  positive_remainder:u64 = int.sub.wrap(positive_nanoseconds,positive_whole)
  jump finish(positive_seconds,positive_quotient,positive_remainder,positive_output)
block negative(negative_seconds:u64,negative_nanoseconds:u64,negative_output:mutbuf)
  all_bits:u64 = const() {"value":18446744073709551615}
  abs_minus_one:u64 = int.sub.wrap(all_bits,negative_nanoseconds)
  negative_quotient:u64 = call(abs_minus_one) {"function":"lta_div_nsec_v1"}
  negative_billion:u64 = const() {"value":1000000000}
  negative_whole:u64 = int.mul.wrap(negative_quotient,negative_billion)
  negative_remainder:u64 = int.sub.wrap(abs_minus_one,negative_whole)
  earlier_second:u64 = int.sub.wrap(all_bits,negative_quotient)
  last_nanosecond:u64 = const() {"value":999999999}
  normalized_nanoseconds:u64 = int.sub.wrap(last_nanosecond,negative_remainder)
  jump finish(negative_seconds,earlier_second,normalized_nanoseconds,negative_output)
block finish(finish_seconds:u64,finish_quotient:u64,finish_nanoseconds:u64,finish_output:mutbuf)
  normalized_seconds:u64 = int.add.wrap(finish_seconds,finish_quotient)
  seconds_fit:bool = call(finish_seconds,finish_quotient,normalized_seconds) {"function":"lta_add_fits_v1"}
  branch seconds_fit publish(normalized_seconds,finish_nanoseconds,finish_output) overflow()
block publish(publish_seconds:u64,publish_nanoseconds:u64,publish_output:mutbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  width:u64 = const() {"value":8}
  seconds_written:u32 = call(publish_output,sec_offset,publish_seconds,width) {"function":"lta_write_word_v1"}
  nanoseconds_written:u32 = call(publish_output,nsec_offset,publish_nanoseconds,width) {"function":"lta_write_word_v1"}
  success:u64 = const() {"value":0}
  ret(success)
block overflow()
  overflow_errno:u64 = const() {"value":18446744073709551541}
  ret(overflow_errno)
end
'''

DIVISION_HELPER = '''fn lta_div_nsec_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  bit_count:u64 = const() {"value":63}
  initial_quotient:u64 = const() {"value":0}
  initial_remainder:u64 = const() {"value":0}
  jump loop(value,bit_count,initial_quotient,initial_remainder)
block loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)
  zero:u64 = const() {"value":0}
  more:bool = compare.gt(loop_index,zero)
  branch more next_bit(loop_value,loop_index,loop_quotient,loop_remainder) done(loop_quotient)
block next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  billion:u64 = const() {"value":1000000000}
  next_index:u64 = int.sub.wrap(bit_index,one)
  shifted_value:u64 = int.shr.checked(bit_value,next_index)
  digit:u64 = bit.and(shifted_value,one)
  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)
  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)
  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)
  takes_one:bool = compare.ge(remainder_candidate,billion)
  branch takes_one subtract(bit_value,next_index,doubled_quotient,remainder_candidate) keep(bit_value,next_index,doubled_quotient,remainder_candidate)
block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)
  subtract_one:u64 = const() {"value":1}
  subtract_billion:u64 = const() {"value":1000000000}
  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)
  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_billion)
  jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder)
block keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)
  jump loop(keep_value,keep_index,keep_quotient,keep_remainder)
block done(done_quotient:u64)
  ret(done_quotient)
end
'''


def identity(raw: bytes) -> dict:
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }


def canonical_json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def pinned(root: Path, relative: str, expected_sha: str) -> bytes:
    raw = (root / relative).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("pinned input changed: " + relative)
    return raw


def functions(source: str) -> dict[str, str]:
    bodies = re.findall(r"^fn ([A-Za-z_][A-Za-z0-9_]*)\b[\s\S]*?^end\n", source, re.M)
    texts = re.findall(r"^fn [A-Za-z_][A-Za-z0-9_]*\b[\s\S]*?^end\n", source, re.M)
    if len(bodies) != len(set(bodies)) or len(bodies) != len(texts):
        raise ValueError("duplicate or incomplete HIA functions")
    return dict(zip(bodies, texts))


def derive_source(root: Path) -> tuple[bytes, dict]:
    for relative, pin in LINUX_PINS.items():
        raw = pinned(root, relative, pin["sha256"])
        if identity(raw) != {key: pin[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("Linux source identity mismatch: " + relative)
    compiler = json.loads(pinned(root, COMPILER_LOCK, COMPILER_PIN))
    if compiler["profile"] != PROFILE or compiler["capacity_extension"]:
        raise ValueError("ordinary Disjoint profile required")
    storage = pinned(root, STORAGE_SOURCE, STORAGE_PIN)
    original = functions(storage.decode("utf-8"))
    helpers, inverse = [], {}
    for previous, renamed in STORAGE_RENAMES.items():
        body = original[previous]
        derived = body.replace(previous, renamed)
        if derived.replace(renamed, previous) != body:
            raise ValueError("storage helper is not a name-only adaptation")
        helpers.append(derived)
        inverse[previous] = {
            "renamed_to": renamed,
            "original": identity(body.encode("utf-8")),
            "derived": identity(derived.encode("utf-8")),
            "full_inverse_equal": True,
        }
    pieces = ["hia-asm.v1 " + PROFILE + " selfhost_elf\n",
              "exports(" + ",".join(EXPORTS) + ")\n", NORMALIZE_EXPORT]
    pieces.extend(BINARY_EXPORT.replace("OPERATION", operation) for operation in ("add", "sub"))
    pieces.extend((NORMALIZE_HELPER, DIVISION_HELPER))
    for operation, destinations in (
        ("add", "check_result(lhs_sign,result_sign) valid()"),
        ("sub", "valid() check_result(lhs_sign,result_sign)"),
    ):
        pieces.append(FITS_HELPER.replace("OPERATION", operation).replace(
            "FITS_BRANCH", "branch same_inputs " + destinations))
    pieces.extend(helpers)
    source = "".join(pieces).encode("utf-8")
    actual = functions(source.decode("utf-8"))
    counts = {
        "functions": len(actual),
        "blocks": len(re.findall(rb"^block ", source, re.M)),
        "instructions": len(re.findall(rb"^  ", source, re.M)),
    }
    if len(actual) != 9 or not set(EXPORTS) <= set(actual):
        raise ValueError("unexpected arithmetic function set")
    for kind, limit in compiler["link_payload_limits"].items():
        if counts[kind] > limit:
            raise ValueError("ordinary compiler capacity exceeded: " + kind)
    return source, {"counts": counts, "storage_input": identity(storage),
                    "helper_inverse": inverse, "new_function_count": 7,
                    "unchanged_helpers_after_name_inverse": 2}


def export_record(name: str, parameters: list[str], codes: list[int]) -> dict:
    effects = ["write", "trap"] if codes == [1, 1, 7] else ["read", "write", "trap"]
    return {"name": name, "parameters": parameters, "parameter_codes": codes,
            "result": "u64", "result_code": 1, "effects": effects,
            "effect_mask": 12 if codes == [1, 1, 7] else 14,
            "scalar_register_words": sum(2 if code in (6, 7) else 1 for code in codes),
            "metadata_contract": 1}


def make_abi(source: bytes, proof: dict) -> dict:
    return {
        "schema": "heptakernel.native-linux-time64-arithmetic-v1-abi.v1",
        "source": SOURCE,
        "source_identity": identity(source),
        "author": "tools/author_linux_time64_arithmetic_v1.py",
        "profile": PROFILE,
        "compiler_lock": COMPILER_LOCK,
        "compiler_lock_sha256": COMPILER_PIN,
        "exports": [
            export_record(EXPORTS[0], ["seconds:u64", "nanoseconds:u64", "output:mutbuf"], [1, 1, 7]),
            export_record(EXPORTS[1], ["lhs:readbuf", "rhs:readbuf", "output:mutbuf"], [6, 6, 7]),
            export_record(EXPORTS[2], ["lhs:readbuf", "rhs:readbuf", "output:mutbuf"], [6, 6, 7]),
        ],
        "imports": [], "import_count": 0, "export_count": 3, "metadata_contract": 1,
        "authorship": proof,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "timespec64": {
            "exact_bytes": 16, "byte_order": "little",
            "fields": {"tv_sec": [0, 8], "tv_nsec": [8, 8]},
            "integer_encoding": "signed 64-bit two's-complement carried by u64 words",
            "no_native_alignment_requirement": True,
            "input_nsec_domain": "full signed64, including noncanonical negative values",
            "output_nsec_domain": "0..999999999",
        },
        "returns": {
            "success_with_output": 0, "shape_error": -22, "arithmetic_overflow": -75,
            "error_encoding": "u64 two's-complement",
            "errno_u64": {"EINVAL": "18446744073709551594", "EOVERFLOW": "18446744073709551541"},
            "saturates": False, "wraps_overflow_as_success": False,
        },
        "operations": {
            EXPORTS[0]: {
                "linux_function": "set_normalized_timespec64", "output_bytes": 16,
                "semantics": "sec + floor(nsec/1e9), nsec mod 1e9; reject signed-second overflow",
            },
            EXPORTS[1]: {
                "linux_function": "timespec64_add", "input_bytes_each": 16, "output_bytes": 16,
                "semantics": "checked signed64 per-field addition followed by checked normalization",
            },
            EXPORTS[2]: {
                "linux_function": "timespec64_sub", "input_bytes_each": 16, "output_bytes": 16,
                "semantics": "checked signed64 per-field subtraction followed by checked normalization",
            },
        },
        "overflow_adapter": {
            "not_upstream_linux_error_behavior": True,
            "intermediate_seconds_and_nanoseconds_must_fit_signed64": True,
            "later_cancellation_does_not_admit_intermediate_overflow": True,
            "normalized_seconds_must_fit_signed64": True,
            "all_raw_signed64_inputs_are_checked_without_truncation": True,
            "upstream_overflow_domain_equivalence_claimed": False,
        },
        "shape_and_failure_order": [
            "Check every public view length for exact equality before any input load.",
            "Decode all input fields as full signed64 words; noncanonical nsec is not a content error.",
            "For add/sub, reject either per-field signed64 overflow before normalization.",
            "Normalize with floor division and reject signed-second overflow before every output store.",
        ],
        "preconditions": [
            "All views are valid resident mappings for the complete call; read-only inputs stay stable.",
            "Mutable output is exclusively owned and disjoint from every live input; read-only inputs may alias.",
            "The unchanged Disjoint contract has no runtime public pointer-alias checks.",
        ],
        "commit": {
            "all_errno_paths_all_roots_unchanged": True,
            "all_read_only_roots_unchanged": True,
            "atomicity": "logical admission-before-write, not atomic memory publication or fault rollback",
        },
        "excluded": ["ns_to_kernel_old_timeval", "clock reads", "clock setting", "timekeeping",
                     "timers", "usercopy", "syscall routing", "compat layouts", "default runtime"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def make_linux_lock() -> dict:
    files = {path: {**pin, "url": "https://github.com/torvalds/linux/blob/" + LINUX_COMMIT
                   + "/" + pin["upstream_path"]} for path, pin in LINUX_PINS.items()}
    return {
        "schema": "heptakernel.native-linux-time64-arithmetic-v1-linux-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT, "files": files,
        "source_functions": ["set_normalized_timespec64", "timespec64_add", "timespec64_sub"],
        "scope": "supplied signed64 value arithmetic with explicit overflow refusal adapter",
        "clock_syscall_statuses_changed": False,
    }


def outputs(root: Path) -> dict[str, bytes]:
    source, proof = derive_source(root)
    return {SOURCE: source, ABI: canonical_json(make_abi(source, proof)),
            LINUX_LOCK: canonical_json(make_linux_lock())}


def check(root: Path) -> dict:
    generated = outputs(root)
    for relative, raw in generated.items():
        if (root / relative).read_bytes() != raw:
            raise ValueError("deterministic output mismatch: " + relative)
    return {"status": "SOURCE_BOUND", "source": identity(generated[SOURCE]),
            "abi": identity(generated[ABI]), "linux_lock": identity(generated[LINUX_LOCK]),
            "counts": json.loads(generated[ABI])["authorship"]["counts"],
            "hia_compilers": 0, "native_subject_calls": 0, "guests": 0}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        parser.error("run with python3 -I -S -B")
    root = args.root.resolve()
    if args.write:
        for relative, raw in outputs(root).items():
            target = root / relative
            if target.exists():
                if target.read_bytes() != raw:
                    raise ValueError("refuse overwrite: " + relative)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
    print(json.dumps(check(root), sort_keys=True))


if __name__ == "__main__":
    main()
