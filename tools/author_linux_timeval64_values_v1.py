#!/usr/bin/env python3
"""Deterministically author the closed Linux old-timeval64 HIA component."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_timeval64_values_v1.hepta"
ABI = "compatibility/native-linux-timeval64-values-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-timeval64-values-v1-linux-source-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
COMPILER_PIN = "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
STORAGE_SOURCE = "src/linux_dirent64_batch.hepta"
STORAGE_PIN = "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c"
STORAGE_RENAMES = {"dirent64_write_word": "ltv64_write_word_v1"}
EXPORTS = ("native_linux_ns_to_kernel_old_timeval_v1",)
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
    "tests/linux_reference/time64_locked/include/uapi/linux/time_types.h": {
        "bytes": 1292,
        "sha256": "45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a",
        "git_blob": "03a0d8aaadca59152e84f4b461759846423b898a",
        "upstream_path": "include/uapi/linux/time_types.h",
    },
    "tests/linux_reference/time64_locked/kernel/time/time.c": {
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
        "upstream_path": "kernel/time/time.c",
    },
}

CONVERSION = '''fn native_linux_ns_to_kernel_old_timeval_v1(raw:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(raw:u64,output:mutbuf)
  output_length:usize = buffer.len(output)
  output_extent:usize = const() {"value":16}
  shape_valid:bool = compare.eq(output_length,output_extent)
  branch shape_valid admitted(raw,output) invalid()
block admitted(admitted_raw:u64,admitted_output:mutbuf)
  sign_bit:u64 = const() {"value":9223372036854775808}
  nonnegative:bool = compare.lt(admitted_raw,sign_bit)
  branch nonnegative positive(admitted_raw,admitted_output) negative(admitted_raw,admitted_output)
block positive(positive_raw:u64,positive_output:mutbuf)
  positive_quotient:u64 = call(positive_raw) {"function":"ltv64_div_nsec_v1"}
  positive_billion:u64 = const() {"value":1000000000}
  positive_whole:u64 = int.mul.wrap(positive_quotient,positive_billion)
  positive_remainder:u64 = int.sub.wrap(positive_raw,positive_whole)
  jump publish(positive_quotient,positive_remainder,positive_output)
block negative(negative_raw:u64,negative_output:mutbuf)
  all_bits:u64 = const() {"value":18446744073709551615}
  abs_minus_one:u64 = int.sub.wrap(all_bits,negative_raw)
  negative_quotient:u64 = call(abs_minus_one) {"function":"ltv64_div_nsec_v1"}
  negative_billion:u64 = const() {"value":1000000000}
  negative_whole:u64 = int.mul.wrap(negative_quotient,negative_billion)
  negative_remainder:u64 = int.sub.wrap(abs_minus_one,negative_whole)
  earlier_second:u64 = int.sub.wrap(all_bits,negative_quotient)
  last_nanosecond:u64 = const() {"value":999999999}
  normalized_nanoseconds:u64 = int.sub.wrap(last_nanosecond,negative_remainder)
  jump publish(earlier_second,normalized_nanoseconds,negative_output)
block publish(publish_seconds:u64,publish_nanoseconds:u64,publish_output:mutbuf)
  microseconds:u64 = call(publish_nanoseconds) {"function":"ltv64_div_usec_v1"}
  seconds_offset:u64 = const() {"value":0}
  microseconds_offset:u64 = const() {"value":8}
  word_width:u64 = const() {"value":8}
  seconds_written:u32 = call(publish_output,seconds_offset,publish_seconds,word_width) {"function":"ltv64_write_word_v1"}
  microseconds_written:u32 = call(publish_output,microseconds_offset,microseconds,word_width) {"function":"ltv64_write_word_v1"}
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''

DIVISION = '''fn FUNCTION(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  bit_count:u64 = const() {"value":BIT_COUNT}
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
  divisor:u64 = const() {"value":DIVISOR}
  next_index:u64 = int.sub.wrap(bit_index,one)
  shifted_value:u64 = int.shr.checked(bit_value,next_index)
  digit:u64 = bit.and(shifted_value,one)
  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)
  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)
  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)
  takes_one:bool = compare.ge(remainder_candidate,divisor)
  branch takes_one subtract(bit_value,next_index,doubled_quotient,remainder_candidate) keep(bit_value,next_index,doubled_quotient,remainder_candidate)
block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)
  subtract_one:u64 = const() {"value":1}
  subtract_divisor:u64 = const() {"value":DIVISOR}
  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)
  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)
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
    pattern = r"^fn ([A-Za-z_][A-Za-z0-9_]*)\b[\s\S]*?^end\n"
    matches = list(re.finditer(pattern, source, re.M))
    names = [match.group(1) for match in matches]
    if len(names) != len(set(names)) or len(names) != len(re.findall(r"^fn ", source, re.M)):
        raise ValueError("duplicate or incomplete HIA functions")
    return {match.group(1): match.group(0) for match in matches}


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
    pieces = ["hia-asm.v1 " + PROFILE + " selfhost_elf\n",
              "exports(" + ",".join(EXPORTS) + ")\n", CONVERSION]
    for function, bits, divisor in (("ltv64_div_nsec_v1", 63, 1000000000),
                                    ("ltv64_div_usec_v1", 30, 1000)):
        pieces.append(DIVISION.replace("FUNCTION", function).replace("BIT_COUNT", str(bits))
                      .replace("DIVISOR", str(divisor)))
    inverse = {}
    for previous, renamed in STORAGE_RENAMES.items():
        body = original[previous]
        derived = body.replace(previous, renamed)
        if derived.replace(renamed, previous) != body:
            raise ValueError("storage helper is not a name-only adaptation")
        pieces.append(derived)
        inverse[previous] = {
            "renamed_to": renamed, "original": identity(body.encode("utf-8")),
            "derived": identity(derived.encode("utf-8")), "full_inverse_equal": True,
        }
    source = "".join(pieces).encode("utf-8")
    actual = functions(source.decode("utf-8"))
    expected_functions = set(EXPORTS) | set(STORAGE_RENAMES.values()) | {
        "ltv64_div_nsec_v1", "ltv64_div_usec_v1"}
    if set(actual) != expected_functions:
        raise ValueError("unexpected timeval function set")
    callees = set(re.findall(rb'\{"function":"([A-Za-z0-9_]+)"\}', source))
    if not callees <= {name.encode("ascii") for name in actual}:
        raise ValueError("component must be closed without imports")
    counts = {
        "functions": len(actual),
        "blocks": len(re.findall(rb"^block ", source, re.M)),
        "instructions": len(re.findall(rb"^  ", source, re.M)),
    }
    for kind, limit in compiler["link_payload_limits"].items():
        if counts[kind] > limit:
            raise ValueError("ordinary compiler capacity exceeded: " + kind)
    return source, {
        "counts": counts, "storage_input": identity(storage), "helper_inverse": inverse,
        "new_function_count": 3, "unchanged_helpers_after_name_inverse": 1,
        "division_iterations": {"seconds": 63, "microseconds": 30},
        "new_python_machine_codegen": False,
    }


def make_abi(source: bytes, proof: dict) -> dict:
    return {
        "schema": "heptakernel.native-linux-timeval64-values-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(source),
        "author": "tools/author_linux_timeval64_values_v1.py", "profile": PROFILE,
        "compiler_lock": COMPILER_LOCK, "compiler_lock_sha256": COMPILER_PIN,
        "exports": [{
            "name": EXPORTS[0], "parameters": ["raw:u64", "output:mutbuf"],
            "parameter_codes": [1, 7], "result": "u64", "result_code": 1,
            "effects": ["write", "trap"], "effect_mask": 12,
            "scalar_register_words": 3, "metadata_contract": 1,
        }],
        "imports": [], "import_count": 0, "export_count": 1, "metadata_contract": 1,
        "authorship": proof,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "kernel_old_timeval": {
            "architecture": "x86-64 LP64 only", "exact_bytes": 16, "byte_order": "little",
            "fields": {"tv_sec": [0, 8], "tv_usec": [8, 8]},
            "integer_encoding": "signed 64-bit two's-complement carried by u64 words",
            "no_native_alignment_requirement": True,
            "seconds_domain": [-9223372037, 9223372036], "microseconds_domain": [0, 999999],
            "compat_layouts_supported": False,
        },
        "returns": {
            "success_with_output": 0, "shape_error": -22,
            "error_encoding": "u64 two's-complement",
            "errno_u64": {"EINVAL": "18446744073709551594"},
            "all_signed64_inputs_succeed_with_exact_output_shape": True,
            "saturates": False,
        },
        "operations": {EXPORTS[0]: {
            "linux_function": "ns_to_kernel_old_timeval", "output_bytes": 16,
            "input_domain": "all signed64 nanoseconds encoded as one u64 word",
            "semantics": "tv_sec = floor(signed(raw)/1000000000); tv_usec = (signed(raw) mod 1000000000) // 1000",
            "negative_one_nanosecond": {"tv_sec": -1, "tv_usec": 999999},
            "discarded_submicrosecond_nanoseconds": [0, 999],
        }},
        "shape_and_failure_order": [
            "Check output length equals exactly 16 before conversion or any memory access.",
            "Interpret the complete raw word as signed64; normalize seconds and nanoseconds.",
            "Floor the nonnegative nanosecond remainder to microseconds before publication.",
            "Write both complete little-endian fields and return zero.",
        ],
        "shape_error_adapter": "EINVAL is a borrowed-view adapter status, not an upstream Linux return value",
        "preconditions": [
            "Output is a valid resident exclusively owned mutable view for the complete call.",
            "The unchanged ordinary Disjoint contract applies; no public pointer-alias checks are added.",
        ],
        "commit": {
            "all_errno_paths_all_roots_unchanged": True,
            "all_shape_errors_before_memory_access": True,
            "atomicity": "logical admission-before-write, not atomic publication or fault rollback",
        },
        "excluded": ["32-bit and x32 layouts", "clock reads", "clock setting", "timekeeping",
                     "timers", "usercopy", "syscall routing", "default runtime"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def make_linux_lock() -> dict:
    files = {path: {**pin, "url": "https://github.com/torvalds/linux/blob/" + LINUX_COMMIT
                   + "/" + pin["upstream_path"]} for path, pin in LINUX_PINS.items()}
    return {
        "schema": "heptakernel.native-linux-timeval64-values-v1-linux-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT, "files": files,
        "source_functions": ["ns_to_kernel_old_timeval", "ns_to_timespec64"],
        "source_ranges": {
            "kernel/time/time.c": {"ns_to_kernel_old_timeval": [482, 492],
                                   "ns_to_timespec64": [535, 555]},
        },
        "scope": "supplied signed64 nanoseconds to x86-64 LP64 __kernel_old_timeval values only",
        "complete_reference_files": True, "clock_syscall_statuses_changed": False,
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
    return {
        "status": "SOURCE_BOUND", "source": identity(generated[SOURCE]),
        "abi": identity(generated[ABI]), "linux_lock": identity(generated[LINUX_LOCK]),
        "counts": json.loads(generated[ABI])["authorship"]["counts"],
        "hia_compilers": 0, "native_subject_calls": 0, "guests": 0,
    }


def write(root: Path) -> None:
    generated = outputs(root)
    for relative, raw in generated.items():
        target = root / relative
        if target.exists() and target.read_bytes() != raw:
            raise ValueError("refuse overwrite: " + relative)
    for relative, raw in generated.items():
        target = root / relative
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)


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
        write(root)
    print(json.dumps(check(root), sort_keys=True))


if __name__ == "__main__":
    main()
