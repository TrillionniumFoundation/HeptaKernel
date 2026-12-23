#!/usr/bin/env python3
"""Deterministically author Linux mktime64 with its complete u32 semantics."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_calendar64_values_v1.hepta"
ABI = "compatibility/native-linux-calendar64-values-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-calendar64-values-v1-linux-source-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
COMPILER_PIN = "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
EXPORTS = ("native_linux_mktime64_v1",)
DIVISORS = {"lcal64_div_100_v1": 100, "lcal64_div_400_v1": 400, "lcal64_div_12_v1": 12}
LINUX_PINS = {
    "tests/linux_reference/time64_locked/include/linux/time64.h": {
        "bytes": 4793,
        "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
        "upstream_path": "include/linux/time64.h",
    },
    "tests/linux_reference/time64_locked/kernel/time/time.c": {
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
        "upstream_path": "kernel/time/time.c",
    },
}

CONVERSION = '''fn native_linux_mktime64_v1(year:u64,month:u64,day:u64,hour:u64,minute:u64,second:u64) -> (u64) effects(trap) entry(start)
block start(year:u64,month:u64,day:u64,hour:u64,minute:u64,second:u64)
  input_mask:u64 = const() {"value":4294967295}
  year32:u64 = bit.and(year,input_mask)
  month32:u64 = bit.and(month,input_mask)
  day32:u64 = bit.and(day,input_mask)
  hour32:u64 = bit.and(hour,input_mask)
  minute32:u64 = bit.and(minute,input_mask)
  second32:u64 = bit.and(second,input_mask)
  month_offset:u64 = const() {"value":2}
  shifted_month_raw:u64 = int.sub.wrap(month32,month_offset)
  shifted_month:u64 = bit.and(shifted_month_raw,input_mask)
  zero:u64 = const() {"value":0}
  sign_bit32:u64 = const() {"value":2147483648}
  month_zero:bool = compare.eq(shifted_month,zero)
  month_negative:bool = compare.ge(shifted_month,sign_bit32)
  adjust_month:bool = bool.or(month_zero,month_negative)
  branch adjust_month adjust(year32,shifted_month,day32,hour32,minute32,second32) calculate(year32,shifted_month,day32,hour32,minute32,second32)
block adjust(adjust_year:u64,adjust_month_value:u64,adjust_day:u64,adjust_hour:u64,adjust_minute:u64,adjust_second:u64)
  adjust_mask:u64 = const() {"value":4294967295}
  twelve:u64 = const() {"value":12}
  one:u64 = const() {"value":1}
  later_month_raw:u64 = int.add.wrap(adjust_month_value,twelve)
  later_month:u64 = bit.and(later_month_raw,adjust_mask)
  earlier_year_raw:u64 = int.sub.wrap(adjust_year,one)
  earlier_year:u64 = bit.and(earlier_year_raw,adjust_mask)
  jump calculate(earlier_year,later_month,adjust_day,adjust_hour,adjust_minute,adjust_second)
block calculate(calc_year:u64,calc_month:u64,calc_day:u64,calc_hour:u64,calc_minute:u64,calc_second:u64)
  calc_mask:u64 = const() {"value":4294967295}
  two:u64 = const() {"value":2}
  month_factor:u64 = const() {"value":367}
  year_factor:u64 = const() {"value":365}
  epoch_offset:u64 = const() {"value":719499}
  hours_per_day:u64 = const() {"value":24}
  sixty:u64 = const() {"value":60}
  quarter_year:u64 = int.shr.checked(calc_year,two)
  century_year:u64 = call(calc_year) {"function":"lcal64_div_100_v1"}
  cycle_year:u64 = call(calc_year) {"function":"lcal64_div_400_v1"}
  month_product_raw:u64 = int.mul.wrap(month_factor,calc_month)
  month_product:u64 = bit.and(month_product_raw,calc_mask)
  month_days:u64 = call(month_product) {"function":"lcal64_div_12_v1"}
  leap_difference_raw:u64 = int.sub.wrap(quarter_year,century_year)
  leap_difference:u64 = bit.and(leap_difference_raw,calc_mask)
  leap_sum_raw:u64 = int.add.wrap(leap_difference,cycle_year)
  leap_sum:u64 = bit.and(leap_sum_raw,calc_mask)
  month_sum_raw:u64 = int.add.wrap(leap_sum,month_days)
  month_sum:u64 = bit.and(month_sum_raw,calc_mask)
  calendar_sum_raw:u64 = int.add.wrap(month_sum,calc_day)
  calendar_sum:u64 = bit.and(calendar_sum_raw,calc_mask)
  year_days_raw:u64 = int.mul.wrap(calc_year,year_factor)
  year_days:u64 = bit.and(year_days_raw,calc_mask)
  absolute_days:u64 = int.add.wrap(calendar_sum,year_days)
  epoch_days:u64 = int.sub.wrap(absolute_days,epoch_offset)
  midnight_hours:u64 = int.mul.wrap(epoch_days,hours_per_day)
  full_hours:u64 = int.add.wrap(midnight_hours,calc_hour)
  hour_minutes:u64 = int.mul.wrap(full_hours,sixty)
  full_minutes:u64 = int.add.wrap(hour_minutes,calc_minute)
  minute_seconds:u64 = int.mul.wrap(full_minutes,sixty)
  full_seconds:u64 = int.add.wrap(minute_seconds,calc_second)
  ret(full_seconds)
end
'''

DIVISION = '''fn FUNCTION(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  bit_count:u64 = const() {"value":32}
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
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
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
    pieces = ["hia-asm.v1 " + PROFILE + " selfhost_elf\n",
              "exports(" + ",".join(EXPORTS) + ")\n", CONVERSION]
    pieces.extend(DIVISION.replace("FUNCTION", function).replace("DIVISOR", str(divisor))
                  for function, divisor in DIVISORS.items())
    source = "".join(pieces).encode("utf-8")
    actual = functions(source.decode("utf-8"))
    if set(actual) != set(EXPORTS) | set(DIVISORS):
        raise ValueError("unexpected calendar function set")
    callees = set(re.findall(rb'\{"function":"([A-Za-z0-9_]+)"\}', source))
    if callees != {name.encode("ascii") for name in DIVISORS}:
        raise ValueError("component must be closed without imports")
    counts = {
        "functions": len(actual), "blocks": len(re.findall(rb"^block ", source, re.M)),
        "instructions": len(re.findall(rb"^  ", source, re.M)),
    }
    for kind, limit in compiler["link_payload_limits"].items():
        if counts[kind] > limit:
            raise ValueError("ordinary compiler capacity exceeded: " + kind)
    return source, {
        "counts": counts, "new_function_count": len(actual),
        "division_iterations": {name: 32 for name in DIVISORS},
        "checked_shifts_per_public_call": 97,
        "buffer_operations": 0, "new_python_machine_codegen": False,
    }


def make_abi(source: bytes, proof: dict) -> dict:
    return {
        "schema": "heptakernel.native-linux-calendar64-values-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(source),
        "author": "tools/author_linux_calendar64_values_v1.py", "profile": PROFILE,
        "compiler_lock": COMPILER_LOCK, "compiler_lock_sha256": COMPILER_PIN,
        "exports": [{
            "name": EXPORTS[0],
            "parameters": ["year:u64", "month:u64", "day:u64", "hour:u64", "minute:u64", "second:u64"],
            "parameter_codes": [1, 1, 1, 1, 1, 1], "result": "u64", "result_code": 1,
            "effects": ["trap"], "effect_mask": 8,
            "scalar_register_words": 6, "metadata_contract": 1,
        }],
        "imports": [], "import_count": 0, "export_count": 1, "metadata_contract": 1,
        "authorship": proof,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "input_normalization": {
            "domain": "all six raw u64 words", "c_parameter_type": "unsigned int",
            "c_parameter_bits": 32, "per_argument_mask": 4294967295,
            "high_32_bits_ignored_for_every_argument": True,
        },
        "returns": {
            "kind": "signed64 seconds as a direct u64 two's-complement data word",
            "is_status": False, "errno_adapter": False, "saturates": False,
            "all_raw_u64_inputs_defined": True,
            "conservative_signed64_bounds": [-62164713600, 757832059129395],
            "bounds_claim_attainable_endpoints": False,
        },
        "operations": {EXPORTS[0]: {
            "linux_function": "mktime64", "buffer_parameters": 0,
            "month_transform": "mon=(month-2)&U32; if mon==0 or mon>=2^31: mon=(mon+12)&U32; year=(year-1)&U32",
            "unsigned_group": "(year/4-year/100+year/400+((367*mon)&U32)/12+day)&U32",
            "separate_year_product": "(year*365)&U32",
            "signed_chain": "((((signed64(unsigned_group)+separate_year_product-719499)*24+hour)*60+minute)*60+second)",
            "normal_dates": "Gregorian input under the pinned arithmetic domain",
            "leap_second_60": "same Unix second as the following minute",
            "hour_24": "24:00:00 is midnight of the following day",
            "nonnormal_input": "exact pinned C integer operations; no ideal-calendar extension or validation",
        }},
        "integer_contract": [
            "Normalize all six arguments to the low 32 bits before any calendar arithmetic.",
            "Preserve unsigned32 wrap for the month transform, year decrement and all operations before the cast.",
            "Preserve unsigned32 367*mon before division and unsigned32 year*365 as a separate product.",
            "Zero-extend the parenthesized unsigned32 group to signed64 before adding the separate year product.",
            "Evaluate the hours, minutes and seconds chain as bounded signed64 arithmetic.",
            "Return signed time data directly; negative values equal to errno numbers remain time data.",
        ],
        "excluded": ["timezone and daylight-saving conversion", "date validity checking", "leap-second tables",
                     "clock reads", "clock setting", "timekeeping", "timers", "usercopy",
                     "syscall routing", "default runtime"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def make_linux_lock() -> dict:
    files = {path: {**pin, "url": "https://github.com/torvalds/linux/blob/" + LINUX_COMMIT
                   + "/" + pin["upstream_path"]} for path, pin in LINUX_PINS.items()}
    return {
        "schema": "heptakernel.native-linux-calendar64-values-v1-linux-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT, "files": files,
        "source_functions": ["mktime64"],
        "source_ranges": {"kernel/time/time.c": {"mktime64": [461, 480]}},
        "scope": "supplied low32 calendar fields to exact pinned mktime64 signed64 seconds",
        "complete_reference_files": True, "clock_syscall_statuses_changed": False,
        "signed_int_cast": "32-bit two's-complement sign interpretation for the month branch",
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
