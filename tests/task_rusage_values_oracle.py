#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure numeric/byte oracle for task_rusage_values; never executes HIA or C.

The model uses Python's signed Euclidean divmod for time normalization. It is
independent of the HIA unsigned complement/division lowering. Passing these
fixtures is not compiler, native, task-accounting, or syscall qualification.
"""
from __future__ import annotations
import argparse
import dataclasses
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

MASK = (1 << 64) - 1
INVALID = (1 << 64) - 22
NSEC = 1000000000
ZERO_RUSAGE_WORDS = (5, 6, 7, 10, 13, 14, 15)
VALUE_FIELDS = ("utime_ns", "stime_ns", "maxrss_pages", "minflt", "majflt",
                "inblock", "oublock", "nvcsw", "nivcsw")
SUM_FIELDS = tuple(name for name in VALUE_FIELDS if name != "maxrss_pages")

class InvalidRecord(ValueError):
    pass

@dataclasses.dataclass(frozen=True)
class Values:
    page_shift: int
    utime_ns: int = 0
    stime_ns: int = 0
    maxrss_pages: int = 0
    minflt: int = 0
    majflt: int = 0
    inblock: int = 0
    oublock: int = 0
    nvcsw: int = 0
    nivcsw: int = 0

    def __post_init__(self):
        if type(self.page_shift) is not int or not 10 <= self.page_shift < 64:
            raise InvalidRecord("page shift outside the numeric contract")
        for name in VALUE_FIELDS:
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= MASK:
                raise InvalidRecord("not an unsigned 64-bit counter: " + name)

    def bytes(self):
        return struct.pack("<11Q", 1, self.page_shift,
                           *(getattr(self, name) for name in VALUE_FIELDS))

def unpack_words(raw, count):
    if type(raw) is not bytes or len(raw) != count * 8:
        raise InvalidRecord("wrong owned-value fixture shape")
    return struct.unpack("<" + str(count) + "Q", raw)

def parse_raw(raw):
    version, page, *values = unpack_words(raw, 11)
    if version != 1:
        raise InvalidRecord("wrong record version")
    return Values(page, **dict(zip(VALUE_FIELDS, values, strict=True)))

def normalize_sample(sample):
    version, page, enabled, user, system, peak, minor, major, read, written, voluntary, involuntary = unpack_words(sample, 12)
    if version != 1 or enabled not in (0, 1):
        raise InvalidRecord("sample version/config flag")
    return Values(page, user, system, peak, minor, major,
                  read // 512 if enabled else 0,
                  written // 512 if enabled else 0,
                  voluntary, involuntary).bytes()

def merge_raw(left, right):
    a, b = parse_raw(left), parse_raw(right)
    if a.page_shift != b.page_shift:
        raise InvalidRecord("different page-size units")
    combined = {name: (getattr(a, name) + getattr(b, name)) & MASK for name in SUM_FIELDS}
    combined["maxrss_pages"] = max(a.maxrss_pages, b.maxrss_pages)
    return Values(a.page_shift, **combined).bytes()

def signed_timeval(ns_bits):
    if type(ns_bits) is not int or not 0 <= ns_bits <= MASK:
        raise InvalidRecord("time is not a complete u64 bit pattern")
    signed = ns_bits if ns_bits < (1 << 63) else ns_bits - (1 << 64)
    seconds, nanos = divmod(signed, NSEC)
    return seconds, nanos // 1000

def snapshot_raw(raw):
    a = parse_raw(raw)
    user_s, user_us = signed_timeval(a.utime_ns)
    system_s, system_us = signed_timeval(a.stime_ns)
    rss_kib = (a.maxrss_pages * ((1 << a.page_shift) // 1024)) & MASK
    words = (user_s & MASK, user_us, system_s & MASK, system_us,
             rss_kib, 0, 0, 0, a.minflt, a.majflt, 0, a.inblock, a.oublock,
             0, 0, 0, a.nvcsw, a.nivcsw)
    return struct.pack("<18Q", *words)

def into(operation, arguments, out):
    """Model ordinary owned output bytes and all-or-unchanged refusal."""
    target = 144 if operation == "snapshot" else 88
    if type(out) is not bytearray or len(out) != target:
        return INVALID
    try:
        if operation == "normalize":
            result = normalize_sample(*arguments)
        elif operation == "merge":
            result = merge_raw(*arguments)
        elif operation == "snapshot":
            result = snapshot_raw(*arguments)
        else:
            raise ValueError("unknown test operation")
    except InvalidRecord:
        return INVALID
    assert len(result) == target
    out[:] = result
    return 0

def make_sample(page=12, enabled=1, version=1, **values):
    names = ("utime_ns", "stime_ns", "maxrss_pages", "minflt", "majflt",
             "read_bytes", "write_bytes", "nvcsw", "nivcsw")
    assert set(values) <= set(names)
    return struct.pack("<12Q", version, page, enabled, *(values.get(name, 0) for name in names))

def self_test():
    rows = []
    def check(name, condition, **details):
        assert condition, (name, details)
        rows.append(dict(name=name, status="PASS", **details))

    a = parse_raw(normalize_sample(make_sample(
        utime_ns=3000001234, stime_ns=6000001999, maxrss_pages=17,
        minflt=3, majflt=5, read_bytes=1025, write_bytes=1535, nvcsw=7, nivcsw=11)))
    expected = (3, 1, 6, 1, 68, 0, 0, 0, 3, 5, 0, 2, 2, 0, 0, 0, 7, 11)
    check("explicit_all_fields_and_x86_64_offsets", unpack_words(snapshot_raw(a.bytes()), 18) == expected,
          expected_words=list(expected))
    check("zero_input_produces_zero_uapi", snapshot_raw(Values(12).bytes()) == bytes(144))

    cases = [
        (0, 0, 0), (1, 0, 0), (999, 0, 0), (1000, 0, 1),
        (999999999, 0, 999999), (1000000000, 1, 0), (1000000999, 1, 0),
        (MASK, -1, 999999), (MASK-998, -1, 999999),
        (MASK-999, -1, 999999), (MASK-1000, -1, 999998),
        ((1 << 64)-1000000000, -1, 0), ((1 << 64)-1000000001, -2, 999999),
        ((1 << 63)-1, 9223372036, 854775), (1 << 63, -9223372037, 145224),
    ]
    for bits, seconds, microseconds in cases:
        result = signed_timeval(bits)
        check("hand_time_boundary_" + str(bits), result == (seconds, microseconds),
              ns_bits=bits, expected_seconds=seconds, expected_microseconds=microseconds)
        words = struct.unpack("<18q", snapshot_raw(Values(12, utime_ns=bits, stime_ns=bits).bytes()))
        check("signed_output_bytes_" + str(bits),
              words[:4] == (seconds, microseconds, seconds, microseconds))

    for name in ("utime_ns", "stime_ns"):
        left = Values(12, **{name: 999}).bytes()
        right = Values(12, **{name: 1}).bytes()
        merged = parse_raw(merge_raw(left, right))
        check("ns_sum_before_microsecond_projection_" + name,
              signed_timeval(getattr(merged, name)) == (0, 1)
              and sum(signed_timeval(getattr(parse_raw(item), name))[1] for item in (left, right)) == 0)

    for enabled in (0, 1):
        raw = parse_raw(normalize_sample(make_sample(enabled=enabled, read_bytes=MASK, write_bytes=MASK)))
        check("per_task_io_config_" + str(enabled),
              raw.inblock == raw.oublock == (MASK // 512 if enabled else 0))
    for read_a, read_b in ((511, 511), (1023, 1), (0, 512), (512, 512)):
        left = normalize_sample(make_sample(read_bytes=read_a, write_bytes=read_b))
        right = normalize_sample(make_sample(read_bytes=read_b, write_bytes=read_a))
        merged = parse_raw(merge_raw(left, right))
        check("per_task_io_rounding_" + str(read_a) + "_" + str(read_b),
              merged.inblock == merged.oublock == read_a // 512 + read_b // 512,
              sum_of_task_blocks=merged.inblock, incorrect_aggregate_bytes_blocks=(read_a+read_b)//512)

    merged = parse_raw(merge_raw(Values(12, maxrss_pages=100).bytes(), Values(12, maxrss_pages=250).bytes()))
    check("peak_is_max_not_sum", merged.maxrss_pages == 250)
    rss_wrap = merge_raw(Values(12, maxrss_pages=(1 << 62)-1).bytes(),
                        Values(12, maxrss_pages=1 << 62).bytes())
    check("peak_max_before_unsigned_kib_multiply",
          unpack_words(snapshot_raw(rss_wrap), 18)[4] == 0
          and unpack_words(snapshot_raw(Values(12, maxrss_pages=(1 << 62)-1).bytes()), 18)[4] == MASK-3)
    for shift in (10, 12, 16, 63):
        result = unpack_words(snapshot_raw(Values(shift, maxrss_pages=3).bytes()), 18)[4]
        check("explicit_page_shift_" + str(shift), result == (3 * (1 << (shift-10))) & MASK)

    for name in SUM_FIELDS:
        merged = parse_raw(merge_raw(Values(12, **{name:MASK}).bytes(), Values(12, **{name:1}).bytes()))
        check("u64_wrap_" + name, getattr(merged, name) == 0)
    wrapped = parse_raw(merge_raw(Values(12, utime_ns=(1 << 63)-1).bytes(), Values(12, utime_ns=1).bytes()))
    check("signed_time_boundary_after_unsigned_sum",
          signed_timeval(wrapped.utime_ns) == (-9223372037,145224))
    raw = Values(12, utime_ns=4, minflt=5, maxrss_pages=9).bytes()
    duplicate = parse_raw(merge_raw(raw, raw))
    check("merge_is_not_duplicate_detection", duplicate.utime_ns == 8 and duplicate.minflt == 10
          and duplicate.maxrss_pages == 9)

    invalid_samples = [("version_"+str(v), make_sample(version=v)) for v in (0,2,MASK)]
    invalid_samples += [("page_"+str(p),make_sample(page=p)) for p in (0,9,64,MASK)]
    invalid_samples += [("config_"+str(v),make_sample(enabled=v)) for v in (2,MASK)]
    invalid_samples += [("sample_size_"+str(n), bytes(n)) for n in (0,95,97)]
    for name, sample in invalid_samples:
        out = bytearray(b"\xa5"*88); before=bytes(out)
        check("normalize_refusal_unchanged_" + name, into("normalize",(sample,),out)==INVALID and bytes(out)==before)
    for index, value in ((0,0),(0,2),(0,MASK),(1,9),(1,64),(1,MASK)):
        words=list(unpack_words(raw,11));words[index]=value;bad=struct.pack("<11Q",*words)
        for operation, arguments, length in (
            ("snapshot",(bad,),144),("merge",(bad,raw),88),("merge",(raw,bad),88)):
            out=bytearray(b"\xa5"*length);before=bytes(out)
            check(operation+"_bad_word_"+str(index)+"_"+str(value)+"_"+str(arguments[0]==bad),
                  into(operation,arguments,out)==INVALID and bytes(out)==before)
    for left, right in ((Values(10).bytes(),Values(12).bytes()),(Values(63).bytes(),Values(10).bytes())):
        out=bytearray(b"\xa5"*88);before=bytes(out)
        check("different_page_units_refuse_"+str(unpack_words(left,11)[1]),
              into("merge",(left,right),out)==INVALID and bytes(out)==before)
    for operation, arguments, expected in (("normalize",(make_sample(),),88),("merge",(raw,raw),88),("snapshot",(raw,),144)):
        for size in (0,expected-1,expected+1):
            out=bytearray(b"\xa5"*size);before=bytes(out)
            check(operation+"_output_shape_"+str(size),into(operation,arguments,out)==INVALID and bytes(out)==before)
    for size in (0,87,89):
        bad=bytes(size)
        for operation, arguments, expected in (("snapshot",(bad,),144),("merge",(bad,raw),88),("merge",(raw,bad),88)):
            out=bytearray(b"\xa5"*expected);before=bytes(out)
            check(operation+"_input_shape_"+str(size)+"_"+str(arguments[0]==bad),
                  into(operation,arguments,out)==INVALID and bytes(out)==before)

    rng=random.Random(145)
    time_checks=0
    for _ in range(512):
        bits=rng.getrandbits(64)
        s,u=signed_timeval(bits)
        signed=bits if bits < (1 << 63) else bits-(1 << 64)
        # Directly translated negative branch of pinned ns_to_timespec64,
        # compared against the independent signed-divmod model above.
        if signed >= 0:
            q,rem=divmod(bits,NSEC);kernel=(q,rem//1000)
        else:
            q,rem=divmod(-signed-1,NSEC);kernel=(-q-1,(NSEC-rem-1)//1000)
        assert (s,u)==kernel
        assert 0<=u<1000000 and s*NSEC+u*1000<=signed<s*NSEC+(u+1)*1000
        time_checks+=1
    check("full_u64_random_time_values",time_checks==512,seed=145,values=time_checks)
    algebra_checks=0
    for _ in range(128):
        group=[Values(12,**{name:rng.getrandbits(64) for name in VALUE_FIELDS}).bytes() for _ in range(3)]
        a,b,c=group
        assert merge_raw(a,b)==merge_raw(b,a)
        assert merge_raw(merge_raw(a,b),c)==merge_raw(a,merge_raw(b,c))
        assert merge_raw(a,Values(12).bytes())==a
        projected=unpack_words(snapshot_raw(merge_raw(a,b)),18)
        assert all(projected[i]==0 for i in ZERO_RUSAGE_WORDS)
        algebra_checks+=1
    check("merge_commutative_associative_zero_identity",algebra_checks==128,seed=145,triples=algebra_checks)

    return dict(schema="heptakernel.task-rusage-values-pure-data-oracle.v1",
                status="PURE_DATA_ORACLE_PASS_HIA_EXECUTION_PENDING",
                cases=rows,case_count=len(rows),random_time_values=time_checks,random_algebra_triples=algebra_checks,
                HIA_compiler_invocations=0,HIA_executions=0,C_compiler_invocations=0,native_entries=0,
                real_task_accounting_sampled=False,syscalls_qualified=False,
                source_oracle_agreement_claim="Static source review remains necessary; no HIA execution occurred.")

def main():
    if not __debug__ or sys.flags.optimize:
        raise SystemExit("Oracle requires ordinary assertions-enabled Python")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    report=self_test()
    raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("xb") as stream:stream.write(raw)
    print(json.dumps(dict(status=report["status"],case_count=report["case_count"],
                         bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))

if __name__=="__main__":
    main()
