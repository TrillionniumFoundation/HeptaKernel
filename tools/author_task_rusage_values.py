#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically author/check the owned-buffer rusage value core.

This program emits text. It does not invoke a compiler, load HIA, call a Linux
reference, sample resource usage, or provide task/accounting authority.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

EXPORTS = (
    "native_task_rusage_normalize_sample",
    "native_task_rusage_merge",
    "native_task_rusage_snapshot",
)
FUNCTIONS = EXPORTS + ("rr_valid", "rr_time_seconds", "rr_time_microseconds",
                       "rr_read64", "rr_write64")
INVALID = (1 << 64) - 22
RAW_FIELDS = (
    ("utime_ns", 16), ("stime_ns", 24), ("maxrss_pages", 32),
    ("minflt", 40), ("majflt", 48), ("inblock", 56),
    ("oublock", 64), ("nvcsw", 72), ("nivcsw", 80),
)

class Function:
    def __init__(self, name, params, result="u64", effects=("read", "write", "trap")):
        self.lines = [
            "fn " + name + "(" + self.signature(params) + ") -> (" + result
            + ") effects(" + ",".join(effects) + ") entry(start)"
        ]
        self.counter = 0
        self.block("start", params)

    @staticmethod
    def signature(params):
        return ",".join(name + ":" + typ for name, typ in params)

    def block(self, name, params=()):
        self.lines.append("block " + name + "(" + self.signature(params) + ")")

    def op(self, name, typ, args=(), attrs=None):
        self.counter += 1
        value = "v" + str(self.counter)
        line = "  " + value + ":" + typ + " = " + name + "(" + ",".join(args) + ")"
        if attrs is not None:
            line += " " + json.dumps(attrs, separators=(",", ":"), sort_keys=True)
        self.lines.append(line)
        return value

    def const(self, value, typ="u64"):
        return self.op("const", typ, attrs={"value": value})

    def call(self, name, typ, *args):
        return self.op("call", typ, args, {"function": name})

    def read(self, root, offset):
        return self.call("rr_read64", "u64", root, self.const(offset))

    def write(self, root, offset, value):
        return self.call("rr_write64", "u32", root, self.const(offset), value)

    def all(self, values):
        result = self.const(True, "bool")
        for value in values:
            result = self.op("bool.and", "bool", (result, value))
        return result

    def branch(self, condition, yes, yes_args, no, no_args=()):
        self.lines.append("  branch " + condition + " " + yes + "(" + ",".join(yes_args)
                          + ") " + no + "(" + ",".join(no_args) + ")")

    def ret(self, value):
        self.lines.append("  ret(" + value + ")")

    def invalid(self):
        self.block("invalid")
        self.ret(self.const(INVALID))

    def finish(self):
        return "\n".join(self.lines + ["end"]) + "\n"

def shape(fn, roots, wanted):
    checks = []
    for (name, _), size in zip(roots, wanted, strict=True):
        actual = fn.op("buffer.len", "usize", (name,))
        checks.append(fn.op("compare.eq", "bool", (actual, fn.const(size, "usize"))))
    fn.branch(fn.all(checks), "valid", tuple(name for name, _ in roots), "invalid")

def valid_page(fn, page):
    low = fn.op("compare.le", "bool", (fn.const(10), page))
    high = fn.op("compare.lt", "bool", (page, fn.const(64)))
    return fn.all((low, high))

def normalize():
    f = Function(EXPORTS[0], (("start_sample", "readbuf"), ("start_out", "mutbuf")))
    shape(f, (("start_sample", "readbuf"), ("start_out", "mutbuf")), (96, 88))
    f.block("valid", (("valid_sample", "readbuf"), ("valid_out", "mutbuf")))
    version = f.read("valid_sample", 0)
    page = f.read("valid_sample", 8)
    enabled = f.read("valid_sample", 16)
    checks = (
        f.op("compare.eq", "bool", (version, f.const(1))),
        valid_page(f, page),
        f.op("compare.le", "bool", (enabled, f.const(1))),
    )
    f.branch(f.all(checks), "write", ("valid_sample", "valid_out"), "invalid")
    f.block("write", (("write_sample", "readbuf"), ("write_out", "mutbuf")))
    page = f.read("write_sample", 8)
    enabled = f.read("write_sample", 16)
    active = f.op("compare.eq", "bool", (enabled, f.const(1)))
    values = {}
    for name, offset in RAW_FIELDS:
        incoming = f.read("write_sample", offset + 8)
        if name in ("inblock", "oublock"):
            blocks = f.op("int.shr.checked", "u64", (incoming, f.const(9)))
            incoming = f.op("select", "u64", (active, blocks, f.const(0)))
        values[offset] = incoming
    f.write("write_out", 8, page)
    for _, offset in RAW_FIELDS:
        f.write("write_out", offset, values[offset])
    f.write("write_out", 0, f.const(1))
    f.ret(f.const(0))
    f.invalid()
    return f.finish()

def merge():
    f = Function(EXPORTS[1], (("start_left", "readbuf"), ("start_right", "readbuf"),
                              ("start_out", "mutbuf")))
    shape(f, (("start_left", "readbuf"), ("start_right", "readbuf"),
              ("start_out", "mutbuf")), (88, 88, 88))
    f.block("valid", (("valid_left", "readbuf"), ("valid_right", "readbuf"),
                      ("valid_out", "mutbuf")))
    a = f.call("rr_valid", "bool", "valid_left")
    b = f.call("rr_valid", "bool", "valid_right")
    pa = f.read("valid_left", 8)
    pb = f.read("valid_right", 8)
    same = f.op("compare.eq", "bool", (pa, pb))
    f.branch(f.all((a, b, same)), "write", ("valid_left", "valid_right", "valid_out"), "invalid")
    f.block("write", (("write_left", "readbuf"), ("write_right", "readbuf"),
                      ("write_out", "mutbuf")))
    values = {}
    for name, offset in RAW_FIELDS:
        a = f.read("write_left", offset)
        b = f.read("write_right", offset)
        if name == "maxrss_pages":
            smaller = f.op("compare.lt", "bool", (a, b))
            value = f.op("select", "u64", (smaller, b, a))
        else:
            value = f.op("int.add.wrap", "u64", (a, b))
        values[offset] = value
    page = f.read("write_left", 8)
    f.write("write_out", 8, page)
    for _, offset in RAW_FIELDS:
        f.write("write_out", offset, values[offset])
    f.write("write_out", 0, f.const(1))
    f.ret(f.const(0))
    f.invalid()
    return f.finish()

def snapshot():
    f = Function(EXPORTS[2], (("start_raw", "readbuf"), ("start_out", "mutbuf")))
    shape(f, (("start_raw", "readbuf"), ("start_out", "mutbuf")), (88, 144))
    f.block("valid", (("valid_raw", "readbuf"), ("valid_out", "mutbuf")))
    ok = f.call("rr_valid", "bool", "valid_raw")
    f.branch(ok, "write", ("valid_raw", "valid_out"), "invalid")
    f.block("write", (("write_raw", "readbuf"), ("write_out", "mutbuf")))
    raw = {name: f.read("write_raw", offset) for name, offset in RAW_FIELDS}
    page = f.read("write_raw", 8)
    shift = f.op("int.sub.wrap", "u64", (page, f.const(10)))
    scale = f.op("int.shl.checked", "u64", (f.const(1), shift))
    peak = f.op("int.mul.wrap", "u64", (raw["maxrss_pages"], scale))
    zero = f.const(0)
    words = (
        f.call("rr_time_seconds", "u64", raw["utime_ns"]),
        f.call("rr_time_microseconds", "u64", raw["utime_ns"]),
        f.call("rr_time_seconds", "u64", raw["stime_ns"]),
        f.call("rr_time_microseconds", "u64", raw["stime_ns"]),
        peak, zero, zero, zero, raw["minflt"], raw["majflt"], zero,
        raw["inblock"], raw["oublock"], zero, zero, zero, raw["nvcsw"], raw["nivcsw"],
    )
    for index, value in enumerate(words):
        f.write("write_out", index * 8, value)
    f.ret(f.const(0))
    f.invalid()
    return f.finish()

def record_valid():
    f = Function("rr_valid", (("start_raw", "readbuf"),), "bool", ("read", "trap"))
    n = f.op("buffer.len", "usize", ("start_raw",))
    ok = f.op("compare.eq", "bool", (n, f.const(88, "usize")))
    f.branch(ok, "check", ("start_raw",), "bad")
    f.block("check", (("check_raw", "readbuf"),))
    version = f.read("check_raw", 0)
    page = f.read("check_raw", 8)
    f.ret(f.all((f.op("compare.eq", "bool", (version, f.const(1))), valid_page(f, page))))
    f.block("bad")
    f.ret(f.const(False, "bool"))
    return f.finish()

def time_part(microseconds):
    name = "rr_time_microseconds" if microseconds else "rr_time_seconds"
    f = Function(name, (("start_ns", "u64"),), "u64", ("trap",))
    nonnegative = f.op("compare.lt", "bool", ("start_ns", f.const(1 << 63)))
    f.branch(nonnegative, "positive", ("start_ns",), "negative", ("start_ns",))
    f.block("positive", (("positive_ns", "u64"),))
    if microseconds:
        rem = f.op("int.rem.checked", "u64", ("positive_ns", f.const(1000000000)))
        value = f.op("int.div.checked", "u64", (rem, f.const(1000)))
    else:
        value = f.op("int.div.checked", "u64", ("positive_ns", f.const(1000000000)))
    f.ret(value)
    f.block("negative", (("negative_ns", "u64"),))
    magnitude_minus_one = f.op("bit.not", "u64", ("negative_ns",))
    if microseconds:
        rem = f.op("int.rem.checked", "u64", (magnitude_minus_one, f.const(1000000000)))
        nanos = f.op("int.sub.wrap", "u64", (f.const(999999999), rem))
        value = f.op("int.div.checked", "u64", (nanos, f.const(1000)))
    else:
        quotient = f.op("int.div.checked", "u64", (magnitude_minus_one, f.const(1000000000)))
        value = f.op("bit.not", "u64", (quotient,))
    f.ret(value)
    return f.finish()

HELPERS = r"""fn rr_read64(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
block start(start_bytes:readbuf,start_at:u64)
  start_zero:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,start_zero,start_zero)
block loop(loop_bytes:readbuf,loop_at:u64,loop_i:u64,loop_value:u64)
  loop_eight:u64 = const() {"value":8}
  loop_more:bool = compare.lt(loop_i,loop_eight)
  branch loop_more byte(loop_bytes,loop_at,loop_i,loop_value) done(loop_value)
block byte(byte_bytes:readbuf,byte_at:u64,byte_i:u64,byte_value:u64)
  byte_offset:u64 = int.add.wrap(byte_at,byte_i)
  byte_index:usize = int.cast(byte_offset) {"mode":"wrap"}
  byte_loaded:u8 = buffer.load(byte_bytes,byte_index)
  byte_wide:u64 = int.cast(byte_loaded) {"mode":"wrap"}
  byte_eight:u64 = const() {"value":8}
  byte_shift:u64 = int.mul.wrap(byte_i,byte_eight)
  byte_part:u64 = int.shl.checked(byte_wide,byte_shift)
  byte_combined:u64 = bit.or(byte_value,byte_part)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_i,byte_one)
  jump loop(byte_bytes,byte_at,byte_next,byte_combined)
block done(done_value:u64)
  ret(done_value)
end
fn rr_write64(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)
block start(start_bytes:mutbuf,start_at:u64,start_value:u64)
  start_zero:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,start_value,start_zero)
block loop(loop_bytes:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)
  loop_eight:u64 = const() {"value":8}
  loop_more:bool = compare.lt(loop_i,loop_eight)
  branch loop_more byte(loop_bytes,loop_at,loop_value,loop_i) done()
block byte(byte_bytes:mutbuf,byte_at:u64,byte_value:u64,byte_i:u64)
  byte_offset:u64 = int.add.wrap(byte_at,byte_i)
  byte_index:usize = int.cast(byte_offset) {"mode":"wrap"}
  byte_eight:u64 = const() {"value":8}
  byte_shift:u64 = int.mul.wrap(byte_i,byte_eight)
  byte_shifted:u64 = int.shr.checked(byte_value,byte_shift)
  byte_narrow:u8 = int.cast(byte_shifted) {"mode":"wrap"}
  _ = buffer.store(byte_bytes,byte_index,byte_narrow)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_i,byte_one)
  jump loop(byte_bytes,byte_at,byte_value,byte_next)
block done()
  done_zero:u32 = const() {"value":0}
  ret(done_zero)
end
"""

def render():
    return (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + ",".join(EXPORTS) + ")\n"
        + normalize() + merge() + snapshot() + record_valid()
        + time_part(False) + time_part(True) + HELPERS
    )

def main():
    if not __debug__ or sys.flags.optimize:
        raise SystemExit("Author requires ordinary assertions-enabled Python")
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    data = render().encode("ascii")
    if args.write_to:
        args.write_to.parent.mkdir(parents=True, exist_ok=True)
        with args.write_to.open("xb") as stream:
            stream.write(data)
        assert args.write_to.read_bytes() == data
    else:
        assert args.check.read_bytes() == data, "Source differs from deterministic author"
    print(json.dumps({
        "status": "SOURCE_TEXT_MATCH", "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "exports": list(EXPORTS),
        "functions": list(FUNCTIONS), "HIA_executed": False,
        "native_executed": False, "compiler_invocations": 0,
    }, sort_keys=True))

if __name__ == "__main__":
    main()
