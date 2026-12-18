#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the ordinary externally supplied group accounting snapshot as HIA text."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Group accounting author requires Python without -O or -OO")

TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS / "author_task_rusage_values.py"
DEPENDENCY_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError("Group accounting author helper identity mismatch")
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS

EXPORT = "native_task_group_accounting_snapshot"
MASK = (1 << 64) - 1
MAX_LEAVES = MASK // 160
INVALID = MASK - 21
FIELDS = (
    ("user", 80), ("system", 88), ("runtime", 96), ("rss", 104),
    ("minflt", 112), ("majflt", 120), ("inblock", 128), ("oublock", 136),
    ("nvcsw", 144), ("nivcsw", 152),
)

class GroupFunction(Function):
    def read_at(self, root, at):
        return self.call("ga_read64", "u64", root, at)

    def read(self, root, at):
        return self.read_at(root, self.const(at))

    def leaf(self, root, index, at):
        base = self.op("int.mul.wrap", "u64", (index, self.const(160)))
        offset = self.op("int.add.wrap", "u64", (base, self.const(at)))
        return self.read_at(root, offset)

    def write(self, root, at, value):
        return self.call("ga_write64", "u32", root, self.const(at), value)

    def eq(self, left, right):
        return self.op("compare.eq", "bool", (left, right))

    def either(self, left, right):
        return self.op("bool.or", "bool", (left, right))

    def jump(self, target, arguments):
        self.lines.append("  jump " + target + "(" + ",".join(arguments) + ")")

def snapshot():
    roots = (("start_descriptor", "readbuf"), ("start_leaves", "readbuf"),
             ("start_public", "mutbuf"))
    f = GroupFunction(EXPORT, roots)
    fixed_shapes = f.all((
        f.eq(f.op("buffer.len", "usize", ("start_descriptor",)), f.const(64, "usize")),
        f.eq(f.op("buffer.len", "usize", ("start_public",)), f.const(128, "usize")),
    ))
    f.branch(fixed_shapes, "descriptor", tuple(name for name, _ in roots), "invalid")
    def root_block(label):
        f.block(label, tuple((label + "_" + role, kind)
            for role, kind in (("descriptor", "readbuf"), ("leaves", "readbuf"), ("public", "mutbuf"))))
    root_block("descriptor")
    d = [f.read("descriptor_descriptor", at) for at in range(0, 64, 8)]
    zero, one = f.const(0), f.const(1)
    descriptor_good = f.all((
        f.eq(d[0], one),
        f.op("compare.lt", "bool", (zero, d[1])),
        f.op("compare.le", "bool", (d[1], f.const(2147483647))),
        f.op("compare.lt", "bool", (zero, d[2])),
        f.op("compare.le", "bool", (f.const(10), d[3])),
        f.op("compare.le", "bool", (d[3], f.const(63))),
        f.op("compare.le", "bool", (d[4], one)),
        f.op("compare.le", "bool", (d[5], one)),
        f.op("compare.le", "bool", (d[6], f.const(MAX_LEAVES))),
        f.eq(d[7], zero),
    ))
    f.branch(descriptor_good, "lengths",
        ("descriptor_descriptor", "descriptor_leaves", "descriptor_public"), "invalid")
    root_block("lengths")
    count = f.read("lengths_descriptor", 48)
    required = f.op("int.mul.wrap", "u64", (count, f.const(160)))
    actual = f.op("int.cast", "u64",
        (f.op("buffer.len", "usize", ("lengths_leaves",)),), {"mode": "wrap"})
    f.branch(f.eq(actual, required), "initial",
        ("lengths_descriptor", "lengths_leaves", "lengths_public"), "invalid")
    root_block("initial")
    zero = f.const(0)
    f.jump("loop", ("initial_descriptor", "initial_leaves", "initial_public", zero) + (zero,) * len(FIELDS))
    loop_parameters = (("descriptor", "readbuf"), ("leaves", "readbuf"),
                       ("public", "mutbuf"), ("index", "u64")) + tuple((name, "u64") for name, _ in FIELDS)
    def state_block(label):
        f.block(label, tuple((label + "_" + name, kind) for name, kind in loop_parameters))
    def state_names(label):
        return tuple(label + "_" + name for name, _ in loop_parameters)
    state_block("loop")
    count = f.read("loop_descriptor", 48)
    more = f.op("compare.lt", "bool", ("loop_index", count))
    f.branch(more, "validate", state_names("loop"), "publish",
             ("loop_descriptor", "loop_public") + tuple("loop_" + name for name, _ in FIELDS))
    state_block("validate")
    canonical = f.call("ga_leaf_matches", "bool",
                       "validate_descriptor", "validate_leaves", "validate_index")
    f.branch(canonical, "unique", state_names("validate"), "invalid")
    state_block("unique")
    tid = f.leaf("unique_leaves", "unique_index", 16)
    incarnation = f.leaf("unique_leaves", "unique_index", 24)
    unique = f.call("ga_unique_prefix", "bool", "unique_leaves", "unique_index", tid, incarnation)
    f.branch(unique, "accumulate", state_names("unique"), "invalid")
    state_block("accumulate")
    values = []
    for name, offset in FIELDS:
        incoming = f.leaf("accumulate_leaves", "accumulate_index", offset)
        before = "accumulate_" + name
        if name == "rss":
            less = f.op("compare.lt", "bool", (before, incoming))
            value = f.op("select", "u64", (less, incoming, before))
        else:
            if name in ("inblock", "oublock"):
                incoming = f.op("int.shr.checked", "u64", (incoming, f.const(9)))
            value = f.op("int.add.wrap", "u64", (before, incoming))
        values.append(value)
    next_index = f.op("int.add.wrap", "u64", ("accumulate_index", f.const(1)))
    f.jump("loop", ("accumulate_descriptor", "accumulate_leaves", "accumulate_public", next_index) + tuple(values))
    f.block("publish", (("publish_descriptor", "readbuf"), ("publish_public", "mutbuf"))
        + tuple(("publish_" + name, "u64") for name, _ in FIELDS))
    mode = f.read("publish_descriptor", 40)
    page = f.read("publish_descriptor", 24)
    one, zero = f.const(1), f.const(0)
    # All validation and arithmetic have completed. No read or rejecting branch follows a store.
    words = (
        (8, mode), (16, "publish_user"), (24, "publish_system"), (32, "publish_runtime"),
        (48, page), (56, "publish_user"), (64, "publish_system"), (72, "publish_rss"),
        (80, "publish_minflt"), (88, "publish_majflt"),
        (96, "publish_inblock"), (104, "publish_oublock"),
        (112, "publish_nvcsw"), (120, "publish_nivcsw"),
        (40, one), (0, one),
    )
    for offset, value in words:
        f.write("publish_public", offset, value)
    f.ret(zero)
    f.invalid()
    return f.finish()

def leaf_matches():
    roots = (("start_descriptor", "readbuf"), ("start_leaves", "readbuf"), ("start_index", "u64"))
    f = GroupFunction("ga_leaf_matches", roots, "bool", ("read", "trap"))
    # The export proves index < count and exact 160*count bytes before this internal call.
    v = {at: f.leaf("start_leaves", "start_index", at) for at in range(0, 160, 8)}
    zero, one, two = f.const(0), f.const(1), f.const(2)
    live, sealed = f.eq(v[8], one), f.eq(v[8], two)
    advanced = f.op("compare.lt", "bool", (zero, v[48]))
    all_zero = f.all([f.eq(v[at], zero) for _, at in FIELDS])
    zero_sequence_canonical = f.all((live, all_zero))
    io_zero = f.all((f.eq(v[128], zero), f.eq(v[136], zero)))
    checks = [
        f.eq(v[0], one),
        f.op("compare.lt", "bool", (zero, v[16])),
        f.op("compare.le", "bool", (v[16], f.const(2147483647))),
        f.op("compare.lt", "bool", (zero, v[24])),
        f.either(live, sealed),
        f.either(advanced, zero_sequence_canonical),
        f.either(f.eq(v[64], one), io_zero),
    ]
    # Matching a previously validated descriptor proves complete group/config ranges.
    for leaf_at, descriptor_at in ((32, 8), (40, 16), (56, 24), (64, 32), (72, 40)):
        checks.append(f.eq(v[leaf_at], f.read("start_descriptor", descriptor_at)))
    f.ret(f.all(checks))
    return f.finish()

def unique_prefix():
    params = (("start_leaves", "readbuf"), ("start_index", "u64"),
              ("start_tid", "u64"), ("start_incarnation", "u64"))
    f = GroupFunction("ga_unique_prefix", params, "bool", ("read", "trap"))
    f.jump("loop", tuple(name for name, _ in params) + (f.const(0),))
    kinds = (("leaves", "readbuf"), ("index", "u64"), ("tid", "u64"),
             ("incarnation", "u64"), ("scan", "u64"))
    def names(label):
        return tuple(label + "_" + name for name, _ in kinds)
    def block(label):
        f.block(label, tuple((label + "_" + name, kind) for name, kind in kinds))
    block("loop")
    more = f.op("compare.lt", "bool", ("loop_scan", "loop_index"))
    f.branch(more, "compare", names("loop"), "unique")
    block("compare")
    tid = f.leaf("compare_leaves", "compare_scan", 16)
    incarnation = f.leaf("compare_leaves", "compare_scan", 24)
    duplicate = f.all((f.eq(tid, "compare_tid"), f.eq(incarnation, "compare_incarnation")))
    f.branch(duplicate, "duplicate", (), "advance", names("compare"))
    block("advance")
    successor = f.op("int.add.wrap", "u64", ("advance_scan", f.const(1)))
    f.jump("loop", names("advance")[:-1] + (successor,))
    f.block("unique"); f.ret(f.const(True, "bool"))
    f.block("duplicate"); f.ret(f.const(False, "bool"))
    return f.finish()

def render():
    helpers = HELPERS.replace("rr_read64", "ga_read64").replace("rr_write64", "ga_write64")
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + EXPORT + ")\n" + snapshot() + leaf_matches() + unique_prefix() + helpers)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--write-to", type=Path)
    modes.add_argument("--check", type=Path)
    args = parser.parse_args()
    raw = render().encode("ascii")
    if args.write_to:
        args.write_to.parent.mkdir(parents=True, exist_ok=True)
        with args.write_to.open("xb") as stream:
            stream.write(raw)
        if args.write_to.read_bytes() != raw:
            raise RuntimeError("Group accounting source readback mismatch")
    elif args.check.read_bytes() != raw:
        raise RuntimeError("Group accounting source differs from deterministic author")
    print(json.dumps(dict(status="SOURCE_TEXT_MATCH", bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(), exports=[EXPORT],
        HIA_compiler_invocations=0, HIA_executed=False, native_executed=False), sort_keys=True))

if __name__ == "__main__":
    main()
