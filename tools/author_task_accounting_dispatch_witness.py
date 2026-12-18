#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit/check the ordinary supplied witness -> receipt294 observe adapter.

This self-contained standard-library author emits text only. It never executes
a model, compiler, decoder, HIA, DSO, scheduler, EOI or clock function.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise RuntimeError("Witness author requires Python without -O or -OO")

MASK = (1 << 64) - 1
INVALID, STALE, INCOMPLETE = MASK - 21, MASK - 10, MASK - 114
EXPORT = "native_task_accounting_dispatch_witness_observe"
IMPORT = "native_task_accounting_dispatch_receipt_observe"
SOURCE_REL = "src/task_accounting_dispatch_witness.hepta"
AUTHOR_REL = "tools/author_task_accounting_dispatch_witness.py"
ABI_REL = "compatibility/task-accounting-dispatch-witness-abi.json"
CONTRACT = {
    "revision": 1, "bytes": 14557,
    "sha256": "661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045",
    "git_blob": "1024f39749b103f9f934ee0260d78068707c3934",
    "source": "docs/native-task-accounting-dispatch-witness-contract-v1.md",
}
PROVIDER_SOURCE = {
    "path": "src/task_accounting_dispatch_receipt.hepta", "bytes": 80149,
    "sha256": "292787d384f30d62dcb428cb1bcb03c3ff130d8da3cb4d8cb1695fc44cdfc208",
    "git_blob": "15ce30c6355a11813974fcf42ce688af4bac2825",
}
PROVIDER_ABI = {
    "path": "compatibility/task-accounting-dispatch-receipt-abi.json", "bytes": 15818,
    "sha256": "bc73b6d10a2ace0a4fc055253884657980d38baf4727b6e9cd3ef20206e92576",
    "git_blob": "8e90de4e894d73c3e3427bb965d3db3e8e8970a8",
}
HELPER_DONOR = {
    "path": "tools/author_task_rusage_values.py", "bytes": 13035,
    "sha256": "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3",
    "git_blob": "0abe2b5ea4e6db35c40ba4678ad271ed3dd23737",
}

# Function and shape below are exact source excerpts of the frozen text author.
# WitnessFunction overrides the rr_ read/write names; no donor module is imported.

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


class WitnessFunction(Function):
    def read(self, root, offset):
        if type(offset) is not int or offset < 0:
            raise TypeError("Word reads require nonnegative literal byte offsets")
        return self.call("dw_read64", "u64", root, self.const(offset))

    def write(self, root, offset, value):
        if type(offset) is not int or offset < 0:
            raise TypeError("Word stores require nonnegative literal byte offsets")
        return self.call("dw_write64", "u32", root, self.const(offset), value)

    def eq(self, left, right):
        return self.op("compare.eq", "bool", (left, right))

    def either(self, left, right):
        return self.op("bool.or", "bool", (left, right))

    def nonzero(self, value):
        return self.op("compare.lt", "bool", (self.const(0), value))

    def failure(self, label, value):
        self.block(label)
        self.ret(self.const(value))

    def boolean_end(self):
        self.block("bad")
        self.ret(self.const(False, "bool"))


def roots(prefix):
    return ((prefix + "_capsule", "readbuf"), (prefix + "_public", "mutbuf"),
            (prefix + "_work", "mutbuf"))


def pair(prefix):
    return ((prefix + "_capsule", "readbuf"), (prefix + "_public", "readbuf"))


def names(params):
    return tuple(name for name, _ in params)


def borrow(f, root, offset, length, mutable=False):
    if type(offset) is not int or type(length) is not int or offset < 0 or length <= 0:
        raise ValueError("Only literal nonnegative offsets and positive lengths")
    return f.op("borrow.mut_range" if mutable else "borrow.read_range",
                "mutbuf" if mutable else "readbuf",
                (root, f.const(offset, "usize"), f.const(length, "usize")))


def end(f, view):
    f.lines.append("  _ = loan.end(" + view + ")")


def raw_accepted(f, capsule):
    raw = f.read(capsule, 168)
    return f.either(f.eq(raw, f.const(0)), f.eq(raw, f.const(64)))


def decoded(f, capsule, which):
    shift, mask = {"count": (32, 63), "departure": (38, 31),
                   "selected": (43, 31), "reason": (48, None)}[which]
    shifted = f.op("int.shr.checked", "u64", (f.read(capsule, 112), f.const(shift)))
    return shifted if mask is None else f.op("bit.and", "u64", (shifted, f.const(mask)))


def capsule_header():
    f = WitnessFunction("dw_capsule_header", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {o: f.read("start_capsule", o) for o in (0, 8, 16, 24, 240, 248)}
    f.ret(f.all((f.eq(p[0], f.const(1)), f.eq(p[16], f.const(1)),
        f.op("compare.le", "bool", (f.const(1), p[8])),
        f.op("compare.le", "bool", (p[8], f.const(4))),
        f.eq(p[24], f.const(0)), f.eq(p[240], f.const(0)), f.eq(p[248], f.const(0)))))
    return f.finish()


def capsule_context():
    f = WitnessFunction("dw_capsule_context", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    checks = [f.nonzero(f.read("start_capsule", o)) for o in (32, 40, 48, 64, 96, 104)]
    checks.append(f.op("compare.lt", "bool", (f.read("start_capsule", 72), f.const(MASK))))
    checks.append(f.op("compare.le", "bool", (f.read("start_capsule", 80), f.read("start_capsule", 88))))
    f.ret(f.all(checks))
    return f.finish()


def capsule_flags():
    f = WitnessFunction("dw_capsule_flags", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    checks = [f.op("compare.le", "bool", (f.read("start_capsule", o), f.const(1)))
              for o in (160, 176, 192, 208)]
    checks.append(f.op("compare.le", "bool", (f.read("start_capsule", 224), f.const(3))))
    f.ret(f.all(checks))
    return f.finish()


def phase_armed():
    f = WitnessFunction("dw_phase_armed", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    f.ret(f.all(tuple(f.eq(f.read("start_capsule", offset), f.const(0))
                     for offset in range(160, 256, 8))))
    return f.finish()


def phase_dispatch():
    f = WitnessFunction("dw_phase_dispatch", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    good = f.all((f.eq(f.read("start_capsule", 160), f.const(1)),
        *(f.eq(f.read("start_capsule", o), f.const(0)) for o in (192, 200, 224, 232))))
    f.branch(good, "raw", ("start_capsule",), "bad")
    f.block("raw", (("raw_capsule", "readbuf"),))
    f.branch(raw_accepted(f, "raw_capsule"), "accepted", ("raw_capsule",),
             "other", ("raw_capsule",))
    f.block("accepted", (("accepted_capsule", "readbuf"),))
    f.ret(f.all((f.eq(f.read("accepted_capsule", 176), f.const(1)),
        f.eq(f.read("accepted_capsule", 208), f.const(0)),
        f.eq(f.read("accepted_capsule", 216), f.const(0)))))
    f.block("other", (("other_capsule", "readbuf"),))
    f.ret(f.all((f.eq(f.read("other_capsule", 176), f.const(0)),
        f.eq(f.read("other_capsule", 184), f.const(0)),
        f.eq(f.read("other_capsule", 208), f.const(1)),
        f.eq(f.read("other_capsule", 216), f.read("other_capsule", 168)))))
    f.boolean_end()
    return f.finish()


def phase_eoi():
    f = WitnessFunction("dw_phase_eoi", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    raw = f.read("start_capsule", 168)
    terminal = f.op("select", "u64", (f.eq(f.read("start_capsule", 200), f.const(0)), raw, f.const(71)))
    f.ret(f.all((raw_accepted(f, "start_capsule"),
        *(f.eq(f.read("start_capsule", o), f.const(1)) for o in (160, 176, 192, 208)),
        f.eq(f.read("start_capsule", 224), f.const(0)),
        f.eq(f.read("start_capsule", 232), f.const(0)),
        f.eq(f.read("start_capsule", 216), terminal))))
    return f.finish()


def phase_outer():
    f = WitnessFunction("dw_phase_outer", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    f.branch(f.eq(f.read("start_capsule", 160), f.const(1)), "raw", ("start_capsule",), "bad")
    f.block("raw", (("raw_capsule", "readbuf"),))
    f.branch(raw_accepted(f, "raw_capsule"), "accepted", ("raw_capsule",),
             "other", ("raw_capsule",))
    f.block("accepted", (("accepted_capsule", "readbuf"),))
    raw = f.read("accepted_capsule", 168)
    eoi = f.read("accepted_capsule", 200)
    disposition = f.read("accepted_capsule", 224)
    value = f.read("accepted_capsule", 232)
    eoi_zero = f.eq(eoi, f.const(0))
    frame = f.all((f.eq(disposition, f.const(1)), f.nonzero(value)))
    failstop = f.all((f.eq(disposition, f.const(3)), f.eq(value, f.const(0))))
    outer = f.either(f.all((eoi_zero, f.either(frame, failstop))),
                     f.all((f.nonzero(eoi), failstop)))
    terminal = f.op("select", "u64", (eoi_zero, raw, f.const(71)))
    f.ret(f.all((*(f.eq(f.read("accepted_capsule", o), f.const(1)) for o in (176, 192, 208)),
                f.eq(f.read("accepted_capsule", 216), terminal), outer)))
    f.block("other", (("other_capsule", "readbuf"),))
    raw = f.read("other_capsule", 168)
    recoverable = f.either(f.either(f.eq(raw, f.const(65)), f.eq(raw, f.const(66))),
                           f.eq(raw, f.const(69)))
    disposition = f.op("select", "u64", (recoverable, f.const(2), f.const(3)))
    value = f.op("select", "u64", (recoverable, raw, f.const(0)))
    f.ret(f.all((*(f.eq(f.read("other_capsule", o), f.const(0)) for o in (176, 184, 192, 200)),
        f.eq(f.read("other_capsule", 208), f.const(1)),
        f.eq(f.read("other_capsule", 216), raw),
        f.eq(f.read("other_capsule", 224), disposition),
        f.eq(f.read("other_capsule", 232), value))))
    f.boolean_end()
    return f.finish()


def capsule_canonical():
    f = WitnessFunction("dw_capsule_canonical", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    common = f.all(tuple(f.call(name, "bool", "start_capsule")
                        for name in ("dw_capsule_header", "dw_capsule_context", "dw_capsule_flags")))
    f.branch(common, "phase1", ("start_capsule",), "bad")
    for phase, helper in ((1, "armed"), (2, "dispatch"), (3, "eoi")):
        label = "phase" + str(phase)
        cap = label + "_capsule"
        f.block(label, ((cap, "readbuf"),))
        f.branch(f.eq(f.read(cap, 8), f.const(phase)), helper, (cap,),
                 "phase" + str(phase + 1), (cap,))
        f.block(helper, ((helper + "_capsule", "readbuf"),))
        f.ret(f.call("dw_phase_" + helper, "bool", helper + "_capsule"))
    f.block("phase4", (("phase4_capsule", "readbuf"),))
    f.ret(f.call("dw_phase_outer", "bool", "phase4_capsule"))
    f.boolean_end()
    return f.finish()


def dispatch_topology():
    f = WitnessFunction("dw_dispatch_topology", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    count = decoded(f, "start_capsule", "count")
    departure = decoded(f, "start_capsule", "departure")
    selected = decoded(f, "start_capsule", "selected")
    reason = decoded(f, "start_capsule", "reason")
    prior = f.read("start_capsule", 120)
    idle = f.op("int.sub.wrap", "u64", (count, f.const(1)))
    low = f.op("bit.and", "u64", (prior, f.const(31)))
    f.ret(f.all((f.eq(reason, f.const(0)),
        f.op("compare.le", "bool", (f.const(3), count)),
        f.op("compare.le", "bool", (count, f.const(32))),
        f.op("compare.lt", "bool", (departure, idle)),
        f.op("compare.lt", "bool", (selected, idle)),
        f.eq(departure, low),
        f.op("compare.lt", "bool", (prior, f.const(MASK - 31))))))
    return f.finish()


def ready_policy():
    # Called only after dw_dispatch_topology accepted the same stable capsule.
    # Dynamic shift amounts are therefore in 0..31; idle is in 2..31.
    f = WitnessFunction("dw_ready_policy", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    count = decoded(f, "start_capsule", "count")
    departure = decoded(f, "start_capsule", "departure")
    word = f.read("start_capsule", 152)
    bits = f.op("bit.and", "u64", (word, f.const((1 << 32) - 1)))
    idle = f.op("int.sub.wrap", "u64", (count, f.const(1)))
    upper = f.op("int.shr.checked", "u64", (bits, idle))
    marker = f.op("int.shl.checked", "u64", (f.const(1), departure))
    running = f.op("bit.and", "u64", (bits, marker))
    good = f.all((f.eq(upper, f.const(0)), f.eq(running, f.const(0))))
    f.branch(good, "kind", ("start_capsule",), "bad")
    f.block("kind", (("kind_capsule", "readbuf"),))
    f.branch(f.eq(f.read("kind_capsule", 168), f.const(64)),
             "stay", ("kind_capsule",), "switch", ("kind_capsule",))
    f.block("stay", (("stay_capsule", "readbuf"),))
    old = decoded(f, "stay_capsule", "departure")
    new = decoded(f, "stay_capsule", "selected")
    word = f.read("stay_capsule", 152)
    bits = f.op("bit.and", "u64", (word, f.const((1 << 32) - 1)))
    generation = f.op("int.shr.checked", "u64", (word, f.const(32)))
    f.ret(f.all((f.eq(new, old), f.eq(bits, f.const(0)),
        f.eq(f.read("stay_capsule", 184), f.read("stay_capsule", 120)),
        f.op("compare.lt", "bool", (generation, f.const((1 << 32) - 1))))))
    f.block("switch", (("switch_capsule", "readbuf"),))
    old = decoded(f, "switch_capsule", "departure")
    new = decoded(f, "switch_capsule", "selected")
    word = f.read("switch_capsule", 152)
    bits = f.op("bit.and", "u64", (word, f.const((1 << 32) - 1)))
    generation = f.op("int.shr.checked", "u64", (word, f.const(32)))
    selected_bit = f.op("int.shl.checked", "u64", (f.const(1), new))
    prior = f.read("switch_capsule", 120)
    old_generation = f.op("bit.and", "u64", (prior, f.const(MASK ^ 31)))
    incremented = f.op("int.add.wrap", "u64", (old_generation, f.const(32)))
    expected = f.op("bit.or", "u64", (incremented, new))
    f.ret(f.all((f.eq(f.read("switch_capsule", 168), f.const(0)),
        f.op("compare.ne", "bool", (old, new)), f.eq(bits, selected_bit),
        f.eq(f.read("switch_capsule", 184), expected),
        f.op("compare.lt", "bool", (generation, f.const((1 << 32) - 2))))))
    f.boolean_end()
    return f.finish()


def schedule_valid():
    f = WitnessFunction("dw_schedule_valid", (("start_capsule", "readbuf"),),
                        "bool", ("read", "trap"))
    f.branch(f.call("dw_dispatch_topology", "bool", "start_capsule"),
             "ready", ("start_capsule",), "bad")
    f.block("ready", (("ready_capsule", "readbuf"),))
    f.ret(f.call("dw_ready_policy", "bool", "ready_capsule"))
    f.boolean_end()
    return f.finish()


def public_header():
    f = WitnessFunction("dw_public_header", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {o: f.read("start_public", o) for o in (0, 8, 16, 24, 32, 144, 152)}
    f.ret(f.all((f.eq(p[0], f.const(1)), f.eq(p[144], f.const(1)),
        f.op("compare.le", "bool", (f.const(1), p[8])),
        f.op("compare.le", "bool", (p[8], f.const(4))),
        f.nonzero(p[16]), f.nonzero(p[24]), f.nonzero(p[32]),
        f.op("compare.le", "bool", (f.const(3), p[152])),
        f.op("compare.le", "bool", (p[152], f.const(32))))))
    return f.finish()


def public_retained():
    f = WitnessFunction("dw_public_retained", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {o: f.read("start_public", o)
         for o in (48, 56, 152, 160, 168, 176, 192, 200, 264, 312, 352, 360)}
    idle = f.op("int.sub.wrap", "u64", (p[152], f.const(1)))
    f.ret(f.all((f.nonzero(p[48]), f.op("compare.lt", "bool", (p[56], f.const(MASK))),
        f.op("compare.ne", "bool", (p[352], p[360])),
        f.op("compare.lt", "bool", (p[352], idle)),
        f.op("compare.lt", "bool", (p[360], idle)),
        f.eq(p[160], f.const(1)), f.eq(p[312], f.const(1)),
        f.nonzero(p[168]), f.nonzero(p[176]),
        f.op("compare.lt", "bool", (p[192], f.const(MASK))),
        f.op("compare.le", "bool", (p[200], p[264])))))
    return f.finish()


def context_envelope():
    f = WitnessFunction("dw_context_envelope", pair("start"), "bool", ("read", "trap"))
    checks = [f.eq(f.read("start_capsule", a), f.read("start_public", b))
              for a, b in ((32, 16), (40, 24), (48, 32), (56, 40), (64, 48), (72, 56))]
    checks.append(f.eq(decoded(f, "start_capsule", "count"), f.read("start_public", 152)))
    f.ret(f.all(checks))
    return f.finish()


def context_request():
    f = WitnessFunction("dw_context_request", pair("start"), "bool", ("read", "trap"))
    checks = [f.eq(f.read("start_capsule", a), f.read("start_public", b))
              for a, b in ((72, 192), (80, 200), (88, 264), (96, 168), (104, 176),
                           (56, 184), (120, 216), (184, 280))]
    checks.extend((f.eq(decoded(f, "start_capsule", "departure"), f.read("start_public", 208)),
                   f.eq(decoded(f, "start_capsule", "selected"), f.read("start_public", 272))))
    f.ret(f.all(checks))
    return f.finish()


def context_matches():
    f = WitnessFunction("dw_context_matches", pair("start"), "bool", ("read", "trap"))
    f.ret(f.all(tuple(f.call(helper, "bool", "start_capsule", "start_public")
                     for helper in ("dw_context_envelope", "dw_context_request"))))
    return f.finish()


def members_match():
    f = WitnessFunction("dw_members_match", pair("start"), "bool", ("read", "trap"))
    leader = f.read("start_public", 352)
    worker = f.read("start_public", 360)
    departure = decoded(f, "start_capsule", "departure")
    selected = decoded(f, "start_capsule", "selected")
    f.ret(f.all((f.either(f.eq(departure, leader), f.eq(departure, worker)),
                 f.either(f.eq(selected, leader), f.eq(selected, worker)))))
    return f.finish()


def preflight():
    f = WitnessFunction("dw_preflight", pair("start"), "u64", ("read", "trap"))
    f.branch(f.call("dw_capsule_canonical", "bool", "start_capsule"),
             "available", names(pair("start")), "invalid")
    f.block("available", pair("available"))
    ready = f.all((f.op("compare.ne", "bool", (f.read("available_capsule", 8), f.const(1))),
                   raw_accepted(f, "available_capsule")))
    f.branch(ready, "scheduler", names(pair("available")), "incomplete")
    f.block("scheduler", pair("scheduler"))
    f.branch(f.call("dw_schedule_valid", "bool", "scheduler_capsule"),
             "header", names(pair("scheduler")), "invalid")
    f.block("header", pair("header"))
    f.branch(f.call("dw_public_header", "bool", "header_public"),
             "phase", names(pair("header")), "invalid")
    f.block("phase", pair("phase"))
    f.branch(f.eq(f.read("phase_public", 8), f.const(1)), "incomplete", (),
             "retained", names(pair("phase")))
    f.block("retained", pair("retained"))
    f.branch(f.call("dw_public_retained", "bool", "retained_public"),
             "context", names(pair("retained")), "invalid")
    f.block("context", pair("context"))
    f.branch(f.call("dw_context_matches", "bool", "context_capsule", "context_public"),
             "members", names(pair("context")), "stale")
    f.block("members", pair("members"))
    f.branch(f.call("dw_members_match", "bool", "members_capsule", "members_public"),
             "done", (), "invalid")
    f.block("done")
    f.ret(f.const(0))
    f.failure("invalid", INVALID)
    f.failure("incomplete", INCOMPLETE)
    f.failure("stale", STALE)
    return f.finish()


def stage_receipt():
    f = WitnessFunction("dw_stage_receipt", (("start_capsule", "readbuf"), ("start_stage", "mutbuf")), "u32")
    projection = ((0, None), (8, 32), (16, 40), (24, 48), (32, 56),
                  (40, 64), (48, 72), (56, None), (64, 120), (72, 184),
                  (80, 168), (88, 192), (96, 200), (104, 216))
    for target, source in projection:
        value = f.const(1 if target == 0 else 0) if source is None else f.read("start_capsule", source)
        f.write("start_stage", target, value)
    f.ret(f.const(0, "u32"))
    return f.finish()


def observe():
    f = WitnessFunction(EXPORT, roots("start"))
    shape(f, roots("start"), (256, 800, 2328))
    f.block("valid", roots("valid"))
    public = borrow(f, "valid_public", 0, 800)
    status = f.call("dw_preflight", "u64", "valid_capsule", public)
    end(f, public)
    f.branch(f.eq(status, f.const(0)), "accepted", names(roots("valid")), "refused", (status,))
    f.block("accepted", roots("accepted"))
    stage = borrow(f, "accepted_work", 0, 112, True)
    f.call("dw_stage_receipt", "u32", "accepted_capsule", stage)
    end(f, stage)
    # End the mutable stage loan before taking two disjoint same-parent views.
    receipt = borrow(f, "accepted_work", 0, 112)
    tail = borrow(f, "accepted_work", 112, 2216, True)
    status = f.call(IMPORT, "u64", receipt, "accepted_public", tail)
    end(f, tail)
    end(f, receipt)
    f.ret(status)
    f.block("refused", (("refused_status", "u64"),))
    f.ret("refused_status")
    f.failure("invalid", INVALID)
    return f.finish()


BYTE_HELPERS = "fn dw_read64(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_bytes:readbuf,start_at:u64)\n  start_zero:u64 = const() {\"value\":0}\n  jump loop(start_bytes,start_at,start_zero,start_zero)\nblock loop(loop_bytes:readbuf,loop_at:u64,loop_i:u64,loop_value:u64)\n  loop_eight:u64 = const() {\"value\":8}\n  loop_more:bool = compare.lt(loop_i,loop_eight)\n  branch loop_more byte(loop_bytes,loop_at,loop_i,loop_value) done(loop_value)\nblock byte(byte_bytes:readbuf,byte_at:u64,byte_i:u64,byte_value:u64)\n  byte_offset:u64 = int.add.wrap(byte_at,byte_i)\n  byte_index:usize = int.cast(byte_offset) {\"mode\":\"wrap\"}\n  byte_loaded:u8 = buffer.load(byte_bytes,byte_index)\n  byte_wide:u64 = int.cast(byte_loaded) {\"mode\":\"wrap\"}\n  byte_eight:u64 = const() {\"value\":8}\n  byte_shift:u64 = int.mul.wrap(byte_i,byte_eight)\n  byte_part:u64 = int.shl.checked(byte_wide,byte_shift)\n  byte_combined:u64 = bit.or(byte_value,byte_part)\n  byte_one:u64 = const() {\"value\":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_bytes,byte_at,byte_next,byte_combined)\nblock done(done_value:u64)\n  ret(done_value)\nend\nfn dw_write64(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(start_bytes:mutbuf,start_at:u64,start_value:u64)\n  start_zero:u64 = const() {\"value\":0}\n  jump loop(start_bytes,start_at,start_value,start_zero)\nblock loop(loop_bytes:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)\n  loop_eight:u64 = const() {\"value\":8}\n  loop_more:bool = compare.lt(loop_i,loop_eight)\n  branch loop_more byte(loop_bytes,loop_at,loop_value,loop_i) done()\nblock byte(byte_bytes:mutbuf,byte_at:u64,byte_value:u64,byte_i:u64)\n  byte_offset:u64 = int.add.wrap(byte_at,byte_i)\n  byte_index:usize = int.cast(byte_offset) {\"mode\":\"wrap\"}\n  byte_eight:u64 = const() {\"value\":8}\n  byte_shift:u64 = int.mul.wrap(byte_i,byte_eight)\n  byte_shifted:u64 = int.shr.checked(byte_value,byte_shift)\n  byte_narrow:u8 = int.cast(byte_shifted) {\"mode\":\"wrap\"}\n  _ = buffer.store(byte_bytes,byte_index,byte_narrow)\n  byte_one:u64 = const() {\"value\":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_bytes,byte_at,byte_value,byte_next)\nblock done()\n  done_zero:u32 = const() {\"value\":0}\n  ret(done_zero)\nend\n"


def render():
    generated = (observe(), capsule_header(), capsule_context(), capsule_flags(),
        phase_armed(), phase_dispatch(), phase_eoi(), phase_outer(), capsule_canonical(),
        dispatch_topology(), ready_policy(), schedule_valid(), public_header(), public_retained(),
        context_envelope(), context_request(), context_matches(), members_match(), preflight(),
        stage_receipt(), BYTE_HELPERS)
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + EXPORT + ")\n"
        + "import " + IMPORT + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
        + "".join(generated))


def identity(path, raw):
    return dict(path=path, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def abi_document(raw):
    calls = raw.decode("ascii").count('{"function":"' + IMPORT + '"}')
    if calls != 1:
        raise RuntimeError("Expected exactly one receipt294 observe callsite")
    fields = (
        "version", "phase", "capsule_profile", "reserved0", "protocol_epoch",
        "scheduler_domain", "scheduler_epoch", "cpu_tag", "capture_ordinal",
        "before_event_token", "interval_start", "interval_end", "clock_domain",
        "clock_epoch", "dispatch_packed", "dispatch_prior", "dispatch_table_ready",
        "dispatch_frames", "dispatch_tops", "dispatch_ready_before",
        "raw_dispatch_seen", "raw_dispatch_status", "after_owner_valid", "after_owner_word",
        "EOI_return_seen", "raw_EOI_status", "derived_terminal_valid",
        "derived_terminal_status", "outer_disposition", "outer_return_value",
        "reserved1", "reserved2")
    projection = (1, "W4", "W5", "W6", "W7", "W8", "W9", 0,
                  "W15", "W23", "W21", "W24", "W25", "W27")
    return {
        "schema": "heptakernel.task-accounting-dispatch-witness-abi.v1",
        "source_identity": identity(SOURCE_REL, raw),
        "author_identity": identity(AUTHOR_REL, Path(__file__).read_bytes()),
        "normative_contract": CONTRACT,
        "profile": "hepta.hia.program.disjoint.v1",
        "provider_source_identity": PROVIDER_SOURCE,
        "provider_ABI_identity": PROVIDER_ABI,
        "text_helper_donor_identity": HELPER_DONOR,
        "stdlib_only_self_contained_author": True,
        "helper_reuse": "Function and shape source unchanged; byte helpers renamed rr_ to dw_ only",
        "exports": [{
            "symbol": EXPORT, "return_type": "u64",
            "parameters": [
                {"name": "capsule", "type": "readbuf", "bytes": 256},
                {"name": "public", "type": "mutbuf", "bytes": 800},
                {"name": "work", "type": "mutbuf", "bytes": 2328}],
            "effects": ["read", "write", "trap"], "register_words": 6}],
        "imports": [{
            "symbol": IMPORT, "return_type": "u64",
            "parameters": ["readbuf", "mutbuf", "mutbuf"],
            "argument_bytes": [112, 800, 2216], "effects": ["read", "write", "trap"],
            "normal_success": 0, "source_calls": calls}],
        "root_contract": {
            "exact_lengths": [256, 800, 2328],
            "ordinary_complete_allocated_disjoint_stable_exclusive_roots_required": True,
            "capsule": {"bytes": 256, "read_only": True, "word_bytes": 8, "endianness": "little"},
            "public": {"bytes": 800, "header": [0, 160], "retained_request": [160, 320],
                       "committed_owner": [320, 800], "direct_adapter_stores": 0},
            "work": {"bytes": 2328, "all_private": True,
                     "projection_stage": [0, 112], "provider_work": [112, 2328]}},
        "capsule_words": [{"word": i, "byte": 8 * i, "name": name, "type": "u64"}
                          for i, name in enumerate(fields)],
        "capsule_common_domains": {
            "constant_one_words": [0, 2], "constant_zero_words": [3, 30, 31],
            "phase_domain": [1, 4], "nonzero_words": [4, 5, 6, 8, 12, 13],
            "before_event_token_less_than": MASK, "interval_end_at_least_start": True,
            "boolean_words": [20, 22, 24, 26], "outer_disposition_domain": [0, 3],
            "all_checks_full_u64": True,
            "six_dispatch_parameters_are_not_validated_for_armed_or_nonaccepted_raw": True},
        "phases": {
            "ARMED": {"value": 1, "zero_words": list(range(20, 32))},
            "DISPATCH_RETURNED": {
                "value": 2, "one_words": [20], "zero_words": [24, 25, 28, 29],
                "accepted_raw": {"values": [0, 64], "one_words": [22], "zero_words": [26, 27]},
                "other_raw": {"zero_words": [22, 23], "one_words": [26], "W27": "W21"}},
            "EOI_RETURNED": {"value": 3, "one_words": [20, 22, 24, 26],
                "accepted_raw_only": [0, 64], "zero_words": [28, 29],
                "W27": "W21 if full-u64 W25==0 else 71"},
            "OUTER_DECISION_RECORDED": {
                "value": 4, "one_words": [20],
                "accepted_EOI_zero": "W22=W24=W26=1; W27=W21; (W28=1 and W29!=0) or (W28=3 and W29=0)",
                "accepted_EOI_nonzero": "W22=W24=W26=1; W27=71; W28=3; W29=0",
                "nonaccepted_65_66_69": "W22=W23=W24=W25=0; W26=1; W27=W21; W28=2; W29=W21",
                "other_nonaccepted": "W22=W23=W24=W25=0; W26=1; W27=W21; W28=3; W29=0"}},
        "successful_scheduler_subdomain": {
            "reason": 0, "count_domain": [3, 32], "idle": "count-1",
            "departure_and_selected_less_than_idle": True,
            "departure_equals_prior_low5": True,
            "prior_less_than": MASK - 31,
            "ready_bits_above_or_at_idle_zero": True, "departure_ready_bit_zero": True,
            "STAY": {"raw": 64, "selected": "departure", "ready_bits": 0, "after_owner": "prior",
                     "ready_generation_less_than": (1 << 32) - 1},
            "SWITCH": {"raw": 0, "selected_differs_from_departure": True,
                       "ready_bits": "1<<selected", "after_owner": "((prior & ~31)+32)|selected",
                       "ready_generation_less_than": (1 << 32) - 2},
            "dynamic_shifts_only_after_count_and_slot_domain_checks": True,
            "generation_field_is_not_an_incarnation_or_clock": True},
        "local_priority": [
            {"step": 1, "check": "Exact256/800/2328 root lengths", "failure": "INVALID"},
            {"step": 2, "check": "Complete capsule common and per-phase canonical", "failure": "INVALID"},
            {"step": 3, "check": "ARMED or unsupported raw", "failure": "INCOMPLETE"},
            {"step": 4, "check": "Successful scheduler numeric subdomain without reading public", "failure": "INVALID"},
            {"step": 5, "check": "Local public header domain", "failure": "INVALID",
             "canonical_local_header_with_IDLE": "INCOMPLETE"},
            {"step": 6, "check": "Required local retained/context/slot domains", "failure": "INVALID"},
            {"step": 7, "check": "Full-u64 capsule/header/retained context matches", "failure": "STALE"},
            {"step": 8, "check": "Departure and selected each in the two fixed member slots", "failure": "INVALID"},
            {"step": 9, "check": "Write112 projection then call original observe once", "failure": "PROPAGATE_FULL_U64"}],
        "local_public_header": {
            "H0": 1, "H18": 1, "H1_domain": [1, 4], "H2_H3_H4_nonzero": True,
            "H19_domain": [3, 32], "IDLE_returns_before_retained_checks": True},
        "local_retained_domains": {
            "H6_nonzero": True, "H7_less_than": MASK,
            "O4_O5_distinct": True, "O4_O5_less_than": "H19-1",
            "R0": 1, "R19": 1, "R1_R2_nonzero": True, "R4_less_than": MASK,
            "R13_at_least_R5": True},
        "context_equalities": [
            ["W4", "H2"], ["W5", "H3"], ["W6", "H4"], ["W7", "H5"],
            ["W8", "H6"], ["W9", "H7"], ["count", "H19"], ["W9", "R4"],
            ["W10", "R5"], ["W11", "R13"], ["W12", "R1"], ["W13", "R2"],
            ["W7", "R3"], ["W15", "R7"], ["departure", "R6"], ["selected", "R14"], ["W23", "R15"]],
        "retained_request_not_current_member_is_the_old_event_basis": True,
        "current_O6_member_not_compared_to_old_departure": True,
        "full_provider_public_canonical_not_reimplemented": True,
        "projection112": [{"word": i, "byte": 8 * i, "value": value}
                          for i, value in enumerate(projection)],
        "borrows": {
            "preflight_public_read": [0, 800],
            "projection_work_mut": [0, 112],
            "provider_stage_read": [0, 112], "provider_tail_mut": [112, 2328],
            "all_offsets_and_lengths_literal_usize": True,
            "stage_mut_loan_ended_before_provider_views": True,
            "provider_called_directly_by_thin_export": True,
            "all_loans_ended_before_return": True},
        "status_u64": {"ACCEPTED": 0, "INVALID": INVALID, "STALE": STALE, "INCOMPLETE": INCOMPLETE},
        "normal_return_effects": {
            "local_refusal": "All256/800/2328 bytes unchanged; provider not called",
            "provider_reached": "Stage112 fully overwritten; may differ even on replay or provider refusal",
            "capsule_always_unchanged": True,
            "provider_nonzero_preserves_public800": True,
            "provider_tail2216_unchanged_on_all_normal_paths_of_fixed_observe": True,
            "every_provider_return_propagated_complete_u64": True,
            "provider_success_public_changes_only_by_original_observe": True,
            "all_work_unchanged_on_adapter_replay_not_promised": True,
            "concurrent_fault_crash_atomicity_not_claimed": True},
        "retained_ordinal_MAX_may_replay_or_enrich": True,
        "ordinal_or_event_token_incremented_by_adapter": False,
        "EOI_enrichment_and_replay_authority": "Original receipt294 observe only",
        "source_function_names": re.findall(r"^fn ([A-Za-z_][A-Za-z0-9_]*)", raw.decode("ascii"), re.M),
        "linked_graph_expectation": {"status": "PENDING_ACTUAL_BUILD", "objects": 6,
            "ABI_records": 22, "exports": 14, "external_rel32": 13, "metadata_bytes": None,
            "counts_are_source_topology_expectations_not_measurements": True},
        "stack": {"fixed_stack_bytes": 65536, "minimum_capacity_multiple": 3,
            "additional_reserve_bytes": 4096, "new_graph_measured": False,
            "prior295_maximum61840_is_not_new_graph_qualification": True,
            "standalone_policy_is_not_the16384_IRQ_task_stack": True},
        "actual_new_compiler_invocations": 0, "actual_new_native_entries": 0,
        "actual_new_model_runs_by_author": 0, "source_only_author_executes_HIA": False,
        "compiler_policy_changed": False, "user_memory_access": False,
        "real_scheduler_or_EOI_invocations": 0, "clock_or_identity_issuer_implemented": False,
        "trusted_producer_implemented": False, "account_called": False,
        "full_linux_acceptance": "HOLD",
        "remaining_open": [
            "Real f32/f33 return-point writer and capsule storage lifecycle",
            "Trusted CPU/task/group identity and clock/capture-point issuance",
            "Explicit unresolved-dispatch recovery without clearing CAPTURED",
            "Cross-profile privileged ABI and original IRQ/task-stack proof",
            "New linked graph actual compiler/ABI/relocation/stack qualification",
            "Ordinary fixed-source model and native validation, followed by integration",
            "Full Linux acceptance"],
    }


def create_file(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if path.read_bytes() != raw:
        raise RuntimeError("Generated file full readback differs")


def reject_execution(event, args):
    if (event in ("subprocess.Popen", "ctypes.dlopen", "os.system", "os.fork",
                  "os.forkpty", "os.posix_spawn", "os.posix_spawnp")
            or event.startswith("os.exec") or event.startswith("os.spawn")):
        raise RuntimeError("Text-only author forbids process/native execution: " + event)


def main():
    sys.addaudithook(reject_execution)
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to", type=Path)
    group.add_argument("--check", type=Path)
    parser.add_argument("--abi-to", type=Path)
    parser.add_argument("--check-abi", type=Path)
    args = parser.parse_args()
    if (args.abi_to and not args.write_to) or (args.check_abi and not args.check):
        parser.error("--abi-to requires --write-to; --check-abi requires --check")
    raw = render().encode("ascii")
    abi = (json.dumps(abi_document(raw), indent=2, sort_keys=True) + "\n").encode("ascii")
    if args.write_to:
        targets = (args.write_to,) + ((args.abi_to,) if args.abi_to else ())
        if any(path.exists() or path.is_symlink() for path in targets):
            raise RuntimeError("Generation is create-only; an output already exists")
        create_file(args.write_to, raw)
        if args.abi_to:
            create_file(args.abi_to, abi)
    else:
        if args.check.read_bytes() != raw:
            raise RuntimeError("HIA bytes differ from deterministic generation")
        if args.check_abi and args.check_abi.read_bytes() != abi:
            raise RuntimeError("ABI bytes differ from deterministic generation")
    print(json.dumps({
        "status": "SOURCE_TEXT_MATCH",
        "source": identity(SOURCE_REL, raw),
        "ABI": identity(ABI_REL, abi),
        "exports": [EXPORT],
        "imports": [IMPORT],
        "provider_callsites": 1,
        "contract": CONTRACT,
        "compiler_invocations": 0,
        "model_runs": 0,
        "HIA_executed": False,
        "decoder_runs": 0,
        "DSO_loads": 0,
        "native_executed": False,
    }, sort_keys=True))


if __name__ == "__main__":
    main()

