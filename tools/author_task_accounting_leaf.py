#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an exclusive-buffer task accounting event reducer; emit text only."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Accounting author requires Python without -O or -OO")

TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS / "author_task_rusage_values.py"
DEPENDENCY_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError("Accounting author helper identity mismatch")
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

EXPORTS = (
    "native_task_accounting_leaf_init",
    "native_task_accounting_leaf_apply",
    "native_task_accounting_leaf_snapshot",
)
MASK = (1 << 64) - 1
INVALID, STALE, CLOSED, EXHAUSTED = MASK - 21, MASK - 10, MASK - 113, MASK - 74
COUNTERS = (
    ("utime_ns", 80, 56), ("stime_ns", 88, 64), ("runtime_ns", 96, 72),
    ("maxrss_pages", 104, 80), ("minflt", 112, 88), ("majflt", 120, 96),
    ("read_bytes", 128, 104), ("write_bytes", 136, 112),
    ("nvcsw", 144, 120), ("nivcsw", 152, 128),
)

class LeafFunction(Function):
    def read(self, root, offset, mutable=False):
        return self.call("ac_read_mut64" if mutable else "ac_read64",
                         "u64", root, self.const(offset))

    def write(self, root, offset, value):
        return self.call("ac_write64", "u32", root, self.const(offset), value)

    def equal(self, left, right):
        return self.op("compare.eq", "bool", (left, right))

    def either(self, left, right):
        return self.op("bool.or", "bool", (left, right))

    def failure(self, name, status):
        self.block(name)
        self.ret(self.const(status))

def configuration_valid(f, words):
    version, tid, incarnation, tgid, group_incarnation, page, io, mode = words
    zero, one, maximum = f.const(0), f.const(1), f.const(2147483647)
    checks = (
        f.equal(version, one),
        f.op("compare.lt", "bool", (zero, tid)),
        f.op("compare.le", "bool", (tid, maximum)),
        f.op("compare.lt", "bool", (zero, incarnation)),
        f.op("compare.lt", "bool", (zero, tgid)),
        f.op("compare.le", "bool", (tgid, maximum)),
        f.op("compare.lt", "bool", (zero, group_incarnation)),
        f.op("compare.le", "bool", (f.const(10), page)),
        f.op("compare.le", "bool", (page, f.const(63))),
        f.op("compare.le", "bool", (io, one)),
        f.op("compare.le", "bool", (mode, one)),
    )
    return f.all(checks)

def initialize():
    roots = (("start_config", "readbuf"), ("start_state", "mutbuf"))
    f = LeafFunction(EXPORTS[0], roots)
    shape(f, roots, (64, 160))
    f.block("valid", (("valid_config", "readbuf"), ("valid_state", "mutbuf")))
    config = [f.read("valid_config", offset) for offset in range(0, 64, 8)]
    good = configuration_valid(f, config)
    f.branch(good, "blank", ("valid_config", "valid_state"), "invalid")
    f.block("blank", (("blank_config", "readbuf"), ("blank_state", "mutbuf")))
    zero = f.const(0)
    empty = f.all([f.equal(f.read("blank_state", offset, True), zero)
                   for offset in range(0, 160, 8)])
    f.branch(empty, "publish", ("blank_config", "blank_state"), "closed")
    f.block("publish", (("publish_config", "readbuf"), ("publish_state", "mutbuf")))
    config = [f.read("publish_config", offset) for offset in range(0, 64, 8)]
    zero, one = f.const(0), f.const(1)
    # Derive all values before the first write. Version is the final source store.
    values = {
        8: one, 16: config[1], 24: config[2], 32: config[3], 40: config[4],
        48: zero, 56: config[5], 64: config[6], 72: config[7],
        **{offset: zero for _, offset, _ in COUNTERS},
    }
    for offset, value in values.items():
        f.write("publish_state", offset, value)
    f.write("publish_state", 0, one)
    f.ret(zero)
    f.failure("invalid", INVALID)
    f.failure("closed", CLOSED)
    return f.finish()

def state_validator(name, root_type):
    mutable = root_type == "mutbuf"
    f = LeafFunction(name, (("start_state", root_type),), "bool", ("read", "trap"))
    size = f.op("buffer.len", "usize", ("start_state",))
    right = f.equal(size, f.const(160, "usize"))
    f.branch(right, "check", ("start_state",), "bad")
    f.block("check", (("check_state", root_type),))
    v = {offset: f.read("check_state", offset, mutable) for offset in range(0, 160, 8)}
    config = configuration_valid(f, [v[x] for x in (0, 16, 24, 32, 40, 56, 64, 72)])
    zero, one, two = f.const(0), f.const(1), f.const(2)
    live, sealed = f.equal(v[8], one), f.equal(v[8], two)
    phase_valid = f.either(live, sealed)
    any_sequence = f.op("compare.lt", "bool", (zero, v[48]))
    empty_counters = f.all([f.equal(v[offset], zero) for _, offset, _ in COUNTERS])
    empty_live = f.all((live, empty_counters))
    initial_or_advanced = f.either(any_sequence, empty_live)
    no_io = f.all((f.equal(v[128], zero), f.equal(v[136], zero)))
    canonical_io = f.either(f.equal(v[64], one), no_io)
    f.ret(f.all((config, phase_valid, initial_or_advanced, canonical_io)))
    f.block("bad")
    f.ret(f.const(False, "bool"))
    return f.finish()

def apply():
    roots = (("start_event", "readbuf"), ("start_state", "mutbuf"))
    f = LeafFunction(EXPORTS[1], roots)
    shape(f, roots, (136, 160))
    f.block("valid", (("valid_event", "readbuf"), ("valid_state", "mutbuf")))
    version, kind = f.read("valid_event", 0), f.read("valid_event", 8)
    state_ok = f.call("ac_state_valid_mut", "bool", "valid_state")
    envelope_ok = f.all((f.equal(version, f.const(1)),
                         f.op("compare.le", "bool", (kind, f.const(1))), state_ok))
    f.branch(envelope_ok, "live", ("valid_event", "valid_state"), "invalid")
    f.block("live", (("live_event", "readbuf"), ("live_state", "mutbuf")))
    live = f.equal(f.read("live_state", 8, True), f.const(1))
    f.branch(live, "identity", ("live_event", "live_state"), "closed")
    f.block("identity", (("identity_event", "readbuf"), ("identity_state", "mutbuf")))
    same = f.all([f.equal(f.read("identity_event", offset),
                         f.read("identity_state", offset, True))
                  for offset in (16, 24, 32, 40)])
    f.branch(same, "headroom", ("identity_event", "identity_state"), "stale")
    f.block("headroom", (("headroom_event", "readbuf"), ("headroom_state", "mutbuf")))
    sequence = f.read("headroom_state", 48, True)
    available = f.op("compare.lt", "bool", (sequence, f.const(MASK)))
    f.branch(available, "sequence", ("headroom_event", "headroom_state"), "exhausted")
    f.block("sequence", (("sequence_event", "readbuf"), ("sequence_state", "mutbuf")))
    old = f.read("sequence_state", 48, True)
    successor = f.op("int.add.wrap", "u64", (old, f.const(1)))
    expected = f.equal(f.read("sequence_event", 48), successor)
    f.branch(expected, "publish", ("sequence_event", "sequence_state"), "stale")
    f.block("publish", (("publish_event", "readbuf"), ("publish_state", "mutbuf")))
    io = f.equal(f.read("publish_state", 64, True), f.const(1))
    values = {}
    for name, state_offset, event_offset in COUNTERS:
        before = f.read("publish_state", state_offset, True)
        amount = f.read("publish_event", event_offset)
        if name == "maxrss_pages":
            less = f.op("compare.lt", "bool", (before, amount))
            value = f.op("select", "u64", (less, amount, before))
        else:
            value = f.op("int.add.wrap", "u64", (before, amount))
            if name in ("read_bytes", "write_bytes"):
                value = f.op("select", "u64", (io, value, f.const(0)))
        values[state_offset] = value
    phase = f.op("int.add.wrap", "u64", (f.read("publish_event", 8), f.const(1)))
    next_sequence = f.read("publish_event", 48)
    # All calculations/decisions precede all writes. Sequence is the last store.
    for offset, value in values.items():
        f.write("publish_state", offset, value)
    f.write("publish_state", 8, phase)
    f.write("publish_state", 48, next_sequence)
    f.ret(f.const(0))
    f.failure("invalid", INVALID)
    f.failure("closed", CLOSED)
    f.failure("stale", STALE)
    f.failure("exhausted", EXHAUSTED)
    return f.finish()

def snapshot():
    roots = (("start_state", "readbuf"), ("start_current", "mutbuf"),
             ("start_sample", "mutbuf"))
    f = LeafFunction(EXPORTS[2], roots)
    shape(f, roots, (160, 40, 96))
    f.block("valid", (("valid_state", "readbuf"), ("valid_current", "mutbuf"),
                      ("valid_sample", "mutbuf")))
    state_ok = f.call("ac_state_valid_read", "bool", "valid_state")
    f.branch(state_ok, "publish", ("valid_state", "valid_current", "valid_sample"), "invalid")
    f.block("publish", (("publish_state", "readbuf"), ("publish_current", "mutbuf"),
                        ("publish_sample", "mutbuf")))
    words = {offset: f.read("publish_state", offset) for offset in range(56, 160, 8)}
    one = f.const(1)
    current = (one, words[72], words[80], words[88], words[96])
    sample = (one, words[56], words[64], words[80], words[88], words[104],
              words[112], words[120], words[128], words[136], words[144], words[152])
    for index, value in enumerate(current):
        f.write("publish_current", index * 8, value)
    for index, value in enumerate(sample):
        f.write("publish_sample", index * 8, value)
    f.ret(f.const(0))
    f.failure("invalid", INVALID)
    return f.finish()

def render():
    helpers = HELPERS.replace("rr_read64", "ac_read64").replace("rr_write64", "ac_write64")
    read_part = helpers[:helpers.index("fn ac_write64(")]
    mutable_read = read_part.replace("ac_read64", "ac_read_mut64").replace(":readbuf", ":mutbuf")
    return (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + ",".join(EXPORTS) + ")\n"
        + initialize() + apply() + snapshot()
        + state_validator("ac_state_valid_mut", "mutbuf")
        + state_validator("ac_state_valid_read", "readbuf")
        + helpers + mutable_read
    )

def main():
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
        if args.write_to.read_bytes() != data:
            raise RuntimeError("Accounting source readback mismatch")
    elif args.check.read_bytes() != data:
        raise RuntimeError("Accounting source differs from deterministic author")
    print(json.dumps(dict(status="SOURCE_TEXT_MATCH", bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(), exports=EXPORTS,
        compiler_invocations=0, HIA_executed=False, native_executed=False), sort_keys=True))

if __name__ == "__main__":
    main()
