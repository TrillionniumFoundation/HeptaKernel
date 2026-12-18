#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the fixed two-member ordinary accounting owner as HIA text only."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Owned-group author requires Python without -O or -OO")

TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS / "author_task_rusage_values.py"
DEPENDENCY_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError("Owned-group author helper identity mismatch")
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

EXPORTS = (
    "native_task_accounting_owned_group_init",
    "native_task_accounting_owned_group_apply",
    "native_task_accounting_owned_group_collect",
)
IMPORTS = (
    "native_task_accounting_leaf_init",
    "native_task_accounting_leaf_apply",
    "native_task_group_accounting_snapshot",
)
MASK = (1 << 64) - 1
INVALID, STALE, CLOSED, EXHAUSTED = MASK - 21, MASK - 10, MASK - 113, MASK - 74

COPY = """fn og_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_source:readbuf,start_destination:mutbuf)
  start_length_usize:usize = buffer.len(start_source)
  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}
  start_index:u64 = const() {"value":0}
  jump loop(start_source,start_destination,start_length,start_index)
block loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)
  loop_more:bool = compare.lt(loop_index,loop_length)
  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()
block byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)
  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_value:u8 = buffer.load(byte_source,byte_at)
  _ = buffer.store(byte_destination,byte_at,byte_value)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_index,byte_one)
  jump loop(byte_source,byte_destination,byte_length,byte_next)
block done()
  done_status:u32 = const() {"value":0}
  ret(done_status)
end
"""

class OwnerFunction(Function):
    def read(self, root, offset, mutable=False):
        at = self.const(offset) if type(offset) is int else offset
        return self.call("og_read_mut64" if mutable else "og_read64", "u64", root, at)

    def write(self, root, offset, value):
        at = self.const(offset) if type(offset) is int else offset
        return self.call("og_write64", "u32", root, at, value)

    def eq(self, left, right):
        return self.op("compare.eq", "bool", (left, right))

    def either(self, left, right):
        return self.op("bool.or", "bool", (left, right))

    def failure(self, name, status):
        self.block(name)
        self.ret(self.const(status))

def add_offset(f, base, delta):
    return f.const(base + delta) if type(base) is int else f.op(
        "int.add.wrap", "u64", (base, f.const(delta)))

def borrow(f, root, offset, length, mutable):
    at = f.const(offset, "usize") if type(offset) is int else f.op(
        "int.cast", "usize", (offset,), {"mode": "wrap"})
    return f.op("borrow.mut_range" if mutable else "borrow.read_range",
                "mutbuf" if mutable else "readbuf",
                (root, at, f.const(length, "usize")))

def end(f, view):
    f.lines.append("  _ = loan.end(" + view + ")")

def copy_between(f, source, source_offset, destination, destination_offset, length):
    incoming = borrow(f, source, source_offset, length, False)
    outgoing = borrow(f, destination, destination_offset, length, True)
    f.call("og_copy", "u32", incoming, outgoing)
    end(f, outgoing)
    end(f, incoming)

def accept(f, status, next_block, arguments):
    okay = f.eq(status, f.const(0))
    f.branch(okay, next_block, arguments, "refused", (status,))

def group_check(f, owner, work, owner_offset=0):
    descriptor = borrow(f, owner, owner_offset, 64, False)
    leaves = borrow(f, owner, owner_offset + 64, 320, False)
    result = borrow(f, work, 648, 128, True)
    status = f.call(IMPORTS[2], "u64", descriptor, leaves, result)
    end(f, result)
    end(f, leaves)
    end(f, descriptor)
    return status

def owner_predicate(f, name, owner):
    view = borrow(f, owner, 0, 384, False)
    result = f.call(name, "bool", view)
    end(f, view)
    return result

def selected(f, request, staged=False):
    first = f.eq(f.read(request, 40), f.const(0))
    return f.op("select", "u64", (
        first, f.const(192 if staged else 64), f.const(352 if staged else 224)))

def id_domain(f, value):
    return f.all((
        f.op("compare.lt", "bool", (f.const(0), value)),
        f.op("compare.le", "bool", (value, f.const(2147483647))),
    ))

def nonzero(f, value):
    return f.op("compare.lt", "bool", (f.const(0), value))

def roots(prefix, first="request", owner_type="mutbuf"):
    return ((prefix + "_" + first, "readbuf"),
            (prefix + "_owner", owner_type), (prefix + "_work", "mutbuf"))

def names(parameters):
    return tuple(name for name, _ in parameters)

def initialize():
    params = roots("start", "config")
    f = OwnerFunction(EXPORTS[0], params)
    shape(f, params, (96, 384, 776))
    f.block("valid", roots("valid", "config"))
    w = [f.read("valid_config", i * 8) for i in range(12)]
    good = f.all((
        f.eq(w[0], f.const(1)), id_domain(f, w[1]), nonzero(f, w[2]),
        f.op("compare.le", "bool", (f.const(10), w[3])),
        f.op("compare.le", "bool", (w[3], f.const(63))),
        f.op("compare.le", "bool", (w[4], f.const(1))),
        f.op("compare.le", "bool", (w[5], f.const(1))),
        nonzero(f, w[6]), id_domain(f, w[7]), nonzero(f, w[8]),
        f.either(f.op("compare.lt", "bool", (w[7], w[1])),
                 f.op("compare.lt", "bool", (w[1], w[7]))),
        *[f.eq(w[i], f.const(0)) for i in (9, 10, 11)],
    ))
    f.branch(good, "blank", names(roots("valid", "config")), "invalid")
    f.block("blank", roots("blank", "config"))
    view = borrow(f, "blank_owner", 0, 384, False)
    empty = f.call("og_all_zero", "bool", view)
    end(f, view)
    f.branch(empty, "stage", names(roots("blank", "config")), "closed")

    f.block("stage", roots("stage", "config"))
    cfg = [f.read("stage_config", i * 8) for i in range(9)]
    # Only the private staged owner is cleared; public work[0:128] is untouched.
    zero = f.const(0)
    staged_owner = borrow(f, "stage_work", 128, 384, True)
    f.call("og_zero", "u32", staged_owner)
    end(f, staged_owner)
    descriptor = (f.const(1), cfg[1], cfg[2], cfg[3], cfg[4], cfg[5], f.const(2), zero)
    for i, value in enumerate(descriptor):
        f.write("stage_work", 128 + 8 * i, value)
    leader_config = (f.const(1), cfg[1], cfg[6], cfg[1], cfg[2], cfg[3], cfg[4], cfg[5])
    for i, value in enumerate(leader_config):
        f.write("stage_work", 512 + 8 * i, value)
    config_view = borrow(f, "stage_work", 512, 64, False)
    leader = borrow(f, "stage_work", 192, 160, True)
    status = f.call(IMPORTS[0], "u64", config_view, leader)
    end(f, leader)
    end(f, config_view)
    accept(f, status, "worker", names(roots("stage", "config")))

    f.block("worker", roots("worker", "config"))
    cfg = [f.read("worker_config", i * 8) for i in range(9)]
    worker_config = (f.const(1), cfg[7], cfg[8], cfg[1], cfg[2], cfg[3], cfg[4], cfg[5])
    for i, value in enumerate(worker_config):
        f.write("worker_work", 512 + 8 * i, value)
    config_view = borrow(f, "worker_work", 512, 64, False)
    worker = borrow(f, "worker_work", 352, 160, True)
    status = f.call(IMPORTS[0], "u64", config_view, worker)
    end(f, worker)
    end(f, config_view)
    accept(f, status, "check", ("worker_owner", "worker_work"))

    f.block("check", (("check_owner", "mutbuf"), ("check_work", "mutbuf")))
    status = group_check(f, "check_work", "check_work", 128)
    accept(f, status, "commit", ("check_owner", "check_work"))
    f.block("commit", (("commit_owner", "mutbuf"), ("commit_work", "mutbuf")))
    copy_between(f, "commit_work", 136, "commit_owner", 8, 376)
    copy_between(f, "commit_work", 128, "commit_owner", 0, 8)
    f.ret(f.const(0))
    f.block("refused", (("refused_status", "u64"),))
    f.ret("refused_status")
    f.failure("invalid", INVALID)
    f.failure("closed", CLOSED)
    return f.finish()

def fixed_validator():
    f = OwnerFunction("og_owner_fixed", (("start_owner", "readbuf"),),
                      "bool", ("read", "trap"))
    size = f.op("buffer.len", "usize", ("start_owner",))
    f.branch(f.eq(size, f.const(384, "usize")), "check", ("start_owner",), "bad")
    f.block("check", (("check_owner", "readbuf"),))
    count = f.read("check_owner", 48)
    group = f.read("check_owner", 8)
    leader = f.read("check_owner", 80)
    worker = f.read("check_owner", 240)
    distinct = f.either(f.op("compare.lt", "bool", (worker, leader)),
                        f.op("compare.lt", "bool", (leader, worker)))
    f.ret(f.all((f.eq(count, f.const(2)), f.eq(leader, group), distinct)))
    f.block("bad")
    f.ret(f.const(False, "bool"))
    return f.finish()

def reserve_validator():
    f = OwnerFunction("og_live_sequence_reserve", (("start_owner", "readbuf"),),
                      "bool", ("read", "trap"))
    checks = []
    for base in (64, 224):
        phase = f.read("start_owner", base + 8)
        sequence = f.read("start_owner", base + 48)
        checks.append(f.either(
            f.eq(phase, f.const(2)),
            f.op("compare.lt", "bool", (sequence, f.const(MASK)))))
    f.ret(f.all(checks))
    return f.finish()

def apply():
    params = roots("start")
    f = OwnerFunction(EXPORTS[1], params)
    shape(f, params, (160, 384, 776))
    f.block("valid", roots("valid"))
    request = [f.read("valid_request", i * 8) for i in range(10)]
    # Expected generation and current sequence are arbitrary u64 tags.
    # TIDs must be in the ID domain and incarnation tags must be nonzero.
    good = f.all((
        f.eq(request[0], f.const(1)),
        f.op("compare.le", "bool", (request[1], f.const(1))),
        id_domain(f, request[2]), nonzero(f, request[3]),
        f.op("compare.le", "bool", (request[5], f.const(1))),
        id_domain(f, request[6]), nonzero(f, request[7]),
        f.eq(request[9], f.const(0)),
    ))
    f.branch(good, "structure", names(roots("valid")), "invalid")
    f.block("structure", roots("structure"))
    fixed = owner_predicate(f, "og_owner_fixed", "structure_owner")
    f.branch(fixed, "group", names(roots("structure")), "invalid")
    f.block("group", roots("group"))
    status = group_check(f, "group_owner", "group_work")
    accept(f, status, "reserve", names(roots("group")))
    f.block("reserve", roots("reserve"))
    reserved = owner_predicate(f, "og_live_sequence_reserve", "reserve_owner")
    f.branch(reserved, "tags", names(roots("reserve")), "invalid")
    f.block("tags", roots("tags"))
    base = selected(f, "tags_request")
    equalities = [
        f.eq(f.read("tags_request", 16), f.read("tags_owner", 8, True)),
        f.eq(f.read("tags_request", 24), f.read("tags_owner", 16, True)),
        f.eq(f.read("tags_request", 32), f.const(1)),
    ]
    for request_offset, leaf_offset in ((48, 16), (56, 24), (64, 48)):
        equalities.append(f.eq(
            f.read("tags_request", request_offset),
            f.read("tags_owner", add_offset(f, base, leaf_offset), True)))
    f.branch(f.all(equalities), "live", names(roots("tags")), "stale")
    f.block("live", roots("live"))
    base = selected(f, "live_request")
    phase = f.read("live_owner", add_offset(f, base, 8), True)
    f.branch(f.eq(phase, f.const(1)), "headroom", names(roots("live")), "closed")
    f.block("headroom", roots("headroom"))
    base = selected(f, "headroom_request")
    sequence = f.read("headroom_owner", add_offset(f, base, 48), True)
    sealing = f.eq(f.read("headroom_request", 8), f.const(1))
    can_add = f.op("compare.lt", "bool", (sequence, f.const(MASK - 1)))
    f.branch(f.either(sealing, can_add), "stage", names(roots("headroom")), "exhausted")

    f.block("stage", roots("stage"))
    copy_between(f, "stage_owner", 0, "stage_work", 128, 384)
    base = selected(f, "stage_request", True)
    event = [f.const(1), f.read("stage_request", 8)]
    # Every event identity and next sequence comes from the staged owned leaf.
    event.extend(f.read("stage_work", add_offset(f, base, offset), True)
                 for offset in (16, 24, 32, 40))
    sequence = f.read("stage_work", add_offset(f, base, 48), True)
    event.append(f.op("int.add.wrap", "u64", (sequence, f.const(1))))
    event.extend(f.read("stage_request", offset) for offset in range(80, 160, 8))
    for i, value in enumerate(event):
        f.write("stage_work", 512 + i * 8, value)
    # The fixed disjoint backend proves sibling loan ranges from usize literals.
    # Keep the event and selected leaf loans entirely inside each constant branch.
    first = f.eq(f.read("stage_request", 40), f.const(0))
    f.branch(first, "apply_leader", names(roots("stage")),
             "apply_worker", names(roots("stage")))
    for label, leaf_offset in (("apply_leader", 192), ("apply_worker", 352)):
        f.block(label, roots(label))
        event_view = borrow(f, label + "_work", 512, 136, False)
        target = borrow(f, label + "_work", leaf_offset, 160, True)
        status = f.call(IMPORTS[1], "u64", event_view, target)
        end(f, target)
        end(f, event_view)
        accept(f, status, "commit", names(roots(label)))

    f.block("commit", roots("commit"))
    source = selected(f, "commit_request", True)
    destination = selected(f, "commit_request")
    # Only counters, phase and sequence are written; header/other leaf stay identical.
    copy_between(f, "commit_work", add_offset(f, source, 80),
                 "commit_owner", add_offset(f, destination, 80), 80)
    copy_between(f, "commit_work", add_offset(f, source, 8),
                 "commit_owner", add_offset(f, destination, 8), 8)
    copy_between(f, "commit_work", add_offset(f, source, 48),
                 "commit_owner", add_offset(f, destination, 48), 8)
    f.ret(f.const(0))
    f.block("refused", (("refused_status", "u64"),))
    f.ret("refused_status")
    for label, status in (("invalid", INVALID), ("stale", STALE),
                          ("closed", CLOSED), ("exhausted", EXHAUSTED)):
        f.failure(label, status)
    return f.finish()

def collect():
    params = roots("start", "query", "readbuf")
    f = OwnerFunction(EXPORTS[2], params)
    shape(f, params, (64, 384, 776))
    f.block("valid", roots("valid", "query", "readbuf"))
    query = [f.read("valid_query", i * 8) for i in range(8)]
    good = f.all((
        f.eq(query[0], f.const(1)), id_domain(f, query[1]), nonzero(f, query[2]),
        f.eq(query[6], f.const(0)), f.eq(query[7], f.const(0)),
    ))
    f.branch(good, "structure", names(roots("valid", "query", "readbuf")), "invalid")
    f.block("structure", roots("structure", "query", "readbuf"))
    fixed = owner_predicate(f, "og_owner_fixed", "structure_owner")
    f.branch(fixed, "group", names(roots("structure", "query", "readbuf")), "invalid")
    f.block("group", roots("group", "query", "readbuf"))
    status = group_check(f, "group_owner", "group_work")
    accept(f, status, "reserve", names(roots("group", "query", "readbuf")))
    f.block("reserve", roots("reserve", "query", "readbuf"))
    reserved = owner_predicate(f, "og_live_sequence_reserve", "reserve_owner")
    f.branch(reserved, "tags", names(roots("reserve", "query", "readbuf")), "invalid")
    f.block("tags", roots("tags", "query", "readbuf"))
    same = f.all((
        f.eq(f.read("tags_query", 8), f.read("tags_owner", 8)),
        f.eq(f.read("tags_query", 16), f.read("tags_owner", 16)),
        f.eq(f.read("tags_query", 24), f.const(1)),
        f.eq(f.read("tags_query", 32), f.read("tags_owner", 112)),
        f.eq(f.read("tags_query", 40), f.read("tags_owner", 272)),
    ))
    f.branch(same, "commit", ("tags_work",), "stale")
    f.block("commit", (("commit_work", "mutbuf"),))
    copy_between(f, "commit_work", 656, "commit_work", 8, 120)
    copy_between(f, "commit_work", 648, "commit_work", 0, 8)
    f.ret(f.const(0))
    f.block("refused", (("refused_status", "u64"),))
    f.ret("refused_status")
    f.failure("invalid", INVALID)
    f.failure("stale", STALE)
    return f.finish()

def zero_helper(check_only):
    typ = "readbuf" if check_only else "mutbuf"
    f = OwnerFunction("og_all_zero" if check_only else "og_zero",
                      (("start_buffer", typ),), "bool" if check_only else "u32",
                      ("read", "trap") if check_only else ("write", "trap"))
    length = f.op("buffer.len", "usize", ("start_buffer",))
    length64 = f.op("int.cast", "u64", (length,), {"mode": "wrap"})
    index = f.const(0)
    f.lines.append("  jump loop(start_buffer," + length64 + "," + index + ")")
    params = (("loop_buffer", typ), ("loop_length", "u64"), ("loop_index", "u64"))
    f.block("loop", params)
    more = f.op("compare.lt", "bool", ("loop_index", "loop_length"))
    f.branch(more, "byte", ("loop_buffer", "loop_length", "loop_index"), "done")
    f.block("byte", (("byte_buffer", typ), ("byte_length", "u64"), ("byte_index", "u64")))
    at = f.op("int.cast", "usize", ("byte_index",), {"mode": "wrap"})
    zero = f.const(0, "u8")
    if check_only:
        value = f.op("buffer.load", "u8", ("byte_buffer", at))
        empty = f.eq(value, zero)
        f.branch(empty, "advance", ("byte_buffer", "byte_length", "byte_index"), "bad")
    else:
        f.lines.append("  _ = buffer.store(byte_buffer," + at + "," + zero + ")")
        f.lines.append("  jump advance(byte_buffer,byte_length,byte_index)")
    f.block("advance", (("advance_buffer", typ), ("advance_length", "u64"), ("advance_index", "u64")))
    successor = f.op("int.add.wrap", "u64", ("advance_index", f.const(1)))
    f.lines.append("  jump loop(advance_buffer,advance_length," + successor + ")")
    f.block("done")
    f.ret(f.const(True, "bool") if check_only else f.const(0, "u32"))
    if check_only:
        f.block("bad")
        f.ret(f.const(False, "bool"))
    return f.finish()

def render():
    helpers = HELPERS.replace("rr_read64", "og_read64").replace("rr_write64", "og_write64")
    reading = helpers[:helpers.index("fn og_write64(")]
    mutable_read = reading.replace("og_read64", "og_read_mut64").replace(":readbuf", ":mutbuf")
    return (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + ",".join(EXPORTS) + ")\n"
        + "import " + IMPORTS[0] + "(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
        + "import " + IMPORTS[1] + "(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
        + "import " + IMPORTS[2] + "(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
        + initialize() + apply() + collect() + fixed_validator() + reserve_validator()
        + helpers + mutable_read + COPY + zero_helper(True) + zero_helper(False)
    )

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    raw = render().encode("ascii")
    if args.write_to:
        args.write_to.parent.mkdir(parents=True, exist_ok=True)
        with args.write_to.open("xb") as stream:
            stream.write(raw)
        if args.write_to.read_bytes() != raw:
            raise RuntimeError("Owned-group source readback mismatch")
    elif args.check.read_bytes() != raw:
        raise RuntimeError("Owned-group source differs from deterministic author")
    print(json.dumps(dict(status="SOURCE_TEXT_MATCH", bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(), exports=list(EXPORTS), imports=list(IMPORTS),
        compiler_invocations=0, HIA_executed=False, native_executed=False), sort_keys=True))

if __name__ == "__main__":
    main()

