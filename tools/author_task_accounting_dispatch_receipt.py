#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically emit the ordinary dispatch-receipt wrapper and ABI."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Receipt author requires Python without -O or -OO")
TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS / "author_task_rusage_values.py"
DEPENDENCY_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError("Receipt text-helper identity mismatch")
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

MASK = (1 << 64) - 1
INVALID, STALE, CLOSED = MASK - 21, MASK - 10, MASK - 113
EXHAUSTED, BUSY, INCOMPLETE = MASK - 74, MASK - 15, MASK - 114
IDLE, CAPTURED, PENDING, ACCOUNTED = 1, 2, 3, 4
CONTRACT_SHA256 = "38fed324cf196e378a0b9e8d619a33134c7f112ceff3311dd2c5fa070f226fec"
CONTRACT_BYTES = 20088
EXPORTS = tuple("native_task_accounting_dispatch_receipt_" + name
                for name in ("init", "capture", "observe", "account"))
IMPORTS = ("native_task_accounting_supplied_interval_init",
           "native_task_accounting_supplied_interval_advance")
SOURCE_REL = "src/task_accounting_dispatch_receipt.hepta"
AUTHOR_REL = "tools/author_task_accounting_dispatch_receipt.py"
ABI_REL = "compatibility/task-accounting-dispatch-receipt-abi.json"


class ReceiptFunction(Function):
    def read(self, root, offset, mutable=False):
        if type(offset) is not int:
            raise TypeError("Receipt word offsets must be literal integers")
        return self.call("dr_read_mut64" if mutable else "dr_read64",
                         "u64", root, self.const(offset))

    def write(self, root, offset, value):
        if type(offset) is not int:
            raise TypeError("Receipt word offsets must be literal integers")
        return self.call("dr_write64", "u32", root, self.const(offset), value)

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


def borrow(f, root, offset, length, mutable=False):
    if type(offset) is not int or type(length) is not int or offset < 0 or length <= 0:
        raise ValueError("Only nonnegative literal offsets and positive literal lengths")
    return f.op("borrow.mut_range" if mutable else "borrow.read_range",
                "mutbuf" if mutable else "readbuf",
                (root, f.const(offset, "usize"), f.const(length, "usize")))


def end(f, view):
    f.lines.append("  _ = loan.end(" + view + ")")


def copy_between(f, source, source_offset, destination, destination_offset, length):
    incoming = borrow(f, source, source_offset, length)
    outgoing = borrow(f, destination, destination_offset, length, True)
    f.call("dr_copy", "u32", incoming, outgoing)
    end(f, outgoing)
    end(f, incoming)


def accept(f, status, block, args):
    f.branch(f.eq(status, f.const(0)), block, args, "refused", (status,))


def names(params):
    return tuple(name for name, _ in params)


def roots(prefix):
    return ((prefix + "_input", "readbuf"),
            (prefix + "_public", "mutbuf"), (prefix + "_work", "mutbuf"))


def read_pair(prefix):
    return ((prefix + "_input", "readbuf"), (prefix + "_public", "readbuf"))


def pid_valid(f, value):
    return f.all((f.nonzero(value),
                  f.op("compare.le", "bool", (value, f.const((1 << 31) - 1)))))


def zero_region(f, root, offset, length):
    view = borrow(f, root, offset, length)
    good = f.call("dr_all_zero", "bool", view)
    end(f, view)
    return good


def config_valid():
    f = ReceiptFunction("dr_config_valid", (("start_input", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {offset: f.read("start_input", offset)
         for offset in (0, 8, 16, 24, 32, 40, 48, 56, 88, 96, 104, 112, 120)}
    first = f.eq(p[112], f.const(0))
    slot = f.op("select", "u64", (first, p[96], p[104]))
    packed_slot = f.op("bit.and", "u64", (p[120], f.const(31)))
    f.ret(f.all((
        f.eq(p[0], f.const(1)), f.nonzero(p[8]), f.nonzero(p[16]), f.nonzero(p[24]),
        f.eq(p[40], f.const(1)), f.op("compare.le", "bool", (f.const(2), p[48])),
        f.op("compare.le", "bool", (p[48], f.const(32))), f.eq(p[56], f.const(0)),
        f.eq(p[32], p[88]), f.op("compare.ne", "bool", (p[96], p[104])),
        f.op("compare.lt", "bool", (p[96], p[48])),
        f.op("compare.lt", "bool", (p[104], p[48])),
        f.op("compare.le", "bool", (p[112], f.const(1))), f.eq(packed_slot, slot),
    )))
    return f.finish()


def envelope_valid(ordinal_required):
    name = "dr_envelope_retained_valid" if ordinal_required else "dr_envelope_capture_valid"
    f = ReceiptFunction(name, (("start_input", "readbuf"),), "bool", ("read", "trap"))
    p = {offset: f.read("start_input", offset) for offset in (0, 8, 16, 24, 56)}
    checks = [f.eq(p[0], f.const(1)), f.nonzero(p[8]), f.nonzero(p[16]),
              f.nonzero(p[24]), f.eq(p[56], f.const(0))]
    if ordinal_required:
        checks.append(f.nonzero(f.read("start_input", 40)))
    f.ret(f.all(checks))
    return f.finish()


def protocol_header_valid():
    f = ReceiptFunction("dr_protocol_header_valid", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {offset: f.read("start_public", offset) for offset in (0, 8, 16, 24, 32, 144, 152)}
    f.ret(f.all((
        f.eq(p[0], f.const(1)),
        f.op("compare.le", "bool", (f.const(IDLE), p[8])),
        f.op("compare.le", "bool", (p[8], f.const(ACCOUNTED))),
        f.nonzero(p[16]), f.nonzero(p[24]), f.nonzero(p[32]),
        f.eq(p[144], f.const(1)),
        f.op("compare.le", "bool", (f.const(2), p[152])),
        f.op("compare.le", "bool", (p[152], f.const(32))),
    )))
    return f.finish()


def owner_core_valid():
    f = ReceiptFunction("dr_owner_core_valid", (("start_owner", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {offset: f.read("start_owner", offset)
         for offset in (0, 8, 16, 32, 40, 48, 64, 80, 88, 168, 208, 328, 368)}
    total = f.op("int.add.wrap", "u64", (p[208], p[368]))
    f.ret(f.all((
        f.eq(p[0], f.const(1)), f.nonzero(p[8]), f.nonzero(p[16]),
        f.op("compare.ne", "bool", (p[32], p[40])),
        f.op("compare.le", "bool", (p[48], f.const(1))),
        f.op("compare.le", "bool", (p[64], f.const(1))), f.eq(p[88], f.const(1)),
        f.eq(p[168], f.const(1)), f.eq(p[328], f.const(1)),
        f.op("compare.ge", "bool", (total, p[208])), f.eq(total, p[80]),
    )))
    return f.finish()


def owner_profile_valid():
    f = ReceiptFunction("dr_owner_profile_valid", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    p = {offset: f.read("start_public", offset)
         for offset in (40, 152, 344, 352, 360, 368, 376)}
    first = f.eq(p[368], f.const(0))
    slot = f.op("select", "u64", (first, p[352], p[360]))
    low = f.op("bit.and", "u64", (p[376], f.const(31)))
    f.ret(f.all((f.eq(p[40], p[344]),
                 f.op("compare.lt", "bool", (p[352], p[152])),
                 f.op("compare.lt", "bool", (p[360], p[152])), f.eq(low, slot))))
    return f.finish()


def packed_words():
    keys = ("old", "next", "before", "after", "leader", "worker")
    params = tuple(("start_" + name, "u64") for name in keys)
    f = ReceiptFunction("dr_packed_words", params, "bool", ("read", "trap"))
    old, new, before, after, leader, worker = names(params)
    mapped_old = f.either(f.eq(old, leader), f.eq(old, worker))
    mapped_new = f.either(f.eq(new, leader), f.eq(new, worker))
    low_before = f.op("bit.and", "u64", (before, f.const(31)))
    low_after = f.op("bit.and", "u64", (after, f.const(31)))
    # Revision4: terminal f30 bounds BOTH SWITCH and STAY before f32 dispatch.
    available = f.op("compare.lt", "bool", (before, f.const(MASK - 31)))
    valid = f.all((mapped_old, mapped_new, f.eq(low_before, old), f.eq(low_after, new), available))
    f.branch(valid, "kind", (old, new, before, after), "bad")
    f.block("kind", (("kind_old", "u64"), ("kind_next", "u64"),
                     ("kind_before", "u64"), ("kind_after", "u64")))
    f.branch(f.eq("kind_old", "kind_next"), "stay", ("kind_before", "kind_after"),
             "switch", ("kind_before", "kind_after", "kind_next"))
    f.block("stay", (("stay_before", "u64"), ("stay_after", "u64")))
    f.ret(f.eq("stay_before", "stay_after"))
    f.block("switch", (("switch_before", "u64"), ("switch_after", "u64"), ("switch_next", "u64")))
    generation = f.op("bit.and", "u64", ("switch_before", f.const(MASK ^ 31)))
    successor = f.op("int.add.wrap", "u64", (generation, f.const(32)))
    expected = f.op("bit.or", "u64", (successor, "switch_next"))
    f.ret(f.eq(expected, "switch_after"))
    f.boolean_end()
    return f.finish()


def request_packed_valid():
    f = ReceiptFunction("dr_request_packed_valid",
                        (("start_request", "readbuf"), ("start_owner", "readbuf")),
                        "bool", ("read", "trap"))
    values = [f.read("start_request", offset) for offset in (48, 112, 56, 120)]
    values += [f.read("start_owner", offset) for offset in (32, 40)]
    f.ret(f.call("dr_packed_words", "bool", *values))
    return f.finish()


def retained_domains():
    f = ReceiptFunction("dr_retained_domains", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    r = {i: f.read("start_public", 160 + 8*i)
         for i in (0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19)}
    f.ret(f.all((
        f.nonzero(f.read("start_public", 48)), f.eq(f.read("start_public", 56), r[4]),
        f.op("compare.lt", "bool", (r[4], f.const(MASK))),
        f.eq(r[0], f.const(1)), f.eq(r[19], f.const(1)),
        f.nonzero(r[1]), f.nonzero(r[2]),
        f.eq(r[1], f.read("start_public", 328)), f.eq(r[2], f.read("start_public", 336)),
        f.eq(r[3], f.read("start_public", 344)),
        f.op("compare.le", "bool", (r[8], f.const(1))),
        f.op("compare.le", "bool", (r[16], f.const(1))),
        f.op("compare.ge", "bool", (r[13], r[5])),
        pid_valid(f, r[9]), pid_valid(f, r[11]), f.nonzero(r[10]), f.nonzero(r[12]),
        f.eq(r[17], f.const(1)),
        f.op("compare.lt", "bool", (r[18], f.const(MASK - 1))),
    )))
    return f.finish()


def old_identity_valid():
    f = ReceiptFunction("dr_old_identity_valid", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    old = f.read("start_public", 208)
    leader = f.read("start_public", 352)
    f.branch(f.eq(old, leader), "leader", ("start_public",), "worker_check", ("start_public",))
    f.block("worker_check", (("worker_check_public", "readbuf"),))
    f.branch(f.eq(f.read("worker_check_public", 208), f.read("worker_check_public", 360)),
             "worker", ("worker_check_public",), "bad")
    for label, base in (("leader", 480), ("worker", 640)):
        root = label + "_public"
        f.block(label, ((root, "readbuf"),))
        f.ret(f.all(tuple(f.eq(f.read(root, request), f.read(root, base + leaf))
                         for request, leaf in ((248, 16), (256, 24), (232, 32), (240, 40)))))
    f.boolean_end()
    return f.finish()


def old_sequence_matches():
    f = ReceiptFunction("dr_old_sequence_matches",
                        (("start_public", "readbuf"), ("start_expected", "u64")),
                        "bool", ("read", "trap"))
    old = f.read("start_public", 208)
    f.branch(f.eq(old, f.read("start_public", 352)), "leader",
             ("start_public", "start_expected"), "worker_check",
             ("start_public", "start_expected"))
    f.block("worker_check", (("worker_check_public", "readbuf"), ("worker_check_expected", "u64")))
    f.branch(f.eq(f.read("worker_check_public", 208), f.read("worker_check_public", 360)),
             "worker", ("worker_check_public", "worker_check_expected"), "bad")
    for label, offset in (("leader", 528), ("worker", 688)):
        f.block(label, ((label + "_public", "readbuf"), (label + "_expected", "u64")))
        f.ret(f.eq(f.read(label + "_public", offset), label + "_expected"))
    f.boolean_end()
    return f.finish()


def retained_common():
    f = ReceiptFunction("dr_retained_common", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    domains = f.call("dr_retained_domains", "bool", "start_public")
    f.branch(domains, "packed", ("start_public",), "bad")
    f.block("packed", (("packed_public", "readbuf"),))
    request = borrow(f, "packed_public", 160, 160)
    owner = borrow(f, "packed_public", 320, 480)
    good = f.call("dr_request_packed_valid", "bool", request, owner)
    end(f, owner); end(f, request)
    f.branch(good, "handle", ("packed_public",), "bad")
    f.block("handle", (("handle_public", "readbuf"),))
    f.ret(f.call("dr_old_identity_valid", "bool", "handle_public"))
    f.boolean_end()
    return f.finish()


def phase_idle():
    f = ReceiptFunction("dr_phase_idle", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    empty_header = zero_region(f, "start_public", 48, 96)
    empty_request = zero_region(f, "start_public", 160, 160)
    f.ret(f.all((empty_header, empty_request, f.eq(f.read("start_public", 400), f.const(0)))))
    return f.finish()


def phase_pre():
    f = ReceiptFunction("dr_phase_pre", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    first = f.eq(f.read("start_public", 368), f.const(0))
    slot = f.op("select", "u64", (first, f.read("start_public", 352), f.read("start_public", 360)))
    sequence = f.call("dr_old_sequence_matches", "bool", "start_public",
                      f.read("start_public", 304))
    f.ret(f.all((
        f.eq(f.read("start_public", 192), f.read("start_public", 400)),
        f.eq(f.read("start_public", 200), f.read("start_public", 392)),
        f.eq(f.read("start_public", 208), slot),
        f.eq(f.read("start_public", 216), f.read("start_public", 376)),
        f.eq(f.read("start_public", 224), f.read("start_public", 384)), sequence,
    )))
    return f.finish()


def phase_captured():
    f = ReceiptFunction("dr_phase_captured", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    empty = zero_region(f, "start_public", 64, 80)
    pre = f.call("dr_phase_pre", "bool", "start_public")
    f.ret(f.all((empty, pre)))
    return f.finish()


def eoi_valid():
    params = tuple(("start_" + key, "u64") for key in ("seen", "raw", "eoi", "terminal"))
    f = ReceiptFunction("dr_eoi_valid", params, "bool", ("read", "trap"))
    f.branch(f.op("compare.le", "bool", ("start_seen", f.const(1))),
             "kind", names(params), "bad")
    f.block("kind", tuple(("kind_" + key, "u64") for key in ("seen", "raw", "eoi", "terminal")))
    f.branch(f.eq("kind_seen", f.const(0)), "unseen", ("kind_eoi", "kind_terminal"),
             "seen", ("kind_raw", "kind_eoi", "kind_terminal"))
    f.block("unseen", (("unseen_eoi", "u64"), ("unseen_terminal", "u64")))
    f.ret(f.all((f.eq("unseen_eoi", f.const(0)), f.eq("unseen_terminal", f.const(0)))))
    f.block("seen", (("seen_raw", "u64"), ("seen_eoi", "u64"), ("seen_terminal", "u64")))
    expected = f.op("select", "u64", (f.eq("seen_eoi", f.const(0)), "seen_raw", f.const(71)))
    f.ret(f.eq(expected, "seen_terminal"))
    f.boolean_end()
    return f.finish()


def receipt_valid():
    f = ReceiptFunction("dr_receipt_valid", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    stay = f.eq(f.read("start_public", 208), f.read("start_public", 272))
    kind = f.op("select", "u64", (stay, f.const(2), f.const(1)))
    raw = f.op("select", "u64", (stay, f.const(64), f.const(0)))
    flag = f.read("start_public", 104)
    eoi = f.call("dr_eoi_valid", "bool", flag, f.read("start_public", 96),
                 f.read("start_public", 112), f.read("start_public", 128))
    f.ret(f.all((
        f.eq(f.read("start_public", 72), f.read("start_public", 216)),
        f.eq(f.read("start_public", 80), f.read("start_public", 280)),
        f.eq(f.read("start_public", 88), kind), f.eq(f.read("start_public", 96), raw),
        f.eq(f.read("start_public", 120), flag), eoi,
    )))
    return f.finish()


def phase_pending():
    f = ReceiptFunction("dr_phase_pending", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    f.ret(f.all((f.eq(f.read("start_public", 64), f.const(0)),
                 f.eq(f.read("start_public", 136), f.const(0)),
                 f.call("dr_phase_pre", "bool", "start_public"))))
    return f.finish()


def phase_accounted():
    f = ReceiptFunction("dr_phase_accounted", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    token = f.read("start_public", 192)
    sequence = f.read("start_public", 304)
    guards = f.all((f.op("compare.lt", "bool", (token, f.const(MASK))),
                    f.op("compare.lt", "bool", (sequence, f.const(MASK - 1)))))
    f.branch(guards, "fields", ("start_public",), "bad")
    f.block("fields", (("fields_public", "readbuf"),))
    p = "fields_public"
    next_token = f.op("int.add.wrap", "u64", (f.read(p, 192), f.const(1)))
    next_sequence = f.op("int.add.wrap", "u64", (f.read(p, 304), f.const(1)))
    first = f.eq(f.read(p, 368), f.const(0))
    current = f.op("select", "u64", (first, f.read(p, 352), f.read(p, 360)))
    f.ret(f.all((
        f.eq(f.read(p, 64), next_token), f.eq(f.read(p, 400), next_token),
        f.eq(f.read(p, 392), f.read(p, 264)),
        f.eq(f.read(p, 136), f.read(p, 264)), f.eq(current, f.read(p, 272)),
        f.eq(f.read(p, 376), f.read(p, 280)), f.eq(f.read(p, 384), f.read(p, 288)),
        f.call("dr_old_sequence_matches", "bool", p, next_sequence),
    )))
    f.boolean_end()
    return f.finish()


def record_valid():
    f = ReceiptFunction("dr_record_valid", (("start_public", "readbuf"),),
                        "bool", ("read", "trap"))
    f.branch(f.call("dr_protocol_header_valid", "bool", "start_public"),
             "owner", ("start_public",), "bad")
    f.block("owner", (("owner_public", "readbuf"),))
    owner = borrow(f, "owner_public", 320, 480)
    valid = f.call("dr_owner_core_valid", "bool", owner)
    end(f, owner)
    f.branch(valid, "profile", ("owner_public",), "bad")
    f.block("profile", (("profile_public", "readbuf"),))
    f.branch(f.call("dr_owner_profile_valid", "bool", "profile_public"),
             "phase", ("profile_public",), "bad")
    f.block("phase", (("phase_public", "readbuf"),))
    f.branch(f.eq(f.read("phase_public", 8), f.const(IDLE)),
             "idle", ("phase_public",), "retained", ("phase_public",))
    f.block("idle", (("idle_public", "readbuf"),))
    f.ret(f.call("dr_phase_idle", "bool", "idle_public"))
    f.block("retained", (("retained_public", "readbuf"),))
    f.branch(f.call("dr_retained_common", "bool", "retained_public"),
             "active", ("retained_public",), "bad")
    f.block("active", (("active_public", "readbuf"),))
    f.branch(f.eq(f.read("active_public", 8), f.const(CAPTURED)),
             "captured", ("active_public",), "receipt", ("active_public",))
    f.block("captured", (("captured_public", "readbuf"),))
    f.ret(f.call("dr_phase_captured", "bool", "captured_public"))
    f.block("receipt", (("receipt_public", "readbuf"),))
    f.branch(f.call("dr_receipt_valid", "bool", "receipt_public"),
             "completed", ("receipt_public",), "bad")
    f.block("completed", (("completed_public", "readbuf"),))
    f.branch(f.eq(f.read("completed_public", 8), f.const(PENDING)),
             "pending", ("completed_public",), "accounted", ("completed_public",))
    f.block("pending", (("pending_public", "readbuf"),))
    f.ret(f.call("dr_phase_pending", "bool", "pending_public"))
    f.block("accounted", (("accounted_public", "readbuf"),))
    f.ret(f.call("dr_phase_accounted", "bool", "accounted_public"))
    f.boolean_end()
    return f.finish()


def context_match():
    f = ReceiptFunction("dr_context_match", read_pair("start"), "bool", ("read", "trap"))
    f.ret(f.all(tuple(f.eq(f.read("start_input", i), f.read("start_public", p))
                     for i, p in ((8, 16), (16, 24), (24, 32), (32, 40)))))
    return f.finish()


def common_prefix(f, retained):
    envelope = "dr_envelope_retained_valid" if retained else "dr_envelope_capture_valid"
    valid = f.call(envelope, "bool", "start_input")
    f.branch(valid, "record", names(read_pair("start")), "invalid")
    f.block("record", read_pair("record"))
    valid = f.call("dr_record_valid", "bool", "record_public")
    f.branch(valid, "context", names(read_pair("record")), "invalid")
    f.block("context", read_pair("context"))
    same = f.call("dr_context_match", "bool", "context_input", "context_public")
    f.branch(same, "matched", names(read_pair("context")), "stale")
    f.block("matched", read_pair("matched"))
    return "matched_input", "matched_public"


def status_blocks(f, extra=()):
    f.block("done")
    f.ret(f.const(0))
    for label, code in (("invalid", INVALID), ("stale", STALE)) + tuple(extra):
        f.failure(label, code)


def init_preflight():
    f = ReceiptFunction("dr_init_preflight", read_pair("start"), "u64", ("read", "trap"))
    valid = f.call("dr_config_valid", "bool", "start_input")
    f.branch(valid, "blank", ("start_public",), "invalid")
    f.block("blank", (("blank_public", "readbuf"),))
    f.branch(f.call("dr_all_zero", "bool", "blank_public"), "done", (), "closed")
    f.block("done")
    f.ret(f.const(0))
    f.failure("invalid", INVALID)
    f.failure("closed", CLOSED)
    return f.finish()


def capture_previous():
    f = ReceiptFunction("dr_capture_previous", read_pair("start"), "bool", ("read", "trap"))
    last = f.read("start_public", 48)
    f.branch(f.nonzero(last), "compare", ("start_input", last), "bad")
    f.block("compare", (("compare_input", "readbuf"), ("compare_last", "u64")))
    previous = f.op("int.sub.wrap", "u64", ("compare_last", f.const(1)))
    f.ret(f.eq(f.read("compare_input", 40), previous))
    f.boolean_end()
    return f.finish()


def capture_fresh():
    f = ReceiptFunction("dr_capture_fresh", read_pair("start"), "bool", ("read", "trap"))
    # Called only after successful preflight; otherwise-not-fresh is exact replay.
    f.ret(f.eq(f.read("start_input", 40), f.read("start_public", 48)))
    return f.finish()


def capture_preflight():
    f = ReceiptFunction("dr_capture_preflight", read_pair("start"), "u64", ("read", "trap"))
    incoming, public = common_prefix(f, False)
    replay = f.call("dr_capture_previous", "bool", incoming, public)
    f.branch(replay, "replay", (incoming, public), "fresh", (incoming, public))
    f.block("replay", read_pair("replay"))
    token = f.eq(f.read("replay_input", 48), f.read("replay_public", 56))
    request = borrow(f, "replay_input", 64, 160)
    retained = borrow(f, "replay_public", 160, 160)
    equal = f.call("dr_equal", "bool", request, retained)
    end(f, retained); end(f, request)
    f.branch(f.all((token, equal)), "done", (), "stale")
    f.block("fresh", read_pair("fresh"))
    ordinal = f.eq(f.read("fresh_input", 40), f.read("fresh_public", 48))
    f.branch(ordinal, "phase", names(read_pair("fresh")), "stale")
    f.block("phase", read_pair("phase"))
    phase = f.read("phase_public", 8)
    quiescent = f.either(f.eq(phase, f.const(IDLE)), f.eq(phase, f.const(ACCOUNTED)))
    f.branch(quiescent, "capacity", names(read_pair("phase")), "busy")
    f.block("capacity", read_pair("capacity"))
    available = f.op("compare.lt", "bool", (f.read("capacity_public", 48), f.const(MASK)))
    f.branch(available, "cursor", names(read_pair("capacity")), "exhausted")
    f.block("cursor", read_pair("cursor"))
    cursor = f.read("cursor_public", 400)
    same = f.all((f.eq(f.read("cursor_input", 48), cursor),
                  f.eq(f.read("cursor_input", 96), cursor)))
    f.branch(same, "packed", names(read_pair("cursor")), "stale")
    f.block("packed", read_pair("packed"))
    request = borrow(f, "packed_input", 64, 160)
    owner = borrow(f, "packed_public", 320, 480)
    valid = f.call("dr_request_packed_valid", "bool", request, owner)
    end(f, owner); end(f, request)
    f.branch(valid, "done", (), "invalid")
    status_blocks(f, (("busy", BUSY), ("exhausted", EXHAUSTED)))
    return f.finish()


def account_preflight():
    f = ReceiptFunction("dr_account_preflight", read_pair("start"), "u64", ("read", "trap"))
    incoming, public = common_prefix(f, True)
    f.branch(f.eq(f.read(public, 8), f.const(IDLE)), "incomplete", (),
             "identity", (incoming, public))
    f.block("identity", read_pair("identity"))
    same = f.all((f.eq(f.read("identity_input", 40), f.read("identity_public", 48)),
                  f.eq(f.read("identity_input", 48), f.read("identity_public", 56))))
    f.branch(same, "phase", ("identity_public",), "stale")
    f.block("phase", (("phase_public", "readbuf"),))
    f.branch(f.eq(f.read("phase_public", 8), f.const(CAPTURED)), "incomplete", (), "done")
    status_blocks(f, (("incomplete", INCOMPLETE),))
    return f.finish()


def observation_input_valid():
    f = ReceiptFunction("dr_observation_input_valid", (("start_input", "readbuf"),),
                        "bool", ("read", "trap"))
    raw = f.read("start_input", 80)
    supported = f.either(f.eq(raw, f.const(0)), f.eq(raw, f.const(64)))
    eoi = f.call("dr_eoi_valid", "bool", f.read("start_input", 88), raw,
                 f.read("start_input", 96), f.read("start_input", 104))
    f.ret(f.all((supported, eoi)))
    return f.finish()


def observation_packed_valid():
    f = ReceiptFunction("dr_observation_packed_valid", read_pair("start"),
                        "bool", ("read", "trap"))
    before = f.read("start_input", 64)
    after = f.read("start_input", 72)
    old = f.op("bit.and", "u64", (before, f.const(31)))
    new = f.op("bit.and", "u64", (after, f.const(31)))
    valid = f.call("dr_packed_words", "bool", old, new, before, after,
                   f.read("start_public", 352), f.read("start_public", 360))
    raw = f.op("select", "u64", (f.eq(old, new), f.const(64), f.const(0)))
    f.ret(f.all((valid, f.eq(f.read("start_input", 80), raw))))
    return f.finish()


def observe_preflight():
    f = ReceiptFunction("dr_observe_preflight", read_pair("start"), "u64", ("read", "trap"))
    incoming, public = common_prefix(f, True)
    f.branch(f.eq(f.read(public, 8), f.const(IDLE)), "incomplete", (),
             "identity", (incoming, public))
    f.block("identity", read_pair("identity"))
    same = f.all((f.eq(f.read("identity_input", 40), f.read("identity_public", 48)),
                  f.eq(f.read("identity_input", 48), f.read("identity_public", 56))))
    f.branch(same, "input", names(read_pair("identity")), "stale")
    f.block("input", read_pair("input"))
    f.branch(f.call("dr_observation_input_valid", "bool", "input_input"),
             "packed", names(read_pair("input")), "invalid")
    f.block("packed", read_pair("packed"))
    f.branch(f.call("dr_observation_packed_valid", "bool", "packed_input", "packed_public"),
             "core", names(read_pair("packed")), "invalid")
    f.block("core", read_pair("core"))
    stay = f.eq(f.read("core_public", 208), f.read("core_public", 272))
    raw = f.op("select", "u64", (stay, f.const(64), f.const(0)))
    same = f.all((f.eq(f.read("core_input", 64), f.read("core_public", 216)),
                  f.eq(f.read("core_input", 72), f.read("core_public", 280)),
                  f.eq(f.read("core_input", 80), raw)))
    f.branch(same, "phase", names(read_pair("core")), "stale")
    f.block("phase", read_pair("phase"))
    f.branch(f.eq(f.read("phase_public", 8), f.const(CAPTURED)),
             "done", (), "flags", names(read_pair("phase")))
    f.block("flags", read_pair("flags"))
    equal = f.eq(f.read("flags_input", 88), f.read("flags_public", 104))
    f.branch(equal, "same", names(read_pair("flags")), "enrich", names(read_pair("flags")))
    f.block("same", read_pair("same"))
    equal = f.all((f.eq(f.read("same_input", 96), f.read("same_public", 112)),
                   f.eq(f.read("same_input", 104), f.read("same_public", 128))))
    f.branch(equal, "done", (), "stale")
    f.block("enrich", read_pair("enrich"))
    permitted = f.all((f.eq(f.read("enrich_public", 104), f.const(0)),
                       f.eq(f.read("enrich_input", 88), f.const(1))))
    f.branch(permitted, "done", (), "stale")
    status_blocks(f, (("incomplete", INCOMPLETE),))
    return f.finish()


def stage_init():
    f = ReceiptFunction("dr_stage_init",
                        (("start_input", "readbuf"), ("start_work", "mutbuf")), "u32")
    stage = borrow(f, "start_work", 0, 800, True)
    f.call("dr_zero", "u32", stage)
    end(f, stage)
    values = ((0, f.const(1)), (8, f.const(IDLE)),
              (16, f.read("start_input", 8)), (24, f.read("start_input", 16)),
              (32, f.read("start_input", 24)), (40, f.read("start_input", 32)),
              (144, f.read("start_input", 40)), (152, f.read("start_input", 48)))
    for offset, value in values:
        f.write("start_work", offset, value)
    f.ret(f.const(0, "u32"))
    return f.finish()


def stage_copy():
    f = ReceiptFunction("dr_stage_copy",
                        (("start_public", "readbuf"), ("start_work", "mutbuf")), "u32")
    copy_between(f, "start_public", 0, "start_work", 0, 800)
    f.ret(f.const(0, "u32"))
    return f.finish()


def finish_capture():
    f = ReceiptFunction("dr_finish_capture",
                        (("start_input", "readbuf"), ("start_public", "readbuf"),
                         ("start_work", "mutbuf")), "u32")
    # Discard the successful private preflight owner before publishing capture.
    copy_between(f, "start_public", 320, "start_work", 320, 480)
    copy_between(f, "start_input", 64, "start_work", 160, 160)
    clear = borrow(f, "start_work", 64, 80, True)
    f.call("dr_zero", "u32", clear)
    end(f, clear)
    ordinal = f.op("int.add.wrap", "u64", (f.read("start_public", 48), f.const(1)))
    f.write("start_work", 48, ordinal)
    f.write("start_work", 56, f.read("start_public", 400))
    f.write("start_work", 8, f.const(CAPTURED))
    f.ret(f.const(0, "u32"))
    return f.finish()


def finish_account():
    f = ReceiptFunction("dr_finish_account", (("start_work", "mutbuf"),), "u32")
    next_token = f.op("int.add.wrap", "u64", (f.read("start_work", 56, True), f.const(1)))
    end_stamp = f.read("start_work", 264, True)
    f.write("start_work", 64, next_token)
    f.write("start_work", 136, end_stamp)
    f.write("start_work", 8, f.const(ACCOUNTED))
    f.ret(f.const(0, "u32"))
    return f.finish()


def publish(operation):
    f = ReceiptFunction("dr_publish_" + operation,
                        (("start_stage", "readbuf"), ("start_public", "mutbuf")), "u32")
    regions = {
        "init": ((8, 792), (0, 8)),
        "capture": ((160, 160), (48, 96), (8, 8)),
        "account": ((320, 480), (64, 8), (136, 8), (8, 8)),
    }[operation]
    for offset, length in regions:
        copy_between(f, "start_stage", offset, "start_public", offset, length)
    f.ret(f.const(0, "u32"))
    return f.finish()


def publish_observe():
    # Called only after complete preflight; has no work argument or provider.
    params = (("start_input", "readbuf"), ("start_public", "mutbuf"))
    f = ReceiptFunction("dr_publish_observe", params, "u32")
    phase = f.read("start_public", 8, True)
    f.branch(f.eq(phase, f.const(CAPTURED)), "initial", names(params), "flags", names(params))
    f.block("initial", (("initial_input", "readbuf"), ("initial_public", "mutbuf")))
    values = {offset: f.read("initial_input", offset) for offset in (64, 72, 80, 88, 96, 104)}
    kind = f.op("select", "u64", (f.eq(values[80], f.const(0)), f.const(1), f.const(2)))
    for offset, value in ((72, values[64]), (80, values[72]), (88, kind), (96, values[80]),
                          (104, values[88]), (112, values[96]), (120, values[88]),
                          (128, values[104])):
        f.write("initial_public", offset, value)
    f.write("initial_public", 8, f.const(PENDING))
    f.ret(f.const(0, "u32"))
    f.block("flags", (("flags_input", "readbuf"), ("flags_public", "mutbuf")))
    same = f.eq(f.read("flags_input", 88), f.read("flags_public", 104, True))
    f.branch(same, "done", (), "enrich", ("flags_input", "flags_public"))
    f.block("enrich", (("enrich_input", "readbuf"), ("enrich_public", "mutbuf")))
    flag = f.read("enrich_input", 88)
    eoi = f.read("enrich_input", 96)
    terminal = f.read("enrich_input", 104)
    for offset, value in ((112, eoi), (128, terminal), (120, flag), (104, flag)):
        f.write("enrich_public", offset, value)
    f.ret(f.const(0, "u32"))
    f.block("done")
    f.ret(f.const(0, "u32"))
    return f.finish()


def entry_preflight(f, operation, input_size):
    shape(f, roots("start"), (input_size, 800, 2216))
    f.block("valid", roots("valid"))
    public = borrow(f, "valid_public", 0, 800)
    status = f.call("dr_" + operation + "_preflight", "u64", "valid_input", public)
    end(f, public)
    accept(f, status, "checked", names(roots("valid")))
    f.block("checked", roots("checked"))


def entry_end(f, replay=False):
    if replay:
        f.block("accepted")
        f.ret(f.const(0))
    f.block("refused", (("refused_status", "u64"),))
    f.ret("refused_status")
    f.failure("invalid", INVALID)


def initialize():
    f = ReceiptFunction(EXPORTS[0], roots("start"))
    entry_preflight(f, "init", 256)
    f.call("dr_stage_init", "u32", "checked_input", "checked_work")
    config = borrow(f, "checked_input", 64, 192)
    owner = borrow(f, "checked_work", 320, 480, True)
    work = borrow(f, "checked_work", 800, 1416, True)
    status = f.call(IMPORTS[0], "u64", config, owner, work)
    end(f, work); end(f, owner); end(f, config)
    accept(f, status, "commit", ("checked_public", "checked_work"))
    f.block("commit", (("commit_public", "mutbuf"), ("commit_work", "mutbuf")))
    stage = borrow(f, "commit_work", 0, 800)
    f.call("dr_publish_init", "u32", stage, "commit_public")
    end(f, stage)
    f.ret(f.const(0))
    entry_end(f)
    return f.finish()


def capture():
    f = ReceiptFunction(EXPORTS[1], roots("start"))
    entry_preflight(f, "capture", 224)
    public = borrow(f, "checked_public", 0, 800)
    fresh = f.call("dr_capture_fresh", "bool", "checked_input", public)
    end(f, public)
    f.branch(fresh, "stage", names(roots("checked")), "accepted")
    f.block("stage", roots("stage"))
    public = borrow(f, "stage_public", 0, 800)
    f.call("dr_stage_copy", "u32", public, "stage_work")
    end(f, public)
    request = borrow(f, "stage_input", 64, 160)
    owner = borrow(f, "stage_work", 320, 480, True)
    work = borrow(f, "stage_work", 800, 1416, True)
    status = f.call(IMPORTS[1], "u64", request, owner, work)
    end(f, work); end(f, owner); end(f, request)
    accept(f, status, "commit", names(roots("stage")))
    f.block("commit", roots("commit"))
    public = borrow(f, "commit_public", 0, 800)
    f.call("dr_finish_capture", "u32", "commit_input", public, "commit_work")
    end(f, public)
    stage = borrow(f, "commit_work", 0, 800)
    f.call("dr_publish_capture", "u32", stage, "commit_public")
    end(f, stage)
    f.ret(f.const(0))
    entry_end(f, True)
    return f.finish()


def observe():
    f = ReceiptFunction(EXPORTS[2], roots("start"))
    entry_preflight(f, "observe", 112)
    f.call("dr_publish_observe", "u32", "checked_input", "checked_public")
    f.ret(f.const(0))
    entry_end(f)
    return f.finish()


def account():
    f = ReceiptFunction(EXPORTS[3], roots("start"))
    entry_preflight(f, "account", 64)
    replay = f.eq(f.read("checked_public", 8, True), f.const(ACCOUNTED))
    f.branch(replay, "accepted", (), "stage", names(roots("checked")))
    f.block("stage", roots("stage"))
    public = borrow(f, "stage_public", 0, 800)
    f.call("dr_stage_copy", "u32", public, "stage_work")
    end(f, public)
    request = borrow(f, "stage_work", 160, 160)
    owner = borrow(f, "stage_work", 320, 480, True)
    work = borrow(f, "stage_work", 800, 1416, True)
    status = f.call(IMPORTS[1], "u64", request, owner, work)
    end(f, work); end(f, owner); end(f, request)
    accept(f, status, "commit", ("stage_public", "stage_work"))
    f.block("commit", (("commit_public", "mutbuf"), ("commit_work", "mutbuf")))
    f.call("dr_finish_account", "u32", "commit_work")
    stage = borrow(f, "commit_work", 0, 800)
    f.call("dr_publish_account", "u32", stage, "commit_public")
    end(f, stage)
    f.ret(f.const(0))
    entry_end(f, True)
    return f.finish()


# Exact frozen245 COPY text with one symbol rename only.
COPY = 'fn dr_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(start_source:readbuf,start_destination:mutbuf)\n  start_length_usize:usize = buffer.len(start_source)\n  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}\n  start_index:u64 = const() {"value":0}\n  jump loop(start_source,start_destination,start_length,start_index)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)\n  loop_more:bool = compare.lt(loop_index,loop_length)\n  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()\nblock byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)\n  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}\n  byte_value:u8 = buffer.load(byte_source,byte_at)\n  _ = buffer.store(byte_destination,byte_at,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump loop(byte_source,byte_destination,byte_length,byte_next)\nblock done()\n  done_status:u32 = const() {"value":0}\n  ret(done_status)\nend\n'


def zero_helper(check_only):
    typ = "readbuf" if check_only else "mutbuf"
    f = ReceiptFunction("dr_all_zero" if check_only else "dr_zero",
                        (("start_buffer", typ),), "bool" if check_only else "u32",
                        ("read", "trap") if check_only else ("write", "trap"))
    length = f.op("buffer.len", "usize", ("start_buffer",))
    length64 = f.op("int.cast", "u64", (length,), {"mode": "wrap"})
    index = f.const(0)
    f.lines.append("  jump loop(start_buffer," + length64 + "," + index + ")")
    f.block("loop", (("loop_buffer", typ), ("loop_length", "u64"), ("loop_index", "u64")))
    more = f.op("compare.lt", "bool", ("loop_index", "loop_length"))
    f.branch(more, "byte", ("loop_buffer", "loop_length", "loop_index"), "done")
    f.block("byte", (("byte_buffer", typ), ("byte_length", "u64"), ("byte_index", "u64")))
    at = f.op("int.cast", "usize", ("byte_index",), {"mode": "wrap"})
    zero = f.const(0, "u8")
    if check_only:
        value = f.op("buffer.load", "u8", ("byte_buffer", at))
        f.branch(f.eq(value, zero), "advance", ("byte_buffer", "byte_length", "byte_index"), "bad")
    else:
        f.lines.append("  _ = buffer.store(byte_buffer," + at + "," + zero + ")")
        f.lines.append("  jump advance(byte_buffer,byte_length,byte_index)")
    f.block("advance", (("advance_buffer", typ), ("advance_length", "u64"), ("advance_index", "u64")))
    successor = f.op("int.add.wrap", "u64", ("advance_index", f.const(1)))
    f.lines.append("  jump loop(advance_buffer,advance_length," + successor + ")")
    f.block("done")
    f.ret(f.const(True, "bool") if check_only else f.const(0, "u32"))
    if check_only:
        f.boolean_end()
    return f.finish()


def equal_bytes():
    f = ReceiptFunction("dr_equal", (("start_left", "readbuf"), ("start_right", "readbuf")),
                        "bool", ("read", "trap"))
    left_size = f.op("buffer.len", "usize", ("start_left",))
    right_size = f.op("buffer.len", "usize", ("start_right",))
    length = f.op("int.cast", "u64", (left_size,), {"mode": "wrap"})
    zero = f.const(0)
    f.branch(f.eq(left_size, right_size), "loop", ("start_left", "start_right", length, zero), "bad")
    for label in ("loop", "byte"):
        f.block(label, ((label + "_left", "readbuf"), (label + "_right", "readbuf"),
                        (label + "_length", "u64"), (label + "_index", "u64")))
        if label == "loop":
            more = f.op("compare.lt", "bool", ("loop_index", "loop_length"))
            f.branch(more, "byte", ("loop_left", "loop_right", "loop_length", "loop_index"), "done")
        else:
            at = f.op("int.cast", "usize", ("byte_index",), {"mode": "wrap"})
            left = f.op("buffer.load", "u8", ("byte_left", at))
            right = f.op("buffer.load", "u8", ("byte_right", at))
            f.branch(f.eq(left, right), "advance",
                     ("byte_left", "byte_right", "byte_length", "byte_index"), "bad")
    f.block("advance", (("advance_left", "readbuf"), ("advance_right", "readbuf"),
                       ("advance_length", "u64"), ("advance_index", "u64")))
    successor = f.op("int.add.wrap", "u64", ("advance_index", f.const(1)))
    f.lines.append("  jump loop(advance_left,advance_right,advance_length," + successor + ")")
    f.block("done")
    f.ret(f.const(True, "bool"))
    f.boolean_end()
    return f.finish()


def render():
    helpers = HELPERS.replace("rr_read64", "dr_read64").replace("rr_write64", "dr_write64")
    reading = helpers[:helpers.index("fn dr_write64(")]
    mutable = reading.replace("dr_read64", "dr_read_mut64").replace(":readbuf", ":mutbuf")
    generated = (
        initialize(), capture(), observe(), account(),
        config_valid(), envelope_valid(False), envelope_valid(True),
        protocol_header_valid(), owner_core_valid(), owner_profile_valid(),
        packed_words(), request_packed_valid(), retained_domains(), old_identity_valid(),
        old_sequence_matches(), retained_common(), phase_idle(), phase_pre(),
        phase_captured(), eoi_valid(), receipt_valid(), phase_pending(), phase_accounted(),
        record_valid(), context_match(), init_preflight(), capture_previous(), capture_fresh(),
        capture_preflight(), account_preflight(), observation_input_valid(),
        observation_packed_valid(), observe_preflight(),
        stage_init(), stage_copy(), finish_capture(), finish_account(),
        publish("init"), publish("capture"), publish("account"), publish_observe(),
        helpers, mutable, COPY, zero_helper(True), zero_helper(False), equal_bytes(),
    )
    return (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        + "exports(" + ",".join(EXPORTS) + ")\n"
        + "".join("import " + name + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
                  for name in IMPORTS)
        + "".join(generated)
    )


def identity(path, raw):
    return {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def abi_document(raw):
    header_names = (
        "version", "phase", "protocol_epoch", "scheduler_domain", "scheduler_epoch",
        "cpu_tag", "last_capture_ordinal", "captured_before_event_token",
        "accounted_event_token", "receipt_before_owner_word", "receipt_after_owner_word",
        "decision_kind", "raw_pre_EOI_scheduler_status", "EOI_observed", "raw_EOI_status",
        "terminal_observed", "terminal_status", "accounted_end_stamp", "scheduler_profile",
        "scheduler_count",
    )
    inputs = (("config", 256), ("capture", 224), ("receipt", 112), ("query", 64))
    exports = []
    for symbol, (name, size) in zip(EXPORTS, inputs, strict=True):
        exports.append({"symbol": symbol, "return_type": "u64",
                        "parameters": [{"name": name, "type": "readbuf", "bytes": size},
                                       {"name": "record", "type": "mutbuf", "bytes": 800},
                                       {"name": "work", "type": "mutbuf", "bytes": 2216}],
                        "register_words": 6, "effects": ["read", "write", "trap"]})
    imports = []
    for symbol, size, count in ((IMPORTS[0], 192, 1), (IMPORTS[1], 160, 2)):
        actual = raw.decode("ascii").count('{"function":"' + symbol + '"}')
        if actual != count:
            raise RuntimeError("Unexpected provider callsite count")
        imports.append({"symbol": symbol, "return_type": "u64",
                        "parameters": ["readbuf", "mutbuf", "mutbuf"],
                        "argument_bytes": [size, 480, 1416],
                        "effects": ["read", "write", "trap"], "normal_success": 0,
                        "source_calls": actual})
    return {
        "schema": "heptakernel.task-accounting-dispatch-receipt-abi.v1",
        "source_identity": identity(SOURCE_REL, raw),
        "author_identity": identity(AUTHOR_REL, Path(__file__).read_bytes()),
        "normative_contract": {"revision": 4, "bytes": CONTRACT_BYTES,
                               "sha256": CONTRACT_SHA256,
                               "kind": "fixed dispatch receipt phase contract"},
        "text_helper_dependency": {"path": "tools/author_task_rusage_values.py",
                                   "bytes": 13035, "sha256": DEPENDENCY_SHA256},
        "provider": {
            "source": {"path": "src/task_accounting_supplied_interval.hepta", "bytes": 31395,
                       "sha256": "60b3636f552ec037be96c8c69a0b6f7230b25e407ba4c7c50438d14225eb2af1",
                       "git_blob": "3236e7c20ecb2c4921feb5dabcaa4bcb0b84260a"},
            "abi": {"path": "compatibility/task-accounting-supplied-interval-abi.json",
                    "bytes": 18513,
                    "sha256": "f7c984d9cf0dc8b967d9a9b2c873cf82256d1bb6e4fb1654766997953497c246"},
            "unchanged": True,
        },
        "exports": exports, "imports": imports,
        "all_words": "little-endian u64; statuses and labels are never narrowed",
        "root_contract": {
            "ordinary": True, "exact_lengths": True, "fully_allocated": True,
            "mutually_disjoint": True, "stable_for_whole_call": True,
            "exclusive_public_and_work": True,
            "public": {"bytes": 800, "header": [0, 160], "retained_request": [160, 320],
                       "committed_owner": [320, 800]},
            "work": {"bytes": 2216, "private": True, "stage": [0, 800],
                     "staged_request": [160, 320], "staged_owner": [320, 800],
                     "provider_scratch": [800, 2216]},
            "concurrent_same_parent_views_are_literal_usize": True,
        },
        "header_fields": [{"name": name, "offset": 8*i, "type": "u64"}
                          for i, name in enumerate(header_names)],
        "phase_values": {"IDLE": IDLE, "CAPTURED": CAPTURED, "PENDING": PENDING, "ACCOUNTED": ACCOUNTED},
        "phase_canonical": {
            "IDLE": ["header[48,144) zero", "request160 zero", "owner event token zero"],
            "CAPTURED": ["last ordinal nonzero", "before token equals retained R4 and live O10, below MAX",
                         "header[64,144) zero", "retained pre-owner stamp/member/packed/class/old-leaf sequence"],
            "PENDING": ["CAPTURED pre-owner equalities", "accounted token and end stamp zero",
                        "receipt core agrees with retained request", "EOI/terminal fields canonical"],
            "ACCOUNTED": ["R4<MAX and R18<MAX-1 before additions",
                          "accounted token=before token+1=R4+1=live O10, exact equality",
                          "accounted end stamp=R13=live O9",
                          "current slot/packed word/class=R14/R15/R16",
                          "OLD leaf sequence=R18+1, exact equality",
                          "receipt and EOI/terminal fields canonical"],
        },
        "local_owner_checks": [
            "source245 outer version1, nonzero clock labels, member/class0..1, unit1",
            "distinct fixed slots below scheduler_count; current packed low5 matches selected slot",
            "both leaves LIVE; nonoverflowing sum of sequences equals event token",
            "protocol CPU matches owner CPU; no complete229 canonical claim before provider",
        ],
        "retained_common_checks": [
            "R0=R19=1; clock labels nonzero and match owner; CPU matches",
            "old/new class0..1; end>=start; old/new slots map and packed transition holds",
            "TGID/TID1..2147483647; group/task incarnations nonzero; generation1",
            "OLD selected leaf four identities match R; R18<MAX-1",
        ],
        "config": {
            "bytes": 256, "protocol_prefix_bytes": 64, "provider_config": [64, 256],
            "protocol_words": ["version1", "protocol_epoch_nonzero", "scheduler_domain_nonzero",
                               "scheduler_epoch_nonzero", "cpu_tag", "profile1", "count2..32", "reserved0"],
            "local_cross_checks": ["CPU equal provider config", "distinct mapped slots below count",
                                   "current member0..1 and packed low5 match"],
            "other_245_domains_checked_only_after_zero_public_check_by_provider": True,
        },
        "envelope": {
            "bytes": 64,
            "words": ["version1", "expected_protocol_epoch_nonzero", "expected_scheduler_domain_nonzero",
                      "expected_scheduler_epoch_nonzero", "expected_cpu_tag", "ordinal_word",
                      "expected_before_event_token", "reserved0"],
            "capture_ordinal": "expected PREVIOUS ordinal; zero and MAX in domain",
            "observe_account_ordinal": "retained ordinal, strictly nonzero",
        },
        "capture_input": {"bytes": 224, "source245_request": [64, 224]},
        "observe_input": {"bytes": 112, "receipt_words_at_64":
                          ["before_owner_word", "after_owner_word", "raw_scheduler_status",
                           "EOI_observed", "raw_EOI_status", "terminal_status"]},
        "account_input": {"bytes": 64, "envelope_only": True},
        "profile": {
            "value": 1, "name": "TERMINAL_PACKED32", "scheduler_count_domain": [2, 32],
            "common_before_bound": "before < 18446744073709551584 for BOTH SWITCH and STAY",
            "SWITCH": {"raw": 0, "kind": 1, "rule": "different mapped slots; after=((before & (MAX^31))+32)|next_slot"},
            "STAY": {"raw": 64, "kind": 2, "rule": "same mapped slot and full before==after"},
            "full_MAX_STAY_accepted": False,
            "init_and_owner_numeric_domain_additionally_bounded": False,
            "source_audit": {"terminal_git_blob": "3f2d12698793483d2d8065544e9dd895e0d000de",
                             "basis": "f32 first calls f30, which applies the common prior bound"},
        },
        "EOI": {"observed": [0, 1], "terminal_observed_equals_EOI_observed": True,
                "unseen": "raw_EOI_status=terminal_status=0",
                "seen": "terminal=raw_scheduler_status if raw_EOI_status==0 else71",
                "no_actual_scheduler_or_EOI_call": True},

        "status_u64": {"ACCEPTED": 0, "INVALID": INVALID, "STALE": STALE, "CLOSED": CLOSED,
                       "EXHAUSTED": EXHAUSTED, "BUSY": BUSY, "INCOMPLETE": INCOMPLETE},
        "common_precedence": ["exact root shapes", "envelope domains",
                              "local initialized record and phase canonical",
                              "immutable context match", "operation identity/replay",
                              "operation phase/cursor/capacity/receipt/transition",
                              "reached unchanged provider checks"],
        "transitions": {
            "init": {"order": ["outer protocol/profile config", "all800 zero custody",
                              "stage800", "245init", "full-u64 zero", "publish"],
                     "public_order": [[8, 800], [0, 8]], "provider_callsites": 1},
            "capture": {
                "replay": "last>0 && prev==last-1; then retained token and exact request160; no prev+1",
                "fresh_order": ["prev==last", "IDLE/ACCOUNTED else BUSY", "last<MAX else EXHAUSTED",
                                "expected and request cursor equal live else STALE",
                                "mapped packed transition else INVALID", "stage", "245advance"],
                "success": "restore original committed owner480; retain new request; increment ordinal; clear header64..144",
                "public_order": [[160, 320], [48, 144], [8, 16]],
                "committed_owner_unchanged": True, "provider_callsites": 1,
            },
            "observe": {
                "order": ["canonical IDLE -> INCOMPLETE", "retained ordinal/before token",
                          "raw0/64 and EOI domains/formula -> INVALID",
                          "incoming packed decision itself -> INVALID",
                          "valid decision differs from retained -> STALE",
                          "initial/replay/enrichment/regression"],
                "initial_public_word_order": [72, 80, 88, 96, 104, 112, 120, 128, 8],
                "enrichment_public_word_order": [112, 128, 120, 104],
                "work_unchanged_on_every_path": True, "provider_callsites": 0,
            },
            "account": {
                "order": ["canonical IDLE -> INCOMPLETE", "retained ordinal/before token",
                          "CAPTURED -> INCOMPLETE", "ACCOUNTED -> exact zero-write replay",
                          "PENDING -> stage and 245advance", "full-u64 zero then publish"],
                "provider_views": [[160, 320, "read"], [320, 800, "mut"], [800, 2216, "mut"]],
                "public_order": [[320, 800], [64, 72], [136, 144], [8, 16]],
                "provider_callsites": 1,
            },
        },
        "refusal_and_replay": {
            "all_normal_nonzero_preserve_public800": True,
            "before_staging_preserves_work2216": True,
            "reached_provider_nonzero_may_change_work": True,
            "all_exact_replays_preserve_public_and_work": True,
            "every_provider_nonzero_propagates_complete_u64": True,
            "zero_return_does_not_always_mean_new_public_event": True,
            "publication_is_not_concurrent_crash_or_fault_atomicity": True,
        },
        "linked_graph_expectation": {"status": "PENDING_ACTUAL_BUILD",
                                     "objects": 5, "ABI_records": 20, "exports": 13,
                                     "external_rel32": 12, "metadata_bytes": 6560},
        "stack": {"fixed_stack_bytes": 65536, "minimum_capacity_multiple": 3,
                  "additional_reserve_bytes": 4096, "new_graph_measured": False,
                  "prior245_required56464_is_not_new_graph_qualification": True},
        "source_only_state": "Deterministic source and ABI; compiler/model/native qualification is separate.",
        "actual_new_compiler_invocations": 0, "actual_new_native_entries": 0,
        "source_only_generator_executes_HIA": False,
        "remaining_open": ["real receipt producer at scheduler raw-result boundary",
                           "clock/calibration and supplied identity issuance",
                           "IRQ/capture-point policy and unresolved-outcome recovery",
                           "mixed non-CPU serialization", "full Linux acceptance"],
        "non_cpu_extension_implemented": False, "user_memory_access": False,
        "real_scheduler_or_EOI_invocations": 0, "compiler_policy_changed": False,
    }


def create_file(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
    if path.read_bytes() != raw:
        raise RuntimeError("Generated file readback mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to", type=Path)
    group.add_argument("--check", type=Path)
    parser.add_argument("--abi-to", type=Path)
    parser.add_argument("--check-abi", type=Path)
    args = parser.parse_args()
    if args.abi_to and not args.write_to or args.check_abi and not args.check:
        parser.error("ABI write/check must accompany its matching HIA operation")
    raw = render().encode("ascii")
    abi = (json.dumps(abi_document(raw), indent=2, sort_keys=True) + "\n").encode("ascii")
    if args.write_to:
        targets = (args.write_to,) + ((args.abi_to,) if args.abi_to else ())
        if any(path.exists() for path in targets):
            raise RuntimeError("Author output already exists")
        create_file(args.write_to, raw)
        if args.abi_to:
            create_file(args.abi_to, abi)
    else:
        if args.check.read_bytes() != raw:
            raise RuntimeError("HIA differs from deterministic receipt author")
        if args.check_abi and args.check_abi.read_bytes() != abi:
            raise RuntimeError("ABI differs from deterministic receipt author")
    print(json.dumps({"status": "SOURCE_TEXT_MATCH", "source": identity(SOURCE_REL, raw),
                      "ABI": identity(ABI_REL, abi), "exports": list(EXPORTS),
                      "contract_sha256": CONTRACT_SHA256,
                      "compiler_invocations": 0, "model_runs": 0, "HIA_executed": False,
                      "native_executed": False}, sort_keys=True))


if __name__ == "__main__":
    main()
