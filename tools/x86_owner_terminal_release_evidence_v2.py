#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read actual integrated quiet/admission/release calls on the control stack."""
from __future__ import annotations
import hashlib
import re
import struct
import x86_owner_current_frame_guest_evidence as irq
import x86_owner_terminal_evidence as v1
from runtime103_qmp_binding import require

TERMINAL_SYMBOLS = dict(v1.TERMINAL_SYMBOLS, **{
    "release-enter": "hia_owner_terminal_release", "dirty-return": "owner_terminal_dirty_return"})
INTERNAL_POINTS = {"lease-body-enter", "quiet-body-enter", "release-body-enter",
                   "release-quiet-return", "release-step-return"}


def filter_spec(points):
    require(type(points) is dict and set(points) == irq.POINT_NAMES | set(TERMINAL_SYMBOLS) | INTERNAL_POINTS,
            "Integrated terminal point inventory differs")
    require(all(type(v) is int and 0 < v < 1 << 32 for v in points.values()) and
            len(set(points.values())) == len(points), "Integrated terminal points overlap")
    return ",".join("0x%x+1" % points[n] for n in sorted(points))


def records(text, points):
    boundaries = sorted([(m.start(), "trace", m) for m in irq.TRACE.finditer(text)] +
                        [(m.start(), "event", m) for m in irq.EVENT.finditer(text)])
    by_address = {v: k for k, v in points.items()}
    executed, skipped, all_traces = [], [], []
    for index, (_, kind, match) in enumerate(boundaries):
        if kind != "trace":
            continue
        end = boundaries[index + 1][0] if index + 1 < len(boundaries) else len(text)
        block = text[match.end():end]
        at = int(match[3], 16)
        require(int(match[1]) == 0 and at in by_address, "Undeclared integrated trace origin")
        cpu = irq.cpu_state(block)
        require(cpu["rip"] == at, "Integrated trace RIP differs")
        row = dict(boundary=by_address[at], cpu=cpu, log_offset=match.start(), raw_end=end)
        stopped = list(irq.STOPPED_TB.finditer(block))
        all_traces.append(row)
        if stopped:
            require(len(stopped) == 1 and not block[stopped[0].end():].strip() and
                    stopped[0][1] == match[0].split()[2] and int(stopped[0][2], 16) == at and
                    index + 1 < len(boundaries), "Unbound integrated stopped TB")
            _, next_kind, following = boundaries[index + 1]
            next_end = boundaries[index + 2][0] if index + 2 < len(boundaries) else len(text)
            next_block = text[following.end():next_end]
            next_markers = list(irq.STOPPED_TB.finditer(next_block))
            before = irq.architectural_dump(block[:stopped[0].start()])
            after = irq.architectural_dump(next_block[:next_markers[0].start()] if next_markers else next_block)
            require(next_kind == "trace" and following[0].rstrip() == match[0].rstrip() and before[0] == after[0],
                    "Integrated stopped TB did not retry identically")
            skipped.append(dict(row, execution_credit=0, lazy_flags_before=before[1], lazy_flags_after=after[1]))
        else:
            executed.append(row)
    require(len(skipped) == len(irq.STOPPED_TB.findall(text)), "Unaccounted integrated stopped TB")
    return executed, skipped, all_traces


def without(text, spans):
    rows, start = [], 0
    for a, b in sorted(spans):
        require(start <= a <= b <= len(text), "Overlapping trace partition")
        rows.append(text[start:a])
        start = b
    rows.append(text[start:])
    return "".join(rows)


def execution(raw, points, symbols, final_cpu, layout):
    filter_spec(points)
    text, icount = v1.icount_retries(raw.decode(), points)
    observed, unexecuted, all_traces = records(text, points)
    starts = [r for r in observed if r["boundary"] in ("terminal-task0", "terminal-task1")]
    require(starts, "No actual integrated task terminal entry")
    split = starts[0]["log_offset"]
    prefix_rows = [r for r in observed if r["log_offset"] < split]
    lease_rows = [r for r in prefix_rows if r["boundary"] == "lease-body-enter"]
    require(len(lease_rows) == 1, "Initial native lease private call count differs")
    index = prefix_rows.index(lease_rows[0])
    require(0 < index < len(prefix_rows) - 1 and
            prefix_rows[index - 1]["boundary"] == "acquire-enter" and
            prefix_rows[index + 1]["boundary"] == "acquire-return", "Initial private lease call is not bound to acquisition")
    initial, body = prefix_rows[index - 1]["cpu"], lease_rows[0]["cpu"]
    lease_wrapper = layout["wrappers"]["lease"]
    irq.kernel_cpu(body, symbols, interrupts=False)
    require(body["rsp"] == initial["rsp"] - lease_wrapper["frame_bytes"] - 16 and
            body["rbp"] == initial["rsp"] - 8 and
            all(body[k] == final_cpu[k] for k in irq.CONTROL_FIELDS), "Initial private lease stack geometry differs")
    partition = [r for r in all_traces if r["log_offset"] < split and r["boundary"] == "lease-body-enter"]
    original_prefix = without(text[:split], [(r["log_offset"], r["raw_end"]) for r in partition])
    previous = irq.execution(original_prefix, {n: points[n] for n in irq.POINT_NAMES}, symbols, final_cpu, 8)
    require(not irq.EVENT.search(text[split:]), "An event arrived after integrated terminal entry")
    terminal = [r for r in observed if r["log_offset"] >= split]
    expected = ["terminal-task0", "terminal-switch", "terminal-control", "quiet-enter",
                "quiet-body-enter", "quiet-before-return"]
    group_starts = []
    for stem in ("dirty", "release", "stale"):
        group_starts.append(len(expected))
        expected += ["release-enter", "release-body-enter", "quiet-body-enter", "release-quiet-return"]
        if stem != "dirty":
            expected += ["lease-body-enter", "release-step-return"]
        expected += [stem + "-return"]
    expected += ["quiet-enter", "quiet-body-enter", "quiet-after-return", "terminal-done"]
    require([r["boundary"] for r in terminal] == expected, "Integrated native boundary chain differs")
    top = symbols["owner_terminal_control_stack_top"]
    low = symbols["owner_terminal_control_stack"] + 8
    for i, row in enumerate(terminal):
        cpu = row["cpu"]
        irq.kernel_cpu(cpu, symbols, interrupts=i == 0)
        require(all(cpu[k] == final_cpu[k] for k in irq.CONTROL_FIELDS), "Integrated control registers changed")
        require(cpu["rsp"] == symbols["task0_stack_top"] if i < 2 else low <= cpu["rsp"] <= top,
                "Integrated execution left its admitted stack")
    require(all(terminal[0]["cpu"][r] == value for r, value in irq.canaries(0).items()),
            "Integrated entry lost actual IRET GPRs")
    require(terminal[2]["cpu"]["rsp"] == terminal[-1]["cpu"]["rsp"] == top,
            "Integrated control entry or completion stack differs")
    preserved = ("rbx", "rbp", "r12", "r13", "r14", "r15")
    for first, last in ((3, 5), (len(terminal) - 4, len(terminal) - 2)):
        entry, private, returned = (terminal[j]["cpu"] for j in (first, first + 1, last))
        frame = layout["wrappers"]["quiet"]["frame_bytes"]
        require(entry["rsp"] == top - 8 and private["rsp"] == top - frame - 24 and
                private["rbp"] == top - 16 and returned["rsp"] == top and returned["rax"] == 0,
                "Public quiet/native private call geometry or result differs")
        require(all(entry[r] == returned[r] for r in preserved), "Public quiet call clobbered preserved GPRs")
    outcomes = []
    wrapper = layout["wrappers"]["release"]
    inner_top = top - wrapper["frame_bytes"] - wrapper["body_frame_bytes"] - 32
    for first, stem, quiet_status, result in zip(group_starts, ("dirty", "release", "stale"), (5, 0, 0), (0, 4, 0)):
        size = 5 if stem == "dirty" else 7
        group = terminal[first:first + size]
        entry, private, quiet, quiet_return = (r["cpu"] for r in group[:4])
        returned = group[-1]["cpu"]
        require((entry["rdi"], entry["rsi"], entry["rsp"]) == (symbols["owner_registration"], 3, top - 8),
                "Integrated export full-width registration/token/stack differs")
        require(private["rsp"] == top - wrapper["frame_bytes"] - 24 and private["rbp"] == top - 16 and
                quiet["rsp"] == inner_top - 8 and quiet_return["rsp"] == inner_top and
                quiet["rbp"] == quiet_return["rbp"] == top - wrapper["frame_bytes"] - 32,
                "Integrated native nested call geometry differs")
        require(quiet_return["rax"] == quiet_status, "Integrated native quiet result differs")
        if stem != "dirty":
            lease, lease_return = group[4]["cpu"], group[5]["cpu"]
            require(lease["rsp"] == inner_top - 8 and lease_return["rsp"] == inner_top and
                    lease["rbp"] == lease_return["rbp"] == quiet["rbp"] and lease_return["rax"] == result,
                    "Integrated native f21 call/return differs")
        require(returned["rsp"] == top and returned["rax"] == result,
                "Integrated full-width export result differs")
        require(all(entry[r] == returned[r] for r in preserved), "Integrated export clobbered preserved GPRs")
        outcomes.append(dict(case=stem, native_quiet_status=quiet_status, public_result=result,
                             internal_f21_calls=0 if stem == "dirty" else 1))
    return dict(status="PASS", irq=previous, initial_private_lease=lease_rows[0],
        partitioned_prefix_records=partition, terminal=terminal, outcomes=outcomes,
        unexecuted_notifications=unexecuted, unexecuted_icount_notifications=icount,
        normalized_trace_sha256=hashlib.sha256(text.encode()).hexdigest(),
        actual_hardware_irqs=8, actual_integrated_release_calls=3, actual_native_terminal_releases=1,
        actual_dirty_admission_refusals=1, actual_stale_release_refusals=1, actual_native_quiet_body_calls=5,
        actual_terminal_internal_f21_calls=2, final_handoff_confirmed_by_actual_task_entry=True,
        nonreturning_control_stack_handoff_observed=True, physical_reclamation_claimed=False)


def physical(snapshot, binding, hardware):
    previous = v1.physical(snapshot, binding, hardware)
    bss = next(r for r in snapshot["dumps"] if r["name"] == "bss")
    raw = irq.match_identity(bss["file"])
    expected = {"owner_terminal_dirty_result": 0, "owner_terminal_dirty_epoch_before": 3,
                "owner_terminal_dirty_epoch_after": 3, "owner_terminal_dirty_lvt_before": 0x51,
                "owner_terminal_dirty_lvt_after": 0x51}
    for name, wanted in expected.items():
        at = binding["symbols"][name] - bss["address"]
        require(0 <= at and at + 8 <= len(raw) and struct.unpack_from("<Q", raw, at)[0] == wanted,
                "Dirty native admission physical field differs: " + name)
    return dict(previous, dirty_native_admission_refused=True, dirty_epoch_unchanged=True,
                dirty_unmasked_timer_lvt_unchanged=True, integrated_native_release=True)
