#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe native source quiesce and detach, retaining the frozen v2 reader."""
from __future__ import annotations
import hashlib
import re
import struct
import x86_owner_current_frame_guest_evidence as irq
import x86_owner_terminal_evidence as v1
import x86_owner_terminal_release_evidence_v2 as v2
from runtime103_qmp_binding import require

NEW_SYMBOLS = {
    "quiesce-enter": "hia_owner_terminal_quiesce_v3",
    "quiesce-refuse-return": "owner_terminal_v3_quiesce_refuse_return",
    "quiesce-return": "owner_terminal_v3_quiesce_return",
    "detach-enter": "hia_owner_terminal_detach_v3",
    "detach-refuse-return": "owner_terminal_v3_detach_refuse_return",
    "detach-return": "owner_terminal_v3_detach_return"}
TERMINAL_SYMBOLS = dict(v2.TERMINAL_SYMBOLS, **NEW_SYMBOLS)
NEW_BODY_POINTS = {"quiesce-body-enter", "detach-body-enter"}
INTERNAL_POINTS = v2.INTERNAL_POINTS | NEW_BODY_POINTS
PRESERVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")


def filter_spec(points):
    require(type(points) is dict, "Teardown point map differs")
    extra = set(points) - (irq.POINT_NAMES | set(TERMINAL_SYMBOLS) | INTERNAL_POINTS)
    require(extra == {"detach-quiet-return-1", "detach-quiet-return-2", "detach-quiet-return-3"} and
            all(type(v) is int and 0 < v < 1 << 32 for v in points.values()) and
            len(points) == len(set(points.values())), "Teardown trace point inventory differs")
    require(set(points) == irq.POINT_NAMES | set(TERMINAL_SYMBOLS) | INTERNAL_POINTS | extra,
            "Teardown trace point inventory differs")
    return ",".join("0x%x+1" % points[n] for n in sorted(points))


def loaded_idtr(text, row, symbols):
    block = text[row["log_offset"]:row["raw_end"]]
    found = re.findall(r"^IDT=\s+([0-9a-fA-F]{16})\s+([0-9a-fA-F]{8})\s*$", block, re.M)
    require(len(found) == 1 and tuple(int(x, 16) for x in found[0]) == (symbols["idt"], 4095) and
            symbols["idt"] == symbols["pml4"] + 16384,
            "Teardown caller loaded-IDTR premise differs")
    return dict(base=symbols["idt"], limit=4095, scope="observed caller premise; HIA has no SIDT read")


def common(rows, symbols, final_cpu, text, control_stack):
    low, top = symbols["owner_terminal_control_stack"] + 8, symbols["owner_terminal_control_stack_top"]
    idtrs = []
    for row in rows:
        cpu = row["cpu"]
        irq.kernel_cpu(cpu, symbols, interrupts=False)
        require(all(cpu[k] == final_cpu[k] for k in irq.CONTROL_FIELDS),
                "Teardown control registers changed")
        if control_stack:
            require(low <= cpu["rsp"] <= top, "Native detach left its control stack")
            idtrs.append(loaded_idtr(text, row, symbols))
    require(all(rows[0]["cpu"][r] == rows[-1]["cpu"][r] for r in PRESERVED),
            "Native teardown clobbered preserved GPRs")
    return idtrs


def wrapper_geometry(rows, wrapper, top):
    entry, body, returned = (rows[i]["cpu"] for i in (0, 1, -1))
    require(entry["rsp"] == top - 8 and body["rsp"] == top - wrapper["frame_bytes"] - 24 and
            body["rbp"] == top - 16 and returned["rsp"] == top,
            "Native teardown wrapper/private stack geometry differs")


def transaction_range(group, all_traces, unexecuted):
    """Include only already-bound stopped retries preceding the first entry."""
    start, end = group[0]["log_offset"], group[-1]["raw_end"]
    skipped = {row["log_offset"] for row in unexecuted}
    index = next(i for i, row in enumerate(all_traces) if row["log_offset"] == start)
    while index > 0:
        prior = all_traces[index - 1]
        if (prior["log_offset"] not in skipped or prior["raw_end"] != start or
                prior["boundary"] != group[0]["boundary"]):
            break
        start, index = prior["log_offset"], index - 1
    return start, end


def execution(raw, points, symbols, final_cpu, layout):
    filter_spec(points)
    text, icount = v1.icount_retries(raw.decode(), points)
    observed, unexecuted, all_traces = v2.records(text, points)
    names = [r["boundary"] for r in observed]
    admitted_ranges, transactions = [], []
    source_start = [i for i, name in enumerate(names) if name == "quiesce-enter"]
    require(len(source_start) == 2, "Native source quiesce call count differs")
    first = source_start[0]
    expected_source = ["quiesce-enter", "quiesce-body-enter", "quiesce-refuse-return",
                       "quiesce-enter", "quiesce-body-enter", "quiesce-return"]
    require(names[first:first + 6] == expected_source and source_start[1] == first + 3 and
            first > 0 and names[first - 1] == "select-return" and first + 6 < len(names) and
            names[first + 6] == "eoi-enter" and names[:first].count("select-return") == 8 and
            names[:first].count("eoi-enter") == 7,
            "Native source quiesce is not inside the eighth pre-EOI IRQ")
    current = symbols["task1_stack_top"] - 160
    chosen = symbols["task0_stack_top"] - 160
    callback_top = current - 32
    good_count = observed[first + 3]["cpu"]["rdi"]
    require(1024 <= good_count <= 0x7fffffff, "Native source quiesce argument leaves admitted full-width range")
    for index, stem, status, count in ((first, "refused", 1, good_count + 1),
                                      (first + 3, "stopped", 0, good_count)):
        group = observed[index:index + 3]
        common(group, symbols, final_cpu, text, False)
        wrapper_geometry(group, layout["wrappers"]["quiesce"], callback_top)
        entry, returned = group[0]["cpu"], group[-1]["cpu"]
        require((entry["rdi"], entry["rbp"], entry["r12"], entry["r13"], returned["rax"]) ==
                (count, current, 0xfee00000, chosen, status),
                "Native source quiesce full-width arguments or result differ")
        require(all(symbols["task1_stack_top"] - 16384 + 8 <= r["cpu"]["rsp"] <= callback_top for r in group),
                "Native source quiesce left its original task stack")
        require(not irq.EVENT.search(text[group[0]["log_offset"]:group[-1]["raw_end"]]),
                "An interrupt arrived within native source quiesce")
        admitted_ranges.append(transaction_range(group, all_traces, unexecuted))
        transactions.append(dict(action="source-quiesce", case=stem, argument=count,
                                 public_result=status, rows=group))
    detaches = [i for i, name in enumerate(names) if name == "detach-enter"]
    require(len(detaches) == 2 and len(layout["detach_quiet_calls"]) == 3,
            "Native route-detachment call inventory differs")
    first = detaches[0]
    expected_detach, sizes = [], []
    for suffix, quiet_count in (("refuse", 1), ("success", 3)):
        group_names = ["detach-enter", "detach-body-enter"]
        for i in range(quiet_count):
            group_names += ["quiet-body-enter", "detach-quiet-return-%d" % (i + 1)]
        group_names += ["detach-refuse-return" if suffix == "refuse" else "detach-return"]
        expected_detach += group_names
        sizes.append(len(group_names))
    require(names[first:first + sum(sizes)] == expected_detach and detaches[1] == first + sizes[0] and
            first > 0 and names[first - 1] == "terminal-control" and
            first + sum(sizes) < len(names) and names[first + sum(sizes)] == "quiet-enter",
            "Native route-detachment boundary chain differs")
    top = symbols["owner_terminal_control_stack_top"]
    wrapper = layout["wrappers"]["detach"]
    inner = top - wrapper["frame_bytes"] - wrapper["body_frame_bytes"] - 32
    offset = first
    idtr_rows = []
    for stem, status, size, quiet_count in (("refused", 1, sizes[0], 1),
                                           ("detached", 0, sizes[1], 3)):
        group = observed[offset:offset + size]
        offset += size
        idtr_rows += common(group, symbols, final_cpu, text, True)
        wrapper_geometry(group, wrapper, top)
        entry, returned = group[0]["cpu"], group[-1]["cpu"]
        require(tuple(entry[r] for r in ("rdi", "rsi", "rdx", "rcx", "r8")) ==
                (symbols["owner_registration"], symbols["hia_irq_entry"], symbols["frame_ud_handler"],
                 symbols["irq_dispatch"] + status, symbols["owner_terminal_failure"]),
                "Native detach full-width route arguments differ")
        require(returned["rax"] == status, "Native detach full-width result differs")
        for i in range(quiet_count):
            body, back = (group[2 + i * 2 + j]["cpu"] for j in (0, 1))
            require(body["rsp"] == inner - 8 and back["rsp"] == inner and
                    body["rbp"] == back["rbp"] == top - wrapper["frame_bytes"] - 32 and back["rax"] == 0,
                    "Native detach quiet-call stack or admission differs")
        require(not irq.EVENT.search(text[group[0]["log_offset"]:group[-1]["raw_end"]]),
                "An event arrived within native route detachment")
        admitted_ranges.append(transaction_range(group, all_traces, unexecuted))
        transactions.append(dict(action="route-detach", case=stem, public_result=status,
                                 native_quiet_calls=quiet_count, rows=group))
    partition = [r for r in all_traces if any(a <= r["log_offset"] < b for a, b in admitted_ranges)]
    new_names = set(NEW_SYMBOLS) | NEW_BODY_POINTS | {"detach-quiet-return-%d" % i for i in (1, 2, 3)}
    require(all(any(a <= r["log_offset"] < b for a, b in admitted_ranges)
                for r in all_traces if r["boundary"] in new_names),
            "Unaccounted native teardown trace outside admitted transactions")
    retained = v2.without(text, [(r["log_offset"], r["raw_end"]) for r in partition])
    old_points = {name: points[name] for name in irq.POINT_NAMES | set(v2.TERMINAL_SYMBOLS) | v2.INTERNAL_POINTS}
    previous = v2.execution(retained.encode(), old_points, symbols, final_cpu, layout)
    return dict(previous, native_teardown_transactions=transactions,
        partitioned_native_teardown_records=partition,
        native_teardown_partition_credit="Actual calls retained and counted here; frozen v2 consumes every prior boundary unchanged",
        teardown_unexecuted_notifications=unexecuted, teardown_unexecuted_icount_notifications=icount,
        teardown_normalized_trace_sha256=hashlib.sha256(text.encode()).hexdigest(),
        retained_v2_trace_sha256=hashlib.sha256(retained.encode()).hexdigest(),
        quiesce_expected_count=good_count, actual_native_source_quiesce_calls=2,
        retained_v2_native_quiet_body_calls=previous["actual_native_quiet_body_calls"],
        actual_native_quiet_body_calls=previous["actual_native_quiet_body_calls"] + 4,
        actual_native_source_quiesces=1, actual_source_quiesce_refusals=1,
        actual_native_route_detach_calls=2, actual_native_route_detachments=1,
        actual_route_detach_refusals=1, actual_detach_native_quiet_calls=4,
        observed_loaded_idtr_premises=idtr_rows, physical_reclamation_claimed=False)


def irq_context(words, expected, stopped):
    require(type(words) is list and len(words) == 26 and
            all(type(x) is int and 0 <= x < 1 << 64 for x in words), "Source quiesce context shape differs")
    flags, msr, apic_id, svr, tpr, lvt, initial, current = words[:8]
    require(flags & 0x202 == 2, "Source quiesce context has live IF or invalid RFLAGS")
    require((msr, apic_id, svr, tpr) == (0xfee00900, 0, 0x1ff, 0),
            "Source quiesce is not the admitted xAPIC BSP")
    require(1024 <= expected <= 0x7fffffff, "Source quiesce count leaves the native domain")
    require((lvt, initial, current) == (0x10051, 0, 0) if stopped else
            lvt == 0x20051 and initial == expected and 0 < current <= initial,
            "Source quiesce timer state differs")
    require(words[8:16] == [0, 0, 0x20000, 0, 0, 0, 0, 0] and words[16:24] == [0] * 8,
            "Source quiesce must retain only ISR81 and no IRR")
    require(words[24:] == [255, 255], "Source quiesce PIC masks differ")
    return dict(rflags=flags, apic_msr=msr, apic_id=apic_id, svr=svr, tpr=tpr,
        timer_lvt=lvt, initial_count=initial, current_count=current,
        isr=words[8:16], irr=words[16:24], pic_masks=words[24:])


def gate(handler):
    require(type(handler) is int and 0x100000 <= handler < 1 << 32, "Route handler leaves fixed code domain")
    return struct.pack("<HHBBHII", handler & 65535, 24, 0, 0x8e,
                       (handler >> 16) & 65535, handler >> 32, 0)


def route_tables(before, refused, detached, symbols):
    old = bytearray(4096)
    old[6 * 16:7 * 16] = gate(symbols["frame_ud_handler"])
    old[81 * 16:82 * 16] = gate(symbols["hia_irq_entry"])
    require(before == refused == bytes(old), "Native detach refusal changed original full IDT or it was not admitted")
    require(detached == gate(symbols["owner_terminal_failure"]) * 256,
            "Native detach did not redirect every complete IDT gate")
    return dict(original_bytes=4096, refusal_state_changing_stores_observed=False,
        original_sha256=hashlib.sha256(before).hexdigest(),
        detached_sha256=hashlib.sha256(detached).hexdigest(), redirected_gates=256)


def physical(snapshot, binding, hardware):
    previous = v2.physical(snapshot, binding, hardware)
    symbols = binding["symbols"]
    bss = next(r for r in snapshot["dumps"] if r["name"] == "bss")
    raw = irq.match_identity(bss["file"])
    def read(name, count=8):
        at = symbols[name] - bss["address"]
        require(0 <= at and at + count <= len(raw), "Teardown observation leaves complete BSS")
        return raw[at:at + count]
    def word(name):
        return struct.unpack("<Q", read("owner_terminal_v3_" + name))[0]
    expected = struct.unpack("<I", read("expected_count", 4))[0]
    for name, value in {"quiesce_refuse_argument": expected + 1, "quiesce_argument": expected,
                        "quiesce_refuse_result": 1, "quiesce_result": 0,
                        "detach_refuse_result": 1, "detach_result": 0}.items():
        require(word(name) == value, "Native teardown physical result differs: " + name)
    contexts, words = [], []
    for suffix in ("before", "refused", "stopped"):
        row = list(struct.unpack("<26Q", read("owner_terminal_v3_context_" + suffix, 208)))
        contexts.append(irq_context(row, expected, suffix == "stopped"))
        words.append(row)
        require(word("divisor_" + suffix) == 3 and word("irq_epoch_" + suffix) == 3,
                "Native source quiesce changed divisor or held epoch")
    # The autonomous periodic counter decreases while the refusal executes.
    require(words[0][1:7] + words[0][8:] == words[1][1:7] + words[1][8:] and
            0 < words[1][7] <= words[0][7], "Refused source quiesce changed stable device state")
    tables = route_tables(*(read("owner_terminal_v3_idt_" + s, 4096)
                            for s in ("before", "refused", "detached")), symbols)
    for suffix in ("before", "refused", "detached"):
        require(word("route_epoch_" + suffix) == 3, "Route detachment changed the held lease")
        wanted = symbols["owner_terminal_failure"] if suffix == "detached" else symbols["irq_dispatch"]
        require(word("dispatch_" + suffix) == wanted, "Native dispatch route differs")
    require(read("owner_terminal_v3_idt_detached", 4096) == read("idt", 4096),
            "Final IDT differs from native pre-release detachment")
    return dict(previous, native_source_quiesce=True, source_quiesce_contexts=contexts,
        source_quiesce_wrong_count_refused=True, source_quiesce_retains_isr_until_original_native_eoi=True,
        native_route_detachment=True, wrong_callback_refused=True, native_route_tables=tables,
        detachment_epoch_unchanged=True, loaded_idtr_is_explicit_caller_premise=True)
