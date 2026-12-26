#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind actual native SIDT admission, then retain every original v2 boundary."""
from __future__ import annotations
import hashlib
import re
import struct
import x86_owner_current_frame_guest_evidence as irq
import x86_owner_terminal_evidence as v1
import x86_owner_terminal_release_evidence_v2 as v2
import x86_owner_terminal_teardown_evidence_v3 as v3
from runtime103_qmp_binding import require

TERMINAL_SYMBOLS = dict(v3.TERMINAL_SYMBOLS, **{
    "detach-enter": "hia_owner_terminal_detach_idtr_v4",
    "alias-return": "owner_terminal_v4_alias_return",
    "idtr-bad-return": "owner_terminal_v4_idtr_bad_return"})
IDTR_POINTS = {"idtr-detach-body-enter", "idtr-probe-body-enter", "idtr-store",
               "idtr-pre-return", "idtr-v3-return", "idtr-post-return"}
QUIET_POINTS = {"detach-quiet-return-%d" % i for i in (1, 2, 3)}
INTERNAL_POINTS = v3.INTERNAL_POINTS | IDTR_POINTS | QUIET_POINTS


def filter_spec(points):
    require(type(points) is dict and set(points) == irq.POINT_NAMES | set(TERMINAL_SYMBOLS) | INTERNAL_POINTS and
            all(type(v) is int and 0 < v < 1 << 32 for v in points.values()) and
            len(points) == len(set(points.values())), "Native IDTR point inventory differs")
    return ",".join("0x%x+1" % points[n] for n in sorted(points))


def idtr_state(text):
    values = re.findall(r"^IDT=\s+([0-9a-fA-F]{16})\s+([0-9a-fA-F]{8})\s*$", text, re.M)
    require(len(values) == 1, "Actual IDTR observation is absent or duplicated")
    base, limit = (int(x, 16) for x in values[0])
    return dict(base=base, limit=limit)


def idtr_group(rows, symbols, final_cpu, text, limit):
    low, top = symbols["owner_terminal_control_stack"] + 8, symbols["owner_terminal_control_stack_top"]
    observed = []
    for row in rows:
        cpu = row["cpu"]
        irq.kernel_cpu(cpu, symbols, interrupts=False)
        require(all(cpu[k] == final_cpu[k] for k in irq.CONTROL_FIELDS), "Native IDTR control registers changed")
        require(low <= cpu["rsp"] <= top, "Native IDTR admission left the control stack")
        state = idtr_state(text[row["log_offset"]:row["raw_end"]])
        require(state == dict(base=symbols["idt"], limit=limit) and symbols["idt"] == symbols["pml4"] + 16384,
                "Actual loaded IDTR differs from its declared admission case")
        observed.append(state)
    require(all(rows[0]["cpu"][r] == rows[-1]["cpu"][r] for r in v3.PRESERVED),
            "Native IDTR export clobbered preserved GPRs")
    return observed


def expected_group(case):
    names = ["detach-enter", "idtr-detach-body-enter", "idtr-probe-body-enter"]
    if case != "alias":
        names += ["idtr-store"]
    names += ["idtr-pre-return"]
    if case in ("callback", "healthy"):
        names += ["detach-body-enter"]
        for i in range(1 if case == "callback" else 3):
            names += ["quiet-body-enter", "detach-quiet-return-%d" % (i + 1)]
        names += ["idtr-v3-return"]
    if case == "healthy":
        names += ["idtr-probe-body-enter", "idtr-store", "idtr-post-return"]
    names += [{"alias": "alias-return", "idtr": "idtr-bad-return",
               "callback": "detach-refuse-return", "healthy": "detach-return"}[case]]
    return names


def probe_geometry(body, store, returned, inner, frame_pointer, probe_frame, scratch, result):
    require(body["rsp"] == inner - 8 and body["rbp"] == frame_pointer and
            (body["rdi"], body["rsi"]) == (inner, inner + 512) and
            returned["rsp"] == inner and returned["rbp"] == frame_pointer and returned["rax"] == result,
            "Native SIDT helper call/return geometry or full-width result differs")
    if store is not None:
        require(store["rsp"] == inner - probe_frame - 16 and store["rbp"] == inner - 16 and
                store["rdx"] == scratch, "Actual SIDT destination or native stack differs")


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
        v3.common(group, symbols, final_cpu, text, False)
        v3.wrapper_geometry(group, layout["wrappers"]["quiesce"], callback_top)
        entry, returned = group[0]["cpu"], group[-1]["cpu"]
        require((entry["rdi"], entry["rbp"], entry["r12"], entry["r13"], returned["rax"]) ==
                (count, current, 0xfee00000, chosen, status),
                "Native source quiesce full-width arguments or result differ")
        require(all(symbols["task1_stack_top"] - 16384 + 8 <= r["cpu"]["rsp"] <= callback_top for r in group),
                "Native source quiesce left its original task stack")
        require(not irq.EVENT.search(text[group[0]["log_offset"]:group[-1]["raw_end"]]),
                "An interrupt arrived within native source quiesce")
        admitted_ranges.append(v3.transaction_range(group, all_traces, unexecuted))
        transactions.append(dict(action="source-quiesce", case=stem, argument=count,
                                 public_result=status, rows=group))
    cases = ("alias", "idtr", "callback", "healthy")
    expected = [name for case in cases for name in expected_group(case)]
    detaches = [i for i, name in enumerate(names) if name == "detach-enter"]
    require(len(detaches) == 4, "Native IDTR export call count differs")
    first = detaches[0]
    expected_starts, cursor = [], first
    for case in cases:
        expected_starts.append(cursor)
        cursor += len(expected_group(case))
    require(detaches == expected_starts and names[first:cursor] == expected and first > 0 and
            names[first - 1] == "terminal-control" and cursor < len(names) and names[cursor] == "quiet-enter",
            "Native IDTR admission boundary chain differs")
    top = symbols["owner_terminal_control_stack_top"]
    scratch = symbols["owner_terminal_v4_idtr_scratch"]
    require(scratch == symbols["pml4"] + 211296 and scratch % 16 == 0,
            "Native SIDT scratch geometry differs")
    wrapper = layout["wrappers"]["detach"]
    inner = top - wrapper["frame_bytes"] - wrapper["body_frame_bytes"] - 32
    frame_pointer = top - wrapper["frame_bytes"] - 32
    probe_frame = layout["idtr"]["probe_frame_bytes"]
    old_frame = layout["wrappers"]["detach_v3"]["body_frame_bytes"]
    native_idtr, stores = [], []
    for at, case in zip(expected_starts, cases, strict=True):
        group = observed[at:at + len(expected_group(case))]
        limit = 4094 if case == "idtr" else 4095
        native_idtr += idtr_group(group, symbols, final_cpu, text, limit)
        v3.wrapper_geometry(group, wrapper, top)
        require((group[1]["cpu"]["rdi"], group[1]["cpu"]["rsi"]) ==
                (top - wrapper["frame_bytes"] - 16, top - 80),
                "Native IDTR public-to-private argument/return banks differ")
        entry, returned = group[0]["cpu"], group[-1]["cpu"]
        expected_scratch = symbols["idt"] if case == "alias" else scratch
        callback = symbols["irq_dispatch"] + (1 if case == "callback" else 0)
        require(tuple(entry[r] for r in ("rdi", "rsi", "rdx", "rcx", "r8", "r9")) ==
                (symbols["owner_registration"], symbols["hia_irq_entry"], symbols["frame_ud_handler"],
                 callback, symbols["owner_terminal_failure"], expected_scratch),
                "Native IDTR six full-width public arguments differ")
        public_result = 0 if case == "healthy" else 1
        require(returned["rax"] == public_result, "Native IDTR full-width public result differs")
        position = 2
        probe_body = group[position]["cpu"]
        position += 1
        store = None
        if case != "alias":
            store = group[position]["cpu"]
            stores.append(dict(case=case, phase="before", cpu=store,
                               observed_idtr=dict(base=symbols["idt"], limit=limit)))
            position += 1
        pre_result = 1 if case == "alias" else 2 if case == "idtr" else 0
        probe_geometry(probe_body, store, group[position]["cpu"], inner, frame_pointer,
                       probe_frame, scratch, pre_result)
        position += 1
        quiet_count = 0
        if case in ("callback", "healthy"):
            original = group[position]["cpu"]
            require(original["rsp"] == inner - 8 and original["rbp"] == frame_pointer,
                    "Original f32 is not nested inside the admitted native IDTR frame")
            require((original["rdi"], original["rsi"]) == (inner, inner + 512),
                    "Original f32 private argument/return banks differ")
            position += 1
            old_inner = inner - old_frame - 16
            quiet_count = 1 if case == "callback" else 3
            for _ in range(quiet_count):
                quiet, back = group[position]["cpu"], group[position + 1]["cpu"]
                require(quiet["rsp"] == old_inner - 8 and back["rsp"] == old_inner and
                        (quiet["rdi"], quiet["rsi"]) == (old_inner, old_inner + 512) and
                        quiet["rbp"] == back["rbp"] == inner - 16 and back["rax"] == 0,
                        "Original native detach quiet-call geometry or result differs")
                position += 2
            back = group[position]["cpu"]
            require(back["rsp"] == inner and back["rbp"] == frame_pointer and back["rax"] == public_result,
                    "Original f32 full-width return or stack differs")
            position += 1
        if case == "healthy":
            probe_geometry(group[position]["cpu"], group[position + 1]["cpu"], group[position + 2]["cpu"],
                           inner, frame_pointer, probe_frame, scratch, 0)
            stores.append(dict(case=case, phase="after", cpu=group[position + 1]["cpu"],
                               observed_idtr=dict(base=symbols["idt"], limit=4095)))
            position += 3
        require(position == len(group) - 1 and
                not irq.EVENT.search(text[group[0]["log_offset"]:group[-1]["raw_end"]]),
                "Unexpected event or native IDTR transaction suffix")
        admitted_ranges.append(v3.transaction_range(group, all_traces, unexecuted))
        transactions.append(dict(action="idtr-admitted-detach", case=case, public_result=public_result,
            pre_sidt_result=pre_result, native_f32_calls=1 if quiet_count else 0,
            native_quiet_calls=quiet_count, actual_sidt_stores=0 if case == "alias" else 2 if case == "healthy" else 1,
            rows=group))
    partition = [row for row in all_traces if any(a <= row["log_offset"] < b for a, b in admitted_ranges)]
    new_names = set(v3.NEW_SYMBOLS) | v3.NEW_BODY_POINTS | QUIET_POINTS | IDTR_POINTS | {"alias-return", "idtr-bad-return"}
    require(all(any(a <= row["log_offset"] < b for a, b in admitted_ranges)
                for row in all_traces if row["boundary"] in new_names),
            "Unaccounted native IDTR transaction trace")
    retained = v2.without(text, [(row["log_offset"], row["raw_end"]) for row in partition])
    old_points = {name: points[name] for name in irq.POINT_NAMES | set(v2.TERMINAL_SYMBOLS) | v2.INTERNAL_POINTS}
    previous = v2.execution(retained.encode(), old_points, symbols, final_cpu, layout)
    require(len(stores) == 4, "Actual native SIDT instruction count differs")
    return dict(previous, native_teardown_transactions=transactions,
        partitioned_native_teardown_records=partition, actual_sidt_observations=stores,
        native_teardown_partition_credit="Actual calls retained and counted here; frozen v2 receives every prior boundary unchanged",
        teardown_unexecuted_notifications=unexecuted, teardown_unexecuted_icount_notifications=icount,
        teardown_normalized_trace_sha256=hashlib.sha256(text.encode()).hexdigest(),
        retained_v2_trace_sha256=hashlib.sha256(retained.encode()).hexdigest(),
        quiesce_expected_count=good_count, actual_native_source_quiesce_calls=2,
        actual_native_source_quiesces=1, actual_source_quiesce_refusals=1,
        actual_native_route_detach_calls=2, actual_native_route_detachments=1, actual_route_detach_refusals=1,
        actual_idtr_guarded_exports=4, actual_native_idtr_admission_calls=5,
        actual_native_sidt_stores=4, actual_scratch_alias_refusals=1, actual_idtr_mismatch_refusals=1,
        actual_detach_native_quiet_calls=4, retained_v2_native_quiet_body_calls=previous["actual_native_quiet_body_calls"],
        actual_native_quiet_body_calls=previous["actual_native_quiet_body_calls"] + 4,
        actual_loaded_idtr_observations=native_idtr, loaded_idtr_admitted_in_hia=True,
        loaded_idtr_is_explicit_caller_premise=False, physical_reclamation_claimed=False)


def descriptor(raw, base, limit, unchanged_zero=False):
    expected = bytes(16) if unchanged_zero else struct.pack("<HQ6x", limit, base)
    require(raw == expected, "Native SIDT complete descriptor or reserved tail differs")
    return dict(bytes=16, hex=raw.hex(), base=None if unchanged_zero else base,
                limit=None if unchanged_zero else limit, reserved_tail_zero=True)


def physical(snapshot, binding, hardware):
    previous = v3.physical(snapshot, binding, hardware)
    symbols = binding["symbols"]
    bss = next(row for row in snapshot["dumps"] if row["name"] == "bss")
    raw = irq.match_identity(bss["file"])
    def read(name, count=8):
        at = symbols[name] - bss["address"]
        require(0 <= at and at + count <= len(raw), "Native IDTR observation leaves complete BSS")
        return raw[at:at + count]
    def word(name):
        return struct.unpack("<Q", read("owner_terminal_v4_" + name))[0]
    require(word("scratch_guard_lo") == 0x123456780badcafe and
            word("scratch_guard_hi") == 0x87654321c001d00d and word("scratch_padding") == 0,
            "Native SIDT observation guards or padding changed")
    require(word("alias_result") == word("idtr_bad_result") == 1,
            "Native IDTR refusal physical result differs")
    observed = []
    for case in ("alias", "idtr_bad", "callback", "healthy"):
        limit = 4094 if case == "idtr_bad" else 4095
        state = descriptor(read("owner_terminal_v4_snapshot_" + case, 16), symbols["idt"], limit,
                           unchanged_zero=case == "alias")
        require(word("epoch_" + case) == 3, "Native IDTR admission changed the held epoch")
        wanted = symbols["owner_terminal_failure"] if case == "healthy" else symbols["irq_dispatch"]
        require(word("dispatch_" + case) == wanted, "Native IDTR admission dispatch observation differs")
        observed.append(dict(case=case, descriptor=state))
    descriptor(read("owner_terminal_v4_idtr_scratch", 16), symbols["idt"], 4095)
    require(read("owner_terminal_v4_routes_before", 4096) == read("owner_terminal_v4_routes_after", 4096) ==
            read("owner_terminal_v3_idt_before", 4096),
            "Alias or mismatched-IDTR refusal changed the original complete route table")
    final_idtr = idtr_state(snapshot["cpu_text"])
    require(final_idtr == dict(base=symbols["idt"], limit=4095), "Final loaded IDTR differs from native admission")
    return dict(previous, native_idtr_descriptor_observations=observed,
        final_loaded_idtr=final_idtr, scratch_alias_refused_before_sidt=True,
        mismatched_idtr_refused_before_original_detach=True, native_sidt_scratch_guards_unchanged=True,
        native_idtr_admission_observed=True, loaded_idtr_is_explicit_caller_premise=False)
