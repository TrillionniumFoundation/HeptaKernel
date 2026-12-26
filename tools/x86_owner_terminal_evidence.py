#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent retained-data checks for the fixed-BSP post-IRET terminal.

The original owner IRQ observer consumes its exact original point vocabulary
on the complete pre-terminal trace. New code checks the actual task boundary,
nonreturning stack handoff, complete final state, and exact native release.
"""
from __future__ import annotations
import hashlib
import re
import struct
import x86_owner_current_frame_guest_evidence as irq
from runtime103_qmp_binding import require

TERMINAL_SYMBOLS = {
    "terminal-task0": "owner_terminal_task0",
    "terminal-task1": "owner_terminal_task1",
    "terminal-switch": "owner_terminal_switch",
    "terminal-control": "owner_terminal_control_entry",
    "quiet-enter": "hia_owner_terminal_quiet",
    "quiet-before-return": "owner_terminal_quiet_before_return",
    "release-return": "owner_terminal_release_return",
    "stale-return": "owner_terminal_stale_return",
    "quiet-after-return": "owner_terminal_quiet_after_return",
    "terminal-done": "owner_terminal_done",
    "terminal-failure": "owner_terminal_failure",
}


def filter_spec(points):
    require(type(points) is dict and set(points) == irq.POINT_NAMES | set(TERMINAL_SYMBOLS),
            "Terminal trace point inventory differs")
    require(all(type(v) is int and 0 < v < (1 << 32) for v in points.values()) and
            len(points) == len(set(points.values())), "Terminal trace points overlap or are invalid")
    return ",".join("0x%x+1" % points[name] for name in sorted(points))


def quiet_context(words):
    require(type(words) is list and len(words) == 26 and
            all(type(v) is int and 0 <= v < (1 << 64) for v in words), "Quiet context shape differs")
    flags, msr, apic_id, svr, tpr, lvt, initial, current = words[:8]
    require(flags & 0x200 == 0 and flags & 2, "Terminal context has live IF or invalid flags")
    require(msr == 0xfee00900 and apic_id == 0, "Terminal context is not the fixed xAPIC BSP")
    require(svr == 0x1ff and tpr == 0 and lvt == 0x10051 and initial == current == 0,
            "Terminal APIC timer is not masked, stopped and unarmed")
    require(all(v == 0 for v in words[8:24]), "Terminal context retains ISR or IRR state")
    require(words[24:] == [255, 255], "Terminal context retains an unmasked legacy PIC")
    return dict(rflags=flags, apic_msr=msr, apic_id=apic_id, svr=svr, tpr=tpr, timer_lvt=lvt,
                initial_count=initial, current_count=current, isr=words[8:16], irr=words[16:24],
                pic_masks=words[24:])


def icount_retries(text, points):
    """Drop only proven unexecuted icount-limited TB notices.

    QEMU v10.0.13 include/exec/translation-block.h defines CF_COUNT_MASK=0x1ff
    and CF_USE_ICOUNT=0x2000. Its accel/tcg/cpu-exec.c can retry an unexecuted
    TB with unchanged cflags except a smaller instruction count. Actual rows
    remain byte-identical; identical-header retries go to the original reader.
    """
    require(len(list(irq.TRACE.finditer(text))) == len(re.findall(r"^[ \t]*Trace\b", text, re.M | re.I)),
            "Malformed trace before icount notification binding")
    boundaries = sorted([(m.start(), "trace", m) for m in irq.TRACE.finditer(text)] +
                        [(m.start(), "event", m) for m in irq.EVENT.finditer(text)])
    by_address = {v: k for k, v in points.items()}
    removed, receipt, markers = [], [], 0
    for index, (_, kind, match) in enumerate(boundaries):
        if kind != "trace":
            continue
        end = boundaries[index + 1][0] if index + 1 < len(boundaries) else len(text)
        block = text[match.end():end]
        stopped = list(irq.STOPPED_TB.finditer(block))
        markers += len(stopped)
        if not stopped:
            continue
        require(len(stopped) == 1 and not block[stopped[0].end():].strip() and
                stopped[0][1] == match[0].split()[2] and int(stopped[0][2], 16) == int(match[3], 16) and
                index + 1 < len(boundaries), "Unbound icount stopped-before-execution notification")
        _, next_kind, following = boundaries[index + 1]
        require(next_kind == "trace", "An event interrupted an icount retry")
        if match[0].rstrip() == following[0].rstrip():
            continue
        next_end = boundaries[index + 2][0] if index + 2 < len(boundaries) else len(text)
        next_block = text[following.end():next_end]
        next_markers = list(irq.STOPPED_TB.finditer(next_block))
        require(len(next_markers) <= 1, "Repeated icount retry marker")
        before = irq.architectural_dump(block[:stopped[0].start()])
        after = irq.architectural_dump(next_block[:next_markers[0].start()] if next_markers else next_block)
        cpu_before, cpu_after = irq.cpu_state(before[0]), irq.cpu_state(after[0])
        old_flags, new_flags = int(match[5], 16), int(following[5], 16)
        require(int(match[1]) == int(following[1]) == 0 and
                all(match[g] == following[g] for g in (2, 3, 4, 6)) and
                int(match[3], 16) in by_address and before[0] == after[0] and cpu_before == cpu_after,
                "Icount retry changed guest instruction, context or architectural state")
        require(old_flags & 0x2000 and new_flags & 0x2000 and
                old_flags & ~0x1ff == new_flags & ~0x1ff and
                0 < (new_flags & 0x1ff) < (old_flags & 0x1ff or 512),
                "Icount retry changed flags outside a smaller instruction count")
        removed.append((match.start(), end))
        receipt.append(dict(boundary=by_address[int(match[3], 16)], raw_start=match.start(), raw_end=end,
            stopped_header=match[0], retry_header=following[0], marker=stopped[0][0], cpu=cpu_before,
            old_cflags=old_flags, retry_cflags=new_flags, lazy_flags_before=before[1], lazy_flags_after=after[1],
            execution_credit=0))
    require(markers == len(re.findall(r"^Stopped execution of TB chain", text, re.M)),
            "Unaccounted or malformed icount stopped notification")
    normalized, start = [], 0
    for a, b in removed:
        normalized.append(text[start:a])
        start = b
    normalized.append(text[start:])
    return "".join(normalized), receipt


def execution(raw, points, symbols, final_cpu):
    filter_spec(points)
    text, icount_notices = icount_retries(raw.decode("utf-8"), points)
    traces = list(irq.TRACE.finditer(text))
    require(len(traces) == len(re.findall(r"^[ \t]*Trace\b", text, re.M | re.I)),
            "Malformed terminal filtered trace")
    terminal_start = [m for m in traces if int(m[3], 16) in
                      (points["terminal-task0"], points["terminal-task1"])]
    require(terminal_start, "No actual task-to-terminal boundary")
    split = terminal_start[0].start()
    prefix = irq.execution(text[:split], {n: points[n] for n in irq.POINT_NAMES}, symbols, final_cpu, 8)
    suffix = text[split:]
    require(not irq.EVENT.search(suffix), "An interrupt/exception arrived after terminal handoff")
    selected = list(irq.TRACE.finditer(suffix))
    by_address = {v: k for k, v in points.items()}
    observed, unexecuted = [], []
    for i, match in enumerate(selected):
        end = selected[i + 1].start() if i + 1 < len(selected) else len(suffix)
        block = suffix[match.end():end]
        address = int(match[3], 16)
        require(int(match[1]) == 0 and address in by_address, "Undeclared terminal CPU or instruction")
        name = by_address[address]
        cpu = irq.cpu_state(block)
        require(cpu["rip"] == address, "Terminal trace RIP differs")
        stopped = list(irq.STOPPED_TB.finditer(block))
        if stopped:
            require(len(stopped) == 1 and not block[stopped[0].end():].strip() and
                    stopped[0][1] == match[0].split()[2] and int(stopped[0][2], 16) == address and
                    i + 1 < len(selected), "Unbound terminal stopped-before-execution record")
            following = selected[i + 1]
            next_end = selected[i + 2].start() if i + 2 < len(selected) else len(suffix)
            next_block = suffix[following.end():next_end]
            markers = list(irq.STOPPED_TB.finditer(next_block))
            before = irq.architectural_dump(block[:stopped[0].start()])
            after = irq.architectural_dump(next_block[:markers[0].start()] if markers else next_block)
            require(match[0].rstrip() == following[0].rstrip() and before[0] == after[0],
                    "Terminal stopped TB did not retry with identical architectural state")
            unexecuted.append(dict(boundary=name, execution_credit=0, cpu=cpu,
                                   lazy_flags_before=before[1], lazy_flags_after=after[1]))
            continue
        observed.append(dict(boundary=name, cpu=cpu, log_offset=split + match.start()))
    expected = ["terminal-task0", "terminal-switch", "terminal-control", "quiet-enter",
        "quiet-before-return", "acquire-enter", "release-return", "acquire-enter", "stale-return",
        "quiet-enter", "quiet-after-return", "terminal-done"]
    require([r["boundary"] for r in observed] == expected,
            "Terminal boundary sequence is missing, duplicated or reordered")
    top = symbols["owner_terminal_control_stack_top"]
    for i, row in enumerate(observed):
        cpu = row["cpu"]
        irq.kernel_cpu(cpu, symbols, interrupts=i == 0)
        require(all(cpu[k] == final_cpu[k] for k in irq.CONTROL_FIELDS), "Terminal control registers changed")
        if i < 2:
            require(cpu["rsp"] == symbols["task0_stack_top"], "Terminal did not originate on selected task0")
        else:
            require(cpu["rsp"] == top - (8 if row["boundary"] in ("quiet-enter", "acquire-enter") else 0),
                    "Terminal call escaped the separate control stack")
    require(all(observed[0]["cpu"][k] == v for k, v in irq.canaries(0).items()),
            "Terminal origin did not retain native IRET's complete selected GPRs")
    for entry_at, return_at, result in ((5, 6, 4), (7, 8, 0)):
        entry, returned = observed[entry_at]["cpu"], observed[return_at]["cpu"]
        require((entry["rdi"], entry["rsi"], entry["rdx"]) == (symbols["owner_registration"], 3, 1),
                "Terminal release used another registration, token or operation")
        require(returned["rax"] == result, "Full-width terminal lease return differs")
    require(observed[4]["cpu"]["rax"] == observed[10]["cpu"]["rax"] == 0,
            "Actual native quiet predicate refused")
    for a, b in ((3, 4), (5, 6), (7, 8), (9, 10)):
        require(all(observed[a]["cpu"][r] == observed[b]["cpu"][r]
                    for r in ("rbx", "rbp", "r12", "r13", "r14", "r15")),
                "A terminal native call changed callee-preserved registers")
    require(len(unexecuted) == len(irq.STOPPED_TB.findall(suffix)), "Unaccounted terminal stopped TB")
    return dict(status="PASS", irq=prefix, terminal=observed, unexecuted_terminal_notifications=unexecuted,
        unexecuted_icount_notifications=icount_notices,
        observed_trace_sha256=hashlib.sha256(text.encode()).hexdigest(),
        observation_offsets="trace with only bound, zero-credit icount notifications omitted",
        actual_hardware_irqs=8, actual_native_quiet_calls=2, actual_terminal_lease_calls=2,
        actual_native_terminal_releases=1, final_handoff_confirmed_by_actual_task_entry=True,
        nonreturning_control_stack_handoff_observed=True, physical_reclamation_claimed=False)


def physical(snapshot, binding, hardware):
    symbols = binding["symbols"]
    cpu = irq.cpu_state(snapshot["cpu_text"])
    require(snapshot["cpu"] == cpu and [x["name"] for x in snapshot["dumps"]] == ["image", "bss"],
            "Terminal physical snapshot inventory differs")
    require(cpu["hlt"] == 1 and cpu["rip"] == symbols["owner_terminal_halt"] + 1 and
            cpu["rsp"] == symbols["owner_terminal_control_stack_top"], "Terminal did not halt on the control stack")
    live_cpu = dict(cpu, hlt=0)
    irq.kernel_cpu(live_cpu, symbols, interrupts=False)
    rows = {row["name"]: row for row in snapshot["dumps"]}
    image, bss = (irq.match_identity(rows[n]["file"]) for n in ("image", "bss"))
    require((rows["image"]["address"], rows["image"]["bytes"], len(image)) ==
            (symbols["__kernel_start"], symbols["__bss_start"] - symbols["__kernel_start"],
             symbols["__bss_start"] - symbols["__kernel_start"]) and
            (rows["bss"]["address"], rows["bss"]["bytes"], len(bss)) ==
            (symbols["__bss_start"], symbols["__bss_end"] - symbols["__bss_start"],
             symbols["__bss_end"] - symbols["__bss_start"]), "Terminal snapshot extent differs")
    for section in binding["immutable_sections"]:
        at = section["address"] - rows["image"]["address"]
        require(0 <= at and at + section["bytes"] <= len(image) and
                image[at:at + section["bytes"]] == irq.loaded_section_bytes(section, symbols),
                "Terminal loaded immutable section differs: " + section["name"])
    def read(name, size=8):
        at = (symbols[name] if isinstance(name, str) else name) - rows["bss"]["address"]
        require(0 <= at and at + size <= len(bss), "Terminal read outside complete BSS")
        return bss[at:at + size]
    def word(name):
        return struct.unpack("<Q", read(name))[0]
    exact = {"owner_terminal_stage": 6, "owner_terminal_requested": 1, "owner_terminal_fault": 0,
        "owner_terminal_origin_task": 0, "owner_terminal_origin_rsp": symbols["task0_stack_top"],
        "owner_terminal_entry_rsp": symbols["owner_terminal_control_stack_top"],
        "owner_terminal_generation": 8, "owner_terminal_generation_after": 8,
        "owner_terminal_epoch_before": 3, "owner_terminal_epoch_after": 4, "owner_epoch": 4,
        "owner_terminal_quiet_before_result": 0, "owner_terminal_release_result": 4,
        "owner_terminal_stale_result": 0, "owner_terminal_quiet_after_result": 0,
        "owner_lease_phase": 3, "owner_lease_failure_phase": 0, "owner_lease_held": 3,
        "owner_lease_free_expected": 2, "owner_lease_prior": 7,
        "active_task": 8, "interrupt_count": 8, "captured_frames": 8, "actual_switches": 8,
        "native_owner_publications": 8, "eoi_status": 0, "handler_bad": 0,
        "irq_dispatch_slot": symbols["owner_terminal_failure"], "task0_frame": 0,
        "task1_frame": symbols["task1_stack_top"] - 160,
        "owner_terminal_control_stack": 0x123456780badcafe,
        "owner_terminal_control_stack_top": 0x87654321c001d00d,
        "owner_registration_guard_lo": 0x31415926, "owner_registration_guard_hi": 0x27182818,
        "owner_epoch_guard_lo": 0x16180339, "owner_epoch_guard_hi": 0x14142135}
    for name, wanted in exact.items():
        require(word(name) == wanted, "Terminal physical field differs: " + name)
    expected_registration = struct.pack("<10Q", 3544411269800087368, 1, symbols["owner_epoch"],
        symbols["active_task"], symbols["task0_frame"], symbols["task1_frame"], 0, 1,
        symbols["task0_stack_top"], symbols["task1_stack_top"])
    registration = read("owner_registration", 80)
    require(registration == expected_registration == read("owner_terminal_registration_before", 80) ==
            read("owner_terminal_registration_after", 80), "Terminal mutated registration bytes")
    triad = struct.pack("<3Q", 0, symbols["task1_stack_top"] - 160, 8)
    require(read("task0_frame", 24) == triad == read("owner_terminal_triad_before", 24) ==
            read("owner_terminal_triad_after", 24), "Terminal mutated retained owner triad")
    stack_receipts = []
    for task in (0, 1):
        name = "task%d" % task
        whole = read(name + "_stack", 16392)
        require(whole == read("owner_terminal_" + name + "_before", 16392) ==
                read("owner_terminal_" + name + "_after", 16392), "Terminal modified an abandoned task stack")
        require(word(name + "_stack") == 0x12345678 and word(name + "_stack_top") == 0x23456789,
                "Abandoned task stack canary differs")
        require(word(name + "_progress") == word("owner_terminal_progress%d" % task) > 0,
                "Task progressed after terminal handoff or never ran")
        events = [r for r in hardware if r["task"] == task]
        require(events and read(symbols[name + "_stack_top"] - 160, 160).hex() == events[-1]["frame_hex"],
                "Abandoned task frame is not its last genuine IRQ capture")
        stack_receipts.append(dict(task=task, bytes=16392, sha256=hashlib.sha256(whole).hexdigest()))
    handler = symbols["owner_terminal_failure"]
    gate = struct.pack("<HHBBHII", handler & 65535, 24, 0, 0x8e, (handler >> 16) & 65535, handler >> 32, 0)
    require(read("idt", 4096) == gate * 256, "A terminal IDT gate still selects an old continuation")
    for name, wanted in {"pml4": {0: symbols["pdpt"] | 3},
            "pdpt": {0: symbols["pd0"] | 3, 3: symbols["pd3"] | 3},
            "pd0": {n: n * 0x200000 | 0x83 for n in range(512)}, "pd3": {503: 0xfee0009b}}.items():
        for index, value in enumerate(struct.unpack("<512Q", read(name, 4096))):
            expected = wanted.get(index, 0)
            mask = (0x60 if name in ("pd0", "pd3") else 0x20) if expected else 0
            require(value & ~mask == expected, "Terminal page table differs: " + name)
    contexts = [quiet_context(list(struct.unpack("<26Q", read("owner_terminal_context_" + suffix, 208))))
                for suffix in ("before", "after")]
    masks = re.findall(r"pic[01]:[^\r\n]*\bimr=([0-9a-f]+)", snapshot["pic_text"], re.I)
    require(len(masks) == 2 and all(int(v, 16) == 255 for v in masks), "Stopped legacy PIC masks differ")
    return dict(status="PASS", released_epoch=4, immutable_registration_bytes=80,
        task_stack_receipts=stack_receipts, quiet_contexts=contexts, old_dispatch_detached=True,
        all_idt_entries_quarantine=True, exact_task_bytes_unchanged=True,
        physical_reclamation_claimed=False, full_linux_acceptance="HOLD")
