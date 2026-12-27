# SPDX-License-Identifier: GPL-2.0-only
"""Bind the normalized IST1 entrance and both sides of the native stack test."""
from hashlib import sha256
import struct

import disk_init_entry_vectors as vectors
import faultcall_contract as stop
from check_disk_init_fault_stack import section_bytes
from disk_init_boot_observe import require

REMOVED = frozenset("""
faultcall_arguments_site fault_capture_arguments_site fault_publish_arguments_site
fault_publish_restore_return fatal_status stop_outcome_fatal stop_report_arguments_site stopvector_site
""".split())
SAVED = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", *(f"r{i}" for i in range(8, 16)))


def compose(assembly):
    start, end = "fatal_trap:\n", "stop_transfer_site:\n"
    require(assembly.count(start) == assembly.count(end) == 1, "unexpected IST1 boundary")
    head, tail = assembly.split(start)
    old, rest = tail.split(end)
    require({line[:-1] for line in old.splitlines() if line.endswith(":")} == REMOVED and
            [line.split("%")[-1] for line in old.splitlines() if line.startswith("    pushq ")] == list(SAVED)
            and old.count("    jmp stop_report_arguments_site\n") == 1 and
            rest.startswith("    jmp native_disk_init_stop_start\nstop_transfer_end:\n") and
            head.count("callback_transfer_site:") == head.count("boot_transfer_site:") == 1,
            "unexpected fault or refusal caller")
    return head + start + end + rest


def prefix(s):
    import framecall_contract as frame_contract
    target = s[stop.SYMBOL]
    if stop.direct(s):
        import disk_init_trap_direct as direct
        require(not direct.OBSOLETE.intersection(s) and
                s[direct.MARKER] == s["trap_0"] and s[direct.END] == s[direct.MARKER] + direct.CODE and
                s[direct.END] <= stop.private(s), "direct trap layout differs")
        start = target
        code = stop.gate_prefix()
    else:
        start = s["fatal_trap"]
        require(s[stop.TRANSFER_END] == start + 5, "fault jump size differs")
        code = b"\xe9" + struct.pack("<i", target - start - 5)
    require(stop.gated(s) and not REMOVED.intersection(s) and
            s["fault_stack"] == 0x43d000 and s["fault_top"] == 0x441000 and s["fault_record"] == 0x4c10d0 and
            s["exec_fetch_context"] == s["runtime_state"] == 0x400070 and s["stop_report_state"] == 0x4c14a0 and
            s["boot_top"] % 16 == s["syscall_top"] % 16 == 0 and
            frame_contract.transferred(s) and "boot_transfer_site" in s, "fault gate layout differs")
    return dict(site=start, end=start + len(code), bytes=len(code), hex=code.hex(), sha256=sha256(code).hexdigest(),
                stack_bytes=0, native_stack_bytes=152, temporary_control_bytes=32, capture_bytes=208,
                normalized_frame_bytes=56, machine_argument_words=0,
                capture_offsets=dict(cr2=0, cr3=8, cr0=16, cr4=24, frame=32),
                record_bytes_written=208, snapshot_bytes=176, full_u64_diagnostic_preserved=True,
                assembly_fault_control_reads=False, assembly_fault_state_publications=False,
                capture_nested_in_stop=True, retained_frame_bytes=208, shared_stop_site=target)


def bind(image, s):
    info = prefix(s)
    vectors.bind_stop(image, s)
    require(not REMOVED.intersection(image["symbols"]) and
            section_bytes(image, info["site"], info["bytes"]) == bytes.fromhex(info["hex"]),
            "obsolete assembly fault transport or wrong jump")
    if stop.direct(s):
        import disk_init_trap_direct as direct
        direct.bind(image, s)
        markers = (direct.END, stop.SYMBOL)
    else:
        markers = ("fatal_trap", stop.TRANSFER, stop.TRANSFER_END, stop.SYMBOL)
    for name in markers:
        marker = image["symbols"][name]
        require(marker["value"] == s[name] and marker["section"] == image["sections"][".text"]["index"],
                "fault gate marker differs")
    wrapper = stop.transfer_wrapper(gate=True)
    require(section_bytes(image, s[stop.SYMBOL], len(wrapper)) == wrapper and
            section_bytes(image, stop.terminal(s), 4) == bytes.fromhex("fa f4 eb fd"),
            "native IST1, common stop or terminal changed")
    return info


def decode(instructions, s, fault):
    """Account for the normalized hardware frame separately from native calls."""
    prefix(s)
    owner = s[stop.SYMBOL]
    common = owner + stop.GATE_SIZE
    raw = stop.gate_prefix()
    pc, pushes, visited = owner, [], []
    while pc < common:
        ins = instructions[pc]
        require(pc < ins.following <= common and ins.raw == raw[pc-owner:ins.following-owner],
                "gate instruction differs")
        if pc == owner:
            require(ins.operation == "cmp" and ins.operands == f"rsp,{s['fault_top'] - 56:#x}",
                    "gate discriminator changed")
        elif pc == owner + 7:
            require(ins.operation == "jne" and ins.following + ins.raw[1] == common,
                    "non-IST path does not reach the common wrapper")
        elif ins.operation == "push":
            pushes.append(ins.operands)
        else:
            require(ins.operation in ("cli", "cld", "mov", "xor"), "unexpected IST1 opcode")
        if fault or pc < owner + 9:
            visited.append(pc)
        pc = ins.following
    words = vectors.stop_values(s)
    require(pushes == [*SAVED, *(hex(word) for word in reversed(words))], "register or view pushes differ")
    # The two other callers have distinct aligned, non-IST stack roots.
    # Each branch reaches the common export with an aligned RSP.
    debt = 56 + 8 * len(pushes)
    require(debt == 208 and s["fault_top"] - debt == 0x440f30 and
            s["fault_top"] <= s["syscall_stack"] and s["boot_top"] <= s["fault_stack"],
            "IST1 frame, stack separation or aligned entry changed")
    return dict(site=owner, common=common, branch=owner + 7, normalized_rsp=s["fault_top"] - 56,
                fault=bool(fault), normalized_bytes=56 if fault else 0,
                saved_registers=list(SAVED) if fault else [], view_words=words if fault else [],
                additional_bytes=8 * len(pushes) if fault else 0,
                fault_stack_bytes=debt if fault else 0, return_address_bytes=0, visited=visited)
