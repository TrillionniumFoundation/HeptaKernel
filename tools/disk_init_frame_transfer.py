# SPDX-License-Identifier: GPL-2.0-only
"""Check the inherited callback return word and the diagnostic-only jump."""
import struct

import disk_init_direct_frame as direct
import disk_init_entry_vectors as vectors
import framecall_contract as frame
import disk_init_native_callback as native_callback
from check_disk_init_fault_stack import section_bytes
from disk_init_boot_observe import require

VECTOR = "callback_framevector_site"
REMOVED = frozenset("""
callback_direct_site callback_observe_arguments_site callback_observe_guard_return
bridge_arguments_site callback_dispatch_arguments_site bridge_call_site callback_dispatch_call_site
bridge_call_return callback_dispatch_call_return callback_dispatch_action_site callback_framepair_site
callback_halt_site callback_dispatch_action_return callback_dispatch_guard_return
callback_finish_restore_frame_site callback_finish_restore_return callback_finish_return_end
""".split())


def compose(assembly):
    start = "syscall_callback:\n"
    end = "callback_finish_return_end:\n"
    require(assembly.count(start) == assembly.count(end) == 1, "callback extents changed")
    prefix, tail = assembly.split(start)
    old, rest = tail.split(end)
    require(set(line[:-1] for line in (old + end).splitlines() if line.endswith(":")) == REMOVED | {VECTOR}
            and old.count("    call " + frame.SYMBOL + "\n") == 1 and old.count("    ret\n") == 1
            and old.count("    jne fatal_status\n") == 1, "callback return convention changed")
    prefix = prefix.replace("Assembly supplies views and observations.", "HIA observes the incoming frame and stack.")
    return prefix + start + """callback_framevector_site:
    leaq callback_words(%rip),%rsi
callback_transfer_site:
    jmp native_disk_init_callback_frame
""" + rest


def resident(assembly):
    prior = "callback_framevector_site:\n    leaq callback_words(%rip),%rsi\n"
    require(assembly.count(prior) == 1, "missing callback argument setup")
    return assembly.replace(prior, "")


def bind(image, s):
    require(not REMOVED.intersection(set(s) | set(image["symbols"])) and
            "boot_transfer_site" in s and ("stop_transfer_site" in s or "trap_direct_end" in s) and
            s[vectors.FRAME] + 40 == s[vectors.STOP], "obsolete callback path or incompatible stop")
    fixed = frame.resident(s)
    native = native_callback.direct(s)
    require(native or frame.TAIL in s, "missing callback jump")
    owner = s[frame.SYMBOL]
    if native:
        removed = {"syscall_callback", frame.TAIL, VECTOR}
        require(fixed and not removed.intersection(set(s) | set(image["symbols"])) and
                s["boot_flow_end"] == s["trap_stubs_start"] == s["trap_0"] and
                s["trap_direct_end"] <= s["native_syscall_capture"] < owner < s["user_context_request"] and
                s["native_disk_init_irq_user"] < s["native_disk_init_timer_irq"] < owner,
                "unexpected native callback target or leftover assembly")
        require(section_bytes(image, s["native_syscall_capture"] + 0x172, 6) ==
                bytes.fromhex("48 83 e4 f0 ff d0"), "GS capture call or alignment changed")
        labels = ("boot_flow_end", "native_syscall_capture")
    else:
        base, site = s["syscall_callback"], s[frame.TAIL]
        require((VECTOR in image["symbols"]) == (not fixed) and (fixed or s[VECTOR] == base),
                "callback vector marker differs")
        require(base == s["boot_flow_end"] == site - (0 if fixed else 7) and
                site + 5 == s["trap_0"], "callback jump layout changed")
        labels = ("syscall_callback", frame.TAIL) + (() if fixed else (VECTOR,))
    require(s["syscall_top"] == 0x481000 and s["COPY_BASE"] == 0x600000 and
            s["system_context"] == s["runtime_state"] + 3984 and
            s["system_context_end"] == s["runtime_state"] + 126864, "callback layout changed")
    vectors.bind(image, s)
    vectors.bind_stop(image, s)
    if fixed:
        require(tuple(vectors.values(s)) == frame.CAPTURE_WORDS and
                tuple(vectors.stop_values(s)) == frame.STOP_WORDS,
                "fixed capture views changed")
        code = b""
    else:
        code = b"\x48\x8d\x35" + struct.pack("<i", s[vectors.FRAME] - site)
    if not native:
        code += b"\xe9" + struct.pack("<i", owner - site - 5)
    wrapper = bytearray(frame.tail_wrapper(captureview=fixed))
    struct.pack_into("<i", wrapper, len(wrapper) - 4, s[frame.STOP] - owner - len(wrapper))
    for name in (*labels, "trap_0", frame.SYMBOL, frame.STOP):
        marker = image["symbols"][name]
        require(marker["value"] == s[name] and marker["section"] == image["sections"][".text"]["index"],
                "callback marker changed")
    require((native or section_bytes(image, base, len(code)) == code) and
            section_bytes(image, owner, len(wrapper)) == wrapper,
            "callback vector, private call, inherited return or stop transfer changed")
    return code


def callback(images, s, capture, observation, dispatch):
    owner = s[frame.SYMBOL]
    code, other = [bind(image, s) for image in images]
    require(code == other and capture["captured_frame_bytes"] == 160 and capture["callback_entry_debt"] == 168 and
            capture["callback_return"] == s["native_syscall_capture"] + 0x178,
            "callback frame or incoming return word changed")
    top = s["syscall_top"]
    native = native_callback.direct(s)
    if native:
        require(capture["target"] == owner and capture["callback_call"] + 2 == capture["callback_return"]
                and capture["callback_call_return_bytes"] == 8 and capture["target_from_bound_gs_descriptor"],
                "direct capture call does not resolve to the HIA frame owner")
    route = dict(address=capture["callback_call"] if native else s[frame.TAIL],
                 target=owner, target_name=frame.SYMBOL, return_address_bytes=8 if native else 0,
                 inherited_return=capture["callback_return"], resume_ret=owner + (0x96 if frame.resident(s) else 0xa4), transfer_debt=168)
    return dict(site=s[native_callback.name(s)], bytes=len(code), hex=code.hex(), observation_kind=observation, observer_call=None,
                observer_scalar_frame=top - 160, observer_scalar_rsp=top - 176, capture_entry_debt=168,
                callback_local_bytes=0, derived_before_native_transfer_bytes=168,
                dispatch_kind=dispatch, dispatch_transport=route,
                raw_frame=dict(address=top - 160, bytes=160, upper_exclusive=top,
                               separate_from_callback_and_native_frames=True),
                live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
                callback_return_address_and_callee_saves_outside_raw_frame=True)


def audit(analyzer, instructions, s, capture, saved):
    owner = s[frame.SYMBOL]
    fixed = frame.resident(s)
    row = analyzer.functions[(owner, "native")]
    calls, failure = row["calls"], row.get("transfers", [])
    require(tuple(saved) == direct.CALLEE_SAVES and len(calls) == len(failure) == row["return_sites"] == 1 and
            calls[0]["target"] == frame.halt_origin(s) and calls[0]["caller_debt"] == 136 and
            calls[0]["address"] == owner + (0x7d if fixed else 0x8b) and
            failure[0]["address"] == owner + (0xb9 if fixed else 0xb7) and
            failure[0]["target"] == s[frame.STOP] and failure[0]["caller_debt"] == (40 if fixed else 8) and
            failure[0]["return_address_bytes"] == 0, "callback return count or stack debt changed")
    branch = {owner + n for n in (0x19, 0x69, 0x73, 0x90, 0x97, 0x9e, 0xa1, 0xa3, 0xa4,
                                 0xa5, 0xa6, 0xa8, 0xaf, 0xb0, 0xb7)}
    if fixed:
        branch = {owner + n for n in (0x0b, 0x5b, 0x65, 0x82, 0x89, 0x90, 0x93, 0x95, 0x96,
                                     0x97, 0x98, 0x9a, 0x9b, 0xa2, 0xa7, 0xac, 0xb1, 0xb6, 0xb9)}
    require(branch <= analyzer.decoded_reachable, "callback transfer path unreachable")
    for address in analyzer.decoded_reachable:
        if fixed and address in analyzer.failure_views:
            require(instructions[address].raw == analyzer.failure_views[address], "diagnostic view push changed")
        else:
            direct.check_instruction(instructions[address])
    return dict(checked_instructions=len(analyzer.decoded_reachable), omitted_saves=list(saved), original_debt=224,
                transfer_debt=168, observation_debt=176, capture_return=capture["callback_return"],
                private_call=calls[0], refusal_transfer=failure[0])


def restore(images, s, previous):
    for image in images:
        bind(image, s)
    owner = s[frame.SYMBOL]
    resume = owner + (0x95 if frame.resident(s) else 0xa3)
    native = native_callback.direct(s)
    source = s["native_syscall_capture"] + 0x176 if native else s[frame.TAIL]
    transport = previous["callback"]["dispatch_transport"]
    proof = previous["callback"]["direct_frame"]
    require(previous["initial_stack_bytes"] == previous["callback_entry_debt"] == 168 and
            proof["transfer_debt"] == transport["transfer_debt"] == 168 and
            transport["resume_ret"] == resume + 1 and transport["address"] == source and
            transport["target"] == owner and transport["return_address_bytes"] == (8 if native else 0) and
            transport["inherited_return"] == proof["capture_return"] == s["native_syscall_capture"] + 0x178,
            "callback address, return or transfer changed")
    return dict(site=resume, end=resume + 2, hex="c9c3", epilogue_pop_order=[],
                captured_frame_reloaded_after_zero_status=False, captured_frame_address=s["syscall_top"] - 160,
                callback_entry_debt_after_epilogue=168, inherited_return=transport["inherited_return"],
                remaining_after_callback_return_bytes=160)
