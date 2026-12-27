# SPDX-License-Identifier: GPL-2.0-only
"""Bind the two jump edges of the terminal boot profile."""
import struct

import bootflow_contract as boot
import faultcall_contract as stop
from disk_init_boot_observe import require
from check_disk_init_fault_stack import section_bytes

REMOVED = ("bootflow_call_site", "bootflow_call_return", "anon_stack_call_site", "anon_stack_call_return",
           "timer_handoff_call_site", "timer_handoff_call_return", "enter_call_return",
           "stop_outcome_returned", "bootpair_site")


def compose(assembly):
    old = """anon_stack_call_site:
timer_handoff_call_site:
bootflow_call_site:
    call native_disk_init_bootflow
bootflow_call_return:
anon_stack_call_return:
timer_handoff_call_return:
bootpair_site:
"""
    prior = """enter_call_return:
stop_outcome_returned:
    cli
    jmp stop_report_arguments_site
"""
    require(assembly.count(old) == assembly.count(prior) == assembly.count(stop.TRANSFER + ":") == 1,
            "boot call or terminal stop convention differs")
    return assembly.replace(old, """boot_transfer_site:
    jmp native_disk_init_bootflow
""").replace(prior, "")


def direct_entry(assembly):
    # The protected-mode far branch already loads CS. Let it select
    # the actual HIA public entry and remove all intervening 64-bit code.
    old = """    ljmp $0x18,$long64
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq boot_top(%rip),%rsp
"""
    delivery = """bootflow_arguments_site:
bootvector_site:
    leaq bootflow_words(%rip),%rdi
boot_transfer_site:
    jmp native_disk_init_bootflow
"""
    require(assembly.count(old) == assembly.count(delivery) == 1 and "syscall_callback:" not in assembly,
            "unexpected protected-mode or vector delivery")
    return assembly.replace(old, """boot_transfer_site:
    ljmp $0x18,$native_disk_init_bootflow
.code64
""").replace(delivery, "")


def far_jump(s):
    return b"\xea" + struct.pack("<IH", s[boot.SYMBOL], 0x18)


def bind(image, s):
    require(not set(REMOVED).intersection(set(s) | set(image["symbols"])) and stop.terminal_transfer(s),
            "obsolete returning boot transport")
    site, public = s[boot.TAIL], s[boot.SYMBOL]
    end = s["boot_flow_end"]
    import disk_init_boot_view as view
    resident = view.selected(image)
    root = boot.rooted(s)
    require(boot.rooted(image["symbols"]) == root and s["bootflow_words"] + 168 == s["stop_words"] and
            end == s["user_context_guard_return"] == s["syscall_start_arguments_site"] and
            s["boot_top"] % 16 == 0, "boot vector or continuation layout changed")
    if root:
        removed = {"long64", boot.VECTOR, "bootflow_arguments_site", "bootflow_copy_site"}
        require(not removed.intersection(set(s) | set(image["symbols"])) and
                site + 7 == end == s["trap_0"] and s["trap_direct_end"] < (view.origin(s) if resident else boot.private_address(s)) and
                s["boot_top"] == 0x43d000 and s["loader_request_address"] == 0x4002c0 and
                s["user_context_request"] + 192 == s["bootflow_words"] and
                section_bytes(image, site, 7) == far_jump(s), "direct long-mode branch or roots changed")
        import disk_init_boot_arguments as arguments
        arguments.bind(image, s)
    else:
        require(site == s["bootflow_arguments_site"] + 7 == end - 5 and
                section_bytes(image, site, 5) == b"\xe9" + struct.pack("<i", public - end),
                "boot transfer layout changed")
    for name in (boot.TAIL, boot.SYMBOL, stop.SYMBOL, "boot_flow_end"):
        row = image["symbols"][name]
        require(row["value"] == s[name] and row["section"] == image["sections"][".text"]["index"],
                "boot transfer symbol changed")
    wrapper = bytearray(view.wrapper() if resident else boot.tail_wrapper(root=root))
    struct.pack_into("<i", wrapper, len(wrapper) - 4, s[stop.SYMBOL] - public - len(wrapper))
    require(section_bytes(image, public, len(wrapper)) == wrapper,
            "stop-vector capture, private boot call or terminal branch changed")


def protected_edge(prefix, s, bound):
    # Decode the last instruction from the byte-verified 32-bit prefix.
    require(len(prefix) >= 7 and prefix[-7] == 0xea, "expected a far jump")
    target, selector = struct.unpack_from("<IH", prefix, len(prefix) - 6)
    return dict(address=s["_start"] + len(prefix) - 7, target=target, selector=selector,
                caller_debt=0, return_address_bytes=0, bound=bound)


def edges(analyzer, root, s, *, protected=None, resident=False):
    import disk_init_boot_view as view
    require(not resident or boot.rooted(s), "resident boot requires direct entry")
    public = s[boot.SYMBOL]
    wrapper = analyzer.functions[(public, "native")]
    extra = boot.prefix(s)
    if extra:
        # The 32-bit selector and offset are byte-bound in bootstrap_prefix.
        # The native wrapper is the first function on this graph.
        require(root is wrapper and root["entry_instructions"] == 7, "missing direct boot root")
        require(protected and protected["selector"] == 24 and protected["bound"] == root["bytes"],
                "wrong far jump selector or bound")
        incoming = [protected]
    else:
        require(protected is None and not root["calls"], "unexpected assembly boot call")
        incoming = root.get("transfers", [])
    outgoing = wrapper.get("transfers", [])
    require(len(incoming) == len(outgoing) == 1 and
            incoming[0]["address"] == s[boot.TAIL] and incoming[0]["target"] == public and
            outgoing[0]["address"] == public + extra + (0x3c if resident else 0x123) and outgoing[0]["target"] == s[stop.SYMBOL] and
            all(edge["caller_debt"] == edge["return_address_bytes"] == 0 for edge in (*incoming, *outgoing)) and
            len(wrapper["calls"]) == 1 and wrapper["calls"][0]["target"] == (view.origin(s) if resident else boot.private_address(s)) and
            wrapper["calls"][0]["address"] == public + extra + (0x20 if resident else 0x107) and
            wrapper["calls"][0]["caller_debt"] == (64 if resident else 208) and wrapper["return_sites"] == 0,
            "boot tail stack or continuation changed")
    return dict(entry=incoming[0], continuation=outgoing[0], private_call=wrapper["calls"][0])
