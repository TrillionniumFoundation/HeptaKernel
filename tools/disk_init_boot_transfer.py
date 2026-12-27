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


def bind(image, s):
    require(not set(REMOVED).intersection(set(s) | set(image["symbols"])) and stop.terminal_transfer(s),
            "obsolete returning boot transport")
    site, public = s[boot.TAIL], s[boot.SYMBOL]
    end = s["boot_flow_end"]
    require(site == s["bootflow_arguments_site"] + 7 == end - 5 and
            s["bootflow_words"] + 168 == s["stop_words"] and
            end == s["user_context_guard_return"] == s["syscall_start_arguments_site"] and
            s["boot_top"] % 16 == 0 and
            section_bytes(image, site, 5) == b"\xe9" + struct.pack("<i", public - end),
            "boot vector, transfer or continuation layout changed")
    for name in (boot.TAIL, boot.SYMBOL, stop.SYMBOL, "boot_flow_end"):
        row = image["symbols"][name]
        require(row["value"] == s[name] and row["section"] == image["sections"][".text"]["index"],
                "boot transfer symbol changed")
    wrapper = bytearray(boot.tail_wrapper())
    struct.pack_into("<i", wrapper, len(wrapper) - 4, s[stop.SYMBOL] - public - len(wrapper))
    require(section_bytes(image, public, len(wrapper)) == wrapper,
            "stop-vector capture, private boot call or terminal branch changed")


def edges(analyzer, root, s):
    public = s[boot.SYMBOL]
    wrapper = analyzer.functions[(public, "native")]
    incoming, outgoing = root.get("transfers", []), wrapper.get("transfers", [])
    require(len(incoming) == len(outgoing) == 1 and not root["calls"] and
            incoming[0]["address"] == s[boot.TAIL] and incoming[0]["target"] == public and
            outgoing[0]["address"] == public + 0x123 and outgoing[0]["target"] == s[stop.SYMBOL] and
            all(edge["caller_debt"] == edge["return_address_bytes"] == 0 for edge in (*incoming, *outgoing)) and
            len(wrapper["calls"]) == 1 and wrapper["calls"][0]["target"] == boot.private_address(s) and
            wrapper["calls"][0]["address"] == public + 0x107 and
            wrapper["calls"][0]["caller_debt"] == 208 and wrapper["return_sites"] == 0,
            "boot tail stack or continuation changed")
    return dict(entry=incoming[0], continuation=outgoing[0], private_call=wrapper["calls"][0])
