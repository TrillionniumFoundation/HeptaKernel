# SPDX-License-Identifier: GPL-2.0-only
"""Bind a no-return jump to the terminal stop export in both ELF classes."""
import struct

import faultcall_contract as contract
from check_disk_init_fault_stack import STACKS, PUBLISH_EXPORT, require, section_bytes, sha


OBSOLETE = {"halt_forever", "stop_report_call_site", "stop_report_call_return",
            "stop_report_restore_return", "fault_publish_call_site", "fault_publish_call_return"}


def compose(assembly):
    prior = """stopvector_site:
    movq %rax,%rsi
    leaq stop_words(%rip),%rdi
fault_publish_call_site:
stop_report_call_site:
    call native_disk_init_stop_start
fault_publish_call_return:
stop_report_call_return:
stop_report_restore_return:
halt_forever:
    cli
    hlt
    jmp halt_forever
"""
    require(assembly.count(prior) == assembly.count("bootpair_site:") == 1, "unexpected stop transfer input")
    return assembly.replace(prior, """stopvector_site:
    leaq stop_words(%rip),%rdi
stop_transfer_site:
    jmp native_disk_init_stop_start
stop_transfer_end:
""")


def bind(image, s):
    require(not OBSOLETE.intersection(set(s) | set(image["symbols"])), "obsolete stop call or assembly halt")
    if contract.gated(s):
        import disk_init_fault_gate as gate
        gate.bind(image, s)
        return
    site, finish = s[contract.TRANSFER], s[contract.TRANSFER_END]
    start = s[contract.VECTOR]
    require(start == s["stop_report_arguments_site"] == site - 7 and finish == site + 5,
            "stop branch or argument boundary changed")
    expected = b"\x48\x8d\x3d" + struct.pack("<i", s["stop_words"] - site)
    expected += b"\xe9" + struct.pack("<i", s[contract.SYMBOL] - finish)
    private = contract.private(s)
    wrapper = contract.transfer_wrapper()
    require(section_bytes(image, start, len(expected)) == expected and
            section_bytes(image, s[contract.SYMBOL], len(wrapper)) == wrapper and
            section_bytes(image, private + 0x491, 9) == bytes.fromhex("e9 00 00 00 00 fa f4 eb fd"),
            "stop transfer or halt bytes differ")
    for name in (contract.TRANSFER, contract.TRANSFER_END, contract.SYMBOL):
        row = image["symbols"][name]
        require(row["value"] == s[name] and row["section"] == image["sections"][".text"]["index"],
                "stop transfer marker changed")


def bind_symbols(images, physical):
    # Keep the sealed legacy checker's entire stack, descriptor, resident
    # root and trap inventory. This profile has no assembly return markers.
    s = physical["symbols"]
    import disk_init_native_callback as native_callback
    import bootflow_contract as boot
    transition = boot.TAIL if boot.rooted(s) else "long64"
    code = {"_start", transition, "boot_flow_end", native_callback.name(s), "fatal_trap", "fatal_status",
            "stop_report_arguments_site", contract.VECTOR, contract.TRANSFER, contract.TRANSFER_END,
            "native_disk_init_irq_user", contract.SYMBOL, contract.CAPTURE, contract.REPORT, PUBLISH_EXPORT,
            "fault_publish_arguments_site", "fault_publish_restore_return", "faultcall_arguments_site",
            "fault_capture_arguments_site"}
    gated = contract.gated(s)
    if gated:
        import disk_init_fault_gate as gate
        code -= gate.REMOVED
        if contract.direct(s):
            code -= {"fatal_trap", contract.TRANSFER, contract.TRANSFER_END}
            code.update((contract.DIRECT_END, "trap_stubs_start"))
    code.update("trap_" + str(i) for i in range(256))
    names = code | {"fault_record", "runtime_state", "exec_fetch_context", "exec_fetch_context_end",
                    "stop_report_state", "descriptor_request", "trap_table", "gdt", "idt", "tss", "idt_ptr",
                    "__kernel_start", "__kernel_end", "__writable_start"}
    names.update(stem + suffix for stem in STACKS for suffix in ("_stack", "_top"))
    names.update(row["name"] for row in physical["resident_roots"])
    require(names <= set(s) and "invoke_parser" not in s, "missing terminal stop inventory")
    if native_callback.direct(s):
        require(s["boot_flow_end"] == s["trap_0"] and s["trap_direct_end"] <= s[native_callback.CALLBACK],
                "missing direct native callback")
    else:
        require(s["boot_flow_end"] == s["syscall_callback"] < s["trap_0"], "callback boundary differs")
    require(s["_start"] < s[transition] < s["boot_flow_end"] <= s["trap_0"] <
            contract.assembly_end(s) <= contract.private(s), "terminal stop text ordering differs")
    if not contract.direct(s):
        require(s["trap_0"] < s["fatal_trap"] <= s[contract.TRANSFER] < s[contract.TRANSFER_END] and
                (gated or s["fatal_trap"] < s["fatal_status"] < s["stop_report_arguments_site"] < s[contract.TRANSFER]),
                "shared jump text ordering differs")
    for image in images:
        require(names <= set(image["symbols"]) and "invoke_parser" not in image["symbols"] and
                all(image["symbols"][name]["value"] == s[name] for name in names) and
                all(image["symbols"][name]["section"] == image["sections"][".text"]["index"] for name in code),
                "terminal inventory differs from loaded ELF")
        bind(image, s)
    return {name: s[name] for name in sorted(names)}


def vector_edges(image, s, receipt):
    import disk_init_trap_direct as direct
    rows = direct.bind_stubs(image, s)
    sites = [row["jump_address"] for row in rows]
    require(receipt == dict(sites=sites, target=s[contract.SYMBOL], target_name=contract.SYMBOL,
                            caller_debt=0, return_address_bytes=0), "direct fault entry transfers changed")
    return sites


def edge(root, s):
    targets = root.get("transfers", [])
    require(len(targets) == 1 and targets[0]["target"] == s[contract.SYMBOL] and
            targets[0]["address"] == s[contract.TRANSFER] and targets[0]["caller_debt"] == 0 and
            targets[0]["return_address_bytes"] == 0, "stop transfer or incoming stack changed")
    return targets[0]


# The immutable fault checker locates the start of native text from its
# assembly halt. The last jump is either shared or inside vector 255.
def bind_native(images, rows, symbols):
    require(rows, 'fault proof has no bound native objects')
    spans, exports, named_addresses, bound = [], {}, {}, []
    for row in rows:
        base, size = row['text_base'], row['text_bytes']
        require(size > 0 and base >= contract.assembly_end(symbols), 'native text overlaps fault assembly or is empty')
        raw = section_bytes(images[0], base, size)
        require(sha(raw) == row['loaded_text_sha256'], 'bound native text changed')
        require(section_bytes(images[1], base, size) == raw, 'fault native text differs across images')
        require(row['exports'], 'bound native object has no public anchor')
        for name, address in row['exports'].items():
            require(name in symbols and symbols[name] == address and name not in exports and
                    address not in named_addresses and base <= address < base + size,
                    'fault native export is duplicated, aliased or outside its object')
            for image in images:
                require(name in image['symbols'], 'fault native export missing from image')
                symbol = image['symbols'][name]
                require(symbol['value'] == address and symbol['section'] == image['sections']['.text']['index']
                        and symbol['info'] == 18 and symbol['other'] == 0,
                        'fault native export metadata differs from image')
            exports[name], named_addresses[address] = address, name
        spans.append((base, base + size))
        bound.append(dict(text_base=base, text_bytes=size, loaded_text_sha256=sha(raw), exports=row['exports']))
    spans.sort()
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
            'fault native text regions overlap')
    for image in images:
        actual = {name: row['value'] for name, row in image['symbols'].items()
                  if row['info'] == 18 and row['section'] == image['sections']['.text']['index']
                  and row['value'] >= contract.assembly_end(symbols)}
        require(actual == exports, 'fault native export inventory is incomplete or changed')
    require(exports.get('native_disk_init_stop_report') == symbols['native_disk_init_stop_report'],
            'original stop reporter missing from complete native inventory')
    return spans, named_addresses, bound
