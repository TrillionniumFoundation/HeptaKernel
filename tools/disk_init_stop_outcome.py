# SPDX-License-Identifier: GPL-2.0-only
"""Tag an unexpected user-entry return separately from every 64-bit fatal status."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_device_activate import COMPILER
import bootcall_contract as contract
import check_disk_init_fault_stack as binding

SOURCE = ROOT / "src/disk_init_stop_outcome.inc.hepta"
PRIOR = ROOT / "src/disk_init_stop_start.hepta"
PRIOR_SHA = "4739d39e0e54bb90c9179f19180eaf910c423f3b4d0a7cc49a308391ed5311fe"
PARENT = "5724853683a66181ad9233b76671b1035382807645ddd020f42c50412d11eb31"
PROVIDER = "b116436a9591aee303e6f98bf78361fbc2a6205ca5a4dcb68f493036ad1f87ed"
SYMBOL = "native_disk_init_stop_start"
REPORTER = "native_disk_init_stop_report"
IMPORTS = {REPORTER: ([1, 1], 1, 24, 1)}
EXPORTS = {SYMBOL: ([7, 7, 1, 1], 1, 30, 0)}


def source():
    previous = PRIOR.read_bytes()
    require(sha256(previous).hexdigest() == PRIOR_SHA, "previous stop source changed")
    header, body = previous.split(b"fn ", 1)
    _, publish = body.split(b"block publish(", 1)
    return header + SOURCE.read_bytes() + b"block publish(" + publish


def compile_stop(output, compiler, objects):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-bootcall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong Boot-call compiler")
    original = objects[91]
    require(original.name == "091-stop-start.o" and digest(original) == PARENT and digest(objects[41]) == PROVIDER,
            "unexpected stop components")
    previous = run(compiler, input=PRIOR.read_bytes(), cwd=output, env={"PATH": ""})
    require(previous == original.read_bytes(), "stop coordinator was not reproduced")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw and
            digest(compiler) == COMPILER and source() == data, "unstable stop compiler or source")
    contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    (output / "stop-outcome.hepta").write_bytes(data)
    (output / "stop-start.original.o").write_bytes(previous)
    original.write_bytes(raw)
    return dict(compiler_sha256=COMPILER, source_sha256=sha256(data).hexdigest(),
                object_sha256=sha256(raw).hexdigest(), previous_sha256=PARENT, reporter_sha256=PROVIDER)


def compose(assembly):
    first = "enter_call_return:\n"
    last = "exec_start_refusal:" if "exec_start_refusal:" in assembly else "boot_flow_end:"
    fatal = "fatal_status:\n    cli\nstop_report_arguments_site:"
    require(all(assembly.count(k) == 1 for k in (first, last, fatal)), "lost return or fatal envelope")
    begin, end = assembly.index(first) + len(first), assembly.index(last)
    require(begin < end and assembly[begin:end].count("    jmp fatal_status\n") == 1, "unexpected user return")
    # A separate register preserves every possible 64-bit diagnostic,
    # including zero. Both routes disable interrupts before the shared call.
    result = assembly[:begin] + """stop_outcome_returned:
    cli
    movl $1,%r9d
    jmp stop_report_arguments_site
""" + assembly[end:]
    return result.replace(fatal, """fatal_status:
    cli
stop_outcome_fatal:
    xorl %r9d,%r9d
stop_report_arguments_site:""")


def bind(image, s):
    require(s["runtime_state"] == s["exec_fetch_context"] == 0x400070 and
            s["exec_fetch_context_end"] == 0x400270 and s["stop_report_state"] == 0x4C14A0,
            "stop roots differ")
    if "boot_transfer_site" in s:
        import disk_init_boot_transfer as terminal
        terminal.bind(image, s)
        import faultcall_contract as shared
        if shared.gated(s):
            import disk_init_fault_gate as gate
            gate.bind(image, s)
            return
        target = s["stop_report_arguments_site"]
        pair = True
    else:
        start = s["stop_outcome_returned"]
        target = s["stop_report_arguments_site"]
        pair = "bootpair_site" in s
        require(pair == ("bootpair_site" in image["symbols"]), "boot pair marker differs")
        if pair:
            require("stopvector_site" in s and "bootvector_site" in s and
                    start == s["bootflow_call_return"] == s["bootpair_site"] == image["symbols"]["bootpair_site"]["value"],
                    "unexpected boot pair boundary")
            returned = b"\xfa\xe9" + struct.pack("<i", target - start - 6)
        else:
            returned = b"\xfa\x41\xb9\x01\x00\x00\x00\xe9" + struct.pack("<i", target - start - 12)
        after = s.get("exec_start_refusal", s["boot_flow_end"])
        require(start == s["enter_call_return"] and start + len(returned) == after and
                "boot_observe_returned_call" not in s and binding.section_bytes(image, start, len(returned)) == returned,
                "unexpected user return tag")
    start = s["fatal_status"]
    require(start == s["fault_publish_restore_return"] == s["stop_outcome_fatal"] - 1 and
            start + (3 if pair else 4) == target, "unexpected fatal tag site")
    vector = "stopvector_site" in s
    require(vector == ("stopvector_site" in image["symbols"]) == ("stop_words" in s) ==
            ("stop_words" in image["symbols"]), "stop vector selection differs")
    if vector:
        import disk_init_entry_vectors as vectors
        require(target == s["stopvector_site"] and all(
                image["symbols"][name]["value"] == s[name] and
                image["symbols"][name]["section"] == image["sections"][".text"]["index"]
                for name in ("stopvector_site", "bootvector_site", "callback_framevector_site",
                             "faultcall_arguments_site")), "stop vector profile differs")
        vectors.bind_stop(image, s)
        if "stop_transfer_site" in s:
            import disk_init_stop_transfer as transfer
            require(pair and target == start + 3 and binding.section_bytes(image, start, 3) == bytes.fromhex("fa 31 d2"),
                    "callback refusal status or stop tag changed")
            transfer.bind(image, s)
            return
        require(binding.section_bytes(image, s["halt_forever"], 4) == bytes.fromhex("fa f4 eb fc"),
                "lost stop return halt")
        code = bytearray(bytes.fromhex("fa 31 d2 48 89 c6" if pair else "fa 45 31 c9 48 89 c6 4c 89 ca"))
    else:
        code = bytearray(b"\xfa\x45\x31\xc9\x41\x54\x49\x89\xe4\x48\x83\xe4\xf0\x49\x89\xc0")

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    if vector:
        rel(bytes.fromhex("48 8d 3d"), "stop_words")
    else:
        rel(b"\x48\x8d\x3d", "exec_fetch_context")
        code.extend(b"\xbe" + struct.pack("<I", 512))
        rel(b"\x48\x8d\x15", "stop_report_state")
        code.extend(b"\xb9" + struct.pack("<I", 16))
    require(start + len(code) == s["stop_report_call_site"], "stop argument transport differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["stop_report_call_return"], "stop call differs")
    if not vector:
        code.extend(b"\x4c\x89\xe4\x41\x5c")
    require(start + len(code) == s["stop_report_restore_return"] == s["halt_forever"] and
            binding.section_bytes(image, start, len(code)) == code, "stop transport differs")
