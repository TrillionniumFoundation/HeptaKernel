# SPDX-License-Identifier: GPL-2.0-only
"""Sequence the selected usercopy provider and post-bridge callback coordinator."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_callback_exit as completion
import framecall_contract as contract

SOURCE = ROOT / "src/disk_init_callback_frame.hepta"
LOCK = ROOT / "compatibility/hia-framecall/toolchain-lock.json"
SOURCE_SHA = "2f5cf6fe3e0df2f38fec3db57f40a7103ced46d5e5636ff707d781e59f17a599"
EXTENT = 126864


def compile_owner(output, compiler, previous):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER and
            digest(previous) == completion.OBJECT, "frame compiler or exit predecessor differs")
    source = SOURCE.read_bytes()
    require(sha256(source).hexdigest() == SOURCE_SHA, "callback frame source changed")
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable frame build")
    contract.inspect_object(raw)
    obj = output / "callback-frame.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    first, last = "bridge_arguments_site:", "callback_dispatch_call_return:"
    require(assembly.count(first) == assembly.count(last) == 1, "missing bridge sites")
    a, b = assembly.index(first), assembly.index(last)
    old = assembly[a:b]
    require([row.strip()[5:] for row in old.splitlines() if row.startswith("    call ")] ==
            [contract.BRIDGE, contract.EXIT], "unexpected bridge sequence")
    return assembly[:a] + """bridge_arguments_site:
callback_dispatch_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq exec_fetch_context(%rip),%r8
    movl $126864,%r9d
bridge_call_site:
callback_dispatch_call_site:
    call native_disk_init_callback_frame
bridge_call_return:
""" + assembly[b:]


def bind(image, s):
    completion.bind(image, s, frame=True)
    start = s["bridge_arguments_site"]
    require(start == s["callback_observe_guard_return"] == s["callback_dispatch_arguments_site"] and
            s["bridge_call_site"] == s["callback_dispatch_call_site"] and
            s["bridge_call_return"] == s["callback_dispatch_call_return"], "frame boundaries differ")
    require(s["syscall_top"] == 0x481000 and s["COPY_BASE"] == 0x600000 and
            s["system_context"] == s["runtime_state"] + 3984 and
            s["system_context_end"] == s["runtime_state"] + EXTENT, "frame roots changed")
    code = bytearray()

    def rel(opcode, name):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel("48 8b 3d", "captured_frame")
    code.extend(b"\xbe" + struct.pack("<I", 160) + b"\xba" + struct.pack("<I", 0x600000))
    code.extend(b"\xb9" + struct.pack("<I", 4096))
    rel("4c 8d 05", "exec_fetch_context")
    code.extend(b"\x41\xb9" + struct.pack("<I", EXTENT))
    require(start + len(code) == s["bridge_call_site"] and
            binding.section_bytes(image, start, len(code)) == code, "frame adapter differs")


def verify(images, symbols, raw, bridge, prior):
    require(sha256(prior).hexdigest() == completion.OBJECT and digest(SOURCE) == SOURCE_SHA,
            "post-bridge provider or frame source changed")
    contract.providers(bridge, prior)
    for image in images:
        bind(image, symbols)
    return contract.bind_images(images, symbols, raw)


def bind_owners(images, symbols, bound, bridge_sha256):
    owners, payloads = {}, []
    for name, expected in ((contract.SYMBOL, contract.OBJECT), (contract.BRIDGE, bridge_sha256),
                           (contract.EXIT, completion.OBJECT)):
        matches = [row for row in bound if name in row["exports"]]
        require(len(matches) == 1 and matches[0]["object"]["sha256"] == expected, "frame provider differs")
        owners[name] = matches[0]
        raw = Path(matches[0]["object"]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "changed frame object")
        payloads.append(raw)
    verify(images, symbols, *payloads)
    return owners


def analyze(analyzer, symbols, owner, prior):
    root = analyzer.function(symbols[contract.SYMBOL])
    require(root["return_sites"] > 0 and not analyzer.handoff_sites, "frame coordinator lacks a normal return")
    base = owner["text_base"]
    stop = base + owner["text_bytes"]
    external = [(call["address"], call["target"])
                for (address, mode), row in analyzer.functions.items() if mode == "native" and base <= address < stop
                for call in row["calls"] if not base <= call["target"] < stop]
    expected = [(base + row["offset"] - 1, symbols[row["target"]]) for row in owner["relocations"]]
    require(sorted(external) == expected and
            [row["target"] for row in owner["relocations"]] == [contract.BRIDGE, contract.EXIT],
            "frame coordinator calls differ from admitted targets")
    return dict(root, provider_call=prior["provider_call"])
