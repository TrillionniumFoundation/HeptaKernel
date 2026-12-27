# SPDX-License-Identifier: GPL-2.0-only
"""Bind the HIA CR3, PIC and device startup sequence in two loaded images."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import bootcall_contract as contract
import check_disk_init_fault_stack as binding
import disk_init_bootcall_runtime_binding as aggregate
from hia_link_views_support import abi_records

SYMBOL = "native_disk_init_device_activate"
RELOAD = "native_disk_init_cr3_reload"
MASK = "native_disk_init_pic_mask_all"
PREPARE = "native_disk_init_device_prepare"
INNER = "native_disk_init_paging_activate"
SOURCE = ROOT / "src/disk_init_device_activate.inc.hepta"
PAGING = ROOT / "src/disk_init_paging_activate.hepta"
PAGING_SHA = "809d3c68b1814af514e71def086e06d16b8f147747bcb98f6cf4a8c15eea1dbc"
COMPILER = "312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d"
PAGING_IMPORTS = {RELOAD: ([1, 1, 1], 1, 24, 1), MASK: ([], 1, 16, 1)}
IMPORTS = {**PAGING_IMPORTS, PREPARE: ([7, 7], 1, 14, 1)}
EXPORTS = {SYMBOL: ([7, 7, 7], 1, 30, 0)}


def source():
    raw = PAGING.read_bytes()
    require(sha256(raw).hexdigest() == PAGING_SHA, "paging source changed")
    header, body = raw.split(b"fn ", 1)
    header = header.replace(INNER.encode(), SYMBOL.encode())
    return header + SOURCE.read_bytes() + b"fn " + body


def compile_activation(output, compiler, device):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-bootcall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong bootcall compiler")
    data = source()
    (output / "device-activate.hepta").write_bytes(data)
    raw = run(compiler, cwd=output, input=data, env={"PATH": ""})
    require(raw and raw == run(compiler, cwd=output, input=data, env={"PATH": ""}),
            "activation compiler outputs differ")
    obj = output / "device-activate.o"
    obj.write_bytes(raw)
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    ordinary = contract.bind_ordinary_providers(observed, abi_records(device))
    require([row["name"] for row in ordinary] == [PREPARE] and digest(compiler) == COMPILER and
            source() == data, "device activation inputs differ")
    return obj, dict(compiler_sha256=COMPILER, object_sha256=observed["object_sha256"],
                     source_sha256=sha256(data).hexdigest(), provider_sha256=digest(device),
                     ordinary_bindings=ordinary)


def bind_metadata(objects, pinned, images, report=None, activation_object=None, *,
                  imports=IMPORTS, exports=EXPORTS, descriptor=None, stop=None, faultcall=False, stopvector=False,
                  haltstop=False, faultgate=False):
    require(not faultgate or haltstop, "IST1 requires terminal stop")
    require(not haltstop or stopvector, "stop transfer requires the stop vector")
    require(not stopvector or faultcall, "stop vector requires the nested capture")
    specs = [
        (91, {"native_disk_init_stop_report": ([1, 1], 1, 24, 1)},
         {"native_disk_init_stop_start": ([7, 7, 1], 1, 30, 0)}),
        (92, {"native_disk_init_idt_activate": ([1], 1, 26, 1),
              "native_disk_init_tss_activate": ([10], 1, 24, 1)},
         {"native_disk_init_activation_start": ([7, 1, 10], 1, 30, 0)}),
        (93, PAGING_IMPORTS, {INNER: ([7, 1, 1, 1], 1, 30, 0)}),
    ]
    if faultcall:
        import disk_init_fault_stop as shared
        expected = (shared.contract.GATE_OBJECT if faultgate else shared.contract.HALT_OBJECT if haltstop else
                    shared.contract.VECTOR_OBJECT if stopvector else shared.contract.OBJECT)
        require(stop is not None and pinned[91] == expected and
                pinned[41] == shared.stop.PROVIDER == stop["reporter_sha256"] and
                stop["object_sha256"] == shared.owner.PREVIOUS and stop["previous_sha256"] == shared.stop.PARENT,
                "fault-call stop metadata differs")
        # Slot 91 uses its own contract and is checked in both linked images.
        # Its former Boot-call metadata must no longer contribute records.
        specs.pop(0)
    elif stop is not None:
        import disk_init_stop_outcome as outcome
        require(pinned[91] == stop["object_sha256"] and pinned[41] == stop["reporter_sha256"] == outcome.PROVIDER
                and stop["previous_sha256"] == outcome.PARENT, "tagged stop metadata differs")
        specs[0] = (91, outcome.IMPORTS, outcome.EXPORTS)
    require((report is None) == (activation_object is None) and
            (report is not None or descriptor is not None or stop is not None), "incomplete Boot-call selection")
    if descriptor is not None:
        import disk_init_descriptor_activate as tables
        obj, info = descriptor
        index = objects.index(obj)
        require(pinned[index] == info["object_sha256"] and pinned[94] == info["provider_sha256"],
                "descriptor metadata differs")
        specs.append((index, tables.IMPORTS, tables.EXPORTS))
    if report is not None:
        index = objects.index(activation_object)
        require(pinned[index] == report["object_sha256"] and pinned[95] == report["provider_sha256"],
                "activation metadata differs")
        specs.append((index, imports, exports))
    callers = [aggregate.caller_spec(dict(path=str(objects[i]), object_sha256=pinned[i]),
                                     imports=imports, exports=exports) for i, imports, exports in specs]
    inputs = aggregate.make_inputs([str(path) for path in objects], pinned, callers)
    proofs = [aggregate.bind_image(inputs, img) for img in images]
    first = proofs[0]
    records = sum(len(i) + len(e) for _, i, e in specs)
    calls = sum(row[3] for _, i, _ in specs for row in i.values())
    require(first == proofs[1] and first["metadata_records"] == records and
            first["external_call_sites"] == calls and
            [c["object_sha256"] for c in first["callers"]] == [pinned[i] for i, _, _ in specs],
            "Boot-call metadata differs")
    return first


def compose(assembly):
    first, after = "paging_cr3_reload_site:", "snapshot_arguments_site:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost activation span")
    left, right = assembly.index(first), assembly.index(after)
    require([row.strip()[5:] for row in assembly[left:right].splitlines()
             if row.startswith("    call ")] == [INNER, PREPARE], "old activation sequence differs")
    return assembly[:left] + """paging_cr3_reload_site:
    /* HIA performs the original CR3 reload and PIC masking. Device RAM
     * stays untouched until both return zero on the single boot CPU. */
device_activate_arguments_site:
    leaq paging_reload_state(%rip),%rdi
    movl $32,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    movl $CTX,%r8d
    movl $256,%r9d
device_activate_call_site:
    call native_disk_init_device_activate
device_activate_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind(image, s):
    require(s["pml4"] == 0x41F000 and s["CTX"] == 0x5F0000 and
            s["exec_fetch_context"] == 0x400070 and s["paging_reload_state"] == 0x4C1480 and
            s["pic_mask_state"] == 0x4C1490 and s["stop_report_state"] == 0x4C14A0 and
            s["__kernel_end"] <= 0x5EF000 and s["device_activate_arguments_site"] ==
            s["paging_cr3_reload_site"] and not any(name in s for name in
                ("device_prepare_call_site", "paging_activate_call_site")), "activation layout differs")
    start = s["device_activate_arguments_site"]
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "paging_reload_state")
    code.extend(b"\xbe" + struct.pack("<I", 32))
    rel(b"\x48\x8d\x15", "exec_fetch_context")
    code.extend(b"\xb9" + struct.pack("<I", 512))
    code.extend(b"\x41\xb8" + struct.pack("<I", s["CTX"]))
    code.extend(b"\x41\xb9" + struct.pack("<I", 256))
    require(start + len(code) == s["device_activate_call_site"], "activation arguments differ")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["device_activate_call_return"], "activation call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["snapshot_arguments_site"] and
            binding.section_bytes(image, start, len(code)) == code, "activation guard differs")
