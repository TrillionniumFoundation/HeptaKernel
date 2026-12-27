#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the complete callback, terminal deactivation and retained kernel roots.

The unchanged original capture, physical and machine-code analysis helpers are
used with their existing policies. This checker has its own explicit transport
contract and never supplies invented legacy dispatch/exit labels to an old proof.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Callback complete stack verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
import check_disk_init_syscall_exit_stack as prior
import author_disk_init_callback_complete_v1 as author
import author_disk_init_exit_deactivate_v1 as deactivate

stack, image_binding = prior.stack, prior.image_binding
require, identity, sha = prior.require, prior.identity, prior.sha
EXPORT = author.EXPORT
DEACTIVATE = deactivate.EXPORT


def source_paths():
    return prior.source_paths(callback_kind="native-dispatch") | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), author.ORIGINAL,
        author.TARGET, ROOT / "src/disk_init_callback_complete_v1.hepta",
        Path(deactivate.__file__).resolve(), deactivate.SOURCE, deactivate.TARGET,
        ROOT / "compatibility/disk-init-exit-deactivate-v1-abi.json"}


def transport(images, s, capture, instructions):
    """Independently construct every byte from callback entry through halt."""
    removed = {"callback_dispatch_arguments_site", "callback_dispatch_call_site",
               "callback_dispatch_call_return", "exit_publish_arguments_site",
               "exit_publish_call_site", "exit_publish_call_return"}
    require(not removed & set(s), "Obsolete direct dispatch/exit labels remain")
    base = s["syscall_callback"]
    code, parts, emit, rip = prior.sequence(base)

    def at(name):
        require(base + len(code) == s[name], "Callback boundary changed: " + name)

    def call(name, target):
        at(name + "_call_site")
        rip(name + "_call", b"\xe8", s[target])
        at(name + "_call_return")

    for register in prior.SAVED:
        index = stack.REG64.index(register)
        emit("save_" + register, (b"\x41" if index >= 8 else b"") + bytes([0x50 + index % 8]))
    emit("align", bytes.fromhex("48 83 ec 08"))
    emit("direction", b"\xfc")
    at("callback_observe_arguments_site")
    emit("observe_frame", bytes.fromhex("49 89 f8"))
    emit("observe_stack", bytes.fromhex("49 89 e1"))
    rip("observe_runtime", bytes.fromhex("48 8d 3d"), s["exec_fetch_context"])
    emit("observe_runtime_size", b"\xbe" + struct.pack("<I", 512))
    rip("observe_slot", bytes.fromhex("48 8d 15"), s["captured_frame"])
    emit("observe_slot_size", b"\xb9" + struct.pack("<I", 8))
    call("callback_observe", prior.OBSERVER_EXPORT)
    emit("observe_status", bytes.fromhex("48 85 c0"))
    rip("observe_refusal", bytes.fromhex("0f 85"), s["fatal_status"])
    at("callback_observe_guard_return")
    at("bridge_arguments_site")
    rip("bridge_frame", bytes.fromhex("48 8b 3d"), s["captured_frame"])
    emit("bridge_frame_size", b"\xbe" + struct.pack("<I", 160))
    emit("bridge_user", b"\xba" + struct.pack("<I", 0x600000))
    emit("bridge_user_size", b"\xb9" + struct.pack("<I", 4096))
    rip("bridge_context", bytes.fromhex("4c 8d 05"), s["system_context"])
    emit("bridge_context_size", bytes.fromhex("41 b9") + struct.pack("<I", 122880))
    call("bridge", prior.BRIDGE_EXPORT)
    at("callback_complete_arguments_site")
    emit("complete_status", bytes.fromhex("48 89 c1"))
    rip("complete_frame", bytes.fromhex("48 8b 3d"), s["captured_frame"])
    rip("complete_runtime", bytes.fromhex("48 8d 35"), s["exec_fetch_context"])
    rip("complete_process", bytes.fromhex("48 8d 15"), s["process_state"])
    rip("complete_low", bytes.fromhex("4c 8d 05"), s["__kernel_start"])
    rip("complete_high", bytes.fromhex("4c 8d 0d"), s["__kernel_end"])
    call("callback_complete", EXPORT)
    at("callback_complete_action_site")
    emit("terminal_action", bytes.fromhex("48 83 f8 10"))
    branch = instructions.get(base + len(code))
    require(branch is not None and branch.operation == "je" and
            stack.direct_target(branch) == s["process_exit"] and
            ((len(branch.raw) == 2 and branch.raw[:1] == b"\x74") or
             (len(branch.raw) == 6 and branch.raw[:2] == b"\x0f\x84")),
            "Full-width terminal action no longer branches to the halt owner")
    emit("terminal_branch", branch.raw, target=s["process_exit"])
    at("callback_complete_action_return")
    emit("complete_status_guard", bytes.fromhex("48 85 c0"))
    rip("complete_refusal", bytes.fromhex("0f 85"), s["fatal_status"])
    at("callback_complete_guard_return")
    at("callback_finish_restore_frame_site")
    rip("restore_captured_frame", bytes.fromhex("48 8b 05"), s["captured_frame"])
    at("callback_finish_restore_return")
    emit("restore_alignment", bytes.fromhex("48 83 c4 08"))
    for register in reversed(prior.SAVED):
        index = stack.REG64.index(register)
        emit("restore_" + register, (b"\x41" if index >= 8 else b"") + bytes([0x58 + index % 8]))
    emit("callback_return", b"\xc3")
    at("callback_finish_return_end")
    at("process_exit")
    emit("terminal_interrupt_exclusion", b"\xfa")
    at("exit_deactivate_arguments_site")
    for name, opcode, target in (
            ("deactivate_runtime", "48 8d 3d", "exec_fetch_context"),
            ("deactivate_process", "48 8d 35", "process_state"),
            ("deactivate_tables", "48 8d 15", "pml4"),
            ("deactivate_receipt", "48 8d 0d", "exit_deactivate_receipt"),
            ("deactivate_low", "4c 8d 05", "__kernel_start"),
            ("deactivate_high", "4c 8d 0d", "__kernel_end")):
        rip(name, bytes.fromhex(opcode), s[target])
    call("exit_deactivate", DEACTIVATE)
    emit("deactivate_status_guard", bytes.fromhex("48 85 c0"))
    rip("deactivate_refusal", bytes.fromhex("0f 85"), s["fatal_status"])
    at("exit_deactivate_guard_return")
    at("process_halt")
    emit("terminal_halt", bytes.fromhex("f4 eb fd"))
    at("trap_0")
    for image in images:
        require(not removed & set(image["symbols"]), "Image retains obsolete transport labels")
        require(image_binding.section_bytes(image, base, len(code)) == code,
                "Complete callback prefix/owner/epilogue/terminal transport changed")
        require(set(image["symbols"]) == set(s), "Complete image symbol inventory changed")
        for name, address in s.items():
            symbol = image["symbols"][name]
            # SHN_ABS constants use the actual ELF symbol-field width. Every
            # allocated code/data address remains an exact physical match.
            expected = address & ((1 << image["bits"]) - 1) if symbol["section"] == 0xfff1 else address
            require(symbol["value"] == expected, "Physical symbol changed: " + name)
    debt = capture["callback_entry_debt"] + 8 * len(prior.SAVED) + 8
    require(debt == 224 and debt % 16 == 0, "Derived callback debt or ABI alignment changed")
    frame = s["syscall_top"] - capture["captured_frame_bytes"]
    intervals = [(frame, frame + 160), (s["exec_fetch_context"], s["exec_fetch_context"] + 512),
                 (s["process_state"], s["process_state"] + 32)]
    require(s["__kernel_start"] > 0 and s["__kernel_end"] <= 1 << 30 and
            all(s["__kernel_start"] <= a < b <= s["__kernel_end"] and a % 8 == 0 for a, b in intervals),
            "Actual used roots do not satisfy the HIA bounds")
    receipt = s["exit_deactivate_receipt"]
    require(s["exit_deactivate_receipt_end"] == receipt + 64 and receipt % 8 == 0 and
            s["__kernel_start"] <= receipt < receipt + 64 <= s["__kernel_end"],
            "Actual deactivation receipt geometry differs")
    intervals += [(s["pml4"], s["pml4"] + 24576), (receipt, receipt + 64)]
    for bottom, top in ((s[n + "_stack"], s[n + "_top"]) for n in ("boot", "fault", "syscall", "irq")):
        require(receipt + 64 <= bottom or top <= receipt, "Deactivation receipt overlaps an active stack")
    ordered = sorted(intervals)
    require(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), "Actual completion roots overlap")
    return dict(site=base, bytes=len(code), hex=code.hex(), parts=parts,
        derived_callback_debt=debt, captured_frame=frame, complete_argument_words=6,
        complete_argument_registers=["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        complete_call_site=s["callback_complete_call_site"],
        complete_return_site=s["callback_complete_call_return"],
        action_comparison_bits=64, status_guard_bits=64, captured_frame_reloaded=True,
        preserved_register_restore_order=list(reversed(prior.SAVED)),
        callback_ret_debt=capture["captured_frame_bytes"], terminal_halt_debt=debt,
        actual_roots_inside_admitted_image=True, actual_roots_pairwise_disjoint=True,
        raw_frame_excludes_callback_return_and_native_frames=True,
        original_bridge_and_observation_transport_preserved=True,
        deactivate_call_site=s["exit_deactivate_call_site"],
        deactivate_return_site=s["exit_deactivate_call_return"],
        deactivate_receipt=receipt, deactivate_receipt_bytes=64,
        deactivate_argument_words=6, physical_pages_released=0)


def prove(executable, physical):
    before = {str(p): identity(p) for p in sorted(source_paths())}
    author.inspect(author.TARGET.read_bytes(), author.ORIGINAL.read_bytes())
    deactivate.inspect(deactivate.TARGET.read_bytes(), deactivate.ORIGINAL.read_bytes())
    require(deactivate.SOURCE.read_text() == deactivate.generate(), "Native deactivation source derivation differs")
    policy = prior.load_policy()
    s = physical["symbols"]
    images, raw_images, rows = image_binding.bind_images(executable, s)
    require(len(rows) == 104, "Deactivation image must bind exactly 104 native objects")
    physical_proof = prior.bind_physical(images, physical)
    spans, names, bound_text = image_binding.bind_native(images, rows, s)
    objects = prior.bind_original_objects(images, rows, s)
    release = prior.bind_capture_lock(rows, policy)
    setup = prior.bind_setup(images, s)
    objdump = Path(shutil.which("objdump") or "").resolve()
    require(objdump.is_file(), "objdump is required")
    decoder = identity(objdump)
    section = images[0]["sections"][".text"]
    start, end = s["syscall_callback"], section["address"] + section["size"]
    instructions = stack.decode(image_binding.section_bytes(images[0], start, end - start), start, objdump)
    capture = prior.capture_entry(instructions, s)
    caller = transport(images, s, capture, instructions)
    debt = caller["derived_callback_debt"]
    analyzer = stack.Analyzer(instructions, spans, s, -1, 262144 - debt)
    functions = {}
    for name in (prior.OBSERVER_EXPORT, prior.BRIDGE_EXPORT, EXPORT, DEACTIVATE):
        result = analyzer.function(s[name])
        require(result["return_sites"] > 0, "Returned owner has no ordinary RET: " + name)
        functions[name] = result
    owner = [row for row in objects if EXPORT in row["exports"]]
    require(len(owner) == 1 and not owner[0]["relocations"], "Complete owner must be unique and import-free")
    deactivation = [row for row in objects if DEACTIVATE in row["exports"]]
    require(len(deactivation) == 1 and not deactivation[0]["relocations"],
            "Deactivation owner must be unique and import-free")
    require(image_binding.section_bytes(images[0], s["fatal_status"], 1) == b"\xfa" and
            image_binding.section_bytes(images[0], s["halt_forever"], 4) == bytes.fromhex("fa f4 eb fc"),
            "Same-stack refusal halt envelope changed")
    fatal = analyzer.function(s["fatal_status"], "boot")
    require(fatal["return_sites"] == 0 and len(fatal["calls"]) == 1 and
            fatal["calls"][0]["address"] == s["stop_report_call_site"] and
            fatal["calls"][0]["caller_debt"] == 16,
            "Same-stack stop reporter transport changed")
    require(not analyzer.handoff_sites, "Callback path has an unmodeled stack handoff")
    bounds = dict(capture_and_guard=capture["maximum_before_callback"], callback_prefix=debt,
        callback_observation=debt + 8 + functions[prior.OBSERVER_EXPORT]["bytes"],
        bridge=debt + 8 + functions[prior.BRIDGE_EXPORT]["bytes"],
        complete_owner=debt + 8 + functions[EXPORT]["bytes"],
        exit_deactivate=debt + 8 + functions[DEACTIVATE]["bytes"],
        same_stack_refusal=debt + fatal["bytes"])
    peak = max(bounds.values())
    required = peak * policy["minimum_capacity_multiple"] + policy["additional_reserve_bytes"]
    require(required <= 262144, "Complete callback exceeds the unchanged syscall stack margin")
    require(identity(objdump) == decoder, "Decoder changed")
    require(before == {str(p): identity(p) for p in sorted(source_paths())}, "Stack proof inputs changed")
    for key, raw in zip(("linked", "image"), raw_images, strict=True):
        require(Path(executable[key]["path"]).read_bytes() == raw, "Candidate image changed")
    return dict(schema="heptakernel.exit-deactivate-v1-stack.v1", status="PASS",
        native_regions=len(rows), capture_release=release, capture=capture, setup=setup,
        physical=physical_proof, transport=caller, component_bounds=bounds,
        maximum_stack_bytes=peak, required_stack_bytes=required, configured_stack_bytes=262144,
        complete_owner_stack_bytes=functions[EXPORT]["bytes"], complete_owner=owner[0],
        deactivate_stack_bytes=functions[DEACTIVATE]["bytes"], deactivate_owner=deactivation[0],
        complete_raw_object_binding=objects, complete_native_text_binding=bound_text,
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites), decoder=decoder, source_inputs=before,
        callback_ret_bound=True, terminal_halt_bound=True, same_stack_refusal_bound=True,
        single_bsp_exclusive_roots_required=True, nested_or_smp_entry_qualified=False,
        split_dword_memory_operations_atomic=False, guest_executions=0,
        runtime_qualified=False, general_user_return_qualified=False)
