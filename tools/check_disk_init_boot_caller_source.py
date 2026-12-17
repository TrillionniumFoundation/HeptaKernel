#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read a fixed boot source and existing static receipts; execute no subject.

This is a source-conditioned caller-debt audit, not a replacement for the
original exact-image boot, syscall, fault or IRQ stack checkers. No project
module is imported. No assembler, compiler, linker, disassembler, interpreter
of HIA source, native entry, library or guest is invoked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


PINS = {
    "boot": ("task-owner-compile-work/arch/x86_64/disk_init_boot.S", "1d47d0f3d0ad61a241a55cf111b840a7236d21a5"),
    "callback_abi": ("task-owner-compile-work/compatibility/disk-init-callback-observe-abi.json", "3bdfb0cced9e5ea0268ae9d312409208fda64da8"),
    "user_context_abi": ("task-owner-compile-work/compatibility/disk-init-user-context-abi.json", "2c000c03318e167ca5d43b0ce44298250f16b912"),
    "context_start_abi": ("task-owner-compile-work/compatibility/disk-init-context-start-abi.json", "2ab0485d96776538045a60bfb50c7d5ddfcc9502"),
    "policy": ("views-stack-review/original/disk-init-boot-stack-abi.json", "69d99ca24efd3b8eae23675a713657bfe5342869"),
    "graph": ("shared-frame-candidate-graph-01/report.json", "c140d5e6b928fa726736ddadf205995e23432ba4"),
    "shared_stack": ("shared-frame-component-stack-03/report.json", "ab6bac2a7a89a1aa52b5d5bfac596d312bc9be7f"),
    "owner_stack": ("task-owner-start-component-stack-02/report.json", "7374857e3a63629b062b7ebcda5b4b9d1ddbc07f"),
    "decoded": ("shared-frame-component-stack-03/decoded-instructions.jsonl", "727fbe701013977d5309f6eb984b2ebe2b3720d2"),
}

BOOT_CALLS = (
    "native_disk_init_descriptor_tables", "native_disk_init_idt_activate",
    "native_disk_init_tss_activate", "native_disk_init_memory_admit",
    "native_disk_init_memory_start", "native_disk_init_paging_start",
    "native_disk_init_cr3_reload", "native_disk_init_pic_mask_all",
    "native_vfs_snapshot", "ext2_vfs_import", "native_disk_init_exec_start",
    "native_disk_init_pages_start", "native_disk_init_loader_alias_retire",
    "native_disk_init_anon_start", "native_disk_init_stack_start",
    "native_disk_init_context_start", "native_vfs_syscall_gs",
    "native_syscall_setup", "native_disk_init_timer_start", "native_enter_user",
)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def identity(raw):
    return {"bytes": len(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest()}


def raw_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def statements(lines, first, last):
    result = []
    labels = []
    for index in range(first - 1, last - 1):
        text = lines[index].strip()
        if not text:
            continue
        if text.endswith(":"):
            labels.append(text[:-1])
            continue
        if text.startswith("."):
            continue
        result.append({"line": index + 1, "source": text,
                       "preceding_labels": list(labels)})
        labels = []
    return result


def label_line(lines, name):
    found = [index + 1 for index, text in enumerate(lines) if text.strip() == name + ":"]
    require(len(found) == 1, "nonunique source label: " + name)
    return found[0]


def writes_stack(text):
    op, _, args = text.partition(" ")
    if op.startswith(("push", "pop")) or op in ("leave", "leaveq", "ret", "retq", "iretq"):
        return True
    operands = [part.strip() for part in args.split(",")]
    if op.startswith("xchg"):
        return any(part in ("%rsp", "%esp", "%sp", "%spl") for part in operands)
    return bool(operands and operands[-1] in ("%rsp", "%esp", "%sp", "%spl"))


def analyze(workspace, output):
    saved = {}
    inputs = {}
    for name, (relative, expected) in PINS.items():
        path = workspace / relative
        data = path.read_bytes()
        observed = identity(data)
        require(observed["git_blob"] == expected, "fixed input differs: " + name)
        saved[name] = data
        inputs[name] = {"path": str(path), **observed}
    driver_path = Path(__file__).resolve()
    driver_bytes = driver_path.read_bytes()
    inputs["observer"] = {"path": str(driver_path), **identity(driver_bytes)}

    boot = saved["boot"].decode("ascii")
    stripped = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), boot, flags=re.S)
    lines = stripped.splitlines()
    line = lambda name: label_line(lines, name)
    phase = re.search(r"(?m)^\.macro PHASE value\n(.*?)^\.endm$", stripped, re.S)
    require(phase is not None and phase[1].strip() == r"movq $\value,runtime_state+16(%rip)",
            "PHASE is not the fixed stack-neutral store")
    boot_rows = statements(lines, line("long64"), line("boot_flow_end"))
    stack_rows = [row for row in boot_rows if writes_stack(row["source"])]
    require([row["source"] for row in stack_rows] == ["leaq boot_top(%rip),%rsp"],
            "unexpected normal boot stack mutation")
    reset = stack_rows[0]
    require("movl $boot_top,%esp" in [r["source"] for r in statements(
        lines, line("protected32"), line("long64"))], "32-bit boot reset absent")
    require(not any(r["source"].startswith(("call ", "push", "pop")) for r in statements(
        lines, line("_start"), line("long64"))), "unexpected pre-long64 call or stack use")
    calls = []
    for row in boot_rows:
        if row["source"].startswith("call "):
            require(row["line"] > reset["line"], "call before long64 reset")
            calls.append({**row, "target": row["source"].split()[1],
                          "stack": "boot", "source_caller_debt_bytes": 0,
                          "conditional_on_prior_calls_returning_with_balanced_rsp": True,
                          "new_assembled_callsite_bound": False})
    require(tuple(r["target"] for r in calls) == BOOT_CALLS, "boot call inventory differs")
    all_calls = [r for r in statements(lines, line("long64"), line("halt_forever"))
                 if r["source"].startswith("call ")]
    absent = ("native_disk_init_shared_vm_seed", "native_disk_init_task_owner_start",
              "native_disk_init_task_owner_guard", "native_disk_init_callback_finish")
    for target in absent:
        require(not any(r["source"] == "call " + target for r in all_calls),
                "unexpected new caller installed: " + target)

    extents = {}
    for name, expected in (("boot", 65536), ("fault", 16384), ("syscall", 262144), ("irq", 262144)):
        match = re.search(r"(?m)^" + name + r"_stack: \.skip ([0-9]+)\n" + name + r"_top:$", stripped)
        require(match is not None and int(match[1]) == expected, "source stack extent differs")
        extents[name] = {"source_bytes": expected, "stack_line": stripped[:match.start()].count("\n") + 1,
                         "linked_extent_rebound_here": False}
    require(".balign 16\n.global boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top,irq_stack,irq_top" in stripped,
            "source stack alignment declaration differs")

    prefix = statements(lines, line("syscall_callback"), line("callback_observe_arguments_site"))
    wanted = ["pushq " + reg for reg in ("%rbx", "%rbp", "%r12", "%r13", "%r14", "%r15")]
    wanted += ["subq $8,%rsp", "cld"]
    require([r["source"] for r in prefix] == wanted, "callback prefix differs")
    local_callback_debt = 6 * 8 + 8
    callback_rows = statements(lines, line("callback_observe_arguments_site"), line("process_exit"))
    callback_stack_rows = [r for r in callback_rows if writes_stack(r["source"])]
    expected_tail = ["addq $8,%rsp"] + ["popq " + reg for reg in
        ("%r15", "%r14", "%r13", "%r12", "%rbp", "%rbx")] + ["ret"]
    require([r["source"] for r in callback_stack_rows] == expected_tail, "callback epilogue differs")
    callback_calls = [r for r in callback_rows if r["source"].startswith("call ")]
    require([r["source"] for r in callback_calls] == ["call native_disk_init_callback_observe",
            "call native_disk_init_usercopy_frame"], "callback call inventory differs")
    require(callback_stack_rows[0]["line"] > callback_calls[-1]["line"], "early callback stack restoration")
    bridge_args = statements(lines, line("bridge_arguments_site"), line("bridge_call_site"))
    require([r["source"] for r in bridge_args] == ["movq captured_frame(%rip),%rdi", "movl $160,%esi",
        "movl $COPY_BASE,%edx", "movl $4096,%ecx", "leaq system_context(%rip),%r8", "movl $122880,%r9d"],
        "stable frame bridge register arguments differ")
    require("cmpl $16,%eax\n    je process_exit\n    testl %eax,%eax\n    jne fatal_status" in stripped,
            "bridge low-u32 routing differs")
    exit_rows = statements(lines, line("process_exit"), line("process_halt"))
    require(not any(writes_stack(r["source"]) for r in exit_rows), "exit publication changes caller stack")
    require([r["source"] for r in exit_rows if r["source"].startswith("call ")] ==
            ["call native_disk_init_exit_publish"], "exit call differs")

    graph = json.loads(saved["graph"])
    shared = json.loads(saved["shared_stack"])
    owner = json.loads(saved["owner_stack"])
    policy = json.loads(saved["policy"])
    for old in (graph, shared, owner):
        require(old["status"] == "PASS", "prior static receipt is not PASS")
        require(old["subject_entries"] == 0 and old["guest_executions"] == 0,
                "unexpected prior execution scope")
    require(graph["candidate_object_count"] == 93 and not graph["assembly_object_included"]
            and not graph["whole_assembly_callsite_binding"], "graph unexpectedly claims outer assembly binding")
    require(policy["minimum_capacity_multiple"] == 3 and policy["additional_reserve_bytes"] == 4096,
            "original stack policy differs")
    callback_abi = json.loads(saved["callback_abi"])
    user_abi = json.loads(saved["user_context_abi"])
    context_abi = json.loads(saved["context_start_abi"])
    require(callback_abi["actual_runtime_rsp_must_be_derived"] is True
            and not callback_abi["architecture_entry_qualified"], "callback boundary differs")
    require(user_abi["context_words"]["callback"] == 0 and user_abi["context_words"]["syscall_stack_top"] == 8
            and user_abi["syscall_stack_alignment"] == 16 and user_abi["syscall_stack_bytes"] == 262144,
            "GS descriptor source contract differs")
    require(context_abi["exact_root_bytes"] == [80, 1280], "context root geometry differs")

    # Read the already retained disassembly. This does not invoke objdump or
    # extend the original Analyzer to the indirect callback call.
    capture_obj = next(r for r in graph["candidate_objects"] if r["label"] == "original-32")
    capture_span = next(r for r in shared["independent_link_readback"]["bound_object_texts"]
                        if r["label"] == "original-32")
    require(capture_obj["exports"]["native_syscall_capture"]["value"] == 24
            and capture_obj["exports"]["native_syscall_capture"]["size"] == 616,
            "original raw capture export differs")
    capture_rows = []
    for raw_line in saved["decoded"].splitlines():
        row = json.loads(raw_line)
        if capture_span["base"] <= row["address"] < capture_span["end"]:
            capture_rows.append(row)
    require(len(capture_rows) == 205, "original capture decoded inventory differs")
    raw_capture = b"".join(bytes.fromhex(r["raw_hex"]) for r in capture_rows)
    require(identity(raw_capture) == capture_obj["text"] == capture_span["original_text"]
            == capture_span["linked_text"], "original capture full text differs")
    address = capture_span["base"]
    for row in capture_rows:
        require(row["address"] == address, "capture decoded byte gap")
        address += len(bytes.fromhex(row["raw_hex"]))
    require(address == capture_span["end"], "capture span differs")
    entry = capture_span["base"] + 24
    indirect = next(r for r in capture_rows if r["operation"] == "call")
    require(indirect["address"] == 1220478 and indirect["raw_hex"] == "ffd0", "capture callback call differs")
    before_call = [r for r in capture_rows if entry <= r["address"] < indirect["address"]]
    require(before_call[0]["raw_hex"] == "0f01f8" and before_call[1]["raw_hex"] == "654887242508000000",
            "original capture GS switch differs")
    stack_ops = [r for r in before_call if r["operation"] in ("push", "pushf", "pop", "call", "ret", "leave")
                 or r["operands"].startswith("rsp,")]
    require([r["operation"] for r in stack_ops] == ["push"] * 20 + ["pushf", "pop", "and"],
            "capture stack prefix differs")
    require(stack_ops[-3]["raw_hex"] == "9c" and stack_ops[-2]["raw_hex"] == "5a"
            and stack_ops[-1]["raw_hex"] == "4883e4f0", "capture temporary/align operations differ")
    require(stack_ops[-2]["address"] == stack_ops[-3]["address"] + 1,
            "capture temporary flags read is not balanced immediately")
    captured_bytes = 20 * 8
    callback_top_debt = captured_bytes + 8 + local_callback_debt
    require(callback_top_debt == 224, "callback source-conditioned top debt differs")

    roots = {r["export"]: r for r in shared["stack"]["roots"]}
    anon = roots["native_disk_init_anon_start"]
    bridge = roots["native_disk_init_usercopy_frame"]
    require(anon["component_bound_bytes"] == 19160 and bridge["component_bound_bytes"] == 56760,
            "previous native component bounds differ")
    context_obj = next(r for r in graph["candidate_objects"] if r["label"] == "original-83")
    require(context_obj["identity"]["git_blob"] == "6746820562719529ab8335b80861421a2d3c2f0a",
            "original context provider differs")
    matching = [r for r in owner["input_and_saved_output_identities"].values()
                if r["git_blob"] == context_obj["identity"]["git_blob"]]
    require(len(matching) == 1, "owner graph does not bind the same original context object")
    context_functions = [r for r in owner["stack"]["functions"] if r["object"] == "context"
                         and r["object_offset"] == context_obj["exports"]["native_disk_init_context_start"]["value"]]
    require(len(context_functions) == 1 and context_functions[0]["bytes"] == 6616,
            "context entry transitive bound differs")
    def combine(name, stack_name, caller, callee, source_label, conditional):
        capacity = extents[stack_name]["source_bytes"]
        total = caller + 8 + callee
        required = 3 * total + 4096
        return {"target": name, "source_callsite_label": source_label,
                "source_callsite_line": line(source_label) + 1, "stack": stack_name,
                "caller_debt_before_call_bytes": caller, "incoming_call_return_bytes": 8,
                "existing_component_bound_bytes": callee, "conditional_peak_bytes": total,
                "original_policy_required_bytes": required, "source_capacity_bytes": capacity,
                "policy_margin_bytes": capacity - required,
                "additional_caller_debt_allowance_bytes": (capacity - 4096) // 3 - total,
                "source_conditioned_policy_fits": required <= capacity,
                "entry_conditions": conditional, "new_assembled_callsite_bound": False,
                "whole_runtime_qualified": False}
    comparisons = [
        combine("native_disk_init_anon_start", "boot", 0, anon["component_bound_bytes"],
                "anon_init_call_site", ["long64 boot_top reset", "prior native returns preserve RSP",
                "candidate initializer preconditions and actual v2 seed are separate uninstalled obligations"]),
        combine("native_disk_init_context_start", "boot", 0, context_functions[0]["bytes"],
                "user_context_call_site", ["long64 boot_top reset", "same retained original context provider",
                "prior native returns preserve RSP"]),
        combine("native_disk_init_usercopy_frame", "syscall", callback_top_debt,
                bridge["component_bound_bytes"], "bridge_call_site", [
                "admitted original native capture switches to the actual 16-aligned syscall_top",
                "the live GS descriptor callback actually names this immutable callback source",
                "20 saved words, balanced PUSHF/POP and the capture CALL precede the six pushes plus SUB8",
                "callback observer returns with balanced RSP; no interrupt, exception or reentry is included"]),
    ]
    require([r["original_policy_required_bytes"] for r in comparisons] == [61600, 23968, 175072],
            "conditional composition arithmetic differs")
    require(comparisons[0]["additional_caller_debt_allowance_bytes"] == 1312,
            "anon policy margin was not divided by its original multiplier")

    fault_prefix = statements(lines, line("fatal_trap"), line("fault_publish_arguments_site"))
    fault_pushes = [r for r in fault_prefix if r["source"].startswith("pushq ")]
    require(len(fault_pushes) == 19 and [r["source"] for r in fault_pushes[-4:]] == ["pushq %rax"] * 4,
            "fault GPR/temporary push count differs")
    require([r["source"] for r in fault_prefix if writes_stack(r["source"])] ==
            [r["source"] for r in fault_pushes], "unexpected fault stack mutation")
    restore = statements(lines, line("fault_publish_call_return"), line("fatal_status"))
    require([r["source"] for r in restore] == ["addq $32,%rsp"], "fault temporary restore differs")
    stop_prefix = statements(lines, line("stop_report_arguments_site"), line("stop_report_call_site"))
    require([r["source"] for r in stop_prefix][:3] ==
            ["pushq %r12", "movq %rsp,%r12", "andq $-16,%rsp"], "stop alignment sequence differs")
    stop_debts = [{"entry_origin": name, "entry_debt_bytes": debt,
                   "caller_debt_before_stop_report_call_bytes": ((debt + 8 + 15) // 16) * 16}
                  for name, debt in (("boot", 0), ("syscall_callback_under_capture_contract", 224),
                                     ("fault_after_temporary_restore_under_IST_contract", 176))]
    require([r["caller_debt_before_stop_report_call_bytes"] for r in stop_debts] == [16, 240, 192],
            "fatal alignment arithmetic differs")
    require(".if \\number == 32\n    .quad native_disk_init_irq_user" in stripped,
            "source IRQ0 gate selection differs")
    require("descriptor_request: .quad 2,__kernel_start,__kernel_end,gdt,idt,tss,fault_stack,fault_top,irq_stack,irq_top" in stripped,
            "descriptor stack request differs")
    require("user_context_request: .quad 2,__kernel_start,__kernel_end,syscall_callback,syscall_stack,syscall_top,user_context,0,native_disk_init_timer_irq,irq_state" in stripped,
            "callback and IRQ context request differs")

    report = {
        "schema": "heptakernel.disk-init-boot-caller-source.v1", "status": "PASS",
        "qualification_level": "fixed-source conditional caller debt with retained component byte evidence",
        "boot": {"reset": reset, "normal_boot_call_count": len(calls), "normal_boot_calls": calls,
                 "source_stack_extents": extents, "phase_macro_stack_neutral": True,
                 "sequential_call_frames_accumulate": False,
                 "native_enter_user_success_is_separate_terminal_handoff": True,
                 "successful_handoff_rsp_not_inferred_from_boot_source": True},
        "callback": {"source_prefix": prefix, "source_epilogue": callback_stack_rows,
                     "source_local_frame_bytes": local_callback_debt, "source_calls": callback_calls,
                     "source_bridge_register_arguments": bridge_args, "bridge_status_decision_width_bits": 32,
                     "original_capture_object": capture_obj["identity"],
                     "original_capture_whole_text": capture_obj["text"],
                     "original_capture_export_offset": 24, "original_capture_recorded_stack_operations": stack_ops,
                     "capture_twenty_saved_words_bytes": captured_bytes,
                     "capture_temporary_flags_peak_bytes": 168,
                     "capture_alignment_extra_bytes_under_aligned_top_condition": 0,
                     "capture_indirect_callback_call": indirect,
                     "callback_entry_debt_under_capture_contract_bytes": 168,
                     "source_bridge_caller_debt_under_capture_contract_bytes": callback_top_debt,
                     "indirect_call_added_to_Analyzer_model": False,
                     "capture_guards_or_architectural_return_reproved": False,
                     "actual_GS_descriptor_and_callback_target_new_image_binding": False,
                     "exit_publish_source_caller_debt_under_capture_contract_bytes": callback_top_debt,
                     "terminal_exit_does_not_pop_callback_frame": True},
        "source_conditioned_call_paths": comparisons,
        "fault": {"stub_hardware_frame_bytes_assumed_from_existing_IST_contract": 40,
                  "normalized_error_and_vector_bytes": 16, "gpr_push_bytes": 120,
                  "conditional_debt_after_saved_gprs_bytes": 176,
                  "temporary_cr_push_bytes": 32, "conditional_debt_at_publisher_call_bytes": 208,
                  "restored_temporary_bytes": 32, "source_push_instructions": fault_pushes,
                  "actual_hardware_or_descriptor_contract_reproved": False,
                  "nested_fault_or_early_pre_IDT_exception_qualified": False},
        "fatal_status": {"stack_owner_depends_on_entry_edge": True,
                         "source_prefix": stop_prefix, "alignment_formula": "16 * ceil((D + 8) / 16)",
                         "conditional_caller_debts": stop_debts,
                         "stop_report_new_transitive_bound_computed": False,
                         "all_fault_and_fatal_paths_qualified": False},
        "irq": {"source_vector": 32, "source_gate": "native_disk_init_irq_user",
                "source_callback": "native_disk_init_timer_irq", "source_capacity_bytes": 262144,
                "native_entry_rsp_debt_derived_here": False,
                "no_assembly_IRQ_entry_save_sequence_in_boot_source": True,
                "borrow_syscall_callback_224_or_fault_176_by_analogy": False,
                "nested_interrupts_qualified": False},
        "missing_outer_bindings": [
            "The 93-object analysis image contains no boot assembly object or final ET_EXEC image layout.",
            "anon_init_call_site has not been reassembled and linked to this candidate native_disk_init_anon_start closure.",
            "bridge_call_site has not been reassembled and linked to this candidate native_disk_init_usercopy_frame closure.",
            "user_context_call_site names the retained original provider, but final boot call displacement and linked stack symbols were not rebound here.",
            "The original capture indirect callback target, GS/stack roots, high-alias entry and architectural return remain separate exact-image contracts.",
            "All 20 boot native call closures, failure branches, IRQ entry and fault publication are not jointly requalified by these three comparisons.",
            "No seed or task-owner-start/guard/callback-finish call is installed in the fixed boot source; future producer and lifetime wiring remains work.",
        ],
        "original_policy": policy, "absent_new_call_targets": list(absent),
        "instruction_semantics_basis": "fixed assembly syntax and retained original objdump rows; no general CPU formal proof",
        "new_compiler_processes": 0, "new_assembler_processes": 0, "new_linker_processes": 0,
        "new_objdump_processes": 0, "native_libraries_loaded": 0, "native_prelink_entries": 0,
        "subject_entries": 0, "provider_entries": 0, "source_interpreter_entries": 0,
        "guest_executions": 0, "runtime_activation": False, "whole_boot_stack_qualified": False,
        "whole_syscall_stack_qualified": False, "whole_fault_stack_qualified": False,
        "whole_IRQ_stack_qualified": False, "current_task_authority_established": False,
        "full_linux_acceptance": False, "inputs": inputs,
    }
    for name, info in inputs.items():
        data = Path(info["path"]).read_bytes()
        require(identity(data) == {k: info[k] for k in ("bytes", "git_blob", "sha256")},
                "final input reread differs: " + name)
        require(data == (driver_bytes if name == "observer" else saved[name]),
                "final whole input bytes differ: " + name)
    report["all_inputs_final_whole_byte_reread"] = True
    report["input_count"] = len(inputs)
    report_path = output / "report.json"
    rendered = raw_json(report)
    report_path.write_bytes(rendered)
    require(report_path.read_bytes() == rendered, "final report reread differs")
    return {"status": "PASS", "report": {"path": str(report_path), **identity(rendered)},
            "source_conditioned_call_paths": comparisons, "new_tool_or_subject_processes": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    require(not output.exists(), "fresh output directory is required")
    output.mkdir(parents=True)
    try:
        result = analyze(args.workspace.resolve(), output)
    except Exception as error:
        report_path = output / "report.json"
        try:
            report_path.unlink(missing_ok=True)
        except OSError:
            pass
        result = {"status": "FAILED", "error": type(error).__name__ + ": " + str(error),
                  "new_tool_or_subject_processes": 0, "whole_runtime_qualified": False}
        try:
            raw = raw_json(result)
            report_path.write_bytes(raw)
            require(report_path.read_bytes() == raw, "FAILED report reread differs")
        except Exception as secondary:
            result["failure_receipt_error"] = type(secondary).__name__ + ": " + str(secondary)
            try:
                report_path.unlink(missing_ok=True)
            except OSError:
                pass
        print(json.dumps(result, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
