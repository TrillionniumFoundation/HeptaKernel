#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the ordinary legacy SYSCALL return path and derive its stack bound.

This adds a saved-image proof to the unchanged terminal-exit/fail-stop proof.
It does not build a kernel or execute its privileged instructions. A complete
runtime verification is required before the artifact can be qualified.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Syscall-return stack qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import check_disk_init_syscall_exit_stack as parent

require, identity, sha = parent.require, parent.identity, parent.sha
POLICY = ROOT / "compatibility/disk-init-syscall-return-stack-abi.json"
POLICY_SHA256 = "221c7a79fe0218bce619ae399f6e8ac4efe1519630c5bb052e322644c1d539b0"


def load_policy():
    raw = POLICY.read_bytes()
    require(sha(raw) == POLICY_SHA256, "ordinary-return policy changed")
    policy = json.loads(raw)
    require(policy["schema"] == "heptakernel.disk-init-syscall-return-stack-abi.v1",
            "unknown ordinary-return policy")
    for relative, digest in policy["source_pins"].items():
        require(sha((ROOT / relative).read_bytes()) == digest,
                "ordinary-return source pin changed: " + relative)
    return policy


def source_paths():
    policy = load_policy()
    return set(parent.source_paths()) | {
        Path(__file__).resolve(), POLICY,
        *(ROOT / name for name in policy["source_pins"])}


def bind_callback_return(images, symbols, inherited, instructions, policy):
    """Bind every success-branch instruction through the callback's RET."""
    callback = inherited["callback"]
    refusal = instructions.get(callback["refusal_branch"]["address"])
    require(refusal is not None and
            refusal.raw.hex() == callback["refusal_branch"]["hex"] and
            parent.stack.direct_target(refusal) == symbols["fatal_status"],
            "ordinary return no longer follows the verified refusal branch")
    base = refusal.following
    code, parts, emit, rip = parent.sequence(base)
    state = symbols["runtime_state"]
    slot = symbols["captured_frame"]
    fields = policy["callback_observation_offsets"]
    rip("phase13", bytes.fromhex("48 c7 05"), state + fields["phase"],
        struct.pack("<I", policy["return_phase_before_observation"]))
    rip("load_result_frame", bytes.fromhex("48 8b 05"), slot)
    emit("read_full_saved_rax", bytes.fromhex("48 8b 50 70"))
    rip("publish_full_result", bytes.fromhex("48 89 15"), state + fields["last_result"])
    rip("increment_return_count", bytes.fromhex("48 ff 05"), state + fields["return_count"])
    rip("load_return_frame", bytes.fromhex("48 8b 05"), slot)
    rip("publish_return_frame", bytes.fromhex("48 89 05"), state + fields["return_frame"])
    rip("phase11", bytes.fromhex("48 c7 05"), state + fields["phase"],
        struct.pack("<I", policy["return_phase_after_observation"]))
    emit("release_callback_alignment", bytes.fromhex("48 83 c4 08"), stack_change=-8)
    for register in reversed(parent.SAVED):
        index = parent.stack.REG64.index(register)
        encoded = (b"\x41" if index >= 8 else b"") + bytes([0x58 + index % 8])
        emit("restore_" + register, encoded, stack_change=-8)
    emit("return_to_capture", b"\xc3", stack_change=-8)
    require(base + len(code) == symbols["process_exit"],
            "ordinary callback epilogue has unbound bytes or changed terminal boundary")
    for image in images:
        require(parent.image_binding.section_bytes(image, base, len(code)) == code,
                "complete ordinary callback return bytes differ")
    debt = inherited["callback"]["derived_before_native_call_bytes"]
    require(debt == policy["callback_debt_before_unwind"],
            "callback return starts at a different derived debt")
    maximum = debt
    steps = []
    for name, part in parts.items():
        instruction = instructions.get(part["address"])
        require(instruction is not None and instruction.raw.hex() == part["hex"] and
                instruction.following == part["address"] + part["bytes"],
                "callback return part is not one complete decoded instruction: " + name)
        debt += part.get("stack_change", 0)
        require(debt >= policy["callback_debt_after_ret"],
                "callback return unwinds into the captured frame")
        maximum = max(maximum, debt)
        steps.append(dict(part, name=name, stack_debt=debt))
    require(debt == inherited["entry"]["captured_frame_bytes"] ==
            policy["callback_debt_after_ret"], "callback RET did not restore capture RSP")
    require(inherited["entry"]["callback_return"] ==
            inherited["entry"]["callback_call"] + 2,
            "resolved callback return address changed")
    return dict(address=base, bytes=len(code), bytes_hex=code.hex(), steps=steps,
        maximum_stack_bytes=maximum, final_kernel_debt=debt,
        return_target=inherited["entry"]["callback_return"],
        restored_callee_saves=list(reversed(parent.SAVED)),
        return_value="the unchanged current captured_frame slot",
        current_capture_slot_semantics_are_inherited_preconditions=True)


def bind_capture_return(images, symbols, inherited, instructions, policy):
    """Check post-callback frame guards, every GPR pop and the final IRETQ."""
    start = inherited["entry"]["callback_return"]
    cursor = parent.EntryCursor(instructions, start, symbols["syscall_top"] % 16)
    cursor.debt = cursor.maximum = inherited["entry"]["captured_frame_bytes"]
    parent.frame_guards(cursor)
    require(len(cursor.guards) == policy["post_callback_guard_count"] and
            cursor.debt == policy["callback_debt_after_ret"] and
            cursor.maximum == policy["post_callback_guard_peak"],
            "post-callback full frame validation or scratch debt changed")
    cursor.take("mov", "rsp,rax", raw=bytes.fromhex("48 89 c4"),
                label="select_validated_current_capture")
    for register in reversed(parent.GPRS):
        index = parent.stack.REG64.index(register)
        encoded = (b"\x41" if index >= 8 else b"") + bytes([0x58 + index % 8])
        cursor.take("pop", register, raw=encoded, change=-8,
                    label="restore_" + register)
    require(cursor.debt == policy["iret_frame_bytes"],
            "GPR restore did not leave the exact five-word IRET frame")
    cursor.take("swapgs", raw=bytes.fromhex("0f 01 f8"), label="restore_user_gs")
    instruction = instructions.get(cursor.at)
    require(instruction is not None and instruction.operation in ("iretq", "iret") and
            instruction.raw == bytes.fromhex("48 cf"),
            "ordinary return is not the exact 64-bit IRET encoding")
    iret = cursor.take(instruction.operation, raw=bytes.fromhex("48 cf"),
        change=-policy["iret_frame_bytes"], label="consume_saved_frame_and_load_user_rsp")
    require(cursor.debt == 0, "saved kernel frame not completely consumed")
    sentinel = instructions.get(cursor.at)
    require(sentinel is not None and sentinel.raw == bytes.fromhex("0f 0b") and
            sentinel.operation == "ud2", "capture tail lost its unreachable sentinel")
    ends = set()
    for image in images:
        symbol = image["symbols"][parent.CAPTURE_EXPORT]
        require(symbol["value"] == symbols[parent.CAPTURE_EXPORT] and symbol["size"] > 0,
                "capture export span is missing")
        ends.add(symbol["value"] + symbol["size"])
    require(ends == {sentinel.following},
            "capture return is not bound through the entire exported function")
    span = inherited["capture_release"]
    require(span["text_base"] <= symbols[parent.CAPTURE_EXPORT] < start <
            sentinel.following <= span["text_base"] + span["text_bytes"],
            "post-callback return lies outside the released capture text")
    # EntryCursor consumes every successful instruction and each exact bounded
    # UD2 guard alternative. Bind the complete span, including those alternatives.
    whole = parent.image_binding.section_bytes(images[0], start, sentinel.following-start)
    require(parent.image_binding.section_bytes(images[1], start, len(whole)) == whole,
            "post-callback complete loaded bytes differ between images")
    require(all(row["refusal"] + 2 == row["success"] for row in cursor.guards),
            "invalid post-callback refusal extent")
    return dict(address=start, bytes=len(whole), sha256=sha(whole),
        steps=cursor.steps, guards=cursor.guards,
        maximum_stack_bytes=cursor.maximum,
        gpr_restore_order=list(reversed(parent.GPRS)),
        gpr_bytes=policy["saved_gpr_bytes"], iret_frame_bytes=policy["iret_frame_bytes"],
        iret_frame_order=policy["iret_frame_order"], iret_address=iret.address,
        kernel_frame_bytes_remaining_after_successful_iret=cursor.debt,
        post_iret_rsp="saved user RSP, not the kernel stack top",
        trailing_ud2_address=sentinel.address, trailing_ud2_reachable_on_success=False,
        final_user_gs_exchange_before_iret=True,
        new_current_stack_or_mapping_ownership_proved=False)


def prove(executable, physical_binding):
    policy = load_policy()
    paths = source_paths()
    source_before = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
    input_before = sha(json.dumps(dict(executable=executable, physical=physical_binding),
                                 sort_keys=True, separators=(",", ":")).encode())
    inherited = parent.prove(executable, physical_binding,
        expected_exit_kind=parent.KINDS[1], expected_callback_kind=parent.CALLBACK_KINDS[1])
    require(inherited["status"] == "PASS" and
            inherited["ordinary_user_return_qualified"] is False,
            "unchanged terminal-exit proof must pass in its original scope")
    symbols = physical_binding["symbols"]
    images, raw_images, rows = parent.image_binding.bind_images(executable, symbols)
    require(len(images) == 2, "two original linked images are required")
    decoder_name = shutil.which("objdump")
    require(decoder_name is not None, "objdump required for saved return-path decoding")
    decoder = Path(decoder_name).resolve()
    decoder_before = identity(decoder)
    interpreter_before = identity(Path(sys.executable).resolve())
    section = images[0]["sections"][".text"]
    begin = symbols["syscall_callback"]
    end = section["address"] + section["size"]
    instructions = parent.stack.decode(
        parent.image_binding.section_bytes(images[0], begin, end-begin), begin, decoder)
    callback = bind_callback_return(images, symbols, inherited, instructions, policy)
    capture = bind_capture_return(images, symbols, inherited, instructions, policy)
    bounds = dict(inherited["component_bounds"])
    bounds.update(ordinary_callback_unwind=callback["maximum_stack_bytes"],
                  ordinary_capture_return=capture["maximum_stack_bytes"])
    maximum = max(bounds.values())
    required = maximum * policy["minimum_capacity_multiple"] + policy["additional_reserve_bytes"]
    require(required <= policy["syscall_stack_bytes"],
            "candidate lacks the unchanged complete stack margin")
    require(identity(decoder) == decoder_before and
            identity(Path(sys.executable).resolve()) == interpreter_before,
            "return-proof decoder or interpreter changed")
    require(source_paths() == paths, "return-proof source inventory changed")
    for relative, row in source_before.items():
        require(identity(ROOT / relative) == row, "return-proof source changed: " + relative)
    for row in inherited["complete_raw_object_binding"]:
        require(identity(row["object"]["path"]) == row["object"],
                "original native object changed during return proof")
    for key, raw in zip(("linked", "image"), raw_images, strict=True):
        require(Path(executable[key]["path"]).read_bytes() == raw,
                "loaded image changed during return proof")
    require(sha(json.dumps(dict(executable=executable, physical=physical_binding),
                          sort_keys=True, separators=(",", ":")).encode()) == input_before,
            "return-proof input receipt changed")
    return dict(schema="heptakernel.disk-init-syscall-return-stack-proof.v1", status="PASS",
        scope=policy["scope"], original_runtime_verification_required=True,
        terminal_exit_proof=inherited, callback_return=callback, capture_return=capture,
        component_bounds=bounds, maximum_stack_bytes=maximum, required_stack_bytes=required,
        configured_stack_bytes=policy["syscall_stack_bytes"],
        remaining_policy_margin_bytes=policy["syscall_stack_bytes"]-required,
        ordinary_return_stack_analyzed=True, source_inputs=source_before,
        decoder=decoder_before, interpreter=interpreter_before,
        all_inputs_reread=True, all_original_objects_and_both_images_bound=True,
        old_policies_and_stack_reservations_unchanged=True,
        candidate_specific_full_transitive_bound_required=True,
        preconditions=policy["preconditions"], limitations=policy["limitations"],
        ordinary_user_return_qualified=False, runtime_qualified=False,
        guest_executions=0, privileged_host_executions=0, full_linux_acceptance="HOLD")


def qualify(runtime_report):
    import build_disk_init_runtime as runtime
    path = Path(runtime_report).resolve()
    before = path.read_bytes()
    verified = runtime.verify_runtime(path)
    result = prove(verified["executable"], verified["physical_binding"])
    require(path.read_bytes() == before, "original runtime report changed")
    for relative, row in verified["source_inputs"].items():
        require(identity(ROOT / relative) == row, "original runtime source changed")
        require(sha((Path(verified["output"]) / "inputs" / relative).read_bytes()) == row["sha256"],
                "original retained runtime source changed")
    for row in verified["tools"].values():
        require(identity(row["path"]) == row, "original runtime tool changed")
    result.update(original_runtime_verified=True, runtime_report=identity(path),
                  original_runtime_source_and_tool_receipts_reread=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = dict(schema="heptakernel.disk-init-syscall-return-stack-proof.v1",
        status="FAIL", runtime_qualified=False, guest_executions=0,
        full_linux_acceptance="HOLD")
    require(not args.output.exists(), "proof output must be fresh")
    try:
        result = qualify(args.runtime_report)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as stream:
            stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: result[key] for key in
        ("status", "maximum_stack_bytes", "required_stack_bytes",
         "configured_stack_bytes", "ordinary_return_stack_analyzed", "guest_executions")}))


if __name__ == "__main__":
    main()
