#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose original default workload predictions with the complete prepared owner.

Original case plans, public-return oracles and allocator models remain intact.
Every additional owner byte follows authored requests and independent models.
"""
from __future__ import annotations
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Prepared default workload expectations require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_prepared_shared_vm_guest_reference_v1 as prepared
import disk_init_prepared_runtime120_default_vm_reference_v1 as vm_reference
import test_disk_init_anon_runtime as original_anon
import test_disk_init_mprotect_runtime as original_mprotect
import test_x86_vfs_read_stage as read_reference
import test_x86_vfs_write_commit as write_reference
import test_disk_init_pio_providers as positional_reference

support, shared = prepared.support, prepared.shared
SUITES = ("runtime", "anon", "mprotect", "usercopy")
VM_SUITES = {"anon": original_anon, "mprotect": original_mprotect}


SCALAR_NUMBERS = (0, 1, 17, 18)


def authored_saved(program, call):
    """Pack every saved u64 from the original authored register inputs."""
    registers = dict(support.raw.SEEDS)
    registers.update({name: call[name] for name in
        ("rdi", "rsi", "rdx", "r10", "r8", "r9") if name in call})
    registers.update(rax=call["nr"], rcx=program["symbols"]["user_return"],
                     r11=0x202, rsp=support.USER_RSP)
    return support.words(*(registers[name] for name in support.raw.SAVED_ORDER))


def scalar_scratch(saved, owners, stage, state, private, request, plan):
    """Predict the exact scalar scratch writes before a physical transfer.

    These three original default suites contain no owned scalar transfer:
    their selected call has a zero-length positional admission. Positive usercopy
    histories have a separate complete Memory oracle. An unexpected successful
    plan here is rejected instead of inventing its physical-copy result.
    """
    assert tuple(map(len, (saved, owners, stage, state, private, request, plan))) == (
        128, 65600, 4096, 9024, 136, 64, 192)
    number = struct.unpack_from("<Q", saved)[0] & 0xffffffff
    address = struct.unpack_from("<Q", saved, 32)[0]
    selected = number in SCALAR_NUMBERS and not support.COPY <= address < support.COPY + 4096
    result = dict(selected=selected, admitted=None, result=None,
        planner_called=False, private_request=private, copy_plan_request=request,
        copy_plan=plan, stage=stage, state=state)
    if not selected:
        return result
    # uc_frame_snapshot precedes both sequential and positional admission.
    private = saved + bytes(8)
    if number in (0, 17):
        reference = read_reference if number == 0 else positional_reference
        value, unchanged, stage, after = reference.expected("stage", private, stage, state)
        assert unchanged == private and after == state
        admitted = support.host.signed(value)
    else:
        admission = write_reference.admission if number == 1 else positional_reference.admission
        admitted = admission.expected(private, state)
        value = admitted & vm_reference.MASK
    if admitted > 0:
        assert admitted <= 4096
        request = shared.request(address, admitted, int(number in (0, 17)))
        predicted = shared.model(request, owners, plan)
        plan = predicted["output"]
        assert predicted["signed_status"] != 0, (
            "default scalar scratch model requires a non-transfer outcome", number, address, admitted)
        error = predicted["signed_status"]
        value = (error if error in (-22, -5, -14) else -5) & vm_reference.MASK
        result["planner_called"] = True
    result.update(admitted=admitted, result=value, private_request=private,
        copy_plan_request=request, copy_plan=plan, stage=stage)
    return result


def private_history(fixture, rows, owners, suite):
    """Replay the original VFS inputs and retain all 136/64/192 scratch bytes.

    No observation or native return is an input. The comparison rows are the
    unchanged independent public oracle; scratch selection and VFS admission
    are derived again from the authored registers and complete file graph.
    """
    assert suite in ("runtime", "anon", "mprotect")
    program = fixture["program"]
    goal, unit = program["actual_syscall_goal"], program["plan"]
    assert len(unit) and goal % len(unit) == 0
    calls = unit * (goal // len(unit))
    assert len(calls) == len(rows)
    payloads = []
    for name in ("/vfs/alpha.bin", "/vfs/beta.bin"):
        record = fixture["files"][name]
        value = Path(record["payload_path"]).read_bytes()
        assert len(value) == record["size"] and support.sha(value) == record["sha256"]
        payloads.append(value)
    vfs = support.host.imported_model(*payloads)
    state = support.host.canonical(vfs)
    namespace, packet, arena = support.host.namespace(), bytes(224), bytes(4192)
    private, request, plan = bytes(136), bytes(64), bytes(192)
    history = []
    for index, (call, public) in enumerate(zip(calls, rows, strict=True)):
        saved = authored_saved(program, call)
        assert saved == public["saved"], ("authored full saved frame", index)
        number = call["nr"] & 0xffffffff
        # The exact retained plans have no iovec, stat, ioctl or owned pathname
        # route. Reject an expanded workload until its scratch is also modeled.
        assert number not in (4, 5, 6, 16, 19, 20, 95, 257, 262, 295, 296, 327, 328)
        if number == 2:
            assert support.COPY <= call["rdi"] < support.COPY + 4096
        before = (private, request, plan)
        scalar = scalar_scratch(saved, owners, arena[96:], state, *before)
        if scalar["selected"]:
            value = scalar["result"]
            private, request, plan = (scalar[key] for key in
                ("private_request", "copy_plan_request", "copy_plan"))
            arena = arena[:96] + scalar["stage"]
            assert scalar["state"] == state
            assert value == public["result"], ("independent scalar admission", index)
        elif number not in (9, 10, 11, 12, 39, 186, 110, 102, 104, 107, 108):
            fill = (support.words(support.call_fill_word(call)) * 512 if suite == "runtime"
                    else bytes([call["fill"]]) * 4096)
            user = bytearray(fill)
            user[32:40], user[64:72] = b"alpha\0\0\0", b"beta\0\0\0\0"
            value, packet, arena, state = support.unified.model_result(
                vfs, saved + namespace, bytes(user) + arena[4096:], state)
            assert value == public["result"], ("independent retained VFS return", index)
        if "state" in public:
            assert state == public["state"], ("independent complete VFS state", index)
        history.append(dict(index=index, label=call["label"], number=number,
            full_number=call["nr"], selected=scalar["selected"],
            admitted=scalar["admitted"], result=scalar["result"],
            planner_called=scalar["planner_called"], private_before=before[0],
            private_request=private, copy_plan_request=request, copy_plan=plan))
    context = namespace + packet + arena + state + saved + support.words(1, rows[-1]["result"]) + bytes(32)
    assert len(context) == 13712
    return dict(private_request=private, copy_plan_request=request, copy_plan=plan,
        scalar_private_history=history,
        predicted_scalar_captures=sum(row["selected"] for row in history),
        predicted_shared_plans=sum(row["planner_called"] for row in history),
        replayed_frame_context=context)


def compare_vm_public(model, legacy, suite):
    """Compare the complete original public contract with the new packed owner."""
    assert suite in VM_SUITES
    owners = model.owners
    state = shared.owner_model(owners)
    assert state is not None
    official = legacy.official()
    assert state["anonymous"] == legacy.frames
    assert state["anonymous_generation"] == legacy.generation
    assert state["generation"] == legacy.generation
    assert state["heap_generation"] == 1 and not any(state["heap"])
    assert vm_reference.word(owners, 280) == legacy.active
    assert owners[4096:8192] == legacy.metadata()
    assert list(struct.unpack_from("<68Q", owners, 8192)) == official["book"]
    for index in (0, 1):
        table = list(struct.unpack_from("<512Q", owners, 32768 + 4096 * index))
        previous = official["tables"][index]
        assert len(table) == len(previous) == 512
        if suite == "anon":
            # The original anonymous-only set oracle omits hardware A/D.
            # The new owner retains independently predicted authored accesses.
            assert all(a & ~(0x60 if b & 1 else 0) == b
                       for a, b in zip(table, previous, strict=True))
        else:
            assert table == previous
    assert model.physical == legacy.contents
    assert model.allocations == legacy.allocations and model.frees == legacy.frees
    assert model.rezeroed_dirty_pages == legacy.rezeroed_dirty_pages
    return state


def runtime_expected(fixture, symbols, initial, claimed):
    program = fixture["program"]
    assert program["plan"] == support.stimulus(program["variant"])
    result = prepared.expected(fixture, symbols, initial, claimed)
    original = support.expected_calls(fixture)
    assert len(result["rows"]) == len(original) == fixture["program"]["actual_syscall_goal"]
    for actual, old in zip(result["rows"], original, strict=True):
        for key in ("index", "label", "result", "signed_result", "saved",
                    "raw_after", "user_registers", "user"):
            assert actual[key] == old[key], ("original runtime return", actual["index"], key)
    state = result["owner_state"]
    assert not any(state["anonymous"]) and not any(state["heap"])
    scratch = private_history(fixture, result["rows"], result["initial_owners"], "runtime")
    assert scratch.pop("replayed_frame_context") == result["context"]
    result.update(scratch)
    for row, retained in zip(result["rows"], scratch["scalar_private_history"], strict=True):
        for key in ("private_request", "copy_plan_request", "copy_plan"):
            row[key] = retained[key]
    result["original_public_returns_compared"] = len(original)
    result["suite"] = "runtime"
    return result


def vm_expected(fixture, symbols, initial, claimed, suite):
    assert suite in VM_SUITES
    original_module = VM_SUITES[suite]
    program = fixture["program"]
    assert program["plan"] == original_module.plan(program["variant"])
    assert program["actual_syscall_goal"] == len(program["plan"])
    image = Path(program["path"]).read_bytes()
    assert len(image) == program["bytes"] and support.sha(image) == program["sha256"]
    original = original_module.expected(fixture, initial, claimed)
    model = vm_reference.Model(prepared.cold(symbols, image, initial, claimed))
    first = model.owners
    legacy = original_module.VirtualMemory(initial, claimed)
    before_after = []
    for index, (call, row) in enumerate(zip(program["plan"], original["rows"], strict=True)):
        assert row["index"] == index and row["full_number"] == call["nr"]
        nr = call["nr"] & 0xffffffff
        before = model.owners
        if nr in (9, 10, 11):
            transition = model.anonymous(call["nr"],
                tuple(call[key] for key in ("rdi", "rsi", "rdx", "r10", "r8", "r9")))
            assert transition["result"] == legacy.call(call) == row["result"]
        predicted = model.inspect(call["action"])
        assert predicted == legacy.inspect(call["action"]) == row["checks"]
        state = compare_vm_public(model, legacy, suite)
        before_after.append(dict(index=index,number=nr,before=before,after=model.owners,
                                 result=row["result"],state=state))
    assert not any(state["anonymous"]) and model.allocations == model.frees
    assert model.owners[4096:8192] == claimed["metadata"]
    assert model.owners[40960:] == first[40960:]
    history = prepared.fs_model.fs_sequence(program["plan"])
    assert len(history) == len(original["rows"]) and not any(row["selected"] for row in history)
    scratch = private_history(fixture, original["rows"], first, suite)
    assert scratch.pop("replayed_frame_context") == original["context"]
    packed = dict(suite=suite,owners=model.owners,initial_owners=first,
        owner_state=state,physical=dict(model.physical),context=original["context"],
        fs=history[-1]["after"],**scratch,
        original_public_returns_compared=len(original["rows"]),
        complete_owner_bytes_per_transition=65600,transitions=before_after)
    original["prepared"] = packed
    original["shared_vm"] = model
    return original


def expected(fixture, symbols, initial, claimed, suite):
    assert suite in SUITES
    if suite == "runtime":
        return runtime_expected(fixture, symbols, initial, claimed)
    if suite in VM_SUITES:
        return vm_expected(fixture, symbols, initial, claimed, suite)
    import disk_init_prepared_runtime120_default_usercopy_reference_v1 as usercopy
    return usercopy.expected(fixture, symbols, initial, claimed)
