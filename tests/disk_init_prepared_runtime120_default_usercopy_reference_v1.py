#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Predict the original usercopy histories with the complete prepared owner.

The original 29-call plans, Memory and expected() remain unchanged. This
composition independently packs every new owner and shared-plan byte, then
compares all original public results and complete memory images. Neither
guest memory nor native replies are inputs to these predictions.
"""
from __future__ import annotations
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Prepared usercopy expectations require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_usercopy_runtime_support as original
import disk_init_prepared_runtime120_default_vm_reference_v1 as vm_reference

prepared, shared = vm_reference.prepared, vm_reference.shared
support = original.support
PAGE, MASK, ANON = original.PAGE, original.MASK, original.ANON
words, word, store = shared.words, shared.get, shared.store
ARGUMENTS = ("rdi", "rsi", "rdx", "r10", "r8", "r9")


class Memory(original.Memory):
    """Original byte access interface over independently predicted v2 owners.

    The inherited read() and data() bodies are unchanged. Page selection and
    writes use the complete prepared owner, including all 512 PTEs. Only
    authored virtual user accesses set A/D; physical kernel-copy windows do
    not access these virtual PTEs.
    """
    def __init__(self, initial, claimed, program, owners):
        self.model = vm_reference.Model(owners)
        self.vm = self.model
        self.claimed = claimed
        self.user_accesses = []
        image = Path(program["path"]).read_bytes()
        assert len(image) == program["bytes"] and support.sha(image) == program["sha256"]
        stack = bytearray(support.expected_stack(program["entry"]))
        data = bytearray(support.DATA_BYTES)
        data[:256] = image[PAGE:PAGE + 256]
        data[256:304] = words(program["expected_hash"], support.USER_RSP,
            program["entry"], support.CODE + 64, 0, program["token"])
        data[304:336] = words(1, support.STACK + 4032) + b"/bin/init\0" + bytes(6)
        self.initial = {support.CODE: bytearray(image[:PAGE]), support.STACK: stack}
        self.initial.update({support.DATA + i * PAGE: data[i * PAGE:(i + 1) * PAGE]
                             for i in range(4)})
        self.legacy = bytearray(2 * PAGE)
        state = shared.owner_model(self.model.owners)
        assert state is not None and state["initial"] == list(claimed["physical_pages"])
        assert self.model.owners[4096:8192] == claimed["metadata"]

    def page(self, address, *, writing=False, access=False):
        assert type(address) is int and 0 <= address <= MASK
        base = address // PAGE * PAGE
        state = shared.owner_model(self.model.owners)
        assert state is not None
        if base in self.initial:
            if writing and base == support.CODE:
                return None
            indices = {support.CODE: 1, support.STACK: 0,
                       **{support.DATA + i * PAGE: 2 + i for i in range(4)}}
            index = indices[base]
            flags = 5 if base == support.CODE else support.NX | 7
            return self.initial[base], state["initial"][index], 0, index, flags
        if ANON <= base < ANON + 64 * PAGE:
            index = (base - ANON) // PAGE
            physical, pte = state["anonymous"][index], state["table"][index]
            if not physical or not pte & 1 or writing and not pte & 2:
                return None
            if access:
                ctx = bytearray(self.model.owners)
                offset = 32768 + word(ctx, 280) * PAGE + 8 * index
                after = pte | (0x60 if writing else 0x20)
                store(ctx, offset, after)
                self.model.owners = bytes(ctx)
                assert shared.owner_model(self.model.owners) is not None
                self.user_accesses.append(dict(address=address, page=base,
                    physical=physical, kind=1, index=index, writing=bool(writing),
                    before=pte, after=after))
            content = self.model.physical[physical]
            assert len(content) == PAGE
            return content, physical, 1, index, pte & ~(physical | 0x60)
        if shared.HEAP <= base < shared.HEAP_END:
            index = (base - shared.HEAP) // PAGE
            physical = state["heap"][index]
            if not physical:
                return None
            # Heap pages use a separate user PT. The complete owner retains
            # their owner book, not that architectural PT; no anonymous PTE
            # is modified by an access to a heap page.
            return self.model.physical[physical], physical, 2, index, support.NX | 7
        return None

    def write(self, address, data, *, access=True):
        assert type(address) is int and 0 <= address <= MASK
        assert isinstance(data, (bytes, bytearray))
        done = 0
        while done < len(data):
            current = address + done
            row = self.page(current, writing=True, access=access)
            assert row is not None, ("authored inaccessible write", hex(current))
            content, physical, kind, _, _ = row
            content = bytearray(content)
            offset = current % PAGE
            amount = min(len(data) - done, PAGE - offset)
            content[offset:offset + amount] = data[done:done + amount]
            if kind:
                self.model.physical[physical] = bytes(content)
            else:
                self.initial[current // PAGE * PAGE] = content
            done += amount

    def copy_plan(self, direction, address, amount, before=bytes(192)):
        assert all(type(v) is int and 0 <= v <= MASK
                   for v in (direction, address, amount))
        assert isinstance(before, bytes) and len(before) == 192
        request = shared.request(address, amount, direction)
        result = shared.model(request, self.model.owners, before)
        if result["signed_status"]:
            assert result["output"] == before
            return result["signed_status"], None, []
        encoded = result["output"]
        assert len(encoded) == 192
        assert struct.unpack_from("<2Q", encoded) == (shared.PLAN_MAGIC, 2)
        assert word(encoded, 56) == shared.owner_model(self.model.owners)["generation"]
        return result["prefix"], encoded, result["segments"]


def compare_memory(current, legacy):
    """Complete original public state, both 512-entry tables and all bytes."""
    model, old = current.model, legacy.vm
    state = shared.owner_model(model.owners)
    assert state is not None
    assert state["anonymous"] == old.frames
    assert state["anonymous_generation"] == old.generation
    assert state["generation"] == old.generation
    assert state["heap_generation"] == 1 and not any(state["heap"])
    assert word(model.owners, 280) == old.active
    assert model.owners[4096:8192] == old.metadata()
    assert list(struct.unpack_from("<68Q", model.owners, 8192)) == old.official()["book"]
    for slot in (0, 1):
        actual = struct.unpack_from("<512Q", model.owners, 32768 + slot * PAGE)
        assert actual == tuple(old.tables[slot]), ("complete PTE table", slot)
    assert model.physical == old.contents
    for name in ("allocations", "frees", "rezeroed_dirty_pages", "protect_calls",
                 "protect_transactions", "protected_pages", "committed_prefix_errors",
                 "early_protect_errors", "empty_protect_successes"):
        assert getattr(model, name) == getattr(old, name), name
    assert current.initial.keys() == legacy.initial.keys()
    assert all(bytes(value) == bytes(legacy.initial[address])
               for address, value in current.initial.items())
    assert current.legacy == legacy.legacy
    return state


def _program_and_payloads(fixture):
    program = fixture["program"]
    assert program["variant"] in ("a", "b")
    assert program["plan"] == original.plan(program["variant"])
    assert program["actual_syscall_goal"] == len(program["plan"]) == 29
    image = Path(program["path"]).read_bytes()
    assert len(image) == program["bytes"] and support.sha(image) == program["sha256"]
    assert support.disk.elf_oracle.reference(image) == 0
    payloads = []
    for name in ("/vfs/alpha.bin", "/vfs/beta.bin"):
        record = fixture["files"][name]
        payload = Path(record["payload_path"]).read_bytes()
        assert len(payload) == record["size"] and support.sha(payload) == record["sha256"]
        payloads.append(payload)
    return program, image, payloads


def expected(fixture, symbols, initial, claimed):
    """Return every original key plus the complete independent prepared view."""
    program, image, payloads = _program_and_payloads(fixture)
    first = prepared.cold(symbols, image, initial, claimed)
    current = Memory(initial, claimed, program, first)
    legacy = original.Memory(initial, claimed, program)
    # This unchanged oracle supplies comparison values only. No result from it
    # is used to form a prepared request, page, owner, plan or file-state byte.
    result = original.expected(fixture, initial, claimed)
    state = support.host.canonical(support.host.imported_model(*payloads))
    namespace, packet, arena = support.host.namespace(), bytes(224), bytes(4192)
    private_request, planner_request, retained_plan = bytes(136), bytes(64), bytes(192)
    rows, transitions = [], []
    planner_calls = 0
    compare_memory(current, legacy)
    for index, call in enumerate(program["plan"]):
        owners_before = current.model.owners
        accesses_before = len(current.user_accesses)
        for memory in (current, legacy):
            memory.legacy[:PAGE] = bytes([0x31 + index]) * PAGE
            memory.legacy[32:40] = b"alpha\0\0\0"
            memory.legacy[64:72] = b"beta\0\0\0\0"
            if call["fill_count"]:
                memory.write(call["rsi"], original.patterned(call["fill_count"], index))
        registers = dict(support.raw.SEEDS, **{key: call[key] for key in ARGUMENTS},
            rax=call["nr"], rcx=program["symbols"]["user_return"],
            r11=0x202, rsp=support.USER_RSP)
        frame = words(*(registers[name] for name in support.raw.RAW_ORDER),
            program["symbols"]["user_return"], 0x43, 0x202, support.USER_RSP, 0x3b)
        saved = words(*(registers[name] for name in support.raw.SAVED_ORDER))
        number = call["nr"] & 0xffffffff
        before_state, admitted, copied, segments = state, None, None, []
        if number in (9, 10, 11):
            transition = current.model.anonymous(call["nr"], tuple(call[k] for k in ARGUMENTS))
            value = transition["result"]
            assert value == legacy.vm.call(call)
        elif number == 39:
            value = 1
        elif number in (0, 1) and not support.COPY <= call["rsi"] < support.COPY + PAGE:
            private_request = saved + bytes(8)
            stage = arena[96:]
            if number:
                admitted = original.write_reference.admission.expected(private_request, state)
            else:
                admission = original.read_reference.expected("stage", private_request, stage, state)
                admitted, stage = support.host.signed(admission[0]), admission[2]
                assert admission[1] == private_request and admission[3] == state
            value = admitted & MASK
            if admitted > 0:
                direction = int(number == 0)
                planner_request = shared.request(call["rsi"], admitted, direction)
                copied, plan, segments = current.copy_plan(direction, call["rsi"],
                                                           admitted, retained_plan)
                old_copied, old_plan, old_segments = legacy.copy_plan(direction, call["rsi"], admitted)
                assert (copied, segments) == (old_copied, old_segments)
                planner_calls += 1
                if copied < 0:
                    value = copied & MASK
                else:
                    # V2 changes only the advertised format in these no-brk
                    # histories. Its epoch was independently computed above.
                    assert plan[16:] == old_plan[16:]
                    retained_plan = plan
                    if copied:
                        if number:
                            data = current.read(call["rsi"], copied, access=False)
                            assert data == legacy.read(call["rsi"], copied, access=False)
                            stage = data + stage[copied:]
                        else:
                            current.write(call["rsi"], stage[:copied], access=False)
                            legacy.write(call["rsi"], stage[:copied], access=False)
                    private_request = saved + words(copied)
                    committed = (original.write_reference.expected(private_request, stage, state)
                        if number else original.read_reference.expected("commit", private_request, stage, state))
                    value, unchanged, stage, state = committed
                    assert unchanged == private_request
            arena = arena[:96] + stage
        else:
            file_model = original.decode_file_state(state)
            value, packet, arena, state = support.unified.model_result(file_model, saved + namespace,
                bytes(current.legacy[:PAGE]) + arena[PAGE:], state)
            current.legacy[:PAGE] = legacy.legacy[:PAGE] = arena[:PAGE]
        owners_after_kernel = current.model.owners
        after = dict(registers, rax=value)
        returned = words(*(after[name] for name in support.raw.RAW_ORDER),
                         support.USER_RSP, 0x202, 0x43, 0x3b, 0x3b)
        for memory in (current, legacy):
            memory.write(support.DATA + support.RESULT_OFFSET + index * 160, returned)
            memory.write(support.DATA + support.SCRATCH_OFFSET, returned)
            memory.write(support.STACK + 3896, words(0x202))
        snapshot = current.read(call["rsi"], call["snapshot_count"])
        assert snapshot == legacy.read(call["rsi"], call["snapshot_count"])
        digest = support.page_digest(bytes(current.legacy[:PAGE]), index)
        for memory in (current, legacy):
            memory.write(support.STACK + index * original.SNAPSHOT_BYTES, snapshot)
            memory.write(support.DATA + support.HASH_OFFSET + index * 8, words(digest))
            memory.write(support.DATA + support.COUNTER_OFFSET, words(index + 1))
        row = dict(index=index, label=call["label"], number=number, result=value,
            signed_result=support.host.signed(value), saved=saved, registers=returned,
            frame=frame[:112] + words(value) + frame[120:], snapshot=snapshot,
            admitted=admitted, copied=copied, segments=segments, copy_hash=digest,
            state_before=before_state, state_after=state)
        assert row == result["rows"][index], ("original complete return", index)
        rows.append(row)
        owner_state = compare_memory(current, legacy)
        assert current.model.owners[40960:] == first[40960:]
        transitions.append(dict(index=index, label=call["label"], number=number,
            full_number=call["nr"], result=value, before=owners_before,
            after_kernel=owners_after_kernel, after=current.model.owners, state=owner_state,
            private_request=private_request, copy_plan_request=planner_request,
            copy_plan=retained_plan, user_accesses=current.user_accesses[accesses_before:]))
    for memory in (current, legacy):
        memory.write(support.DATA + support.DONE_OFFSET, words(program["token"]))
    owner_state = compare_memory(current, legacy)
    compare_memory(current, result["memory"])
    assert not any(owner_state["anonymous"]) and not any(owner_state["heap"])
    assert current.model.allocations == current.model.frees
    assert current.model.owners[4096:8192] == claimed["metadata"]
    last = rows[-1]
    context = namespace + packet + arena + state + last["saved"] + words(1, last["result"]) + bytes(32)
    assert len(context) == 13712 and context == result["context"]
    assert state == result["state"] and private_request == result["private_request"]
    assert planner_request == result["planner_request"]
    assert retained_plan[16:] == result["plan"][16:]
    history = prepared.fs_model.fs_sequence(program["plan"])
    assert len(history) == len(rows) and not any(row["selected"] for row in history)
    result["prepared"] = dict(suite="usercopy", owners=current.model.owners,
        initial_owners=first, owner_state=owner_state, physical=dict(current.model.physical),
        context=context, fs=history[-1]["after"], private_request=private_request,
        copy_plan_request=planner_request, copy_plan=retained_plan, transitions=transitions,
        original_public_returns_compared=len(rows), complete_owner_bytes_per_transition=65600,
        planner_calls=planner_calls, user_accesses=list(current.user_accesses),
        native_subject_calls=0, guest_memory_used_for_prediction=False)
    result["shared_vm"], result["shared_memory"] = current.model, current
    return result
