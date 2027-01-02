#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary HIA retirement application over private owned bytes."""
from __future__ import annotations
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_exec_old_mm_retire_apply_v1 as author

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

retire = module("apply_retirement_fixture", ROOT / "tests/test_disk_init_exec_old_mm_retire_plan_source_v1.py")
fixture, model = retire.fixture, retire.model
word, put, NEG, U64 = fixture.word, fixture.put, retire.NEG, retire.MASK
sha = lambda raw: hashlib.sha256(raw).hexdigest()
SOURCE = author.SOURCE.read_bytes()
SOURCE_FILES = (
    "src/disk_init_exec_old_mm_retire_apply_v1.hepta",
    "src/disk_init_exec_old_mm_retire_validate_v1.hepta",
    "src/disk_init_exec_old_mm_retire_plan_v1.hepta",
    "src/disk_init_current_mm_ownership_v1.hepta",
    "src/disk_init_current_mm_usercopy_plan_v1.hepta",
    "src/disk_init_anon_ownership.hepta",
)
PROVIDERS = b"".join((ROOT / name).read_bytes() for name in SOURCE_FILES[1:])
LIMIT = 20000000

def write_json(path, value):
    with Path(path).open("w") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")

def release_expected(before, address, arena):
    rows = fixture.geometry(before)
    found, index = fixture.location(rows, address)
    assert found == arena
    offset = word(before, 24 + 8 * arena)
    reserved, free = word(before, offset + 24), word(before, offset + 32)
    assert reserved <= index < rows[arena][1]
    assert free < rows[arena][1] - reserved
    bit = 1 << (index % 8)
    byte = offset + 64 + index // 8
    assert before[byte] & bit
    after = bytearray(before)
    after[byte] ^= bit
    put(after, offset + 32, free + 1)
    return bytes(after)

def free_count(metadata):
    return sum(word(metadata, word(metadata, 24 + 8 * arena) + 32)
               for arena in range(word(metadata, 16)))

def expected_work(owners):
    candidate = bytearray(owners)
    _, records = retire.expected_plan(owners)
    metadata = owners[4096:8192]
    for _, _, address, arena in records:
        metadata = release_expected(metadata, address, arena)
    candidate[4096:8192] = metadata
    generation = word(owners, 10304)
    parity = (generation - 1) & 1
    put(candidate, 0, author.magic("HKXMC001"))
    put(candidate, 56, word(owners, 10416))
    put(candidate, 10256, 2)
    candidate[8192:8736] = bytes(544)
    for at, value in ((8192, author.magic("HKVM0001")), (8200, 1),
                      (8208, generation), (8216, 64)):
        put(candidate, at, value)
    candidate[256:384] = fixture.words(author.magic("HKXMR001"), 1, generation, parity,
        word(owners, 40992), word(owners, 41000), 0, word(owners, 41008) - 8,
        0, 59, 0, 0, generation - 1, 0, 0, 0)
    selected = 32768 + 4096 * parity
    candidate[selected:selected + 4096] = bytes(4096)
    result = bytearray(author.WORK)
    result[:author.OWNERS] = candidate
    fields = {0: author.magic("HKXRA001"), 8: 1, 16: author.WORK, 24: author.OWNERS,
        32: author.PLAN, 40: len(records), 48: word(owners, 8208), 56: generation,
        64: word(owners, 40992), 72: word(owners, 41000), 80: word(owners, 41008) - 8,
        88: 31, 96: 1, 104: 0, 112: author.OWNERS, 120: 2, 128: 8,
        136: parity, 144: selected}
    for at, value in fields.items():
        put(result, author.OBSERVATION + at, value)
    return bytes(result), records

def standalone(rows=None, slots=(), generation=1):
    original = fixture.synthetic(rows or [(0xc01000, 96)])
    pending, _ = fixture.current(original, phase=1)
    pending = bytearray(pending)
    # This generic fixture helper selects current mode even in phase1.
    # First-exec apply instead consumes bootstrap configuration and pending state.
    put(pending, 0, word(original, 0))
    put(pending, 56, word(original, 56))
    put(pending, 8208, generation)
    put(pending, 10304, generation + 1)
    # Neither table is admitted as hardware here. Different bytes expose clearing
    # the wrong private table or destroying the unselected table.
    pending[32768:36864] = bytes([0x13]) * 4096
    pending[36864:40960] = bytes([0xe7]) * 4096
    return retire.with_anonymous(bytes(pending), list(slots))

class VM(model.SourceInterpreter):
    """All providers execute their complete original ordinary HIA bodies."""
    def __init__(self, source, owners, plan, work, boundary=None, pmm_fault=None):
        super().__init__(source=source + PROVIDERS)
        self.owners, self.plan, self.work = owners, plan, work
        self.boundary, self.pmm_fault = boundary, pmm_fault
        self.calls, self.stack = [], []
        self.records = []
        if owners.size == author.OWNERS:
            try:
                _, self.records = retire.expected_plan(bytes(owners.storage.data))
            except (AssertionError, IndexError):
                pass

    def run(self, name, args):
        role = None
        if name == author.VALIDATE:
            role = "validator"
            assert bytes(self.work.storage.data) == bytes(author.WORK), "workspace not cleared before validation"
            assert self.plan.storage.reads == 0, "input plan read before canonical validation"
        elif name == retire.author.EXPORT:
            role = "producer"
        elif name == author.OWNER:
            role = "plan-owner" if args[0].storage is self.owners.storage else (
                "planner-owner" if author.PLANNER in self.stack else "final-owner")
            target = self.owners if role == "plan-owner" else self.work
            assert all(a.storage is target.storage for a in args), "owner storage mismatch"
            assert [(a.start, a.size, a.writable) for a in args] == [
                (40960, 12288, False), (53312, 12288, False), (4096, 8192, False)], "owner view mismatch"
        elif name == author.PLANNER:
            role = "planner"
            assert [(a.start, a.size, a.writable) for a in args] == [
                (author.PLANNER_REQUEST, 64, False), (0, author.OWNERS, False),
                (author.PLANNER_RESULT, 192, True)], "planner view mismatch"
            assert all(a.storage is self.work.storage for a in args)
        if role is None:
            return super().run(name, args)
        start, plan_reads = self.instructions, self.plan.storage.reads
        self.stack.append(name)
        try:
            actual = super().run(name, args)
        finally:
            self.stack.pop()
        returned = self.boundary[1] if self.boundary and self.boundary[0] == role else actual
        row = dict(role=role, function=name, actual_status=actual, returned_status=returned,
            instructions=self.instructions-start, complete_original_body=True,
            explicit_boundary_fault=returned != actual,
            input_plan_bytes_read=self.plan.storage.reads-plan_reads,
            views=[dict(storage=a.storage.name, offset=a.start, bytes=a.size,
                        writable=a.writable) for a in args])
        self.calls.append(row)
        if role == "validator" and actual == 0:
            assert row["input_plan_bytes_read"] == author.PLAN, "validator omitted plan bytes"
        return returned

    def provider(self, args):
        request, reply, state = args
        assert all(a.storage is self.work.storage for a in args), "PMM touched nonprivate storage"
        before = bytes(self.work.storage.data[4096:8192])
        used = word(before, 24 + 8 * word(before, 16))
        assert [(a.start, a.size, a.writable) for a in args] == [
            (author.REQUEST, 32, False), (author.REPLY, 24, True),
            (4096, used, True)], "PMM dynamic used prefix mismatch"
        req = request.read(0, request.size)
        operation, index = word(req), len(self.provider_calls)
        if operation == 1:
            assert index < len(self.records), "unexpected release"
            _, _, address, arena = self.records[index]
            assert req == fixture.words(1, address, 0, 0), "release order mismatch"
            expected = release_expected(before, address, arena)
            expected_reply = fixture.words(0, address, arena)
        else:
            assert operation == 2 and index == len(self.records), "count order mismatch"
            assert req == fixture.words(2, 0, 0, 0), "count request mismatch"
            expected = before
            expected_reply = fixture.words(0, free_count(before), U64)
        # No success shim: execute the original pinned PMM for every call.
        actual = self.run("pmm_multi_arena", args)
        actual_after = bytes(self.work.storage.data[4096:8192])
        actual_reply = reply.read(0, reply.size)
        assert actual == 0, "original PMM refused valid candidate"
        assert actual_reply == expected_reply, "original PMM reply mismatch"
        assert actual_after == expected, "original PMM complete transition mismatch"
        result = actual
        fault = self.pmm_fault[1] if self.pmm_fault and self.pmm_fault[0] == index+1 else None
        if fault == "status256":
            result = 256
        elif fault == "status-high-bit":
            result = 1 << 31
        elif fault == "reply-high-status":
            reply.write(0, fixture.words(1 << 32))
        elif fault == "reply-value":
            reply.write(8, fixture.words(word(actual_reply, 8) + 4096))
        elif fault == "reply-arena":
            reply.write(16, fixture.words(word(actual_reply, 16) ^ 1))
        elif fault == "metadata":
            offset = word(before, 24) + 40
            state.write(offset, bytes([state.read(offset, 1)[0] ^ 1]))
        elif fault == "noop":
            state.write(0, before[:used])
        else:
            assert fault is None, "unknown boundary fault"
        self.provider_calls.append(dict(index=index+1, operation=operation,
            request=req.hex(), actual_status=actual, returned_status=result,
            actual_reply=actual_reply.hex(), reply=reply.read(0, reply.size).hex(),
            expected_reply=expected_reply.hex(), used_prefix_bytes=used,
            complete_metadata_bytes=4096, before=before.hex(), expected=expected.hex(),
            actual_before_fault=actual_after.hex(),
            after=bytes(self.work.storage.data[4096:8192]).hex(),
            original_pmm_interpreted=True, injected_boundary_fault=fault))
        assert request.read(0, request.size) == req
        return result

def run_case(output, label, owners, expected=0, plan=None, work_bytes=author.WORK,
             source=SOURCE, boundary=None, pmm_fault=None, expected_pmm=None,
             control_error=None, origin="Explicit synthetic owned byte buffers"):
    directory = Path(output) / label
    directory.mkdir()
    if plan is None:
        plan = retire.expected_plan(owners)[0]
    initial = (bytes(owners), bytes(plan), bytes([0xa5]) * work_bytes)
    roots = [model.root(raw, name, writable) for raw, name, writable in
             zip(initial, ("owners", "plan", "work"), (False, False, True), strict=True)]
    ov, pv, wv = roots
    model.WRITE_CLOCK = 0  # Observation order only, never the instruction budget.
    vm = VM(source, ov, pv, wv, boundary, pmm_fault)
    status, error, detected = None, None, False
    try:
        status = vm.run(author.EXPORT, roots)
        assert status == expected, "return mismatch"
        assert bytes(ov.storage.data) == initial[0] and not ov.storage.writes, "owners input mutated"
        assert bytes(pv.storage.data) == initial[1] and not pv.storage.writes, "plan input mutated"
        assert all(not r.storage.loans for r in roots), "unended loan"
        shape = len(owners) == author.OWNERS and len(plan) == author.PLAN and work_bytes == author.WORK
        after = bytes(wv.storage.data)
        if not shape:
            assert expected == NEG(22) and after == initial[2], "extent refusal modified output"
            assert all(r.storage.reads == 0 and not r.storage.writes for r in roots), "extent payload access"
            assert not vm.calls and not vm.provider_calls, "extent provider call"
        else:
            roles = [r["role"] for r in vm.calls]
            assert roles.count("validator") == 1, "canonical validator missing"
            assert roles.count("producer") == 1, "canonical producer missing"
            assert roles.count("plan-owner") == 1, "canonical plan owner missing"
            if expected:
                assert after == bytes(author.WORK), "failure output not zero"
            else:
                wanted, records = expected_work(owners)
                assert roles.count("final-owner") == 1, "final owner missing"
                assert roles.count("planner") == 1, "current planner missing"
                assert roles.count("planner-owner") == 1, "planner owner missing"
                assert all(r["actual_status"] == 0 and r["returned_status"] == 0 for r in vm.calls)
                assert after == wanted, "complete private output mismatch"
                assert [r[0] for r in wv.storage.writes[-8:]] == list(range(
                    author.OBSERVATION, author.OBSERVATION+8)), "observation magic not last"
                assert len(records) in range(6, 71)
            wanted_count = expected_pmm if expected_pmm is not None else (
                0 if expected else len(vm.records)+1)
            assert len(vm.provider_calls) == wanted_count, "PMM operation count mismatch"
            assert all(r["original_pmm_interpreted"] for r in vm.provider_calls)
        assert vm.instructions < LIMIT
        if control_error:
            raise RuntimeError("Source weakening was not detected")
    except AssertionError as failure:
        error = str(failure)
        if control_error is None:
            raise
        assert error == control_error, (error, control_error)
        detected = True
    except BaseException as failure:
        error = type(failure).__name__ + ": " + str(failure)
        raise
    finally:
        for name, before, root in zip(("owners", "plan", "work"), initial, roots, strict=True):
            (directory / (name+".before")).write_bytes(before)
            (directory / (name+".after")).write_bytes(bytes(root.storage.data))
        if source != SOURCE:
            (directory / "source-control.hepta").write_bytes(source)
        trace = dict(label=label, status=status, expected_status=expected,
            verification_error=error, source_control=control_error is not None,
            control_detected=detected, source_sha256=sha(source),
            instructions=vm.instructions, original_shared_instruction_limit=LIMIT,
            instruction_budget_reset=False, provider_calls=vm.calls,
            pmm_calls=vm.provider_calls, fixture_origin=origin,
            roots=[dict(name=r.storage.name, bytes=r.size, reads=r.storage.reads,
                        remaining_loans=len(r.storage.loans), ordered_writes=r.storage.writes)
                   for r in roots],
            generated_subject_executions=0, guest_executions=0,
            physical_frame_releases=0, live_context_writes=0, lease_authority_created=False)
        with (directory / "trace.json").open("w") as stream:
            json.dump(trace, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
    row = dict(label=label, status=status, instructions=vm.instructions,
        pmm_operations=len(vm.provider_calls), source_control=control_error is not None,
        control_detected=detected, input_generation=word(owners, 8208) if len(owners)>8215 else None)
    print(json.dumps(row, sort_keys=True), flush=True)
    return row
