#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply retirement to snapshots of the actual current pending HIA invocation.

Admission retains its published explicit complete-entry budget ledger and its
pinned privileged-prepare boundary model. Pending and retirement each execute
one complete ordinary-HIA entry with the original 20M limit. The retirement VM
consumes comparison copies of the current roots, never a lease authority.
"""
from __future__ import annotations
import argparse
import gc
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Pending/apply qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"tests"))
import exec_old_mm_retire_apply_v1_support as apply
import test_disk_init_exec_old_mm_retire_apply_source_v1 as standalone

pending = apply.module("retirement_actual_pending_fixture",
    ROOT/"tests/test_disk_init_current_mm_pending_source_v1.py")
sha = lambda raw: hashlib.sha256(raw).hexdigest()

def write_json(path, value):
    with Path(path).open("w") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")

def composition(output, kind):
    # Produce a fresh current admission in this process and retain its original
    # roots, loans, ordered writes, provider calls and complete-entry ledgers.
    buffers, vm = pending.produce(output, kind)
    assert vm.completed_admission_status == 0
    before = pending.make_snapshot(buffers)
    identities = [(r, r.storage, r.storage.data, r.storage.loans, r.storage.writes)
                  for r in buffers]
    counts = dict(writes=[len(r.storage.writes) for r in buffers],
        reads=[r.storage.reads for r in buffers], pmm=len(vm.provider_calls),
        phases=len(vm.phase_ledger), instructions=vm.instructions)
    directory = output/("pending-"+kind)
    directory.mkdir()
    pending.write_roots(directory, buffers, before, "before")
    current, failure = None, None
    try:
        current = pending.invoke_pending(vm, buffers, vm.completed_admission_status)
        pending.verify(vm, buffers, before, current, 0, "success", counts, True, True)
        assert current == 0
        assert all(r is old[0] and r.storage is old[1] and r.storage.data is old[2]
                   and r.storage.loans is old[3] and r.storage.writes is old[4]
                   for r, old in zip(buffers, identities, strict=True))
    except BaseException as error:
        failure = type(error).__name__+": "+str(error)
        raise
    finally:
        after = pending.make_snapshot(buffers)
        pending.write_roots(directory, buffers, after, "after")
        for name, raw in vm.pending_snapshots.items():
            (directory/name).write_bytes(raw)
        write_json(directory/"trace.json", dict(
            status=current, failure=failure, current_admission_status=vm.completed_admission_status,
            actual_pending_source_calls=vm.pending_records,
            pending_counter_boundaries=vm.pending_counter_boundaries,
            admission_complete_entry_ledger=vm.phase_ledger,
            original_instruction_limit=20000000, pending_helper_counter_resets=0,
            added_pmm_calls=len(vm.provider_calls)-counts["pmm"],
            roots=[dict(name=r.storage.name, bytes=r.size,
                        remaining_loans=len(r.storage.loans),
                        new_ordered_writes=r.storage.writes[counts["writes"][i]:])
                   for i, r in enumerate(buffers)],
            generated_subject_executions=0, guest_executions=0,
            physical_frame_releases=0, new_lease_authorities=0))
    assert current == 0 and all(not r.storage.loans for r in buffers)
    assert pending.word(after[2], 96) == 1, "actual private lease phase changed"
    # This explicit projection substitutes precisely the actual pending 8192-byte
    # candidate into the same invocation's 65600-byte context snapshot.
    owners = bytearray(after[1][:65600])
    owners[4096:12288] = after[2][pending.CANDIDATE:pending.STAGING]
    owners = bytes(owners)
    assert owners[:4096] == after[1][:4096]
    assert owners[12288:] == after[1][12288:65600]
    assert owners[4096:12288] == pending.expected_state(before[1], before[2])
    (directory/"projected-owners").write_bytes(owners)
    plan, records = apply.retire.expected_plan(owners)
    (directory/"independent-expected-plan").write_bytes(plan)
    source_counts = ([len(r.storage.writes) for r in buffers],
                     len(vm.provider_calls), len(vm.phase_ledger), vm.instructions)
    # A separate explicit top-level entry owns an independent instruction counter.
    # No helper/provider counter is reset inside pending or inside retirement.
    row = apply.run_case(output, "apply-"+kind, owners, plan=plan,
        origin="Exact current pending output projected into current context snapshot; comparison bytes only")
    assert row["status"] == 0 and row["pmm_operations"] == len(records)+1
    assert pending.make_snapshot(buffers) == after, "retirement changed actual pending roots"
    assert ([len(r.storage.writes) for r in buffers], len(vm.provider_calls),
            len(vm.phase_ledger), vm.instructions) == source_counts, "retirement changed actual pending history"
    assert all(not r.storage.loans for r in buffers)
    # A different record in a copied projection must fail the actual owner even
    # when accompanied by the exact plan from the successful current snapshot.
    damaged = bytearray(owners)
    damaged[10240] ^= 1
    reject = apply.run_case(output, "reject-damaged-projection-"+kind, bytes(damaged),
        plan=plan, expected=apply.NEG(22),
        origin="Explicit single-byte comparison-snapshot fault; no allocation authority")
    result = dict(kind=kind, actual_admission_status=vm.completed_admission_status,
        actual_pending_status=current, pending_provider_calls=vm.pending_records,
        pending_counter_boundaries=vm.pending_counter_boundaries,
        admission_complete_entry_ledger=vm.phase_ledger,
        current_roots_preserved=True, current_history_preserved=True,
        projection_context_sha256=sha(after[1][:65600]),
        projection_candidate_sha256=sha(after[2][pending.CANDIDATE:pending.STAGING]),
        projected_owners_sha256=sha(owners), plan_sha256=sha(plan),
        old_retirement_records=len(records), apply=row, damaged_projection=reject,
        original_pending_and_apply_entry_limit=20000000,
        pending_helper_counter_resets=0, apply_helper_counter_resets=0,
        separate_top_level_comparison_vm=True, lease_authority_created=False)
    write_json(directory/"composition.json", result)
    pending.FIXTURES.clear()
    del vm, buffers
    gc.collect()
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true",
        help="One actual two-arena pending projection; not the complete campaign.")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    frozen = pending.freeze_inputs(out)
    names = set(standalone.INPUTS) | set(pending.author.PINS) | {
        "tests/test_disk_init_exec_old_mm_retire_pending_source_v1.py"}
    for name in sorted(names):
        raw = (ROOT/name).read_bytes()
        target = out/"inputs"/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        frozen[name] = dict(bytes=len(raw), sha256=sha(raw))
    write_json(out/"source-inputs.json", frozen)
    generated, abi = pending.author.compose()
    assert generated == pending.SOURCE and abi == pending.author.ABI.read_bytes()
    assert sha(apply.SOURCE) == "8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b"
    for name, wanted in apply.author.PINS.items():
        assert frozen[name]["sha256"] == wanted, name
    for name, wanted in {
        "tests/test_disk_init_exec_joint_path_admit_source_v1.py":
            "5d3736665b85eea41c1ba8fdada06b4063462d43f52bea8792aa48b4d77009b6",
        "tests/test_disk_init_exec_joint_path_reserve_source_v1.py":
            "23ca42a09b3f1b23aaf8f765adc077ed659850c46eaf50a11cdbd7776597c8d5",
        "tests/test_disk_init_exec_joint_frames_source_v1.py":
            "08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796",
    }.items():
        assert frozen[name]["sha256"] == wanted, name
    rows, failure = [], None
    try:
        for kind in (("two-arenas",) if args.smoke else ("saved", "two-arenas", "anonymous")):
            rows.append(composition(out, kind))
        assert len(rows) == (1 if args.smoke else 3)
        for name, identity in frozen.items():
            raw = (ROOT/name).read_bytes()
            assert len(raw) == identity["bytes"] and sha(raw) == identity["sha256"], name
    except BaseException as error:
        failure = type(error).__name__+": "+str(error)
        raise
    finally:
        write_json(out/"fixture-functions.json", pending.FIXTURE_FUNCTIONS)
        write_json(out/"report.json", dict(
            schema="heptakernel.exec-old-mm-retire-pending-composition-source-data.v1",
            status="FAIL" if failure else ("SMOKE_PASS" if args.smoke else "PASS"),
            complete_campaign=not args.smoke and failure is None,
            failure=failure, current_pending_projections=len(rows),
            rejected_damaged_projections=len(rows), cases=rows, inputs=frozen,
            original_pending_and_apply_entry_limit=20000000,
            pending_helper_counter_resets=0, apply_helper_counter_resets=0,
            admission_existing_explicit_entry_budget_model=True,
            actual_privileged_prepare_executed=False,
            prepare_scope="Original pinned current-root synthetic packet boundary",
            separate_retirement_comparison_vm=True, new_lease_authorities=0,
            generated_subject_executions=0, guest_executions=0,
            physical_frame_releases=0, live_context_writes=0, hardware_publications=0,
            runtime_qualified=False, default_runtime_adopted=False,
            full_linux_acceptance="HOLD"))

if __name__ == "__main__":
    main()
