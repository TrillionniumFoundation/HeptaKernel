#!/usr/bin/env python3
"""Read exact #434 anchor-tree evidence, not an acceptance test or deployment."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANCHOR_COMMIT = "9108089f8495bb1e6c2bfc74698000982a2f8981"
ANCHOR_TREE = "7beb5a6da324c9ca7225e7cb47e6db94033162cd"
BASE_TREE = "07cefb5599f81579db2a0ef7ec3d85bdf1687294"
CAPACITY = 16384


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def ident(path):
    oid = git("rev-parse", f"{ANCHOR_TREE}:{path}").decode().strip()
    raw = git("cat-file", "blob", oid)
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == oid
    return dict(path=path, git_blob=oid, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw)), raw


def classify(path):
    if path.startswith("validation/native-linux-"):
        return "bounded_host_bit_scalar_or_bitmap"
    if path.startswith("validation/native-pmm-lease-compact-"):
        return "isolated_qemu_opt_in_irq_or_smp_fixture"
    if path.startswith("validation/native-pmm-atomic-"):
        return "isolated_host_owner_or_lease_fixture"
    if "/default-pmm-serialized-build-" in path:
        return "explicit_opt_in_original_build_entry"
    if "/default-pmm-serialized-" in path:
        return "opt_in_original_abi_host_or_guest_fixture"
    if "/pmm-multi-arena-provider-baseline-" in path:
        return "original_provider_baseline"
    if "/pmm-multi-arena-" in path:
        return "isolated_multi_arena_metadata_candidate_or_graph"
    if path.startswith("docs/evidence/linux-") or path.startswith("docs/evidence/native-linux-"):
        return "isolated_copied_values_or_metadata"
    raise AssertionError(path)


def walk(obj, prefix):
    if isinstance(obj, dict):
        yield prefix, obj
        for key, value in obj.items():
            yield from walk(value, prefix + [key])
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            yield from walk(value, prefix + [str(i)])


def stack_records(receipt):
    result = []
    for root in ("stack", "scalar_stack", "typed_stack", "stack_analysis", "stack_and_held_range"):
        if root not in receipt:
            continue
        for path, obj in walk(receipt[root], [root]):
            # Only named numerical measurements from receipt, never convert a
            # host/raw/caller-only quantity into a proof of kernel deployment.
            keys = ("raw", "raw_synchronous_bytes", "complete_native_bound", "raw_native_bound",
                    "conservative", "conservative_three_context_plus_4k", "conservative_required", "required",
                    "capacity", "margin", "strict_gate", "status",
                    "actual_kernel_callchain_qualified", "kernel_deployment_qualified",
                    "kernel_stack_deployment_qualified", "kernel_interrupt_stack_qualified")
            fields = {key: obj[key] for key in keys
                      if key in obj and isinstance(obj[key], (int, str, bool))}
            if not any(k in fields for k in ("raw", "raw_synchronous_bytes", "complete_native_bound", "raw_native_bound",
                                             "conservative", "conservative_three_context_plus_4k", "raw_native_bound", "conservative_required", "required")):
                continue
            bound = fields.get("conservative", fields.get("conservative_three_context_plus_4k", fields.get("conservative_required")))
            # The historical PMM receipts call the same conservative formula
            # "required"; verify the exact arithmetic rather than infer from raw.
            if bound is None and isinstance(fields.get("required"), int):
                raw = fields.get("complete_native_bound", fields.get("raw_native_bound"))
                if isinstance(raw, int) and fields["required"] == 3*(raw+8)+4096:
                    bound = fields["required"]
            entry = {"receipt_json_path": "/".join(path), "as_recorded": fields}
            if isinstance(bound, int):
                entry["comparison_to_16KiB"] = "PASS" if bound <= CAPACITY else "HOLD"
                if fields.get("strict_gate") in ("PASS", "HOLD"):
                    assert entry["comparison_to_16KiB"] == fields["strict_gate"]
            else:
                entry["comparison_to_16KiB"] = "NOT_INFERRED_FROM_RAW_OR_HOST_BOUND"
            result.append(entry)
    for key in ("max_required_stack_bytes", "max_required_stack_bytes_before",
                "max_required_stack_bytes_after"):
        if isinstance(receipt.get(key), int):
            result.append(dict(receipt_json_path=key, as_recorded={key:receipt[key]},
                               comparison_to_16KiB="PASS" if receipt[key] <= CAPACITY else "HOLD",
                               historical=(key.endswith("_before"))))
    return result


def protected_threads(receipt):
    result = []
    keys = ("status", "actual_native_calls", "actual_calls", "actual_stack_bytes",
            "stack_bytes", "caller_reserve_bytes_verified", "actual_guard_faults",
            "guard_bytes_min_asserted_each_worker", "read_only_corpus")
    for root in ("actual_protected_thread", "actual_protected_threads", "guarded_stack"):
        if root not in receipt:
            continue
        for path, obj in walk(receipt[root], [root]):
            fields = {k:obj[k] for k in keys if k in obj and isinstance(obj[k], (int, str, bool))}
            if fields:
                result.append(dict(receipt_json_path="/".join(path), as_recorded=fields,
                                   scope="host_guarded_thread_not_kernel_callchain"))
    return result

def graphs(receipt):
    result = []
    for root in ("typed_graph", "baseline_typed_graph", "old_typed", "original_graph_library"):
        if root not in receipt:
            continue
        for path, obj in walk(receipt[root], [root]):
            if all(k in obj for k in ("objects", "records", "relocations")):
                keys = ("code", "objects", "records", "relocations", "object_capacity")
                result.append(dict(receipt_json_path="/".join(path), as_recorded={k:obj[k] for k in keys if k in obj}))
    return result


def generate():
    assert git("cat-file", "-t", ANCHOR_TREE).strip() == b"tree"
    assert git("cat-file", "-t", BASE_TREE).strip() == b"tree"
    changed = git("diff", "--name-only", BASE_TREE, ANCHOR_TREE).decode().splitlines()
    receipt_paths = [p for p in changed if p.endswith(".json") and p.startswith(("docs/evidence/", "validation/"))]
    assert len(receipt_paths) == 54
    receipt_rows = []
    receipt_raw = {}
    for path in receipt_paths:
        row, raw = ident(path)
        receipt_raw[path] = raw
        d = json.loads(raw)
        row.update(scope=classify(path), receipt_status=d["status"],
                   explicitly_recorded_production_flags={k:d[k] for k in ("production_changed", "default_runtime_integrated", "full_linux_acceptance", "kernel_stack_deployment_qualified") if k in d},
                   stack_records=stack_records(d), actual_protected_host_thread_fields=protected_threads(d), positive_typed_graph_fields=graphs(d),
                   top_level_object_binding_fields=[k for k in ("source_object", "source_objects", "objects", "candidate_binding", "candidate", "bindings", "build", "core", "provider", "provider_abi", "typed_abi") if k in d])
        receipt_rows.append(row)
    source_rows = []
    for path in changed:
        if path.startswith("src/") and path.endswith(".hepta") or path.startswith("arch/") and path.endswith(".S"):
            row, _ = ident(path)
            row["receipt_sha256_mentions"] = [p for p, raw in receipt_raw.items() if row["sha256"].encode() in raw]
            source_rows.append(row)
    hold_records = [dict(path=r["path"], receipt_json_path=s["receipt_json_path"], as_recorded=s["as_recorded"])
                    for r in receipt_rows for s in r["stack_records"] if s["comparison_to_16KiB"] == "HOLD"]
    assert any(x["path"].endswith("native-linux-temperature-units-values-v1.json") for x in hold_records)
    assert not any(x["path"].endswith("native-linux-temperature-units-direct-v2.json") for x in hold_records)
    return {
        "schema": "heptakernel-bit-scan-line-evidence-ledger.v1",
        "anchor_commit": ANCHOR_COMMIT, "anchor_tree": ANCHOR_TREE, "scope_base_tree": BASE_TREE,
        "whole_linux_acceptance": "HOLD",
        "production_switch_authorized_or_claimed_by_ledger": False,
        "scope": "Exact identities of added/changed receipt and native source paths in this line; no replay, no source coverage fraction, no aggregation of overlapping case rows.",
        "receipt_count": len(receipt_rows),
        "native_source_and_guest_assembly_count": len(source_rows),
        "receipt_rows": receipt_rows,
        "source_rows": source_rows,
        "measured_stack_holds_including_historical_candidates": hold_records
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify", type=Path)
    args = p.parse_args()
    assert __debug__
    raw = (json.dumps(generate(), sort_keys=True, indent=2) + "\n").encode()
    if args.verify:
        assert args.verify.read_bytes() == raw, "ledger does not match anchor-tree receipts"
        print("PASS exact 54-receipt ledger regeneration")
    else:
        import sys
        sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
