#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the complete HIA reap graph's explicit wait4-options v2 derivation."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ABI = "compatibility/task-accounting-reap-options-v2-abi.json"
ABI_SHA256 = "081a63617be2ea819b8e88b38150270b172e248ddb341a6209a870c5dac62cee"
DERIVATIONS = (
    (
        "src/task_wait4_rusage_step.hepta",
        "fb9f3ac5fb38824113e23ade3a8acd3363a23afac84970e8b04c208bfe080b31",
        "src/task_wait4_rusage_step_v2.hepta",
        (("native_task_wait4_rusage_step", "native_task_wait4_rusage_step_v2"),
         ("native_task_wait4_plan", "native_task_wait4_plan_v2")),
    ),
    (
        "src/task_accounting_reap_v1.hepta",
        "2c69d7dc017c0035ccc8d9ce437d3157e167be28d4b1b639e14375990e08a3f3",
        "src/task_accounting_reap_v2.hepta",
        (("native_task_accounting_reap_v1", "native_task_accounting_reap_v2"),
         ("native_task_wait4_rusage_step", "native_task_wait4_rusage_step_v2")),
    ),
)


def read(root, name):
    path = root / name
    if path.is_symlink() or path.resolve() != path or not path.is_file():
        raise ValueError(("Source must be a regular, non-symlink file", name))
    return path.read_bytes()


def generate(root=ROOT):
    result = {}
    for old, digest, new, replacements in DERIVATIONS:
        original = read(root, old)
        if hashlib.sha256(original).hexdigest() != digest:
            raise ValueError(("Original complete source changed", old))
        candidate = original.decode("ascii")
        for before, after in replacements:
            if candidate.count(before) != 2 or after in candidate:
                raise ValueError(("Exact export/import rename changed", old, before))
            candidate = candidate.replace(before, after)
        inverse = candidate
        for before, after in reversed(replacements):
            inverse = inverse.replace(after, before)
        if inverse.encode("ascii") != original:
            raise ValueError(("Complete inverse derivation failed", old))
        result[new] = candidate.encode("ascii")
    return result


def check(root=ROOT):
    root = Path(root).resolve(strict=True)
    contract_raw = read(root, ABI)
    if hashlib.sha256(contract_raw).hexdigest() != ABI_SHA256:
        raise ValueError("The complete declared v2 ABI changed")
    contract = json.loads(contract_raw)
    if contract["schema"] != "heptakernel.task-accounting-reap-options-abi.v2":
        raise ValueError("Wrong ABI schema")
    generated = generate(root)
    for name, expected in generated.items():
        if read(root, name) != expected:
            raise ValueError(("The complete derived source changed", name))
    rows = contract["complete_original_providers"] + contract["complete_derived_sources"]
    for row in rows:
        raw = read(root, row["path"])
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        if (len(raw), hashlib.sha256(raw).hexdigest(), blob) != (
            row["bytes"], row["sha256"], row["git_blob"]
        ):
            raise ValueError(("Complete provider identity mismatch", row["path"]))
    return {
        "schema": "heptakernel.task-accounting-reap-options-source-check.v2",
        "status": "SOURCE_CHECK_PASS",
        "complete_derived_sources": list(generated),
        "complete_original_providers": [row["path"] for row in contract["complete_original_providers"]],
        "inverse_derivations_equal": True,
        "native_calls": 0,
        "guest_executions": 0,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    print(json.dumps(check(args.root), sort_keys=True))
