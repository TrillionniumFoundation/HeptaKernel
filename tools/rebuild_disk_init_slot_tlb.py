#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the optional kernel-tlb compiler with block-local stack slots."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_short_views as parent

OVERLAY = "tools/hia_slot_tlb_overlay.py"
LOCK = "compatibility/hia-short-views/slot-tlb-lock.json"
LOCK_SHA = "ca6b9e8e6436afaf3edf68b40ee15ae19693780c5f3b92084a15d7336327df5a"


def rebuild(root, kernel_root, compiler, output, *, verify=False):
    base_inputs = parent.inputs

    def inputs(folder, producer, *, user=False):
        files, lock, binary = base_inputs(folder, producer, user=user)
        short = "tools/hia_short_views_overlay.py"
        files["kernel/" + short] = parent.checked(ROOT / short, lock["short_overlay_sha256"])
        for name, expected in lock["kernel_authoring_files"].items():
            key = "hepta/" + name
            data = parent.checked(kernel_root / name, expected)
            parent.require(key not in files or data == files[key], "conflicting pinned Hepta source")
            files[key] = data
        return files, lock, binary

    with patch.multiple(parent, OVERLAY=OVERLAY, LOCK=LOCK, LOCK_SHA=LOCK_SHA, inputs=inputs):
        return parent.rebuild(root, compiler, output, verify=verify)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kernel-source-root", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.kernel_source_root, args.kernel_compiler, args.output,
                             verify=args.verify_only), sort_keys=True))
