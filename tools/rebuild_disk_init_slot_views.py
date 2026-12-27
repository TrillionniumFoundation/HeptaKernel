#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the optional disjoint compiler with block-local stack slots."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_short_views as parent

OVERLAY = "tools/hia_slot_views_overlay.py"
LOCK = "compatibility/hia-short-views/slot-toolchain-lock.json"
LOCK_SHA = "b40bdddaf1392a30997ae8da4a9feb17a237153bedff2eac4fa662941076278e"


base_inputs = parent.inputs


def inputs(root, compiler, *, user=False):
    files, lock, producer = base_inputs(root, compiler, user=user)
    for path, field in (("tools/hia_short_views_overlay.py", "short_overlay_sha256"),
                        ("tools/hia_slot_user_views_overlay.py", "slot_overlay_sha256"),
                        ("tools/hia_viewedge_overlay.py", "viewedge_overlay_sha256")):
        files["kernel/" + path] = parent.checked(ROOT / path, lock[field])
    return files, lock, producer


def rebuild(root, compiler, output, *, verify=False):
    with patch.multiple(parent, OVERLAY=OVERLAY, LOCK=LOCK, LOCK_SHA=LOCK_SHA, inputs=inputs):
        return parent.rebuild(root, compiler, output, verify=verify)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.disjoint_compiler, args.output,
                             verify=args.verify_only), sort_keys=True))
