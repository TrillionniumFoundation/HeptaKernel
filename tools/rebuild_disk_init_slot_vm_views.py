#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the optional HIA block-local VM compiler from locked sources."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_short_vm_views as parent

LOCK = ROOT / "compatibility/hia-short-views/slot-vm-toolchain-lock.json"
LOCK_SHA = "df3327c1a056009510b07603e36707e3456e21dfc9830f5d387b5889d80ad299"
OVERLAY = "tools/hia_slot_vm_views_overlay.py"


def rebuild(root, kernel_compiler, output, *, verify=False):
    with patch.multiple(parent, LOCK=LOCK, LOCK_SHA=LOCK_SHA, OVERLAY=OVERLAY):
        return parent.rebuild(root, kernel_compiler, output, verify=verify)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.kernel_compiler, args.output, verify=args.verify_only), sort_keys=True))
