#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the optional UserViews compiler with block-local stack slots."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_short_views as parent

OVERLAY = "tools/hia_slot_user_views_overlay.py"
LOCK = "compatibility/hia-short-views/slot-user-lock.json"
LOCK_SHA = "0b09a97040d16bcdf9a80f20423590d6b6b48a23782f49a6aecefbce57aa65ea"


def rebuild(root, compiler, output, *, verify=False):
    with patch.multiple(parent, USER_OVERLAY=OVERLAY, USER_LOCK=LOCK, USER_LOCK_SHA=LOCK_SHA):
        return parent.rebuild(root, compiler, output, verify=verify, user=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--userviews-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.userviews_compiler, args.output,
                             verify=args.verify_only), sort_keys=True))
