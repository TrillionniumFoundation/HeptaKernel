#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread the exact runtime/native producers and every saved lease guest byte."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Workspace lease replay requires assertions')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_guest_disk_init_workspace_lease_v1 as guest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    before = guest.identity(args.report)
    result = guest.verify(args.report)
    assert guest.identity(args.report) == before
    print(json.dumps(dict(status='PASS', report=before, guest_boots=result['guest_boots'],
        active_publications=result['active_publications'], poisoned_publications=result['poisoned_publications'],
        preflight_refusals=result['preflight_refusals'], new_compiler_calls=0, new_guest_boots=0)))


if __name__ == '__main__':
    main()
