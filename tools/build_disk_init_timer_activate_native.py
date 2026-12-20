#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build or reread the explicit 102-object timer-activation native candidate."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate native qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_import_start_native as predecessor
import disk_init_timer_activate_runtime_build_support as owner
COMPILERS = predecessor.COMPILERS + ('timercall-compiler-dir',)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    supplied = [getattr(args, name.replace('-', '_')) for name in COMPILERS]
    if args.verify_only is not None:
        if args.output is not None or any(value is not None for value in supplied):
            parser.error('--verify-only uses only the retained report and original inputs')
        report = json.loads(args.verify_only.read_bytes())
        owner.verify_build(report)
    else:
        if args.output is None or any(value is None for value in supplied):
            parser.error('a fresh build requires --output and all fourteen producer arguments')
        report = owner.build(args.output, args)
    print(json.dumps(dict(status=report['status'], objects=report['linked_object_count'],
        retained_objects=101, added_objects=1, component_objects=2,
        timer_component_required_stack_bytes=report['timer_activate_component_stack']['required_stack_bytes'],
        source_inputs=len(report['source_inputs']), runtime_qualified=False, guest_executions=0)))


if __name__ == '__main__':
    main()
