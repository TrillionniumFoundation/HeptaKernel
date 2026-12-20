#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build or reread the complete 101-object import-start native candidate."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start native qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_import_start_runtime_build_support as owner
COMPILERS=('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir',
    'disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir','irq-compiler-dir',
    'vm-views-compiler-dir','user-views-compiler-dir','anoncall-compiler-dir','bootcall-compiler-dir',
    'compact-compiler-dir')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args();supplied=[getattr(args,name.replace('-','_')) for name in COMPILERS]
    if args.verify_only is not None:
        if args.output is not None or any(value is not None for value in supplied):
            parser.error('--verify-only uses only the retained report and its original inputs')
        report=json.loads(args.verify_only.read_bytes());owner.verify_build(report)
    else:
        if args.output is None or any(value is None for value in supplied):
            parser.error('a fresh build requires --output and all thirteen producer arguments')
        report=owner.build(args.output,args)
    assert report['schema']==owner.SCHEMA and report['status']=='COMPILED'
    print(json.dumps(dict(status=report['status'],objects=report['linked_object_count'],
        retained_objects=100,added_objects=1,component_objects=3,
        component_required_stack_bytes=report['import_start']['stack']['required_stack_bytes'],
        source_inputs=len(report['source_inputs']),runtime_qualified=False,guest_executions=0)))


if __name__=='__main__':main()
