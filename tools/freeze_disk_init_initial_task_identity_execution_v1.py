#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze verified identity109 and retained108 in one local execution epoch."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Execution-clock binding requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_initial_task_identity_runtime_provider_v1 as provider

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    output=args.output.absolute()
    assert not output.is_symlink() and output.resolve()==output and not output.exists()
    assert not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output.parent)
    assert not output.is_relative_to(args.build_report.resolve().parent)
    assert output.parent.is_dir() and not output.parent.is_symlink()
    view,baseline,record=provider.freeze_execution_bindings(args.build_report)
    raw=(json.dumps(record,sort_keys=True,indent=2)+"\n").encode()
    with output.open("xb") as stream:stream.write(raw)
    observed,_=provider.read_execution_clock(output,view,baseline,live=True)
    assert observed==record
    print(json.dumps(dict(status="BOUND",output=provider.identity(output),
        native_linked_object_count=109,retained_unconnected_objects=108,
        guest_executions=0,clock_domain=record["clock_domain"]),sort_keys=True))

if __name__=="__main__":
    main()
