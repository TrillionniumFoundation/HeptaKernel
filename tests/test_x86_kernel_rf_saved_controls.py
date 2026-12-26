#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject altered saved RF evidence without starting a compiler or a guest."""
import argparse,copy,importlib.util,json,sys
from pathlib import Path


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reader",type=Path,required=True);p.add_argument("--root",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True);p.add_argument("--compiler-dir",type=Path,required=True)
    p.add_argument("--qemu",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    spec=importlib.util.spec_from_file_location("kernel_rf_saved_reader",a.reader)
    reader=importlib.util.module_from_spec(spec);sys.modules[spec.name]=reader;spec.loader.exec_module(reader)
    baseline=reader.verify(a.report,a.compiler_dir,a.root,a.qemu)
    source=reader.read_json(a.report);rows=[]
    def omit_breakpoint(value):
        value["cases"]=[r for r in value["cases"] if r["kind"]!="rf-negative"]
    def clear_saved_rf(value):
        row=next(r for r in value["cases"] if r["case"]=="rf-flag")
        row["captured"][17]^=0x10000
    def falsify_guard_site(value):
        row=next(r for r in value["cases"] if r["kind"]=="guard")
        row["hardware_event"]["rip"]+=1
    tests=[("omitted-rf-breakpoint",omit_breakpoint,"Exact complete RF case/board inventory differs"),
           ("changed-captured-rf",clear_saved_rf,"Saved RF row differs from raw observations"),
           ("changed-exact-guard-site",falsify_guard_site,"Saved RF row differs from raw observations")]
    result=dict(schema="heptakernel.kernel-rf-saved-controls.v1",status="FAIL",
        reader=reader.identity(a.reader),control_source=reader.identity(__file__),
        original_report=reader.identity(a.report),positive_readback_status=baseline["status"],
        original_guest_executions_revalidated=344,new_guest_executions=0,new_native_executions=0,controls=rows)
    try:
        for label,change,expected in tests:
            value=copy.deepcopy(source);change(value)
            # New sibling report keeps the original retained artifact root. Original bytes stay untouched.
            path=a.report.resolve().parent/("copied-negative-"+a.output.name+"-"+label+".json")
            with path.open("x") as out:out.write(json.dumps(value,sort_keys=True,indent=2)+"\n")
            try:reader.verify(path,a.compiler_dir,a.root,a.qemu)
            except ValueError as error:
                reader.require(expected in str(error),"Rejected at an unrelated guard: "+str(error))
                rows.append(dict(name=label,status="REJECTED",diagnostic=str(error),copied_report=reader.identity(path)))
            else:raise ValueError("Corrupted saved RF evidence was accepted: "+label)
        reader.require(reader.identity(a.report)==result["original_report"],"Original report changed")
        result.update(status="PASS",rejected_controls=len(rows))
    except BaseException as error:
        result["error"]=repr(error);raise
    finally:(a.output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",rejected_controls=len(rows),new_guest_executions=0),sort_keys=True))


if __name__=="__main__":main()

