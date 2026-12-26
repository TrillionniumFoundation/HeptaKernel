#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject saved host evidence corruption after recomputing the copied-file receipts."""
from __future__ import annotations
import argparse,copy,importlib.util,json,sys
from pathlib import Path


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-report",type=Path,required=True)
    parser.add_argument("--harness",type=Path,default=Path(__file__).with_name("x86_owner_current_frame_v1_native_cases.py"))
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args(argv)
    args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    spec=importlib.util.spec_from_file_location("owner_host_cases",args.harness.resolve())
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
    original=module.verify(args.campaign_report)
    original_data=json.loads(module.read_receipt(original["observations"]))
    cases=[]
    def exercise(name,change,needle):
        folder=args.output/name;folder.mkdir()
        report=copy.deepcopy(original);data=copy.deepcopy(original_data)
        change(report,data,folder)
        path=folder/"observations.json";module.write_json(path,data);report["observations"]=module.identity(path)
        path=folder/"candidate-report.json";module.write_json(path,report)
        try:module.verify(path)
        except ValueError as error:
            module.require(needle in str(error),"Control rejected at an unrelated check: "+repr(error))
            cases.append(dict(name=name,status="REJECTED",diagnostic=str(error),
                modified_report=module.identity(path),recomputed_file_receipts=True,target_executions=0))
        else:raise ValueError("Corruption was accepted: "+name)
    def alter_return(report,data,folder):
        data["rows"][0]["actual_u64"]+=1<<32
    def alter_argument(report,data,folder):
        data["rows"][0]["arguments"][0]+=16
    def alter_frame(report,data,folder):
        row=next(r for r in data["rows"] if r["numeric_domain_admitted"])
        row["observed_frame_hex"]="ff"+row["observed_frame_hex"][2:]
    def alter_canary(report,data,folder):
        row=next(r for r in data["rows"] if r["numeric_domain_admitted"])
        row["observed_suffix_canary_hex"]="00"+row["observed_suffix_canary_hex"][2:]
    def omit_case(report,data,folder):
        data["rows"].pop();data["native_target_executions"]-=1
        report["native_target_executions"]-=1
    def omit_journal(report,data,folder):
        lines=module.read_receipt(report["invocation_journal"]).splitlines(keepends=True)
        path=folder/"journal.jsonl";path.write_bytes(b"".join(lines[:-1]))
        report["invocation_journal"]=module.identity(path)
    def alter_library(report,data,folder):
        raw=bytearray(module.read_receipt(report["shared_library"]))
        raw[0x1000]^=1
        path=folder/"owner.so";path.write_bytes(raw);report["shared_library"]=module.identity(path)
        # Preserve original command identities so the actual ELF-binding rejection is first.
    def alter_loaded_digest(report,data,folder):
        data["actual_loaded_text_sha256"]="0"*64
    tests=[
        ("upper-32-return-bits",alter_return,"Host result or exact original argument differs"),
        ("relocated-current-address",alter_argument,"Host result or exact original argument differs"),
        ("frame-byte",alter_frame,"Saved frame/canary observation changed"),
        ("adjacent-canary",alter_canary,"Saved frame/canary observation changed"),
        ("omitted-case",omit_case,"Original438 host coverage differs"),
        ("omitted-return-journal",omit_journal,"Saved actual invocation journal differs"),
        ("changed-shared-native-text",alter_library,"Shared file does not contain the complete unchanged native text"),
        ("changed-actually-loaded-digest",alter_loaded_digest,"Actually loaded whole-text observation differs"),
    ]
    result=dict(schema="heptakernel.owner-current-frame-native-host-saved-controls.v1",status="FAIL",
        campaign_report=module.identity(args.campaign_report),harness=module.identity(args.harness),
        control_source=module.identity(__file__),native_target_executions=0,guest_executions=0,
        positive_saved_readback=True,controls=cases)
    try:
        for name,change,needle in tests:exercise(name,change,needle)
        result.update(status="PASS",controls_rejected=len(cases))
    except BaseException as error:
        result["error"]=repr(error);raise
    finally:module.write_json(args.output/"report.json",result)
    print(json.dumps(dict(status="PASS",controls_rejected=len(cases),native_target_executions=0),sort_keys=True))


if __name__=="__main__":main()

