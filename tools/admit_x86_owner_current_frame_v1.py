#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record separate SSA and empty-line admission for frozen owner HIA input."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import normalize_x86_owner_current_frame_v1 as alpha
SCHEMA="heptakernel.owner-current-frame-compiler-input.v1"
EMPTY_LINES=(894,2046,2064,2235)


def remove_empty_lines(source):
    pieces=[]
    edits=[]
    offset=0
    for line_number,line in enumerate(source.splitlines(keepends=True),1):
        if line=="\n":
            edits.append(dict(line=line_number,alpha_offset=offset,
                compiler_offset=offset-len(edits),before="\n",after=""))
        else: pieces.append(line)
        offset+=len(line.encode())
    alpha.require(tuple(row["line"] for row in edits)==EMPTY_LINES,
                  "Empty-line admission inventory differs")
    result="".join(pieces)
    inverse=result
    for row in reversed(edits):
        at=row["compiler_offset"]
        inverse=inverse[:at]+"\n"+inverse[at:]
    alpha.require(inverse==source,"Whitespace admission inverse differs")
    alpha.require(alpha.semantics(alpha.parse(result))==alpha.semantics(alpha.parse(source)),
                  "Whitespace admission changed typed def-use or CFG")
    return result,dict(schema="heptakernel.owner-current-frame-empty-line-admission.v1",
        alpha_sha256=alpha.sha(source.encode()),compiler_input_sha256=alpha.sha(result.encode()),
        edits=edits,removed_bytes=4,removed_tokens="four empty LF records only",
        exact_inverse=True,typed_def_use_and_cfg_identical=True,
        all_nonremoved_bytes_preserved=True,ssa_names_unchanged=True,
        opcodes_types_literals_effects_labels_call_targets_exports_and_order_unchanged=True)


def read_receipt(row):
    actual=alpha.identity(row["path"])
    alpha.require(actual==row,"Saved input changed: "+row["path"])
    return Path(row["path"]).read_bytes()


def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")


def prepare(source_path,output):
    source_path=Path(source_path).resolve()
    raw=source_path.read_bytes()
    alpha.require(len(raw)==alpha.SOURCE_BYTES and alpha.sha(raw)==alpha.SOURCE_SHA256,
                  "Frozen owner source changed")
    renamed,ssa_proof=alpha.normalize(raw.decode("ascii"))
    compiler_input,space_proof=remove_empty_lines(renamed)
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    for name,data in (("original.hepta",raw),("alpha.hepta",renamed.encode()),
                      ("compiler.hepta",compiler_input.encode())):
        (output/name).write_bytes(data)
    write_json(output/"ssa-proof.json",ssa_proof)
    write_json(output/"whitespace-proof.json",space_proof)
    tools=dict(alpha=Path(alpha.__file__).resolve(),admission=Path(__file__).resolve())
    snapshots={}
    for name,path in tools.items():
        target=output/(name+"-tool.py")
        target.write_bytes(path.read_bytes())
        snapshots[name]=alpha.identity(target)
    report=dict(schema=SCHEMA,status="ADMITTED_INPUT",source=alpha.identity(source_path),
        original=alpha.identity(output/"original.hepta"),alpha=alpha.identity(output/"alpha.hepta"),
        compiler_input=alpha.identity(output/"compiler.hepta"),
        ssa_proof=alpha.identity(output/"ssa-proof.json"),
        whitespace_proof=alpha.identity(output/"whitespace-proof.json"),
        tools={name:alpha.identity(path) for name,path in tools.items()},tool_snapshots=snapshots,
        functions=ssa_proof["functions"],exports=ssa_proof["exports"],
        ssa_definitions=ssa_proof["ssa_definitions"],
        separately_recorded_stages=["function-wide SSA alpha-renaming","four empty LF records"],
        frozen_source_edited=False,compiler_qualification_changed=False,
        native_compiler_executions=0,native_target_executions=0,guest_executions=0,
        source_only=True,default_profile_changed=False,full_linux_acceptance="HOLD")
    write_json(output/"report.json",report)
    verify(output/"report.json")
    return report


def verify(path):
    before=alpha.identity(path)
    report=json.loads(Path(path).read_bytes())
    alpha.require(report["schema"]==SCHEMA and report["status"]=="ADMITTED_INPUT",
                  "Expected admitted compiler-input report")
    raw=read_receipt(report["source"])
    alpha.require(len(raw)==alpha.SOURCE_BYTES and alpha.sha(raw)==alpha.SOURCE_SHA256 and
                  read_receipt(report["original"])==raw,"Original frozen bytes differ")
    renamed,ssa=alpha.normalize(raw.decode("ascii"))
    compiler_input,spaces=remove_empty_lines(renamed)
    alpha.require(read_receipt(report["alpha"])==renamed.encode() and
                  read_receipt(report["compiler_input"])==compiler_input.encode(),
                  "Compiler input differs from actual admission")
    alpha.require(json.loads(read_receipt(report["ssa_proof"]))==ssa and
                  json.loads(read_receipt(report["whitespace_proof"]))==spaces,
                  "Admission proof or inverse changed")
    current=dict(alpha=Path(alpha.__file__).resolve(),admission=Path(__file__).resolve())
    alpha.require(set(report["tools"])==set(report["tool_snapshots"])==set(current),
                  "Admission tool inventory changed")
    for name,path in current.items():
        original=read_receipt(report["tools"][name])
        alpha.require(original==path.read_bytes()==read_receipt(report["tool_snapshots"][name]),
                      "Admission tool bytes differ")
    alpha.require((report["functions"],report["exports"],report["ssa_definitions"])==
                  (ssa["functions"],ssa["exports"],ssa["ssa_definitions"]),
                  "Admission inventory differs")
    alpha.require(report["separately_recorded_stages"]==
                  ["function-wide SSA alpha-renaming","four empty LF records"],
                  "Admission stages changed")
    alpha.require(report["source_only"] is True and
                  report["native_compiler_executions"]==report["native_target_executions"]==
                  report["guest_executions"]==0 and report["frozen_source_edited"] is False and
                  report["compiler_qualification_changed"] is False and
                  report["default_profile_changed"] is False and report["full_linux_acceptance"]=="HOLD",
                  "Unsupported admission scope")
    alpha.require(alpha.identity(before["path"])==before,"Admission report changed during readback")
    return report


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-report",type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        alpha.require(not args.source and not args.output,"Conflicting admission arguments")
        report=verify(args.verify_report)
    else:
        alpha.require(args.source and args.output,"Explicit source and fresh output are required")
        report=prepare(args.source,args.output)
    print(json.dumps({k:report[k] for k in ("status","source","compiler_input","functions",
        "exports","ssa_definitions","separately_recorded_stages","native_compiler_executions",
        "native_target_executions","guest_executions")},sort_keys=True))


if __name__=="__main__":
    main()
