#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay saved reciprocal arithmetic; only four precisely bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_reciprocal_div_v1_native as acquisition
SCHEMA="heptakernel.linux-reciprocal-div-replay.v1"

def malformed_controls(report):
    """Reject changed retained facts without compiler, library or subject execution."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        ordinary_text=stream.read()
    with acquisition.gzip.open(report["pipeline_journal"]["path"],"rt",encoding="utf-8") as stream:
        pipeline_text=stream.read()
    with acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:
        event_text=stream.read()
    ordinary_lines=ordinary_text.splitlines(keepends=True)
    pipeline_lines=pipeline_text.splitlines(keepends=True)
    event_lines=event_text.splitlines(keepends=True)
    original=acquisition.strict(ordinary_lines[0]);case=acquisition.catalog.cases()[0]
    public=acquisition.public_case(case);controls=[]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def changed(label,edit):
        row=copy.deepcopy(original);edit(row)
        run(label,row,lambda value:acquisition.verify_observation(value,0,case))
    changed("HIA-return",lambda r:r.update(result=r["result"]^1))
    changed("original-C-return",lambda r:r["linux"].update(result=r["linux"]["result"]^1))
    def both(row):
        row["result"]^=1;row["linux"]["result"]^=1
    changed("both-returns-versus-independent-model",both)
    changed("raw-argument-low-bit",lambda r:r["arguments"].__setitem__(0,r["arguments"][0]^1))
    changed("raw-argument-high32",lambda r:r["arguments"].__setitem__(0,r["arguments"][0]^(1<<32)))
    changed("case-index",lambda r:r.update(index=r["index"]+1))
    changed("case-id",lambda r:r.update(id=r["id"]+"-altered"))
    changed("case-family",lambda r:r.update(family=r["family"]+"-altered"))
    changed("independent-result",lambda r:r.update(model=r["model"]^1))
    changed("missing-C-result",lambda r:r.update(linux=None))
    changed("missing-HIA-result",lambda r:r.pop("result"))
    changed("unexpected-field",lambda r:r.update(unobserved_guard=True))
    changed("Boolean-is-not-integer",lambda r:r.update(result=bool(r["result"])))
    changed("float-is-not-integer",lambda r:r.update(result=float(r["result"])))
    changed("u64-result-overflow",lambda r:r.update(result=1<<64))
    changed("negative-result",lambda r:r.update(result=-1))
    changed("HIA-export",lambda r:r.update(export=next(name for name in acquisition.EXPORTS if name!=r["export"])))
    changed("C-export",lambda r:r.update(oracle_entry="not-an-original-wrapper"))
    changed("raw-argument-arity",lambda r:r["arguments"].append(0))
    changed("C-original-entry-count",lambda r:r["linux"].update(original_entries=r["linux"]["original_entries"]^1))
    changed("C-WARN-request-count",lambda r:r["linux"].update(warning_requests=1))
    changed("C-getter-observation-word",lambda r:r["linux"].update(observations=r["linux"]["observations"]^1))
    def coherent_entry(row):
        row["linux"].update(acquisition.linux_observation(row["linux"]["result"],
                                                        row["linux"]["observations"]^1))
    changed("C-coherent-getter-entry-versus-domain",coherent_entry)
    def coherent_warning(row):
        row["linux"].update(acquisition.linux_observation(row["linux"]["result"],
                                                        row["linux"]["observations"]^(1<<32)))
    changed("C-coherent-getter-WARN-versus-domain",coherent_warning)
    original_pair=[acquisition.strict(raw) for raw in event_lines[:2]]
    def event_change(label,edit):
        rows=copy.deepcopy(original_pair);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in value))
            acquisition.verify_event_pair(stream,"ordinary-HIA",0,public["export"],
                                           public["arguments"],acquisition.model(case))
        run(label,rows,check)
    event_change("actual-event-result",lambda r:r[1].update(result=r[1]["result"]^1))
    event_change("actual-event-raw-high32",lambda r:r[0]["arguments"].__setitem__(0,r[0]["arguments"][0]^(1<<32)))
    event_change("actual-event-entry",lambda r:r[0].update(entry="incorrect-entry"))
    event_change("actual-event-phase",lambda r:r[0].update(phase="ordinary-wrapper"))
    event_change("actual-event-order",lambda r:r.reverse())
    event_change("missing-return-event",lambda r:r.pop())
    original_triplet=[acquisition.strict(raw) for raw in event_lines[:6]]
    def triplet_change(label,edit):
        rows=copy.deepcopy(original_triplet);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in value))
            acquisition.verify_triplet_events(stream,"ordinary",0,public["export"],public["arguments"],
                                              public["arguments"],original["result"],original["linux"])
        run(label,rows,check)
    triplet_change("getter-before-wrapper",lambda r:r.__setitem__(slice(2,6),r[4:6]+r[2:4]))
    triplet_change("getter-event-word",lambda r:r[5].update(result=r[5]["result"]^1))
    triplet_change("getter-nonempty-arguments",lambda r:r[4]["arguments"].append(0))
    def altered_lines(lines,mode):
        if mode=="missing":return "".join(lines[1:])
        if mode=="extra":return "".join(lines+lines[:1])
        if mode=="swap":return "".join([lines[1],lines[0],*lines[2:]])
        raise ValueError("Unknown record mutation")
    for mode in ("missing","extra","swap"):
        run("ordinary-"+mode+"-row",dict(mutation=mode),
            lambda _,mode=mode:acquisition.verify_ordinary_records(
                io.StringIO(altered_lines(ordinary_lines,mode)),io.StringIO(event_text)))
    pipeline_original=acquisition.strict(pipeline_lines[0])
    pipeline_case=acquisition.catalog.pipeline_cases()[0]
    def pipeline_change(label,edit):
        row=copy.deepcopy(pipeline_original);edit(row)
        run(label,row,lambda value:acquisition.verify_pipeline_observation(value,0,pipeline_case))
    pipeline_change("pipeline-HIA-builder-return",lambda r:r["builder"].update(result=r["builder"]["result"]^1))
    pipeline_change("pipeline-C-builder-return",lambda r:r["builder"]["linux"].update(
        result=r["builder"]["linux"]["result"]^1))
    pipeline_change("pipeline-HIA-handoff-argument",lambda r:r["divide"]["arguments"].__setitem__(
        1,r["divide"]["arguments"][1]^1))
    pipeline_change("pipeline-C-handoff-argument",lambda r:r["divide"]["oracle_arguments"].__setitem__(
        1,r["divide"]["oracle_arguments"][1]^1))
    def coherent_descriptor(row):
        row["builder"]["result"]^=1;row["builder"]["linux"]["result"]^=1
        row["divide"]["arguments"][1]=row["builder"]["result"]
        row["divide"]["oracle_arguments"][1]=row["builder"]["linux"]["result"]
    pipeline_change("pipeline-coherent-wrong-descriptor-with-unchanged-quotient",coherent_descriptor)
    pipeline_change("pipeline-HIA-quotient",lambda r:r["divide"].update(result=r["divide"]["result"]^1))
    pipeline_change("pipeline-C-quotient",lambda r:r["divide"]["linux"].update(
        result=r["divide"]["linux"]["result"]^1))
    def coherent_quotient(row):
        row["divide"]["result"]^=1;row["divide"]["linux"]["result"]^=1
    pipeline_change("pipeline-both-quotients-versus-direct-division",coherent_quotient)
    pipeline_change("pipeline-raw-dividend-high32",lambda r:r.update(raw_dividend=r["raw_dividend"]^(1<<32)))
    pipeline_change("pipeline-raw-divisor-high32",lambda r:r.update(raw_divisor=r["raw_divisor"]^(1<<32)))
    pipeline_change("pipeline-index",lambda r:r.update(index=r["index"]+1))
    pipeline_change("pipeline-id",lambda r:r.update(id=r["id"]+"-altered"))
    pipeline_change("pipeline-family",lambda r:r.update(family=r["family"]+"-altered"))
    pipeline_change("pipeline-independent-descriptor",lambda r:r["model"].update(descriptor=r["model"]["descriptor"]^1))
    pipeline_change("pipeline-independent-quotient",lambda r:r["model"].update(quotient=r["model"]["quotient"]^1))
    pipeline_change("pipeline-builder-original-entry",lambda r:r["builder"]["linux"].update(original_entries=0))
    def pipeline_warning(row):
        actual=row["divide"]["linux"]
        actual.update(acquisition.linux_observation(actual["result"],actual["observations"]^(1<<32)))
    pipeline_change("pipeline-divide-WARN-observation",pipeline_warning)
    def swap_stages(row):
        row["builder"],row["divide"]=row["divide"],row["builder"]
    pipeline_change("pipeline-stage-order",swap_stages)
    start=6*report["ordinary_calls"]
    pipeline_event_text="".join(event_lines[start:])
    for mode in ("missing","extra","swap"):
        run("pipeline-"+mode+"-row",dict(mutation=mode),
            lambda _,mode=mode:acquisition.verify_pipeline_records(
                io.StringIO(altered_lines(pipeline_lines,mode)),io.StringIO(pipeline_event_text)))
    pipeline_events=[acquisition.strict(raw) for raw in event_lines[start:start+12]]
    def pipeline_event_change(label,edit):
        rows=copy.deepcopy(pipeline_events);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in value))
            for stage,phase in (("builder","pipeline-builder"),("divide","pipeline-divide")):
                actual=pipeline_original[stage]
                acquisition.verify_triplet_events(
                    stream,phase,0,actual["export"],actual["arguments"],actual["oracle_arguments"],
                    actual["result"],actual["linux"])
        run(label,rows,check)
    pipeline_event_change("pipeline-HIA-actual-argument-event",lambda r:r[6]["arguments"].__setitem__(
        1,r[6]["arguments"][1]^1))
    pipeline_event_change("pipeline-C-actual-argument-event",lambda r:r[8]["arguments"].__setitem__(
        1,r[8]["arguments"][1]^1))
    pipeline_event_change("pipeline-builder-getter-event",lambda r:r[5].update(result=r[5]["result"]^1))
    pipeline_event_change("pipeline-call-phase-order",lambda r:r.__setitem__(slice(None),r[6:]+r[:6]))
    original_control=acquisition.strict(Path(report["controls"][0]["observation"]["path"]).read_bytes())
    control_case=acquisition.catalog.controls()[0]
    for label,edit in (
        ("incorrect-implementation-discrepancy",lambda r:r.update(discrepancy_detected=False)),
        ("incorrect-implementation-claimed-correct",lambda r:r.update(result=r["model"])),
        ("incorrect-implementation-label",lambda r:r.update(variant="correct")),
        ("incorrect-implementation-C-return",lambda r:r["linux"].update(result=r["result"])),
    ):
        row=copy.deepcopy(original_control);edit(row)
        run(label,row,lambda value:acquisition.verify_control_observation(value,0,control_case))
    build=acquisition.strict(Path(report["build_report"]["path"]).read_bytes())
    for label,key in (("loaded-HIA-before","before"),("loaded-HIA-after","after"),("loaded-HIA-library","library")):
        row=copy.deepcopy(report["loaded_subject"]);row[key]["sha256"]="0"*64
        run(label,row,lambda value:acquisition.verify_load(value,build))
    for label,key in (("loaded-C-before","before"),("loaded-C-after","after")):
        row=copy.deepcopy(report["loaded_linux"]);row[key]["sha256"]="0"*64
        run(label,row,lambda value:acquisition.verify_load(value,report["linux_reference"]))
    row=copy.deepcopy(report["build_report"]);row["sha256"]="0"*64
    run("build-report-identity",row,lambda value:acquisition.verify_build_reference(
        value,acquisition.contract()["exports"],acquisition.identity(acquisition.author.SOURCE)))
    row=copy.deepcopy(report["linux_reference"]);row["argv"][-1]+="-changed"
    run("original-C-compile-command",row,acquisition.verify_reference)
    source_name=str(acquisition.author.SOURCE.relative_to(acquisition.ROOT))
    for label,edit in (
        ("source-identity",lambda r:r["inputs"][source_name].update(sha256="0"*64)),
        ("source-closure-missing-entry",lambda r:r["inputs"].pop(source_name)),
        ("source-relative-path-traversal",lambda r:r["inputs"].update({"../outside":r["inputs"][source_name]})),
    ):
        row=dict(output=report["output"],inputs=copy.deepcopy(report["inputs"]));edit(row)
        run(label,row,acquisition.verify_inputs)
    acquisition.same(len(controls),75,"Malformed control count differs")
    return controls

def replay(report_path,output):
    output.mkdir(parents=True,exist_ok=False)
    report=acquisition.strict(report_path.read_bytes())
    decoder=acquisition.native.trusted_decoder()
    decoder_path=Path(decoder["path"]).resolve()
    builds=[acquisition.strict(Path(report["build_report"]["path"]).read_bytes())]
    builds.extend(acquisition.strict(Path(row["build"]["path"]).read_bytes()) for row in report["controls"])
    acquisition.same(len(builds),4,"Exactly the original and three incorrect builds are required")
    allowed=[]
    for build in builds:
        acquisition.same(build["decoder"],decoder,"Static decoder identity differs")
        raw=Path(build["library"]["path"]).read_bytes()
        section=acquisition.native.elf(raw)["sections"][".text"]
        allowed.append(dict(address=section["address"],bytes=len(section["data"]),
                            sha256=acquisition.native.sha(section["data"])))
    observations=dict(decoder_processes=[],decoder_posix_spawns=[],decoder_inputs=[],
                      blocked_execution_probes=[])
    state=dict(pending=None,reads=set(),record_reads=True)
    def decoder_command(executable,argv):
        command=list(argv)
        if Path(executable).resolve()!=decoder_path or not command or Path(command[0]).resolve()!=decoder_path:
            raise PermissionError("Saved replay allows only the pinned static decoder")
        fixed=["-D","-z","-w","-b","binary","-m","i386:x86-64","-M","intel","--insn-width=16"]
        if len(command)!=13 or command[1:11]!=fixed:
            raise PermissionError("Static decoder options differ")
        if not command[11].startswith("--adjust-vma=") or not command[11][13:].isdigit():
            raise PermissionError("Static decoder base differs")
        path=Path(command[12])
        if not path.is_absolute() or path.name!="text.bin" or not path.is_file():
            raise PermissionError("Static decoder input differs")
        raw=path.read_bytes()
        actual=dict(address=int(command[11][13:]),bytes=len(raw),sha256=acquisition.native.sha(raw))
        if actual not in allowed:
            raise PermissionError("Static decoder bytes are not one of the four saved libraries")
        return command,actual
    def hook(event,args):
        if event=="open" and state["record_reads"]:
            path=args[0];mode=args[1]
            if isinstance(path,(str,bytes)) and (mode is None or "r" in mode or "+" in mode):
                state["reads"].add(os.fsdecode(path))
        if event=="subprocess.Popen":
            command,actual=decoder_command(args[0],args[1])
            if state["pending"] is not None:
                raise PermissionError("Previous decoder subprocess has no paired spawn")
            acquisition.same(acquisition.identity(decoder_path),decoder,"Static decoder changed")
            observations["decoder_processes"].append(command)
            observations["decoder_inputs"].append(actual)
            state["pending"]=command
        elif event=="os.posix_spawn":
            command,actual=decoder_command(args[0],args[1])
            if state["pending"]!=command:
                raise PermissionError("Unpaired static decoder spawn")
            acquisition.same(acquisition.identity(decoder_path),decoder,"Static decoder changed before spawn")
            observations["decoder_posix_spawns"].append(command)
            state["pending"]=None
        elif event.startswith("os.exec") or event.startswith("os.spawn") or event in ("os.system","os.fork","os.forkpty"):
            raise PermissionError("Saved replay blocks target process execution")
        elif event in ("ctypes.dlopen","ctypes.dlsym","ctypes.call_function","ctypes.call_method"):
            raise PermissionError("Saved replay blocks native target loading and invocation")
    sys.addaudithook(hook)
    try:
        probes=(
          ("target-library",lambda:C.CDLL("never-load-reciprocal-div-replay.so")),
          ("subprocess-target",lambda:subprocess.run([sys.executable,"-c","raise SystemExit(99)"],check=False)),
          ("direct-spawn-target",lambda:os.posix_spawn(sys.executable,[sys.executable,"-c","raise SystemExit(99)"],{})),
          ("wrong-decoder-options",lambda:subprocess.run([str(decoder_path),"--version"],check=False)),
        )
        for label,probe in probes:
            try:probe()
            except PermissionError:observations["blocked_execution_probes"].append(label)
            else:raise ValueError("Execution blocker did not reject "+label)
        result=acquisition.verify_report(report)
        controls=malformed_controls(report)
        acquisition.same(observations["blocked_execution_probes"],[label for label,_ in probes],"Missing refusal probes")
        acquisition.same(len(observations["decoder_processes"]),4,"Unexpected decoder count")
        acquisition.same(observations["decoder_posix_spawns"],observations["decoder_processes"],
                         "The Python 3.14 profile requires one exact paired spawn per decoder")
        acquisition.same(observations["decoder_inputs"],allowed,"Static build decode order changed")
        acquisition.same(state["pending"],None,"Unpaired decoder remains")
        state["record_reads"]=False
        retained_reads={}
        ephemeral=[]
        for name in sorted(state["reads"]):
            path=Path(name)
            if path.is_file():
                resolved=path.resolve()
                retained_reads[str(resolved)]=acquisition.identity(resolved)
            else:ephemeral.append(name)
        acquisition.saved(output/"malformed-record-controls.json",controls)
        result.update(schema=SCHEMA,input=acquisition.identity(report_path),
                      verifier=acquisition.identity(acquisition.__file__),
                      replay_driver=acquisition.identity(__file__),decoder=decoder,
                      execution_guard=observations,scope=acquisition.SCOPE,
                      malformed_record_rejections=len(controls),
                      malformed_controls=acquisition.identity(output/"malformed-record-controls.json"),
                      read_inputs=retained_reads,ephemeral_read_paths=ephemeral)
    except BaseException as error:
        state["record_reads"]=False
        result=dict(schema=SCHEMA,status="FAIL",error=repr(error),
                    input=acquisition.identity(report_path),
                    verifier=acquisition.identity(acquisition.__file__),
                    replay_driver=acquisition.identity(__file__),decoder=decoder,
                    execution_guard=observations,scope=acquisition.SCOPE)
        raise
    finally:acquisition.saved(output/"report.json",result)
    print(acquisition.encoded({k:v for k,v in result.items()
          if k not in ("execution_guard","input","scope","verifier","replay_driver","decoder",
                       "read_inputs","ephemeral_read_paths")}))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    replay(args.report.resolve(),args.output.resolve())
if __name__=="__main__":main()
