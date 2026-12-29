#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read saved scalar int_log evidence; only four precisely bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_int_log_v1_native as acquisition

SCHEMA="heptakernel.linux-int-log-replay.v1"
def malformed_controls(report):
    """Exercise public validators on altered saved observations, without execution."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        original=acquisition.strict(stream.readline())
    case=next(iter(acquisition.catalog.cases()));controls=[]
    public=acquisition.public_case(case)
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def changed(label,edit):
        row=copy.deepcopy(original);edit(row)
        run(label,row,lambda value:acquisition.verify_observation(value,0,case))
    changed("HIA-packed-result",lambda r:r.update(result=r["result"]^1))
    changed("Linux-packed-result",lambda r:r["linux"].update(result=r["linux"]["result"]^1))
    def both(row):
        row.update(acquisition.returned(row["result"]^1))
        row["linux"].update(acquisition.returned(row["linux"]["result"]^1))
    changed("both-coherent-results-versus-independent-model",both)
    changed("raw-value-high32",lambda r:r.update(raw_value=r["raw_value"]^(1<<32)))
    changed("raw-value-low32",lambda r:r.update(raw_value=r["raw_value"]^1))
    changed("case-index",lambda r:r.update(index=r["index"]+1))
    changed("case-id",lambda r:r.update(id=r["id"]+"-altered"))
    changed("case-family",lambda r:r.update(family=r["family"]+"-altered"))
    changed("stored-independent-result",lambda r:r.update(model=r["model"]^1))
    changed("missing-C-result",lambda r:r.update(linux=None))
    changed("missing-HIA-result",lambda r:r.pop("result"))
    changed("unexpected-field",lambda r:r.update(unobserved_guard=True))
    changed("Boolean-result-is-not-integer",lambda r:r.update(result=bool(r["result"])))
    changed("float-result-is-not-integer",lambda r:r.update(result=float(r["result"])))
    changed("u64-result-overflow",lambda r:r.update(result=1<<64))
    changed("negative-result",lambda r:r.update(result=-1))
    changed("HIA-numeric-word",lambda r:r.update(numeric_result=r["numeric_result"]^1))
    changed("HIA-warning-count",lambda r:r.update(warning_count=r["warning_count"]^1))
    changed("C-numeric-word",lambda r:r["linux"].update(numeric_result=r["linux"]["numeric_result"]^1))
    changed("C-warning-count",lambda r:r["linux"].update(warning_count=r["linux"]["warning_count"]^1))
    def both_warnings(row):
        row.update(acquisition.returned(row["result"]^(1<<32)))
        row["linux"].update(acquisition.returned(row["linux"]["result"]^(1<<32)))
    changed("both-coherent-warning-words-versus-contract",both_warnings)
    def other_mode(row):
        function=next(name for name in acquisition.MODES if name!=row["function"])
        row.update(function=function,export=acquisition.EXPORT_MAP[function],
                   oracle_entry=acquisition.ORACLE_MAP[function])
    changed("mode-and-both-symbols",other_mode)
    changed("HIA-export-binding",lambda r:r.update(export="wrong-HIA-export"))
    changed("C-export-binding",lambda r:r.update(oracle_entry="wrong-C-export"))
    with acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        original_attempt=acquisition.strict(events.readline())
        original_return=acquisition.strict(events.readline())
    def event_change(label,edit):
        rows=copy.deepcopy([original_attempt,original_return]);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(r)+"\n" for r in value))
            acquisition.verify_event_pair(stream,"ordinary-HIA",0,public["export"],
                                           [case["raw_value"]],acquisition.model(case))
        run(label,rows,check)
    event_change("actual-event-result",lambda r:r[1].update(result=r[1]["result"]^1))
    event_change("actual-event-raw-high32",lambda r:r[0]["arguments"].__setitem__(0,r[0]["arguments"][0]^(1<<32)))
    event_change("actual-event-entry",lambda r:r[0].update(entry="incorrect-entry"))
    event_change("actual-event-phase",lambda r:r[0].update(phase="ordinary-Linux"))
    event_change("actual-event-order",lambda r:r.reverse())
    event_change("missing-return-event",lambda r:r.pop())
    def stream_check(mode):
        with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as source, \
             acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
            raw=source.read();lines=raw.splitlines(keepends=True)
            altered="".join(lines[1:]) if mode=="missing" else raw+lines[0]
            acquisition.verify_ordinary_records(io.StringIO(altered),events)
    run("missing-observation-row",{"mutation":"drop-first"},lambda _:stream_check("missing"))
    run("extra-observation-row",{"mutation":"append-first"},lambda _:stream_check("extra"))
    original_control=acquisition.strict(Path(report["controls"][0]["observation"]["path"]).read_bytes())
    control_case=list(acquisition.catalog.controls())[0]
    for label,edit in (
        ("incorrect-implementation-discrepancy",lambda r:r.update(discrepancy_detected=False)),
        ("incorrect-implementation-claimed-correct",lambda r:r.update(acquisition.returned(r["model"]))),
        ("incorrect-implementation-label",lambda r:r.update(variant="correct")),
        ("incorrect-implementation-C-return",lambda r:r["linux"].update(acquisition.returned(r["result"]))),
    ):
        row=copy.deepcopy(original_control);edit(row)
        run(label,row,lambda value:acquisition.verify_control_observation(value,0,control_case))
    build=acquisition.strict(Path(report["build_report"]["path"]).read_bytes())
    for label,key in (("loaded-text-before","before"),("loaded-text-after","after"),("loaded-library","library")):
        row=copy.deepcopy(report["loaded_subject"]);row[key]["sha256"]="0"*64
        run(label,row,lambda value:acquisition.verify_load(value,build))
    row=copy.deepcopy(report["build_report"]);row["sha256"]="0"*64
    run("build-report-identity",row,
        lambda value:acquisition.verify_build_reference(value,acquisition.contract()["exports"],
                                                        acquisition.identity(acquisition.author.SOURCE)))
    for label,key in (("loaded-C-table-before","before"),("loaded-C-table-after","after")):
        row=copy.deepcopy(report["loaded_linux_table"]);row[key]["sha256"]="0"*64
        run(label,row,lambda value:acquisition.verify_constant_load(value,report["linux_reference"]))
    row=copy.deepcopy(report["loaded_linux_table"]);row["symbol"]="not-the-original-table"
    run("loaded-C-table-symbol",row,
        lambda value:acquisition.verify_constant_load(value,report["linux_reference"]))
    row=copy.deepcopy(report["linux_reference"]);row["argv"][-1]+="-changed"
    run("original-C-compile-command",row,acquisition.verify_reference)
    acquisition.same(len(controls),44,"Malformed control count differs")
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
          ("target-library",lambda:C.CDLL("never-load-int-log-replay.so")),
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
