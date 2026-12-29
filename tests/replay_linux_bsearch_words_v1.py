#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read saved bsearch evidence; only four precisely bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_bsearch_words_v1_native as acquisition

SCHEMA="heptakernel.linux-bsearch-words-replay.v1"
def malformed_controls(report):
    """Exercise the actual public record validators without mutating evidence."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        found=None
        for index,case in enumerate(acquisition.catalog.cases()):
            row=acquisition.strict(stream.readline())
            if row["model"]["result"] is None and row["linux"] is not None:
                found=(index,case,row);break
    acquisition.native.require(found is not None,"Missing positive observation")
    index,case,original=found
    controls=[]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def changed(label,edit):
        row=copy.deepcopy(original);edit(row)
        run(label,row,lambda value:acquisition.verify_observation(value,index,case))
    def flip(raw,at):
        data=bytearray.fromhex(raw);data[at]^=1;return bytes(data).hex()
    changed("HIA-result",lambda r:r.update(result=acquisition.catalog.NOT_FOUND))
    changed("Linux-result",lambda r:r["linux"].update(result=acquisition.catalog.NOT_FOUND))
    def both(r):
        r["result"]=acquisition.catalog.NOT_FOUND
        r["linux"]["result"]=acquisition.catalog.NOT_FOUND
    changed("both-results-outside-independent-range",both)
    changed("HIA-prefix-guard",lambda r:r.update(after_hex=flip(r["after_hex"],0)))
    changed("HIA-suffix-guard",lambda r:r.update(after_hex=flip(r["after_hex"],-1)))
    changed("Linux-readonly-root",lambda r:r["linux"].update(after_hex=flip(r["linux"]["after_hex"],32+case["alignment"])))
    changed("original-input-bytes",lambda r:r.update(before_hex=flip(r["before_hex"],32+case["alignment"])))
    changed("full-width-query-key",lambda r:r.update(key=r["key"]^(1<<32)))
    changed("declared-view-length",lambda r:r.update(length=r["length"]+1))
    changed("subrange-count",lambda r:r.update(count=r["count"]+1))
    changed("case-order",lambda r:r.update(index=r["index"]+1))
    changed("case-family",lambda r:r.update(label=r["label"]+"-altered"))
    changed("root-alignment",lambda r:r.update(address_mod8=(r["address_mod8"]+1)%8))
    changed("stored-independent-range",lambda r:r["model"].update(equal_range=[0,0]))
    changed("missing-Linux-observation",lambda r:r.update(linux=None))
    with acquisition.gzip.open(report["protected"]["trace"]["path"],"rt",encoding="utf-8") as stream:
        protected=acquisition.strict(stream.readline())
    protected_case=next(acquisition.catalog.guard_cases())
    def guard_change(label,edit):
        row=copy.deepcopy(protected);edit(row)
        run(label,row,lambda value:acquisition.verify_guard_row(value,0,protected_case))
    guard_change("protected-readable-prefix",lambda r:r["mapping"].update(after_hex=flip(r["mapping"]["after_hex"],0)))
    guard_change("protected-readonly-claim",lambda r:r.update(readonly=False))
    guard_change("protected-suffix-protection",lambda r:r["mapping"].update(suffix_prot_none=False))
    guard_change("protected-Linux-root",lambda r:r["linux"]["mapping"].update(after_hex=flip(r["linux"]["mapping"]["after_hex"],0)))
    control=report["controls"][0]
    observation=acquisition.strict(Path(control["observation"]["path"]).read_bytes())
    variant,name,items,key,wrong=acquisition.catalog.CONTROLS[0]
    control_case=acquisition.control_case(variant,name,items,key)
    mutation=copy.deepcopy(observation);mutation["discrepancy_detected"]=False
    run("incorrect-variant-discrepancy-claim",mutation,
        lambda value:acquisition.verify_control_observation(value,variant,control_case,wrong))
    acquisition.same(len(controls),20,"Malformed control count differs")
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
          ("target-library",lambda:C.CDLL("never-load-bsearch-replay.so")),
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
