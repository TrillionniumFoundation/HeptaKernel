#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read saved mutable-view rational evidence; only four precisely bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_rational_v1_native as acquisition

SCHEMA="heptakernel.linux-rational-replay.v1"

def malformed_controls(report):
    """Change saved observations and exercise the same pure validators."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        journal_text=stream.read()
    lines=journal_text.splitlines(keepends=True);original=acquisition.strict(lines[0])
    schedule=acquisition.ordinary_schedule();spec=schedule[0];before=acquisition.initial_root(spec)
    controls=[]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError,IndexError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def changed(label,edit):
        row=copy.deepcopy(original);edit(row)
        run(label,row,lambda value:acquisition.verify_observation(value,0,spec,before))
    def hex_byte(row,key,at):
        raw=bytearray.fromhex(row[key]);raw[at]^=1;row[key]=raw.hex()
    def wrong_pair(row,role):
        side=row[role];side["pair"][0]^=1
        at=32+spec["alignment"]+spec["offset"]
        raw=bytearray.fromhex(side["after_hex"])
        raw[at:at+16]=acquisition.struct.pack("<QQ",*side["pair"])
        side["after_hex"]=raw.hex()
    changed("HIA-status",lambda r:r["subject"].update(result=1))
    changed("C-wrapper-status",lambda r:r["linux"].update(result=1))
    changed("HIA-pair",lambda r:r["subject"]["pair"].__setitem__(0,r["subject"]["pair"][0]^1))
    changed("C-pair",lambda r:r["linux"]["pair"].__setitem__(1,r["linux"]["pair"][1]^1))
    changed("both-coherent-wrong-pairs-versus-Python-model",
            lambda r:(wrong_pair(r,"subject"),wrong_pair(r,"linux")))
    for field in acquisition.CASE_KEYS[2:]:
        changed("full-u64-argument-high-bit-"+field,
                lambda r,field=field:r["specification"]["case"].update({field:r["specification"]["case"][field]^(1<<63)}))
    changed("declared-view-length",lambda r:r["specification"].update(length=r["specification"]["length"]+1))
    changed("prefix-offset",lambda r:r["specification"].update(offset=r["specification"]["offset"]+1))
    changed("scheduled-alignment",lambda r:r["specification"].update(alignment=(r["specification"]["alignment"]+1)%8))
    changed("case-index",lambda r:r.update(index=1))
    changed("case-id",lambda r:r["specification"]["case"].update(id="changed"))
    changed("case-family",lambda r:r["specification"]["case"].update(family="changed"))
    changed("stored-model",lambda r:r["model"]["pair"].__setitem__(0,r["model"]["pair"][0]^1))
    changed("original-algorithm-entry-count",lambda r:r["linux"].update(original_entries=0))
    changed("getter-observation-Boolean",lambda r:r["linux"].update(original_entries=True))
    changed("missing-C-result",lambda r:r.update(linux=None))
    changed("unexpected-field",lambda r:r.update(unobserved_guard=True))
    changed("Boolean-status",lambda r:r["subject"].update(result=False))
    changed("float-status",lambda r:r["subject"].update(result=0.0))
    changed("u64-status-overflow",lambda r:r["subject"].update(result=1<<64))
    changed("negative-status",lambda r:r["subject"].update(result=-1))
    for role in ("subject","linux"):
        changed(role+"-before-guard",lambda r,role=role:hex_byte(r[role],"before_hex",0))
        changed(role+"-after-prefix-guard",lambda r,role=role:hex_byte(r[role],"after_hex",0))
        changed(role+"-after-view-suffix",lambda r,role=role:hex_byte(
            r[role],"after_hex",32+spec["alignment"]+spec["offset"]+16))
        changed(role+"-after-tail-guard",lambda r,role=role:hex_byte(r[role],"after_hex",-1))
    changed("view-address-offset-binding",lambda r:r["subject"].update(view_address=r["subject"]["view_address"]+1))
    changed("owner-address-alias",lambda r:r["linux"].update(root_address=r["subject"]["root_address"]))
    refused_index=next(i for i,s in enumerate(schedule) if s["kind"]=="short-shape")
    refused=acquisition.strict(lines[refused_index]);refused_spec=schedule[refused_index]
    for label,edit in (
        ("refusal-claims-original-entry",lambda r:r["linux"].update(original_entries=1)),
        ("refusal-writes-output",lambda r:hex_byte(r["subject"],"after_hex",32+refused_spec["alignment"]+refused_spec["offset"])),
    ):
        row=copy.deepcopy(refused);edit(row)
        run(label,row,lambda value:acquisition.verify_observation(value,refused_index,refused_spec,
                                                                 acquisition.initial_root(refused_spec)))
    with acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:
        event_text=stream.read()
    event_lines=event_text.splitlines(keepends=True)
    pair=[acquisition.strict(value) for value in event_lines[:2]]
    def event_changed(label,edit):
        rows=copy.deepcopy(pair);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(r)+"\n" for r in value))
            acquisition.verify_event_pair(stream,"ordinary-HIA",0,acquisition.EXPORT,
                acquisition.arguments(spec,original["subject"]["view_address"]),original["subject"]["result"])
        run(label,rows,check)
    event_changed("actual-event-result",lambda r:r[1].update(result=1))
    event_changed("actual-event-full-u64-input",lambda r:r[0]["arguments"].__setitem__(2,r[0]["arguments"][2]^(1<<63)))
    event_changed("actual-event-symbol",lambda r:r[0].update(entry="wrong-entry"))
    event_changed("actual-event-order",lambda r:r.reverse())
    event_changed("missing-actual-return",lambda r:r.pop())
    getter=[acquisition.strict(value) for value in event_lines[4:6]]
    getter[1]["result"]=0
    run("getter-event-count",getter,lambda rows:acquisition.verify_event_pair(
        io.StringIO("".join(acquisition.encoded(r)+"\n" for r in rows)),
        "ordinary-getter",0,acquisition.GETTER_EXPORT,[],1))
    def altered_stream(text):
        acquisition.verify_ordinary_records(io.StringIO(text),io.StringIO(event_text))
    run("missing-observation-row",{"mutation":"drop-first"},lambda _:altered_stream("".join(lines[1:])))
    run("extra-observation-row",{"mutation":"append-first"},lambda _:altered_stream(journal_text+lines[0]))
    recovery_index=next(i for i,s in enumerate(schedule) if s["kind"]=="recovery" and s["allocation_step"]==1)
    for label,edit in (
        ("same-allocation-address-discontinuity",lambda r:r["subject"].update(
            root_address=r["subject"]["root_address"]+8,view_address=r["subject"]["view_address"]+8)),
        ("same-allocation-before-discontinuity",lambda r:hex_byte(r["subject"],"before_hex",35)),
    ):
        altered=list(lines);row=acquisition.strict(altered[recovery_index]);edit(row)
        altered[recovery_index]=acquisition.encoded(row)+"\n"
        run(label,{"index":recovery_index,"record":row},lambda _,altered=altered:altered_stream("".join(altered)))

    high_index=next(i for i,s in enumerate(schedule) if s["kind"]=="raw-high-shape")
    row=acquisition.strict(lines[high_index]);row["specification"]["view_contract"]="owned-resident"
    run("raw-high-refusal-misreported-owned-view",row,
        lambda value:acquisition.verify_observation(value,high_index,schedule[high_index],
                                                     acquisition.initial_root(schedule[high_index])))
    protected_specs=acquisition.protected_schedule()
    with acquisition.gzip.open(report["protected"]["trace"]["path"],"rt",encoding="utf-8") as stream:
        protected_rows=[acquisition.strict(line) for line in stream]
    for label,index,edit in (
        ("protected-invalid-status",0,lambda r:r["subject"].update(result=0)),
        ("protected-real-mprotect-return",0,lambda r:r["subject"]["protection_returns"].__setitem__(0,1)),
        ("protected-resident-page-write-on-refusal",0,lambda r:hex_byte(r["subject"],"after_hex",0)),
        ("protected-inaccessible-pointer-offset",0,lambda r:r["specification"].update(logical_offset=0)),
        ("protected-refusal-original-entry",0,lambda r:r["linux"].update(original_entries=1)),
        ("protected-admitted-full-page-output",40,lambda r:hex_byte(r["subject"],"after_hex",-1)),
    ):
        row=copy.deepcopy(protected_rows[index]);edit(row)
        run(label,row,lambda value,index=index:acquisition.verify_protected_row(value,index,protected_specs[index]))
    original_control=acquisition.strict(Path(report["controls"][0]["observation"]["path"]).read_bytes())
    control_case=list(acquisition.catalog.controls())[0]
    for label,edit in (
        ("incorrect-discrepancy-hidden",lambda r:r.update(discrepancy_detected=False)),
        ("incorrect-pair-claimed-correct",lambda r:r["subject"].update(pair=r["model"]["pair"])),
        ("incorrect-variant-label",lambda r:r.update(variant="correct")),
        ("incorrect-C-also-wrong",lambda r:r["linux"].update(pair=r["subject"]["pair"])),
    ):
        row=copy.deepcopy(original_control);edit(row)
        run(label,row,lambda value:acquisition.verify_control_observation(value,0,control_case))
    build=acquisition.strict(Path(report["build_report"]["path"]).read_bytes())
    for label,key in (("loaded-text-before","before"),("loaded-text-after","after"),("loaded-library","library")):
        row=copy.deepcopy(report["loaded_subject"]);row[key]["sha256"]="0"*64
        run(label,row,lambda value:acquisition.verify_load(value,build))
    row=copy.deepcopy(report["build_report"]);row["sha256"]="0"*64
    run("build-report-identity",row,lambda value:acquisition.verify_build_reference(
        value,acquisition.contract()["exports"],acquisition.identity(acquisition.author.SOURCE)))
    row=copy.deepcopy(report["linux_reference"]);row["argv"][-1]+="-changed"
    run("original-C-compile-command",row,acquisition.verify_reference)
    acquisition.same(len(controls),62,"Malformed control count changed")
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
          ("target-library",lambda:C.CDLL("never-load-rational-replay.so")),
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
