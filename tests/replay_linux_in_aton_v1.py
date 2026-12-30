#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate saved readonly in_aton evidence; only four pinned static decodes may execute."""
from __future__ import annotations
import argparse,copy,ctypes as C,io,os
from pathlib import Path
import subprocess,sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_in_aton_v1_native as acquisition
SCHEMA="heptakernel.linux-in-aton-replay.v1"

def malformed_controls(report):
    """Corrupt retained data in memory; no source, journal or target is modified."""
    h=acquisition;m=h.memory;controls=[]
    with h.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:ordinary_text=stream.read()
    with h.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:event_text=stream.read()
    ordinary_lines=ordinary_text.splitlines(keepends=True);event_lines=event_text.splitlines(keepends=True)
    rows=[h.strict(line) for line in ordinary_lines];cases=h.ordinary_cases()
    original=next(row for row in rows if row["id"]=="canonical")
    index=original["index"];case=cases[index]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Malformed saved record accepted: "+label)
    def mutate(label,source,edit,verify):
        row=copy.deepcopy(source);edit(row)
        h.native.require(h.encoded(row)!=h.encoded(source),"No-op malformed control: "+label)
        run(label,row,verify)
    def changed(label,edit):
        mutate(label,original,edit,lambda row:h.verify_observation(row,index,case))
    def flip(text,index=0):
        raw=bytearray.fromhex(text);h.native.require(bool(raw),"Mutation needs a byte")
        raw[index]^=1;return raw.hex()
    def base(row):
        return {key:row[key] for key in ("result","source_after_hex","buffers")}
    def coherent_getter(row,mask):
        row["linux"]=h.linux_observation(base(row["linux"]),row["linux"]["observations"]^mask)
    changed("HIA-return",lambda r:r["hia"].update(result=r["hia"]["result"]^1))
    changed("C-return",lambda r:r["linux"].update(result=r["linux"]["result"]^1))
    changed("coherent-both-returns",lambda r:[r[side].update(result=r[side]["result"]^1) for side in ("hia","linux")])
    for side in ("hia","linux"):
        changed(side+"-readonly-postimage",lambda r,s=side:r[s].update(source_after_hex=flip(r[s]["source_after_hex"])))
    changed("model-return",lambda r:r["model"].update(return_code=r["model"]["return_code"]^1))
    changed("model-source",lambda r:r["model"].update(source_after_hex=flip(r["model"]["source_after_hex"])))
    changed("model-admission",lambda r:r["model"].update(original_entries=0))
    changed("source-first-byte",lambda r:r.update(source_hex=flip(r["source_hex"])))
    changed("source-last-byte",lambda r:r.update(source_hex=flip(r["source_hex"],-1)))
    changed("complete-source-size",lambda r:r.update(source_hex=r["source_hex"]+"00"))
    for key in ("source_length","source_offset"):
        changed("raw-u64-"+key,lambda r,k=key:r.update({k:r[k]^(1<<32)}))
    for key in ("id","family","export","classification","oracle_entry"):
        changed("case-"+key,lambda r,k=key:r.update({k:r[k]+"-changed"}))
    changed("index",lambda r:r.update(index=r["index"]+1))
    changed("missing-HIA",lambda r:r.pop("hia"));changed("missing-C",lambda r:r.pop("linux"))
    changed("unexpected-field",lambda r:r.update(unobserved_loads=[]))
    for label,value in (("bool",True),("float",1.0),("overflow",1<<64),("negative",-1)):
        changed("HIA-result-type-"+label,lambda r,v=value:r["hia"].update(result=v))
    changed("entry-count",lambda r:r["linux"].update(original_entries=0))
    changed("fixed-zero-upper-word",lambda r:r["linux"].update(observation_upper_word=1))
    changed("getter-word",lambda r:r["linux"].update(observations=0))
    changed("coherent-getter-admission",lambda r:coherent_getter(r,1))
    changed("coherent-getter-upper",lambda r:coherent_getter(r,1<<32))
    for key,value in (("address",0),("root_address",1),("allocation_bytes",1),("root_bytes",0),
                      ("root_offset",0),("role","wrong")):
        changed("allocation-"+key,lambda r,k=key,v=value:r["hia"]["buffers"]["before"]["source"].update({k:v}))
    changed("allocation-alignment",lambda r:r["hia"]["buffers"]["before"]["source"].update(
        alignment=r["hia"]["buffers"]["before"]["source"]["alignment"]^1))
    for side in ("hia","linux"):
        for when in ("before","after"):
            for offset,label in ((0,"left"),(-1,"right")):
                changed(side+"-"+when+"-"+label+"-guard",lambda r,s=side,w=when,o=offset:
                    r[s]["buffers"][w]["source"].update(bytes_hex=flip(r[s]["buffers"][w]["source"]["bytes_hex"],o)))
    def aliased(row):
        value=copy.deepcopy(row["hia"]["buffers"]["before"]["source"])
        row["linux"]["buffers"]["before"]["source"]["address"]=value["address"]
    changed("overlapping-reference-allocation",aliased)

    pair=[h.strict(raw) for raw in event_lines[6*index:6*index+2]]
    def check_pair(records):
        stream=io.StringIO("".join(h.encoded(row)+"\n" for row in records))
        target=original["hia"]
        h.verify_event_pair(stream,"ordinary-HIA",index,h.EXPORT,
            h.physical_arguments(case,target["buffers"]["before"]),target["result"],
            target["buffers"]["before"],target["buffers"]["after"])
        h.same(stream.read(),"","Trailing pair event")
    def event_change(label,edit):mutate(label,pair,edit,check_pair)
    event_change("event-result",lambda r:r[1].update(result=r[1]["result"]^(1<<32)))
    for position,label in ((0,"pointer"),(1,"raw-length")):
        event_change("event-"+label,lambda r,p=position:r[0]["arguments"].__setitem__(p,r[0]["arguments"][p]^(1<<32)))
    event_change("event-missing-word",lambda r:r[0]["arguments"].pop())
    event_change("event-extra-word",lambda r:r[0]["arguments"].append(0))
    event_change("event-entry",lambda r:r[0].update(entry="different"))
    event_change("event-phase",lambda r:r[0].update(phase="ordinary-wrapper"))
    event_change("event-before",lambda r:r[0]["buffers"]["source"].update(
        bytes_hex=flip(r[0]["buffers"]["source"]["bytes_hex"])))
    event_change("event-after",lambda r:r[1]["buffers"]["source"].update(
        bytes_hex=flip(r[1]["buffers"]["source"]["bytes_hex"])))
    event_change("event-order",lambda r:r.reverse())
    event_change("event-missing-return",lambda r:r.pop())
    event_change("event-extra-return",lambda r:r.append(copy.deepcopy(r[-1])))
    triplet=[h.strict(raw) for raw in event_lines[6*index:6*index+6]]
    def check_triplet(records):
        stream=io.StringIO("".join(h.encoded(row)+"\n" for row in records))
        h.verify_triplet_events(stream,"ordinary",index,case,original)
        h.same(stream.read(),"","Trailing triplet event")
    mutate("getter-before-wrapper",triplet,lambda r:r.__setitem__(slice(2,6),r[4:6]+r[2:4]),check_triplet)
    mutate("getter-event-result",triplet,lambda r:r[5].update(result=r[5]["result"]^1),check_triplet)
    mutate("getter-extra-argument",triplet,lambda r:r[4]["arguments"].append(0),check_triplet)
    mutate("getter-invented-buffer",triplet,lambda r:r[4].update(buffers={}),check_triplet)
    mutate("duplicate-wrapper-event",triplet,lambda r:r.insert(4,copy.deepcopy(r[2])),check_triplet)
    def altered(lines,mode):
        if mode=="missing":return "".join(lines[1:])
        if mode=="extra":return "".join(lines+lines[:1])
        if mode=="swap":return "".join([lines[1],lines[0],*lines[2:]])
        raise ValueError("Unknown line mutation")
    for mode in ("missing","extra","swap"):
        run("ordinary-"+mode,dict(mutation=mode),lambda _,mode=mode:
            h.verify_ordinary_records(io.StringIO(altered(ordinary_lines,mode)),io.StringIO(event_text)))
    tuples={};duplicate=None
    for row in rows:
        key=tuple(row[name] for name in h.CASE_FIELDS if name not in ("id","family"))
        if key in tuples:duplicate=row["index"];break
        tuples[key]=row["index"]
    h.native.require(duplicate is not None,"Frozen duplicate-argument witness disappeared")
    run("preserved-multiplicity",dict(removed_index=duplicate),lambda _:
        h.verify_ordinary_records(io.StringIO("".join(ordinary_lines[:duplicate]+ordinary_lines[duplicate+1:])),
                                  io.StringIO(event_text)))

    for ci,(record,spec) in enumerate(zip(report["controls"],h.control_cases(),strict=True)):
        original_control=h.strict(Path(record["observation"]["path"]).read_bytes())
        def check(row,ci=ci,spec=spec):h.verify_control_observation(row,ci,spec)
        for label,edit in (
            ("claimed-correct",lambda r:r["hia"].update(result=r["model"]["return_code"])),
            ("discrepancy-erased",lambda r:r.update(discrepancy_detected=False)),
            ("variant-relabelled",lambda r:r.update(variant="correct")),
            ("original-C-corrupted",lambda r:r["linux"].update(result=r["hia"]["result"]))):
            mutate("incorrect-"+str(ci)+"-"+label,original_control,edit,check)

    with h.gzip.open(report["owned_memory"]["reuse"]["path"],"rt",encoding="utf-8") as stream:
        reused=[h.strict(line) for line in stream]
    schedule=m.reuse_cases(h)
    for ri,row in enumerate(reused):
        previous=None if ri==0 else reused[ri-1];item=schedule[ri]
        def check(value,item=item,previous=previous,ri=ri):
            h.verify_observation(m._reuse_base(value),ri,item["case"],item["buffer_index"])
            m._verify_reuse_chain(h,item,value,previous)
        mutate("reuse-step-"+str(ri),row,lambda r:r.update(step=r["step"]+1),check)
        mutate("reuse-literal-"+str(ri),row,lambda r:r.update(literal_return=r["literal_return"]^1),check)
        if row["transition"] is not None:
            mutate("reuse-missing-update-"+str(ri),row,lambda r:r.update(transition=None),check)
            mutate("reuse-update-bytes-"+str(ri),row,lambda r:r["transition"]["requested_updates_hex"].update(
                source=flip(r["transition"]["requested_updates_hex"]["source"])),check)
            mutate("reuse-update-before-"+str(ri),row,lambda r:r["transition"]["hia"]["before"]["source"].update(
                bytes_hex=flip(r["transition"]["hia"]["before"]["source"]["bytes_hex"])),check)
            mutate("reuse-new-allocation-"+str(ri),row,lambda r:r["transition"]["linux"]["after"]["source"].update(
                address=r["transition"]["linux"]["after"]["source"]["address"]+8192),check)
        elif ri:
            mutate("reuse-unscheduled-update-"+str(ri),row,lambda r:r.update(transition={}),check)
    refused=reused[2]
    mutate("reuse-current-refusal-not-old-success",refused,
           lambda r:r["linux"].update(observations=1,original_entries=1),
           lambda r:h.verify_observation(m._reuse_base(r),2,schedule[2]["case"],schedule[2]["buffer_index"]))

    for pi,(spec,record) in enumerate(zip(m.protected_cases(h),report["protected"]["records"],strict=True)):
        child=h.strict(Path(record["child"]["path"]).read_bytes())
        with h.gzip.open(child["events"]["path"],"rt",encoding="utf-8") as stream:events=stream.read()
        def check_child(value,pi=pi,spec=spec,events=events):
            m.verify_protected_record(h,value,pi,spec,io.StringIO(events))
        mutate("protected-return-"+str(pi),child,lambda r:r["hia"].update(result=r["hia"]["result"]^1),check_child)
        if pi in (0,8,14,18,20,23):
            mutate("protected-full-page-"+str(pi),child,lambda r:r["hia"]["buffers"]["after"]["source"].update(
                bytes_hex=flip(r["hia"]["buffers"]["after"]["source"]["bytes_hex"])),check_child)
            mutate("protected-raw-length-"+str(pi),child,lambda r:r["hia"]["arguments"].__setitem__(1,
                r["hia"]["arguments"][1]^(1<<32)),check_child)
            mutate("protected-getter-"+str(pi),child,lambda r:r["linux"].update(observations=r["linux"]["observations"]^1),check_child)
        if pi==0:
            for key,value in (("protection_during_target",3),("placement","head"),("root_offset",0),
                              ("inaccessible_guard_pages_observed",True)):
                mutate("protected-description-"+key,child,lambda r,k=key,v=value:
                    r["hia"]["buffers"]["before"]["source"].update({k:v}),check_child)
            mutate("protected-mmap-signed-fd",child,lambda r:r["support_events"][0]["arguments"].__setitem__(4,h.MASK64),check_child)
            mutate("protected-missing-unmap",child,lambda r:r["support_events"].pop(),check_child)
            mutate("protected-event-count",child,lambda r:r["phase_counts"].update({"protected-HIA":2}),check_child)
        if spec["pointer_kind"]=="null":
            mutate("protected-null-pointer-"+str(pi),child,lambda r:r["hia"]["arguments"].__setitem__(0,
                r["hia"]["buffers"]["before"]["source"]["root_address"]),check_child)

    build=h.strict(Path(report["build_report"]["path"]).read_bytes())
    for name,value,binding in (("HIA",report["loaded_subject"],build),("C",report["loaded_linux"],report["linux_reference"])):
        for key in ("before","after","library"):
            mutate("loaded-"+name+"-"+key,value,lambda r,k=key:r[k].update(sha256="0"*64),
                   lambda r,binding=binding:h.verify_load(r,binding))
    reference=report["linux_reference"]
    mutate("actual-C-flags-no-inline",reference,lambda r:r["argv"].remove("-fno-inline"),h.verify_reference)
    mutate("actual-C-dependency-member",reference,
           lambda r:r["dependency_manifest"]["relative_inputs"].pop(),h.verify_reference)
    mutate("actual-C-compile-input",reference,
           lambda r:next(iter(r["files"].values())).update(sha256="0"*64),h.verify_reference)
    mutate("actual-C-depfile-identity",reference,lambda r:r["dependency_file"].update(sha256="0"*64),h.verify_reference)
    h.native.require(len({row["label"] for row in controls})==len(controls),"Duplicate malformed-control labels")
    h.native.require(all(row["rejected"] for row in controls),"Malformed control was not rejected")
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
          ("target-library",lambda:C.CDLL("never-load-in_aton-replay.so")),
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
