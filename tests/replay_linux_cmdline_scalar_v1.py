#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete saved cmdline scalar observations; only four bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_cmdline_scalar_v1_native as acquisition
SCHEMA="heptakernel.linux-cmdline-scalar-replay.v1"

def malformed_controls(report):
    """Alter saved data only; no compiler, library or subject executes."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        ordinary_text=stream.read()
    with acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:
        event_text=stream.read()
    ordinary_lines=ordinary_text.splitlines(keepends=True);event_lines=event_text.splitlines(keepends=True)
    parsed_rows=[acquisition.strict(line) for line in ordinary_lines]
    original=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and row["want_value"]==1 and
                  row["classification"]=="admitted-number" and len(bytes.fromhex(row["initial_output_hex"]))==16)
    original_index=original["index"];cases=acquisition.catalog.cases();case=cases[original_index];controls=[]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def changed(label,edit):
        row=copy.deepcopy(original);edit(row)
        acquisition.native.require(acquisition.encoded(row)!=acquisition.encoded(original),"Mutation was a no-op")
        run(label,row,lambda value:acquisition.verify_observation(value,original_index,case))
    def flip(value,index=0):
        raw=bytearray.fromhex(value);acquisition.native.require(bool(raw),"Mutation needs a byte")
        raw[index]^=1;return raw.hex()
    changed("HIA-return",lambda r:r["hia"].update(result=r["hia"]["result"]^1))
    changed("original-C-return",lambda r:r["linux"].update(result=r["linux"]["result"]^1))
    def both_returns(row):
        for name in ("hia","linux"):row[name]["result"]^=1
    changed("both-returns-versus-independent-model",both_returns)
    changed("HIA-output",lambda r:r["hia"].update(output_hex=flip(r["hia"]["output_hex"])))
    changed("original-C-output",lambda r:r["linux"].update(output_hex=flip(r["linux"]["output_hex"])))
    changed("independent-return",lambda r:r["model"].update(return_code=r["model"]["return_code"]^1))
    changed("independent-output",lambda r:r["model"].update(output_hex=flip(r["model"]["output_hex"])))
    changed("independent-admission",lambda r:r["model"].update(original_entries=r["model"]["original_entries"]^1))
    changed("embedded-NUL-in-prefix",lambda r:r.update(captured_hex="00"+r["captured_hex"][2:]))
    changed("retained-last-byte",lambda r:r.update(captured_hex=flip(r["captured_hex"],-1)))
    changed("full-width-want-value",lambda r:r.update(want_value=r["want_value"]^(1<<32)))
    changed("complete-captured-root",lambda r:r.update(captured_hex=flip(r["captured_hex"])))
    changed("initial-output-poison",lambda r:r.update(initial_output_hex=flip(r["initial_output_hex"])))
    changed("captured-shape",lambda r:r.update(captured_hex=r["captured_hex"]+"00"))
    changed("output-shape",lambda r:r.update(initial_output_hex=r["initial_output_hex"][:-2]))
    changed("case-index",lambda r:r.update(index=r["index"]+1))
    changed("case-id",lambda r:r.update(id=r["id"]+"-changed"))
    changed("case-family",lambda r:r.update(family=r["family"]+"-changed"))
    changed("classification",lambda r:r.update(classification="changed"))
    changed("HIA-export",lambda r:r.update(export=next(name for name in acquisition.EXPORTS if name!=r["export"])))
    changed("C-export",lambda r:r.update(oracle_entry="wrong-original-wrapper"))
    changed("missing-C-observation",lambda r:r.pop("linux"))
    changed("missing-HIA-observation",lambda r:r.pop("hia"))
    changed("unexpected-field",lambda r:r.update(unobserved_guard=True))
    changed("Boolean-is-not-integer",lambda r:r["hia"].update(result=bool(r["hia"]["result"])))
    changed("float-is-not-integer",lambda r:r["hia"].update(result=float(r["hia"]["result"])))
    changed("u64-status-overflow",lambda r:r["hia"].update(result=1<<64))
    changed("negative-status",lambda r:r["hia"].update(result=-1))
    changed("C-original-entry-count",lambda r:r["linux"].update(original_entries=r["linux"]["original_entries"]^1))
    changed("C-fixed-zero-upper-word",lambda r:r["linux"].update(warning_requests=1))
    changed("C-getter-word",lambda r:r["linux"].update(observations=r["linux"]["observations"]^1))
    def coherent_word(row,mask):
        base={key:row["linux"][key] for key in ("result","output_hex","buffers")}
        row["linux"]=acquisition.linux_observation(base,row["linux"]["observations"]^mask)
    changed("coherent-getter-entry-versus-admission",lambda r:coherent_word(r,1))
    changed("coherent-getter-upper-word",lambda r:coherent_word(r,1<<32))
    for key,value in (("address",0),("root_address",1),("allocation_bytes",1),("root_bytes",0),
                      ("root_offset",0),("role","wrong-role")):
        changed("allocation-description-"+key,
                lambda r,key=key,value=value:r["hia"]["buffers"]["before"]["input"].update({key:value}))
    changed("allocation-description-alignment",
            lambda row:row["hia"]["buffers"]["before"]["input"].update(
                alignment=row["hia"]["buffers"]["before"]["input"]["alignment"]^1))
    for target in ("hia","linux"):
        for when in ("before","after"):
            for root in ("input","output"):
                for offset,label in ((0,"left"),(-1,"right")):
                    changed(target+"-"+when+"-"+root+"-"+label+"-guard",
                        lambda r,t=target,w=when,n=root,i=offset:
                        r[t]["buffers"][w][n].update(bytes_hex=flip(r[t]["buffers"][w][n]["bytes_hex"],i)))
    for target in ("hia","linux"):
        changed(target+"-readonly-input-root-byte",
            lambda r,t=target:r[t]["buffers"]["after"]["input"].update(
                bytes_hex=flip(r[t]["buffers"]["after"]["input"]["bytes_hex"],
                               r[t]["buffers"]["after"]["input"]["root_offset"])))
    suffix_row=next(row for row in parsed_rows if b"\0" in bytes.fromhex(row["captured_hex"]) and
                    bytes.fromhex(row["captured_hex"]).index(0)+1<len(bytes.fromhex(row["captured_hex"])))
    suffix_index=suffix_row["index"];row=copy.deepcopy(suffix_row)
    row["captured_hex"]=flip(row["captured_hex"],-1)
    run("complete-ignored-suffix-after-first-NUL",row,
        lambda value:acquisition.verify_observation(value,suffix_index,cases[suffix_index]))
    for category in ("refused-shape-or-flag","refused-missing-NUL"):
        source=next(row for row in parsed_rows if row["classification"]==category and row["initial_output_hex"])
        row=copy.deepcopy(source);index=row["index"]
        for target in ("hia","linux"):
            observed=row[target];memory=observed["buffers"]["after"]["output"]
            memory["bytes_hex"]=flip(memory["bytes_hex"],memory["root_offset"])
            observed["output_hex"]=acquisition.root_hex(memory)
        run("coherent-error-output-change-"+category,row,
            lambda value,index=index:acquisition.verify_observation(value,index,cases[index]))
    first_hia=original["hia"];original_pair=[acquisition.strict(raw) for raw in event_lines[6*original_index:6*original_index+2]]
    def event_change(label,edit):
        rows=copy.deepcopy(original_pair);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in value))
            acquisition.verify_event_pair(stream,"ordinary-HIA",original_index,case["export"],
                acquisition.physical_arguments(case,first_hia["buffers"]["before"]),first_hia["result"],
                first_hia["buffers"]["before"],first_hia["buffers"]["after"])
        run(label,rows,check)
    event_change("actual-event-result",lambda r:r[1].update(result=r[1]["result"]^1))
    for argument,label in enumerate(("captured-pointer","captured-length","full-want-value","output-pointer","output-length")):
        event_change("actual-event-"+label,
            lambda r,i=argument:r[0]["arguments"].__setitem__(i,r[0]["arguments"][i]^(1<<32 if i in (0,2,3) else 1)))
    event_change("actual-event-entry",lambda r:r[0].update(entry="wrong-entry"))
    event_change("actual-event-phase",lambda r:r[0].update(phase="ordinary-wrapper"))
    event_change("actual-event-input-before",
        lambda r:r[0]["buffers"]["input"].update(bytes_hex=flip(r[0]["buffers"]["input"]["bytes_hex"])))
    event_change("actual-event-output-after",
        lambda r:r[1]["buffers"]["output"].update(bytes_hex=flip(r[1]["buffers"]["output"]["bytes_hex"])))
    event_change("actual-event-order",lambda r:r.reverse())
    event_change("missing-return-event",lambda r:r.pop())
    original_triplet=[acquisition.strict(raw) for raw in event_lines[6*original_index:6*original_index+6]]
    def triplet_change(label,edit):
        rows=copy.deepcopy(original_triplet);edit(rows)
        def check(value):
            stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in value))
            acquisition.verify_triplet_events(stream,"ordinary",original_index,case,original)
        run(label,rows,check)
    triplet_change("getter-before-wrapper",lambda r:r.__setitem__(slice(2,6),r[4:6]+r[2:4]))
    triplet_change("getter-event-word",lambda r:r[5].update(result=r[5]["result"]^1))
    triplet_change("getter-nonempty-arguments",lambda r:r[4]["arguments"].append(0))
    triplet_change("getter-buffer-claim",lambda r:r[4].update(buffers={}))
    triplet_change("duplicate-wrapper-event",lambda r:r.insert(4,copy.deepcopy(r[2])))
    def altered_lines(lines,mode):
        if mode=="missing":return "".join(lines[1:])
        if mode=="extra":return "".join(lines+lines[:1])
        if mode=="swap":return "".join([lines[1],lines[0],*lines[2:]])
        raise ValueError("Unknown row mutation")
    for mode in ("missing","extra","swap"):
        run("ordinary-"+mode+"-row",dict(mutation=mode),
            lambda _,mode=mode:acquisition.verify_ordinary_records(
                io.StringIO(altered_lines(ordinary_lines,mode)),io.StringIO(event_text)))
    for index,(record,control_case) in enumerate(zip(report["controls"],acquisition.catalog.controls(),strict=True)):
        observed=acquisition.strict(Path(record["observation"]["path"]).read_bytes())
        def claimed_correct(row):
            row["hia"].update(result=row["model"]["return_code"],output_hex=row["model"]["output_hex"])
        def changed_original(row):
            row["linux"].update(result=row["hia"]["result"],output_hex=row["hia"]["output_hex"])
        for label,edit in (
            ("incorrect-discrepancy",lambda r:r.update(discrepancy_detected=False)),
            ("incorrect-claimed-correct",claimed_correct),
            ("incorrect-label",lambda r:r.update(variant="correct")),
            ("incorrect-original-C",changed_original)):
            row=copy.deepcopy(observed);edit(row)
            run(label+"-"+control_case["variant"],row,
                lambda value,index=index,case=control_case:acquisition.verify_control_observation(value,index,case))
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
    for label,edit in (
        ("C-depfile-identity",lambda r:r["dependency_manifest"]["file"].update(sha256="0"*64)),
        ("C-depfile-missing-resolved-input",lambda r:r["dependency_manifest"]["inputs"].pop("oracle.c")),
        ("C-depfile-resolved-count",lambda r:r["dependency_manifest"].update(resolved_count=24)),
        ("C-compile-environment",lambda r:r["environment"].update(CPATH="/unretained")),
    ):
        row=copy.deepcopy(report["linux_reference"]);edit(row)
        run(label,row,acquisition.verify_reference)
    reference=report["linux_reference"];c_output=Path(reference["output"])
    dep_raw=Path(reference["dependency_file"]["path"]).read_bytes()
    files=acquisition.reference_files()
    for label,raw in (
        ("C-depfile-wrong-target",dep_raw.replace(acquisition.DEPENDENCY_TARGET.encode(),b"other-target",1)),
        ("C-depfile-unretained-preinclude",dep_raw+b" /usr/include/unretained-preinclude.h\n"),
        ("C-depfile-Make-expansion",dep_raw+b" $(UNTRUSTED)\n"),
        ("C-depfile-second-rule",dep_raw+b"unretained-target: /unretained\n"),
    ):
        run(label,dict(malformed_depfile_hex=raw.hex()),
            lambda _,raw=raw:acquisition.dependency_paths(raw,c_output,files))
    source_name=str(acquisition.author.SOURCE.relative_to(acquisition.ROOT))
    for label,edit in (
        ("source-identity",lambda r:r["inputs"][source_name].update(sha256="0"*64)),
        ("source-closure-missing-entry",lambda r:r["inputs"].pop(source_name)),
        ("source-relative-path-traversal",lambda r:r["inputs"].update({"../outside":r["inputs"][source_name]})),
    ):
        row=dict(output=report["output"],inputs=copy.deepcopy(report["inputs"]));edit(row)
        run(label,row,acquisition.verify_inputs)
    def semantic_change(label,source,edit):
        row=copy.deepcopy(source);edit(row)
        acquisition.native.require(acquisition.encoded(row)!=acquisition.encoded(source),"Semantic mutation was a no-op")
        run(label,row,lambda value:acquisition.verify_observation(value,source["index"],cases[source["index"]]))
    def coherent_output(row,raw):
        for side in ("hia","linux"):
            target=row[side];target["output_hex"]=raw.hex()
            memory=target["buffers"]["after"]["output"];complete=bytearray.fromhex(memory["bytes_hex"])
            complete[memory["root_offset"]:memory["root_offset"]+memory["root_bytes"]]=raw
            memory["bytes_hex"]=complete.hex()
    def flip_output(row,at):
        raw=bytearray.fromhex(row["hia"]["output_hex"]);raw[at]^=1;coherent_output(row,raw)
    for category in ("admitted-empty","admitted-no-digits"):
        source=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and
                    row["want_value"]==1 and row["classification"]==category)
        acquisition.same(source["hia"]["result"],0,"Admission control requires zero return")
        semantic_change("zero-return-still-enters-original-"+category,source,lambda row:coherent_word(row,1))
    for category in ("refused-shape-or-flag","refused-missing-NUL"):
        source=next(row for row in parsed_rows if row["classification"]==category)
        semantic_change("coherent-entry-on-refused-"+category,source,lambda row:coherent_word(row,1))
    unwanted=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and
                  row["want_value"]==0 and row["classification"]=="admitted-number")
    semantic_change("coherent-unrequested-int-output-change",unwanted,lambda row:flip_output(row,8))
    semantic_change("coherent-option-tail-output-change",original,lambda row:flip_output(row,12))
    empty=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and
               row["want_value"]==1 and row["classification"]=="admitted-empty")
    semantic_change("coherent-empty-input-int-output-change",empty,lambda row:flip_output(row,8))
    no_digits=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and
                   row["want_value"]==1 and row["classification"]=="admitted-no-digits")
    def keep_old_int(row):
        raw=bytearray.fromhex(row["hia"]["output_hex"])
        raw[8:12]=bytes.fromhex(row["initial_output_hex"])[8:12];coherent_output(row,raw)
    semantic_change("coherent-no-digit-retains-old-int",no_digits,keep_old_int)
    saturated=next(row for row in parsed_rows if row["export"]==acquisition.MEMPARSE and
                   row["model"]["original_entries"]==1 and
                   int.from_bytes(bytes.fromhex(row["hia"]["output_hex"])[:8],"little")==acquisition.MASK64)
    def lose_saturation(row):
        raw=bytearray.fromhex(row["hia"]["output_hex"]);raw[:8]=bytes(8);coherent_output(row,raw)
    semantic_change("coherent-lost-memparse-saturation",saturated,lose_saturation)
    semantic_change("coherent-memparse-digit-or-suffix-cursor",saturated,lambda row:flip_output(row,8))
    for code,label in ((2,"comma-consumption"),(3,"hyphen-not-consumed")):
        source=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and row["hia"]["result"]==code)
        semantic_change("coherent-"+label,source,lambda row:flip_output(row,0))
    narrow=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and row["want_value"]==1 and
                bytes.fromhex(row["captured_hex"]).startswith(b"-18446744073709551616\0"))
    semantic_change("coherent-saturated-negation-low32",narrow,lambda row:flip_output(row,8))
    high_flag=next(row for row in parsed_rows if row["export"]==acquisition.GET_OPTION and
                   row["want_value"]==(1<<32)|1 and row["classification"]=="refused-shape-or-flag")
    semantic_change("full-width-option-flag-not-low32-normalized",high_flag,
                    lambda row:row.update(want_value=row["want_value"]&acquisition.MASK32))
    memparse=next(row for row in parsed_rows if row["export"]==acquisition.MEMPARSE and
                 row["classification"]=="admitted-number")
    mem_index=memparse["index"];mem_case=cases[mem_index]
    mem_events=[acquisition.strict(line) for line in event_lines[6*mem_index:6*mem_index+2]]
    mem_events[0]["arguments"].insert(2,0)
    run("memparse-has-no-option-flag-physical-argument",mem_events,lambda value:acquisition.verify_event_pair(
        io.StringIO("".join(acquisition.encoded(x)+"\n" for x in value)),"ordinary-HIA",mem_index,
        acquisition.MEMPARSE,acquisition.physical_arguments(mem_case,memparse["hia"]["buffers"]["before"]),
        memparse["hia"]["result"],memparse["hia"]["buffers"]["before"],memparse["hia"]["buffers"]["after"]))
    host=acquisition.strict(acquisition.HOST_LOCK.read_bytes());source_lock=acquisition.strict(acquisition.LOCK.read_bytes())
    originals={row["upstream_path"]:(acquisition.ROOT/row["local_path"]).read_bytes() for row in source_lock["files"]}
    for region_index,(source,expected_region) in enumerate(zip(host["compiled_regions"],source_lock["prospective_compiled_regions"],strict=True)):
        for key,changed_value in (("byte_offset",source["byte_offset"]+1),("bytes",source["bytes"]-1),
                                  ("source_sha256","0"*64),("sha256","0"*64),("region_git_blob","0"*40),
                                  ("local_path","../outside.inc")):
            value=copy.deepcopy(source);value[key]=changed_value
            run("compiled-region-%d-"%region_index+key,value,
                lambda row,expected_region=expected_region:acquisition.verify_compiled_region(row,expected_region,originals))
    with acquisition.gzip.open(report["owned_memory"]["reuse"]["path"],"rt",encoding="utf-8") as stream:
        reuse=[acquisition.strict(line) for line in stream]
    schedule=acquisition.memory.reuse_cases(acquisition)
    source=reuse[4];previous=reuse[3];item=schedule[4]
    for label,edit in (
        ("reuse-output-reset",lambda value:value["hia"]["after"]["output"].update(
            bytes_hex=flip(value["hia"]["after"]["output"]["bytes_hex"],
                           value["hia"]["after"]["output"]["root_offset"]))),
        ("reuse-allocation-address",lambda value:value["hia"]["before"]["input"].update(
            address=value["hia"]["before"]["input"]["address"]+8)),
        ("reuse-guard-byte",lambda value:value["linux"]["after"]["input"].update(
            bytes_hex=flip(value["linux"]["after"]["input"]["bytes_hex"]))),
        ("reuse-input-no-update",lambda value:value["hia"].update(after=copy.deepcopy(value["hia"]["before"]))),
    ):
        row=copy.deepcopy(source["transition"]);edit(row)
        run(label,row,lambda value:acquisition.memory.verify_transition(
            acquisition,value,previous,item["case"],item["buffer_index"]))
    protected=report["protected"]["records"]
    for protected_index in (0,7,13,17,33):
        record=protected[protected_index]
        source=acquisition.strict(Path(record["child"]["path"]).read_bytes())
        with acquisition.gzip.open(source["events"]["path"],"rt",encoding="utf-8") as stream:
            child_events=stream.read()
        def check_protected(value,source=source,protected_index=protected_index,child_events=child_events):
            acquisition.memory.verify_protected_record(acquisition,value,protected_index,
                acquisition.memory.protected_cases(acquisition)[protected_index],io.StringIO(child_events))
        for label,edit in (
            ("return",lambda value:value["hia"].update(result=value["hia"]["result"]^1)),
            ("input-guard",lambda value:value["hia"]["buffers"]["after"]["input"].update(
                bytes_hex=flip(value["hia"]["buffers"]["after"]["input"]["bytes_hex"]))),
            ("inaccessible-bytes-claimed",lambda value:value["hia"]["buffers"]["before"]["input"].update(
                inaccessible_guard_pages_observed=True)),
            ("protection",lambda value:value["hia"]["buffers"]["before"]["input"].update(
                protection_during_target=7)),
            ("mprotect-result",lambda value:value["support_events"][1].update(result=-1)),
            ("declaration-length",lambda value:value["spec"].update(
                declared_input_length=value["spec"]["declared_input_length"]^1)),
            ("getter",lambda value:value["linux"].update(observations=value["linux"]["observations"]^1)),
        ):
            row=copy.deepcopy(source);edit(row)
            acquisition.native.require(acquisition.encoded(row)!=acquisition.encoded(source),"Protected mutation was a no-op")
            run("protected-%02d-"%protected_index+label,row,check_protected)
    for label,edit in (
        ("missing-protected-child",lambda value:value["records"].pop()),
        ("wrong-child-order",lambda value:value["records"].reverse()),
        ("child-artifact-identity",lambda value:value["records"][0]["child"].update(sha256="0"*64)),
    ):
        row=copy.deepcopy(report["protected"]);edit(row)
        run(label,row,lambda value:acquisition.memory.verify_protected(acquisition,value,build,report["linux_reference"]))
    acquisition.same(len({row["label"] for row in controls}),len(controls),"Duplicate malformed control label")
    acquisition.native.require(all(row["rejected"] for row in controls),"A malformed record was accepted")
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
          ("target-library",lambda:C.CDLL("never-load-cmdline_scalar-replay.so")),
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
