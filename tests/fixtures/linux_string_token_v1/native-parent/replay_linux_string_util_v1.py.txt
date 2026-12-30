#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete saved string-utility observations; only four bound static decodes may run."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_string_util_v1_native as acquisition
SCHEMA="heptakernel.linux-string-util-replay.v1"


def malformed_controls(report):
    """Mutate saved observations only; never execute a subject or compile."""
    with acquisition.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        ordinary_text=stream.read()
    with acquisition.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:
        event_text=stream.read()
    ordinary_lines=ordinary_text.splitlines(keepends=True);event_lines=event_text.splitlines(keepends=True)
    parsed_rows=[acquisition.strict(line) for line in ordinary_lines]
    cases=list(acquisition.catalog.cases());controls=[]
    original=next(row for row in parsed_rows if row["export"]==acquisition.catalog.STREQ and
                  row["model"]["original_entries"]==1 and row["first_offset"]==0 and
                  len(bytes.fromhex(row["first_hex"]))>3 and len(bytes.fromhex(row["second_hex"]))>3)
    original_index=original["index"];case=cases[original_index]
    def run(label,row,verify):
        try:verify(row)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),
                                 malformed_record=row))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def mutate(label,source,edit,verify):
        row=copy.deepcopy(source);edit(row)
        acquisition.native.require(acquisition.encoded(row)!=acquisition.encoded(source),"Mutation was a no-op: "+label)
        run(label,row,verify)
    def changed(label,edit):
        mutate(label,original,edit,lambda value:acquisition.verify_observation(value,original_index,case))
    def flip(value,index=0):
        raw=bytearray.fromhex(value);acquisition.native.require(bool(raw),"Mutation needs a byte")
        raw[index]^=1;return raw.hex()
    def base_target(row):
        return {key:row[key] for key in ("result","first_after_hex","second_after_hex","buffers")}
    def coherent_word(row,mask):
        row["linux"]=acquisition.linux_observation(base_target(row["linux"]),row["linux"]["observations"]^mask)
    def both_returns(row):
        for side in ("hia","linux"):row[side]["result"]^=1
    changed("HIA-return",lambda r:r["hia"].update(result=r["hia"]["result"]^1))
    changed("C-return",lambda r:r["linux"].update(result=r["linux"]["result"]^1))
    changed("both-returns-versus-model",both_returns)
    for side in ("hia","linux"):
        for root in ("first","second"):
            changed(side+"-"+root+"-final-bytes",lambda r,s=side,k=root:
                    r[s].update({k+"_after_hex":flip(r[s][k+"_after_hex"])}))
    for key in ("first_after_hex","second_after_hex"):
        changed("independent-model-"+key,lambda r,k=key:r["model"].update({k:flip(r["model"][k])}))
    for key in ("return_code","original_entries"):
        changed("independent-model-"+key,lambda r,k=key:r["model"].update({k:r["model"][k]^1}))
    changed("readonly-model-invented-store",lambda r:r["model"]["ordered_stores"].append(
        dict(root="first",offset=0,allocation_offset=0,before=0,after=0)))
    for key in ("first_hex","second_hex"):
        changed("complete-initial-"+key,lambda r,k=key:r.update({k:flip(r[k])}))
        changed("complete-initial-tail-"+key,lambda r,k=key:r.update({k:flip(r[k],-1)}))
        changed("complete-root-size-"+key,lambda r,k=key:r.update({k:r[k]+"00"}))
    for key in ("first_length","second_length","first_offset","second_offset","raw_old","raw_new"):
        changed("full-u64-"+key,lambda r,k=key:r.update({k:r[k]^(1<<32)}))
    for key in ("id","family","classification","export","oracle_entry"):
        changed("case-field-"+key,lambda r,k=key:r.update({k:r[k]+"-changed"}))
    changed("case-index",lambda r:r.update(index=r["index"]+1))
    changed("missing-C-observation",lambda r:r.pop("linux"))
    changed("missing-HIA-observation",lambda r:r.pop("hia"))
    changed("unobserved-field",lambda r:r.update(unobserved_guard=True))
    for label,value in (("boolean",True),("float",1.0),("u64-overflow",1<<64),("negative",-1)):
        changed("return-type-"+label,lambda r,v=value:r["hia"].update(result=v))
    changed("C-entry-count",lambda r:r["linux"].update(original_entries=r["linux"]["original_entries"]^1))
    changed("C-fixed-zero-upper-word",lambda r:r["linux"].update(observation_upper_word=1))
    changed("C-getter-word",lambda r:r["linux"].update(observations=r["linux"]["observations"]^1))
    changed("coherent-getter-entry-versus-admission",lambda r:coherent_word(r,1))
    changed("coherent-getter-upper-word",lambda r:coherent_word(r,1<<32))

    for key,value in (("address",0),("root_address",1),("allocation_bytes",1),("root_bytes",0),
                      ("root_offset",0),("role","wrong-role")):
        changed("allocation-description-"+key,
                lambda r,k=key,v=value:r["hia"]["buffers"]["before"]["first"].update({k:v}))
    changed("allocation-alignment",lambda r:r["hia"]["buffers"]["before"]["first"].update(
        alignment=r["hia"]["buffers"]["before"]["first"]["alignment"]^1))
    for side in ("hia","linux"):
        for when in ("before","after"):
            for root in ("first","second"):
                for offset,label in ((0,"left"),(-1,"right")):
                    changed(side+"-"+when+"-"+root+"-"+label+"-guard",
                        lambda r,s=side,w=when,k=root,i=offset:
                        r[s]["buffers"][w][k].update(bytes_hex=flip(r[s]["buffers"][w][k]["bytes_hex"],i)))
    first_hia=original["hia"]
    original_pair=[acquisition.strict(raw) for raw in event_lines[6*original_index:6*original_index+2]]
    def check_pair(rows):
        stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in rows))
        acquisition.verify_event_pair(stream,"ordinary-HIA",original_index,case["export"],
            acquisition.physical_arguments(case,first_hia["buffers"]["before"]),first_hia["result"],
            first_hia["buffers"]["before"],first_hia["buffers"]["after"])
        acquisition.same(stream.read(),"","Extra pair event")
    def event_change(label,edit):
        mutate(label,original_pair,edit,check_pair)
    event_change("actual-event-result",lambda r:r[1].update(result=r[1]["result"]^1))
    for index,label in enumerate(("first-pointer","raw-first-length","second-pointer","raw-second-length")):
        event_change("actual-event-"+label,lambda r,i=index:
                     r[0]["arguments"].__setitem__(i,r[0]["arguments"][i]^(1<<32)))
    event_change("exact-four-physical-arguments",lambda r:r[0]["arguments"].pop())
    event_change("event-entry",lambda r:r[0].update(entry="wrong-entry"))
    event_change("event-phase",lambda r:r[0].update(phase="ordinary-wrapper"))
    event_change("event-first-before",lambda r:r[0]["buffers"]["first"].update(
        bytes_hex=flip(r[0]["buffers"]["first"]["bytes_hex"])))
    event_change("event-second-after",lambda r:r[1]["buffers"]["second"].update(
        bytes_hex=flip(r[1]["buffers"]["second"]["bytes_hex"])))
    event_change("event-order",lambda r:r.reverse())
    event_change("missing-return-event",lambda r:r.pop())
    event_change("extra-return-event",lambda r:r.append(copy.deepcopy(r[-1])))
    original_triplet=[acquisition.strict(raw) for raw in event_lines[6*original_index:6*original_index+6]]
    def check_triplet(rows):
        stream=io.StringIO("".join(acquisition.encoded(row)+"\n" for row in rows))
        acquisition.verify_triplet_events(stream,"ordinary",original_index,case,original)
        acquisition.same(stream.read(),"","Extra triplet event")
    def triplet_change(label,edit):
        mutate(label,original_triplet,edit,check_triplet)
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
    tuples={}
    for row in parsed_rows:
        key=tuple(row[k] for k in acquisition.CASE_FIELDS if k not in ("id","family"))
        if key in tuples:
            duplicate_index=row["index"];break
        tuples[key]=row["index"]
    else:raise ValueError("Fixed ordinary duplicate-input witness disappeared")
    run("same-input-different-ID-multiplicity-preserved",dict(removed_index=duplicate_index),
        lambda _:acquisition.verify_ordinary_records(
            io.StringIO("".join(ordinary_lines[:duplicate_index]+ordinary_lines[duplicate_index+1:])),
            io.StringIO(event_text)))

    for index,(record,specification) in enumerate(zip(report["controls"],acquisition.catalog.controls(),strict=True)):
        source=acquisition.strict(Path(record["observation"]["path"]).read_bytes())
        def claimed_correct(row):
            row["hia"].update(result=row["model"]["return_code"],
                first_after_hex=row["model"]["first_after_hex"],second_after_hex=row["model"]["second_after_hex"])
        def changed_original(row):
            row["linux"].update(result=row["hia"]["result"],
                first_after_hex=row["hia"]["first_after_hex"],second_after_hex=row["hia"]["second_after_hex"])
        for label,edit in (("incorrect-discrepancy",lambda r:r.update(discrepancy_detected=False)),
                           ("incorrect-claimed-correct",claimed_correct),
                           ("incorrect-label",lambda r:r.update(variant="correct")),
                           ("incorrect-original-C",changed_original)):
            mutate(label+"-"+specification["variant"],source,edit,
                lambda value,i=index,c=specification:acquisition.verify_control_observation(value,i,c))
    build=acquisition.strict(Path(report["build_report"]["path"]).read_bytes())
    for label,key in (("loaded-HIA-before","before"),("loaded-HIA-after","after"),("loaded-HIA-library","library")):
        mutate(label,report["loaded_subject"],lambda r,k=key:r[k].update(sha256="0"*64),
               lambda value:acquisition.verify_load(value,build))
    for label,key in (("loaded-C-before","before"),("loaded-C-after","after")):
        mutate(label,report["loaded_linux"],lambda r,k=key:r[k].update(sha256="0"*64),
               lambda value:acquisition.verify_load(value,report["linux_reference"]))
    mutate("build-report-identity",report["build_report"],lambda r:r.update(sha256="0"*64),
        lambda value:acquisition.verify_build_reference(value,acquisition.contract()["exports"],
                                                        acquisition.identity(acquisition.author.SOURCE)))
    reference=report["linux_reference"]
    for label,edit in (
        ("original-C-compile-command",lambda r:r["argv"].__setitem__(-1,r["argv"][-1]+"-changed")),
        ("C-depfile-identity",lambda r:r["dependency_manifest"]["file"].update(sha256="0"*64)),
        ("C-depfile-missing-member",lambda r:r["dependency_manifest"]["inputs"].pop("oracle.c")),
        ("C-depfile-member-count",lambda r:r["dependency_manifest"].update(resolved_count=12)),
        ("C-compile-environment",lambda r:r["environment"].update(CPATH="/unretained")),
    ):
        mutate(label,reference,edit,acquisition.verify_reference)
    c_output=Path(reference["output"]);dep_raw=Path(reference["dependency_file"]["path"]).read_bytes()
    files=acquisition.reference_files()
    for label,raw in (
        ("C-depfile-wrong-target",dep_raw.replace(acquisition.DEPENDENCY_TARGET.encode(),b"other-target",1)),
        ("C-depfile-unretained-preinclude",dep_raw+b" /usr/include/unretained-preinclude.h\n"),
        ("C-depfile-Make-expansion",dep_raw+b" $(UNTRUSTED)\n"),
        ("C-depfile-second-rule",dep_raw+b"unretained-target: /unretained\n"),
    ):
        acquisition.native.require(raw!=dep_raw,"Dependency mutation was a no-op")
        run(label,dict(malformed_depfile_hex=raw.hex()),
            lambda _,raw=raw:acquisition.dependency_paths(raw,c_output,files))
    source_name=str(acquisition.author.SOURCE.relative_to(acquisition.ROOT))
    source_inputs=dict(output=report["output"],inputs=copy.deepcopy(report["inputs"]))
    for label,edit in (
        ("source-identity",lambda r:r["inputs"][source_name].update(sha256="0"*64)),
        ("source-closure-missing-entry",lambda r:r["inputs"].pop(source_name)),
        ("source-relative-path-traversal",lambda r:r["inputs"].update({"../outside":r["inputs"][source_name]})),
    ):
        mutate(label,source_inputs,edit,acquisition.verify_inputs)
    host=acquisition.strict(acquisition.HOST_LOCK.read_bytes())
    originals={row["upstream_path"]:(acquisition.ROOT/row["local_path"]).read_bytes()
               for row in host["complete_original_file_inventory"]}
    for index,source in enumerate(host["compiled_regions"]):
        for key,value in (("byte_offset",source["byte_offset"]+1),("bytes",source["bytes"]-1),
                          ("source_sha256","0"*64),("sha256","0"*64),("source_git_blob","0"*40)):
            mutate("compiled-region-%d-"%index+key,source,lambda r,k=key,v=value:r.update({k:v}),
                   lambda value:acquisition.verify_compiled_region(value,originals))
        for key,value in (("git_blob","0"*40),("local_path","../outside.inc")):
            mutate("compiled-region-%d-file-"%index+key,source,
                   lambda r,k=key,v=value:r["compiled_file"].update({k:v}),
                   lambda value:acquisition.verify_compiled_region(value,originals))

    def semantic_change(label,source,edit):
        mutate(label,source,edit,
               lambda value:acquisition.verify_observation(value,source["index"],cases[source["index"]]))
    def coherent_root(row,kind,raw):
        for side in ("hia","linux"):
            target=row[side];target[kind+"_after_hex"]=raw.hex()
            memory=target["buffers"]["after"][kind];complete=bytearray.fromhex(memory["bytes_hex"])
            complete[memory["root_offset"]:memory["root_offset"]+memory["root_bytes"]]=raw
            memory["bytes_hex"]=complete.hex()
    def flip_root(row,kind,at):
        raw=bytearray.fromhex(row["hia"][kind+"_after_hex"]);raw[at]^=1;coherent_root(row,kind,raw)
    def restore_root_byte(row,kind,at):
        raw=bytearray.fromhex(row["hia"][kind+"_after_hex"]);raw[at]=bytes.fromhex(row[kind+"_hex"])[at]
        coherent_root(row,kind,raw)
    def choose(export,first,second=None,old=None,new=None):
        for row in parsed_rows:
            if row["export"]!=export or row["model"]["original_entries"]!=1:continue
            a=bytes.fromhex(row["first_hex"])[row["first_offset"]:row["first_offset"]+row["first_length"]]
            b=bytes.fromhex(row["second_hex"])[row["second_offset"]:row["second_offset"]+row["second_length"]]
            if a.split(b"\0",1)[0]!=first or (second is not None and b.split(b"\0",1)[0]!=second):continue
            if old is not None and row["raw_old"]!=old:continue
            if new is not None and row["raw_new"]!=new:continue
            return row
        raise ValueError("Missing fixed string semantic witness")
    S=acquisition.catalog.SKIP;T=acquisition.catalog.TRIM
    E=acquisition.catalog.STREQ;R=acquisition.catalog.REPLACE
    for category in ("refused-shape","refused-first-NUL","refused-second-NUL"):
        source=next(row for row in parsed_rows if row["classification"]==category)
        semantic_change("coherent-entry-on-refusal-"+category,source,lambda r:coherent_word(r,1))
        for root in acquisition.memory.root_names(acquisition,source):
            if not bytes.fromhex(source[root+"_hex"]):continue
            semantic_change("coherent-refused-root-write-"+category+"-"+root,source,
                            lambda r,k=root:flip_root(r,k,0))
    for export,prefix,label in ((S,b"","skip-empty"),(S,b" \t\xa0A ","skip-NBSP"),
        (S,b"\x85 ","skip-byte85"),(T,b"","trim-empty"),(T,b"A","trim-same-NUL-store"),
        (T,b" \tA \t","trim-both-ends"),(T,b" \t\xa0","trim-allspace"),
        (T,b"\xa0A\xa0","trim-NBSP"),(T,b"\x85","trim-byte85")):
        source=choose(export,prefix)
        semantic_change(label+"-return",source,both_returns)
        semantic_change(label+"-entry",source,lambda r:coherent_word(r,1))
        semantic_change(label+"-coherent-root-change",source,lambda r:flip_root(r,"first",0))
    trimmed=choose(T,b" \tA \t")
    semantic_change("trim-terminator-store-omitted",trimmed,lambda r:restore_root_byte(r,"first",3))
    semantic_change("trim-leading-whitespace-retained",trimmed,lambda r:flip_root(r,"first",0))
    semantic_change("trim-old-suffix-retained",trimmed,lambda r:flip_root(r,"first",-1))
    empty_trim=choose(T,b"")
    semantic_change("trim-empty-invented-model-store",empty_trim,lambda r:r["model"]["ordered_stores"].append(
        dict(root="first",offset=0,allocation_offset=0,before=0,after=0)))
    nonempty_trim=choose(T,b"A")
    semantic_change("trim-nonempty-model-store-missing",nonempty_trim,lambda r:r["model"]["ordered_stores"].clear())
    for left,right,label in ((b"x",b"x","equal"),(b"x",b"x\n","one-extra-LF"),
        (b"x\n",b"x\n\n","nontransitive-second-link"),(b"x",b"x\n\n","multiple-LF-rejected"),
        (b"",b"\n","empty-vs-LF"),(b"",b"\n\n","empty-vs-double-LF"),
        (b"x\r",b"x","CR-left"),(b"x",b"x\r","CR-right"),(b"A",b"AB","prefix-not-equality")):
        source=choose(E,left,right)
        semantic_change("sysfs-"+label+"-return",source,both_returns)
        for root in ("first","second"):
            semantic_change("sysfs-"+label+"-readonly-"+root,source,lambda r,k=root:flip_root(r,k,0))
    for old,new,label in ((97,0,"inserted-NUL"),(97,97,"same-byte"),(0,122,"old-NUL")):
        source=choose(R,b"aba",old=old,new=new)
        semantic_change("replace-"+label+"-return",source,both_returns)
        semantic_change("replace-"+label+"-entry",source,lambda r:coherent_word(r,1))
        semantic_change("replace-"+label+"-suffix",source,lambda r:flip_root(r,"first",-1))
    replaced=choose(R,b"aba",old=97,new=0)
    semantic_change("replace-does-not-stop-at-inserted-NUL",replaced,lambda r:restore_root_byte(r,"first",2))
    semantic_change("replace-original-position-stores-order",replaced,lambda r:r["model"]["ordered_stores"].reverse())
    semantic_change("replace-original-position-stores-missing",replaced,lambda r:r["model"]["ordered_stores"].pop())
    same_byte=choose(R,b"aba",old=97,new=97)
    semantic_change("replace-same-byte-stores-observable-in-model",same_byte,lambda r:r["model"]["ordered_stores"].clear())
    for key in ("raw_old","raw_new"):
        high=next(row for row in parsed_rows if row["export"]==R and row[key]>255)
        semantic_change("full-u64-selector-not-pretruncated-"+key,high,lambda r,k=key:r.update({k:r[k]&255}))
    for key in ("first_length","second_length"):
        high=next(row for row in parsed_rows if row[key]>acquisition.MASK32)
        semantic_change("full-length-not-low32-normalized-"+key,high,lambda r,k=key:r.update({k:r[k]&acquisition.MASK32}))
    single=choose(T,b"A")
    semantic_change("single-view-phantom-second-root",single,lambda r:r["hia"]["buffers"]["before"].update(
        second=copy.deepcopy(r["hia"]["buffers"]["before"]["first"])))
    semantic_change("single-view-phantom-second-after",single,lambda r:r["hia"].update(second_after_hex="00"))

    with acquisition.gzip.open(report["owned_memory"]["geometry"]["path"],"rt",encoding="utf-8") as stream:
        geometry=[acquisition.strict(line) for line in stream]
    geometry_schedule=acquisition.memory.geometry_cases(acquisition)
    geometry_source=next(row for row in geometry if row["export"]==E and row["model"]["original_entries"]==1)
    geometry_index=geometry_source["index"];geometry_item=geometry_schedule[geometry_index]
    def geometry_check(row):
        acquisition.verify_observation(row,geometry_index,geometry_item["case"],geometry_item["buffer_index"])
    for root in ("first","second"):
        mutate("geometry-enclosing-prefix-"+root,geometry_source,
               lambda r,k=root:flip_root(r,k,0),geometry_check)
        mutate("geometry-enclosing-suffix-"+root,geometry_source,
               lambda r,k=root:flip_root(r,k,-1),geometry_check)
        mutate("geometry-declared-view-offset-"+root,geometry_source,
               lambda r,k=root:r.update({k+"_offset":r[k+"_offset"]+1}),geometry_check)
    with acquisition.gzip.open(report["owned_memory"]["reuse"]["path"],"rt",encoding="utf-8") as stream:
        reuse=[acquisition.strict(line) for line in stream]
    schedule=acquisition.memory.reuse_cases(acquisition)
    def check_reuse(row,index):
        item=schedule[index];previous=None if item["step"]==0 else reuse[index-1]
        acquisition.verify_observation(acquisition.memory._reuse_base(row),index,item["case"],item["buffer_index"])
        acquisition.memory._verify_reuse_chain(acquisition,item,row,previous)
    stable_index=next(i for i,item in enumerate(schedule) if item["step"]>0 and not item["caller_updates_hex"])
    stable=reuse[stable_index]
    for key in ("expected","hia","linux"):
        mutate("reuse-actual-return-binding-"+key,stable,
               lambda r,k=key:r["actual_return_binding"].update({k:r["actual_return_binding"][k]^1}),
               lambda r:check_reuse(r,stable_index))
    for label,edit in (
        ("literal-return",lambda r:r.update(literal_return=r["literal_return"]^1)),
        ("fabricated-update",lambda r:r.update(transition={})),
        ("wrong-group",lambda r:r.update(group=r["group"]+"-changed")),
        ("wrong-sequence",lambda r:r.update(sequence=r["sequence"]+1)),
        ("wrong-step",lambda r:r.update(step=r["step"]+1)),
        ("root-address",lambda r:r["hia"]["buffers"]["before"]["first"].update(
            address=r["hia"]["buffers"]["before"]["first"]["address"]+8)),
        ("actual-before-bytes",lambda r:r["linux"]["buffers"]["before"]["first"].update(
            bytes_hex=flip(r["linux"]["buffers"]["before"]["first"]["bytes_hex"],
                           r["linux"]["buffers"]["before"]["first"]["root_offset"]))),
    ):
        mutate("stable-reuse-"+label,stable,edit,lambda r:check_reuse(r,stable_index))
    update_index=next(i for i,item in enumerate(schedule) if item["caller_updates_hex"])
    item=schedule[update_index];previous=reuse[update_index-1];source=reuse[update_index]
    for label,edit in (
        ("requested-byte",lambda r:r["requested_updates_hex"].update(
            first=flip(r["requested_updates_hex"]["first"]))),
        ("allocation-address",lambda r:r["hia"]["before"]["first"].update(
            address=r["hia"]["before"]["first"]["address"]+8)),
        ("guard-byte",lambda r:r["linux"]["after"]["first"].update(
            bytes_hex=flip(r["linux"]["after"]["first"]["bytes_hex"]))),
        ("first-update-omitted",lambda r:r["hia"].update(after=copy.deepcopy(r["hia"]["before"]))),
    ):
        mutate("caller-update-"+label,source["transition"],edit,
               lambda r:acquisition.memory.verify_transition(acquisition,r,previous,item))
    mutate("reuse-missing-transition",source,lambda r:r.update(transition=None),
           lambda r:check_reuse(r,update_index))
    dual_index=next(i for i,item in enumerate(schedule) if item["caller_updates_hex"] and item["case"]["export"]==E)
    dual_item=schedule[dual_index];dual_previous=reuse[dual_index-1];dual_source=reuse[dual_index]
    mutate("dual-update-unrequested-first-reset",dual_source["transition"],
        lambda r:r["hia"]["after"]["first"].update(
            bytes_hex=flip(r["hia"]["after"]["first"]["bytes_hex"],r["hia"]["after"]["first"]["root_offset"])),
        lambda r:acquisition.memory.verify_transition(acquisition,r,dual_previous,dual_item))
    mutate("dual-update-second-not-written",dual_source["transition"],
        lambda r:r["linux"]["after"].update(second=copy.deepcopy(r["linux"]["before"]["second"])),
        lambda r:acquisition.memory.verify_transition(acquisition,r,dual_previous,dual_item))
    def coherent_reallocation(row,index,kind):
        case=schedule[index]["case"]
        for side in ("hia","linux"):
            for when in ("before","after"):
                memory=row[side]["buffers"][when][kind]
                root=bytes.fromhex(case[kind+"_hex"] if when=="before" else row[side][kind+"_after_hex"])
                initial=bytes.fromhex(case[kind+"_hex"])
                row[side]["buffers"][when][kind]=acquisition.snapshot_value(
                    memory["address"]+(1<<32),initial,side+"-"+kind,memory["alignment"],root)
    for index,root in ((stable_index,"first"),(dual_index,"first"),(dual_index,"second")):
        mutate("coherent-reallocation-breaks-chain-%d-"%index+root,reuse[index],
               lambda r,i=index,k=root:coherent_reallocation(r,i,k),lambda r,i=index:check_reuse(r,i))
    owned_start=6*len(cases)
    owned_amount=6*(len(geometry_schedule)+len(schedule))+6
    owned_events=[acquisition.strict(raw) for raw in event_lines[owned_start:owned_start+owned_amount]]
    acquisition.same(sum(row["phase"]=="reuse-input-update" for row in owned_events),6,
                     "Six distinct actual caller updates required")
    def check_owned_events(rows):
        stream=io.StringIO("".join(acquisition.encoded(r)+"\n" for r in rows))
        acquisition.memory.verify_owned(acquisition,report["owned_memory"],stream)
        acquisition.same(stream.read(),"","Extra owned event")
    update_position=next(i for i,row in enumerate(owned_events) if row["phase"]=="reuse-input-update")
    mutate("owned-missing-caller-update",owned_events,lambda r:r.pop(update_position),check_owned_events)
    mutate("owned-duplicate-caller-update",owned_events,
           lambda r:r.insert(update_position,copy.deepcopy(r[update_position])),check_owned_events)
    mutate("owned-caller-update-before-after-order",owned_events,
           lambda r:r[update_position]["buffers"]["hia"].update(
               before=copy.deepcopy(r[update_position]["buffers"]["hia"]["after"])),check_owned_events)
    mutate("owned-caller-update-index",owned_events,
           lambda r:r[update_position].update(index=r[update_position]["index"]+1),check_owned_events)
    mutate("owned-caller-update-event-as-call",owned_events,
           lambda r:r[update_position].update(event="attempt"),check_owned_events)
    for key in ("geometry_summary","reuse_summary"):
        mutate("owned-summary-"+key,report["owned_memory"],lambda r,k=key:r[k].update(calls=r[k]["calls"]+1),
               lambda r:acquisition.memory.verify_owned(acquisition,r,
                         io.StringIO("".join(acquisition.encoded(v)+"\n" for v in owned_events))))

    protected=report["protected"]["records"]
    protected_schedule=acquisition.memory.protected_cases(acquisition)
    categories=("resident-skip","resident-trim","resident-replace","resident-sysfs",
        "empty-trim-readonly","shape-no-access","first-NUL-readonly-refusal",
        "first-NUL-second-noaccess","second-NUL")
    selected=[next(i for i,spec in enumerate(protected_schedule) if spec["access_kind"]==kind) for kind in categories]
    for protected_index in selected:
        record=protected[protected_index];spec=protected_schedule[protected_index]
        source=acquisition.strict(Path(record["child"]["path"]).read_bytes())
        with acquisition.gzip.open(source["events"]["path"],"rt",encoding="utf-8") as stream:
            child_events=stream.read()
        def check_protected(value,index=protected_index,text=child_events):
            acquisition.memory.verify_protected_record(acquisition,value,index,protected_schedule[index],io.StringIO(text))
        edits=[
            ("return",lambda r:r["hia"].update(result=r["hia"]["result"]^1)),
            ("getter",lambda r:r["linux"].update(observations=r["linux"]["observations"]^1)),
            ("fixed-zero-upper-word",lambda r:r["linux"].update(observation_upper_word=1)),
            ("access-kind",lambda r:r["spec"].update(access_kind="changed-access-kind")),
            ("raw-first-length-highword",lambda r:r["spec"].update(first_length=r["spec"]["first_length"]^(1<<32))),
            ("raw-second-length-highword",lambda r:r["spec"].update(second_length=r["spec"]["second_length"]^(1<<32))),
            ("physical-first-length-highword",lambda r:r["hia"]["arguments"].__setitem__(1,r["hia"]["arguments"][1]^(1<<32))),
            ("missing-physical-argument",lambda r:r["hia"]["arguments"].pop()),
            ("extra-physical-argument",lambda r:r["linux"]["arguments"].append(0)),
            ("inaccessible-guard-claim",lambda r:r["hia"]["buffers"]["before"]["first"].update(inaccessible_guard_pages_observed=True)),
            ("mprotect-result",lambda r:r["support_events"][1].update(result=-1)),
            ("signed-mmap-fd-not-u64",lambda r:r["support_events"][0]["arguments"].__setitem__(4,acquisition.MASK64)),
            ("missing-unmap",lambda r:r["support_events"].pop()),
            ("target-call-count",lambda r:r["phase_counts"].update({"protected-HIA":2})),
            ("scope-new-subject-load",lambda r:r["scope"].update(new_target_library_loads=1)),
            ("scope-native-store-trace",lambda r:r["scope"].update(individual_native_or_C_store_events_observed=True)),
            ("scope-strim-caller-root-claim",lambda r:r["scope"].update(original_C_strim_not_executed_directly_on_caller_root=False)),
        ]
        if len(source["hia"]["arguments"])==4:
            edits.append(("fourth-physical-argument-highword",lambda r:r["linux"]["arguments"].__setitem__(
                3,r["linux"]["arguments"][3]^(1<<32))))
        if spec["export"]==R:
            for key in ("raw_old","raw_new"):
                edits.append(("raw-selector-highword-"+key,lambda r,k=key:r["spec"].update({k:r["spec"][k]^(1<<32)})))
        for kind in acquisition.memory.root_names(acquisition,spec):
            edits.extend([
                (kind+"-page-byte",lambda r,k=kind:r["hia"]["buffers"]["after"][k].update(
                    bytes_hex=flip(r["hia"]["buffers"]["after"][k]["bytes_hex"]))),
                (kind+"-root-final",lambda r,k=kind:r["linux"].update({k+"_after_hex":flip(r["linux"][k+"_after_hex"])})),
                (kind+"-protection",lambda r,k=kind:r["hia"]["buffers"]["before"][k].update(protection_during_target=7)),
                (kind+"-mapping-geometry",lambda r,k=kind:r["hia"]["buffers"]["before"][k].update(mapping_bytes=4096)),
                (kind+"-placement",lambda r,k=kind:r["spec"]["root_placements"].update(
                    {k:"head" if r["spec"]["root_placements"][k]=="tail" else "tail"})),
            ])
        for label,edit in edits:
            mutate("protected-%02d-"%protected_index+label,source,edit,check_protected)
    for label,edit in (
        ("missing-protected-child",lambda r:r["records"].pop()),
        ("wrong-child-order",lambda r:r["records"].reverse()),
        ("child-artifact-identity",lambda r:r["records"][0]["child"].update(sha256="0"*64)),
        ("process-artifact-identity",lambda r:r["records"][0]["process"].update(sha256="0"*64)),
        ("protected-summary-count",lambda r:r["summary"].update(calls=r["summary"]["calls"]+1)),
    ):
        mutate(label,report["protected"],edit,
            lambda value:acquisition.memory.verify_protected(acquisition,value,build,report["linux_reference"]))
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
          ("target-library",lambda:C.CDLL("never-load-string_util-replay.so")),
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
