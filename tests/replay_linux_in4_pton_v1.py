#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read complete saved IPv4 packets with four pinned static decodes and no target execution."""
from __future__ import annotations
import argparse, copy, ctypes as C, io, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_in4_pton_v1_native as acquisition
SCHEMA="heptakernel.linux-in4-pton-replay.v1"

def malformed_controls(report):
    """Each retained mutation must change a meaningful saved field and be rejected."""
    h=acquisition
    with h.gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:ordinary_text=stream.read()
    with h.gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as stream:event_text=stream.read()
    ordinary_lines=ordinary_text.splitlines(keepends=True);event_lines=event_text.splitlines(keepends=True)
    rows=[h.strict(line) for line in ordinary_lines];cases=list(h.ordinary_cases());controls=[]
    original=next(row for row in rows if row["id"]=="canonical-negative")
    index=original["index"];case=cases[index]
    def run(label,value,verify):
        try:verify(value)
        except (ValueError,AssertionError,KeyError,TypeError) as error:
            controls.append(dict(label=label,rejected=True,error=type(error).__name__+": "+str(error),malformed_record=value))
        else:raise ValueError("Saved-record mutation accepted: "+label)
    def mutate(label,source,edit,verify):
        changed=copy.deepcopy(source);edit(changed)
        h.native.require(h.encoded(changed)!=h.encoded(source),"Mutation was a no-op: "+label)
        run(label,changed,verify)
    def change(label,edit):
        mutate(label,original,edit,lambda row:h.verify_observation(row,index,case))
    def flip(value,at=0):
        raw=bytearray.fromhex(value);h.native.require(bool(raw),"Mutation requires a byte")
        raw[at]^=1;return raw.hex()
    def target_only(row):return {k:row[k] for k in ("result","roots_after","buffers")}
    def coherent_word(row,mask):
        row["linux"]=h.linux_observation(target_only(row["linux"]),row["linux"]["observations"]^mask)
    def both_returns(row):
        for side in ("hia","linux"):row[side]["result"]^=1
    def coherent_root(row,root,at):
        for side in ("hia","linux"):
            raw=bytearray.fromhex(row[side]["roots_after"][root]);raw[at]^=1
            row[side]["roots_after"][root]=raw.hex()
            memory=row[side]["buffers"]["after"][root];allocation=bytearray.fromhex(memory["bytes_hex"])
            start=memory["root_offset"];allocation[start:start+len(raw)]=raw;memory["bytes_hex"]=allocation.hex()
    change("HIA-return",lambda row:row["hia"].update(result=row["hia"]["result"]^1))
    change("C-return",lambda row:row["linux"].update(result=row["linux"]["result"]^1))
    change("both-actual-returns",both_returns)
    for root in ("source","result"):
        for side in ("hia","linux"):
            change(side+"-"+root+"-final",lambda row,s=side,r=root:
                   row[s]["roots_after"].update({r:flip(row[s]["roots_after"][r])}))
        change("coherent-both-final-"+root,lambda row,r=root:coherent_root(row,r,0))
        change("raw-before-"+root,lambda row,r=root:row["roots"].update({r:flip(row["roots"][r])}))
        change("raw-before-suffix-"+root,lambda row,r=root:row["roots"].update({r:flip(row["roots"][r],-1)}))
        change("model-final-"+root,lambda row,r=root:row["model"]["roots_after"].update({r:flip(row["model"]["roots_after"][r])}))
    for key in ("return_code","original_entries"):
        change("model-"+key,lambda row,k=key:row["model"].update({k:row["model"][k]^1}))
    for key in ("id","family","export","oracle_entry","classification"):
        change("case-"+key,lambda row,k=key:row.update({k:row[k]+"-changed"}))
    change("case-index",lambda row:row.update(index=row["index"]+1))
    change("extra-field",lambda row:row.update(unobserved_bytes_claimed=True))
    change("missing-HIA",lambda row:row.pop("hia"))
    change("missing-C",lambda row:row.pop("linux"))
    for label,value in (("boolean",True),("float",1.0),("negative",-1),("u64-overflow",1<<64)):
        change("return-type-"+label,lambda row,v=value:row["hia"].update(result=v))
    change("actual-C-entry",lambda row:row["linux"].update(original_entries=row["linux"]["original_entries"]^1))
    change("actual-upper-word",lambda row:row["linux"].update(observation_upper_word=1))
    change("actual-getter-word",lambda row:row["linux"].update(observations=row["linux"]["observations"]^1))
    change("coherent-getter-admission",lambda row:coherent_word(row,1))
    change("coherent-getter-upper",lambda row:coherent_word(row,1<<32))
    for root in ("source","result"):
        for side in ("hia","linux"):
            for when in ("before","after"):
                for offset,label in ((0,"left"),(-1,"right")):
                    change(side+"-"+when+"-"+root+"-"+label+"-guard",
                           lambda row,s=side,w=when,r=root,i=offset:row[s]["buffers"][w][r].update(
                               bytes_hex=flip(row[s]["buffers"][w][r]["bytes_hex"],i)))
        for field,value in (("address",0),("root_address",1),("allocation_bytes",1),("root_offset",0),("root_bytes",0)):
            change("allocation-"+root+"-"+field,lambda row,r=root,k=field,v=value:
                   row["hia"]["buffers"]["before"][r].update({k:v}))
    change("allocation-alignment",lambda row:row["hia"]["buffers"]["before"]["result"].update(
        alignment=row["hia"]["buffers"]["before"]["result"]["alignment"]^1))
    change("same-root-alias",lambda row:row["linux"]["buffers"]["before"].update(
        source=copy.deepcopy(row["hia"]["buffers"]["before"]["source"])))
    def row_change(label,source,edit):
        mutate(label,source,edit,lambda row:h.verify_observation(row,source["index"],cases[source["index"]]))
    for source in rows:
        if source["classification"] not in {r["classification"] for r in rows[:source["index"]]}:
            row_change("class-admission-"+source["classification"],source,lambda row:coherent_word(row,1))
    for field in ("srclen","delimiter"):
        source=next(row for row in rows if row["scalars"][field]>h.MASK32)
        row_change("complete-u64-"+field,source,lambda row,k=field:row["scalars"].update({k:row["scalars"][k]&h.MASK32}))
    source=next(row for row in rows if row["id"]=="empty-explicit")
    row_change("zero-length-still-enters-original",source,lambda row:coherent_word(row,1))
    row_change("zero-length-is-ordinary-failure",source,both_returns)
    source=next(row for row in rows if row["id"]=="three-groups")
    row_change("failure-zero-is-an-original-call",source,lambda row:coherent_word(row,1))
    row_change("failure-preserves-old-IP",source,lambda row:coherent_root(row,"result",0))
    row_change("failure-end-must-be-published",source,lambda row:coherent_root(row,"result",4))
    def retain_old_end(row):
        for side in ("hia","linux"):
            final=bytearray.fromhex(row[side]["roots_after"]["result"])
            final[4:]=bytes.fromhex(row["roots"]["result"])[4:]
            row[side]["roots_after"]["result"]=final.hex()
            before=row[side]["buffers"]["before"]["result"]
            row[side]["buffers"]["after"]["result"]=h.snapshot_value(
                before["address"],bytes.fromhex(row["roots"]["result"]),side+"-result",
                before["alignment"],bytes(final))
    row_change("coherent-both-failure-omitted-end",source,retain_old_end)
    source=next(row for row in rows if row["id"]=="negative-requires-NUL-before-colon")
    row_change("negative-strlen-precedes-colon-parse",source,lambda row:coherent_word(row,1))
    row_change("bounded-refusal-keeps-entire-packet",source,lambda row:coherent_root(row,"result",4))
    source=next(row for row in rows if row["id"]=="early-colon-no-NUL")
    row_change("explicit-colon-does-not-require-later-NUL",source,lambda row:coherent_word(row,1))
    source=next(row for row in rows if row["id"]=="negative-high-byte-delimiter")
    row_change("signed-char-delimiter-priority",source,
        lambda row:row["scalars"].update(delimiter=254))
    def coherent_alias(row):
        for name in ("source","result"):
            address=row["hia"]["buffers"]["before"][name]["address"]
            initial=bytes.fromhex(row["roots"][name])
            alignment=row["linux"]["buffers"]["before"][name]["alignment"]
            for when in ("before","after"):
                final=initial if when=="before" else bytes.fromhex(row["linux"]["roots_after"][name])
                row["linux"]["buffers"][when][name]=h.snapshot_value(address,initial,"linux-"+name,alignment,final)
    change("coherent-HIA-C-allocation-alias",coherent_alias)
    change("invented-second-source-alias",lambda row:row["hia"]["buffers"]["after"].update(
        phantom=copy.deepcopy(row["hia"]["buffers"]["after"]["source"])))
    pair=[h.strict(line) for line in event_lines[6*index:6*index+2]]
    def check_pair(value):
        stream=io.StringIO("".join(h.encoded(row)+"\n" for row in value))
        target=original["hia"]
        h.verify_event_pair(stream,"ordinary-HIA",index,case["export"],
            h.physical_arguments(case,target["buffers"]["before"]),target["result"],
            target["buffers"]["before"],target["buffers"]["after"])
        h.same(stream.read(),"","Extra pair event")
    mutate("actual-event-return",pair,lambda row:row[1].update(result=row[1]["result"]^1),check_pair)
    for argument in range(6):
        mutate("full-physical-argument-%d"%argument,pair,
               lambda row,a=argument:row[0]["arguments"].__setitem__(a,row[0]["arguments"][a]^(1<<32)),check_pair)
    for label,edit in (("missing-return",lambda row:row.pop()),("swapped",lambda row:row.reverse()),
        ("extra-return",lambda row:row.append(copy.deepcopy(row[-1]))),
        ("wrong-phase",lambda row:row[0].update(phase="ordinary-wrapper")),
        ("wrong-entry",lambda row:row[0].update(entry="changed")),
        ("wrong-root-arity",lambda row:row[0]["buffers"].pop("result"))):
        mutate("event-"+label,pair,edit,check_pair)
    triplet=[h.strict(line) for line in event_lines[6*index:6*index+6]]
    def check_triplet(value):
        stream=io.StringIO("".join(h.encoded(row)+"\n" for row in value))
        h.verify_triplet_events(stream,"ordinary",index,case,original)
        h.same(stream.read(),"","Extra triplet event")
    for label,edit in (("getter-before-wrapper",lambda row:row.__setitem__(slice(2,6),row[4:6]+row[2:4])),
        ("getter-return",lambda row:row[5].update(result=row[5]["result"]^1)),
        ("getter-arguments",lambda row:row[4]["arguments"].append(0)),
        ("getter-memory",lambda row:row[4].update(buffers={})),
        ("duplicate-wrapper",lambda row:row.insert(4,copy.deepcopy(row[2])))):
        mutate(label,triplet,edit,check_triplet)
    for label,changed in (("missing",ordinary_lines[1:]),("extra",ordinary_lines+ordinary_lines[:1]),
                           ("swapped",[ordinary_lines[1],ordinary_lines[0],*ordinary_lines[2:]])):
        run("ordinary-"+label,dict(mutation=label),
            lambda _,lines=changed:h.verify_ordinary_records(io.StringIO("".join(lines)),io.StringIO(event_text)))
    run("strict-duplicate-json-key",'{"value":1,"value":2}',lambda value:h.strict(value))
    run("strict-nonfinite-json",'{"value":NaN}',lambda value:h.strict(value))

    for wrong_index,(record,spec) in enumerate(zip(report["controls"],h.control_cases(),strict=True)):
        source=h.strict(Path(record["observation"]["path"]).read_bytes())
        def check_wrong(row,i=wrong_index,c=spec):h.verify_control_observation(row,i,c)
        mutate("wrong-%d-marked-correct"%wrong_index,source,
               lambda row:row.update(discrepancy_detected=False),check_wrong)
        mutate("wrong-%d-label"%wrong_index,source,lambda row:row.update(variant="correct"),check_wrong)
        def replace_with_correct(row):
            row["hia"]["result"]=row["model"]["return_code"]
            for name,value in row["model"]["roots_after"].items():
                row["hia"]["roots_after"][name]=value
                before=row["hia"]["buffers"]["before"][name]
                initial=bytes.fromhex(row["roots"][name]);final=bytes.fromhex(value)
                row["hia"]["buffers"]["after"][name]=h.snapshot_value(
                    before["address"],initial,"hia-"+name,before["alignment"],final)
        mutate("wrong-%d-real-discrepancy-required"%wrong_index,source,replace_with_correct,check_wrong)
        mutate("wrong-%d-actual-original-entry"%wrong_index,source,lambda row:coherent_word(row,1),check_wrong)
    for name in ("build_report","journal","call_events"):
        original_ref=report[name]
        for field,value in (("sha256","0"*64),("bytes",original_ref["bytes"]+1)):
            mutate("file-identity-"+name+"-"+field,original_ref,lambda row,k=field,v=value:row.update({k:v}),
                   lambda row:h.same(h.identity(row["path"]),row,"Observed file identity changed"))
    for side in ("loaded_subject","loaded_linux"):
        for when in ("before","after"):
            reference=report[side][when]
            mutate(side+"-"+when+"-text-identity",reference,lambda row:row.update(sha256="0"*64),
                   lambda row:h.same(h.identity(row["path"]),row,"Actual loaded full text identity changed"))
    build=h.strict(Path(report["build_report"]["path"]).read_bytes())
    mutate("build-report-reference-binding",report["build_report"],lambda row:row.update(sha256="0"*64),
           lambda row:h.verify_build_reference(row,h.abi_exports(),h.identity(h.SOURCE)))
    for original_row in report["inputs"].values():
        source_identity=original_row;break
    mutate("source-input-identity",source_identity,lambda row:row.update(sha256="0"*64),
           lambda row:h.same(h.identity(row["path"]),row,"Runtime input changed"))
    dependency=report["linux_reference"]["dependency_file"]
    raw=Path(dependency["path"]).read_bytes()
    files=h.reference_files();reference_output=Path(report["linux_reference"]["output"])
    for label,bad in (("target",b"wrong:"+raw.split(b":",1)[1]),
                       ("extra-rule",raw+b"\nsecond: /unretained\n"),
                       ("extra-file",raw.rstrip()+b" /unretained\n"),
                       ("make-expansion",raw.rstrip()+b" $(UNTRUSTED)\n"),
                       ("NUL",raw+b"\0")):
        run("C-dependency-"+label,dict(raw_hex=bad.hex()),
            lambda row:h.dependency_paths(bytes.fromhex(row["raw_hex"]),reference_output,files))
    with h.gzip.open(report["owned_memory"]["raw_shape"]["path"],"rt",encoding="utf-8") as stream:
        raw_rows=[h.strict(line) for line in stream]
    raw_schedule=h.memory.raw_shape_cases(h)
    for raw_index,source in enumerate(raw_rows):
        item=raw_schedule[raw_index]
        if "declared_lengths" in item["case"]:
            field="declared_lengths"
            key=next(k for k,v in item["case"][field].items()
                     if v!=len(bytes.fromhex(item["case"]["roots"][k])))
        else:
            field="scalars"
            key=next(k for k,v in item["case"][field].items() if h.catalog.signed(v) is None)
        mutate("raw-metadata-%d-full-u64"%raw_index,source,
               lambda row,f=field,k=key:row[f].update({k:row[f][k]^(1<<32)}),
               lambda row,i=raw_index,item=item:h.verify_observation(row,i,item["case"],item["buffer_index"]))
        mutate("raw-metadata-%d-no-original-entry"%raw_index,source,lambda row:coherent_word(row,1),
               lambda row,i=raw_index,item=item:h.verify_observation(row,i,item["case"],item["buffer_index"]))
    with h.gzip.open(report["owned_memory"]["geometry"]["path"],"rt",encoding="utf-8") as stream:
        geometry=[h.strict(line) for line in stream]
    geometry_schedule=h.memory.geometry_cases(h)
    for source in (geometry[0],next(row for row in geometry if row["id"]=="geometry-failure-end-0")):
        item=geometry_schedule[source["index"]]
        for root in source["hia"]["buffers"]["before"]:
            mutate("geometry-%d-%s-alignment"%(source["index"],root),source,
                   lambda row,k=root:row["hia"]["buffers"]["before"][k].update(
                       alignment=row["hia"]["buffers"]["before"][k]["alignment"]^1),
                   lambda row,source=source,item=item:h.verify_observation(row,source["index"],item["case"],item["buffer_index"]))
    with h.gzip.open(report["owned_memory"]["reuse"]["path"],"rt",encoding="utf-8") as stream:
        reused=[h.strict(line) for line in stream]
    schedule=h.memory.reuse_cases(h)
    def check_reuse(row,i):
        item=schedule[i];previous=None if item["step"]==0 else reused[i-1]
        h.verify_observation(h.memory._reuse_base(row),i,item["case"],item["buffer_index"])
        h.memory._verify_reuse_chain(h,item,row,previous)
    stable_index=next(i for i,item in enumerate(schedule) if item["step"] and not item["caller_updates_hex"])
    stable=reused[stable_index]
    for key in ("expected","hia","linux"):
        mutate("reuse-return-binding-"+key,stable,
               lambda row,k=key:row["actual_return_binding"].update({k:row["actual_return_binding"][k]^1}),
               lambda row:check_reuse(row,stable_index))
    for side in ("hia","linux"):
        for when in ("before","after"):
            mutate("reuse-actual-end-"+side+"-"+when,stable,
                   lambda row,s=side,w=when:row["actual_packets"][s][w].update(
                       end_offset=row["actual_packets"][s][w]["end_offset"]^1),
                   lambda row:check_reuse(row,stable_index))
            mutate("reuse-actual-IP-"+side+"-"+when,stable,
                   lambda row,s=side,w=when:row["actual_packets"][s][w].update(
                       IPv4_octets_hex=flip(row["actual_packets"][s][w]["IPv4_octets_hex"])),
                   lambda row:check_reuse(row,stable_index))
    for label,edit in (("group",lambda row:row.update(group="changed")),
                       ("step",lambda row:row.update(step=row["step"]+1)),
                       ("sequence",lambda row:row.update(sequence=row["sequence"]+1)),
                       ("transition",lambda row:row.update(transition={})),
                       ("literal",lambda row:row.update(literal_return=row["literal_return"]^1))):
        mutate("reuse-"+label,stable,edit,lambda row:check_reuse(row,stable_index))
    def move_root(row,root):
        for side in ("hia","linux"):
            for when in ("before","after"):
                old=row[side]["buffers"][when][root]
                actual=bytes.fromhex(row["roots"][root] if when=="before" else row[side]["roots_after"][root])
                row[side]["buffers"][when][root]=h.snapshot_value(
                    old["address"]+(1<<32),bytes.fromhex(row["roots"][root]),side+"-"+root,old["alignment"],actual)
    for root in ("source","result"):
        mutate("same-address-chain-"+root,stable,lambda row,k=root:move_root(row,k),
               lambda row:check_reuse(row,stable_index))
    repair_index=next(i for i,item in enumerate(schedule) if item["caller_updates_hex"])
    repaired=reused[repair_index];item=schedule[repair_index];previous=reused[repair_index-1]
    for label,edit in (
        ("request",lambda row:row["requested_updates_hex"].update(source=flip(row["requested_updates_hex"]["source"]))),
        ("omitted",lambda row:row["hia"].update(after=copy.deepcopy(row["hia"]["before"]))),
        ("packet-reset",lambda row:row["linux"]["after"]["result"].update(
            bytes_hex=flip(row["linux"]["after"]["result"]["bytes_hex"],row["linux"]["after"]["result"]["root_offset"]))),
        ("guard",lambda row:row["hia"]["after"]["source"].update(
            bytes_hex=flip(row["hia"]["after"]["source"]["bytes_hex"]))),
    ):
        mutate("caller-repair-"+label,repaired["transition"],edit,
               lambda row:h.memory.verify_transition(h,row,previous,item))
    mutate("reuse-repair-record-required",repaired,lambda row:row.update(transition=None),
           lambda row:check_reuse(row,repair_index))
    amount=6*(h.memory.RAW_SHAPE_COUNT+h.memory.GEOMETRY_COUNT+h.memory.REUSE_COUNT)+h.memory.UPDATE_COUNT
    owned_events=[h.strict(line) for line in event_lines[6*len(cases):6*len(cases)+amount]]
    def check_owned(value):
        stream=io.StringIO("".join(h.encoded(row)+"\n" for row in value))
        h.memory.verify_owned(h,report["owned_memory"],stream);h.same(stream.read(),"","Extra owned event")
    repair_position=next(i for i,row in enumerate(owned_events) if row["phase"]=="reuse-input-update")
    mutate("actual-repair-event-missing",owned_events,lambda row:row.pop(repair_position),check_owned)
    mutate("actual-repair-event-duplicate",owned_events,
           lambda row:row.insert(repair_position,copy.deepcopy(row[repair_position])),check_owned)
    mutate("actual-repair-event-order",owned_events,
           lambda row:row[repair_position].update(event="attempt"),check_owned)
    for key in ("raw_shape_summary","geometry_summary","reuse_summary","summary"):
        mutate("owned-"+key+"-count",report["owned_memory"],
               lambda row,k=key:row[k].update(calls=row[k]["calls"]+1),
               lambda row:h.memory.verify_owned(h,row,io.StringIO("".join(h.encoded(x)+"\n" for x in owned_events))))

    protected_schedule=h.memory.protected_cases(h)
    chosen=[];seen=set()
    for i,spec in enumerate(protected_schedule):
        if spec["access_kind"] not in seen:chosen.append(i);seen.add(spec["access_kind"])
    for protected_index in chosen:
        record=report["protected"]["records"][protected_index];spec=protected_schedule[protected_index]
        source=h.strict(Path(record["child"]["path"]).read_bytes())
        with h.gzip.open(source["events"]["path"],"rt",encoding="utf-8") as stream:child_text=stream.read()
        def check_child(row,i=protected_index,spec=spec,text=child_text):
            h.memory.verify_protected_record(h,row,i,spec,io.StringIO(text))
        edits=[
            ("HIA-return",lambda row:row["hia"].update(result=row["hia"]["result"]^1)),
            ("C-getter",lambda row:row["linux"].update(observations=row["linux"]["observations"]^1)),
            ("C-upper",lambda row:row["linux"].update(observation_upper_word=1)),
            ("access-kind",lambda row:row["spec"].update(access_kind="changed")),
            ("raw-argument",lambda row:row["hia"]["arguments"].__setitem__(1,row["hia"]["arguments"][1]^(1<<32))),
            ("missing-argument",lambda row:row["linux"]["arguments"].pop()),
            ("extra-argument",lambda row:row["hia"]["arguments"].append(0)),
            ("mprotect-result",lambda row:row["support_events"][1].update(result=-1)),
            ("signed-mmap-fd",lambda row:row["support_events"][0]["arguments"].__setitem__(4,h.MASK64)),
            ("missing-munmap",lambda row:row["support_events"].pop()),
            ("actual-count",lambda row:row["phase_counts"].update({"protected-HIA":2})),
            ("target-load-scope",lambda row:row["scope"].update(new_target_library_loads=1)),
            ("per-store-claim",lambda row:row["scope"].update(individual_native_or_C_store_events_observed=True)),
        ]
        for root in h.root_names(spec["case"]):
            edits.extend([
                (root+"-whole-page",lambda row,k=root:row["hia"]["buffers"]["after"][k].update(
                    bytes_hex=flip(row["hia"]["buffers"]["after"][k]["bytes_hex"]))),
                (root+"-permission",lambda row,k=root:row["hia"]["buffers"]["before"][k].update(
                    protection_during_target=row["hia"]["buffers"]["before"][k]["protection_during_target"]^1)),
                (root+"-guard-claim",lambda row,k=root:row["linux"]["buffers"]["before"][k].update(
                    inaccessible_guard_pages_observed=True)),
                (root+"-placement",lambda row,k=root:row["spec"]["root_placements"].update(
                    {k:"head" if row["spec"]["root_placements"][k]=="tail" else "tail"})),
            ])
            if source["linux"]["roots_after"][root]:
                edits.append((root+"-final-byte",lambda row,k=root:row["linux"]["roots_after"].update(
                    {k:flip(row["linux"]["roots_after"][k])})))
        if "declared_lengths" in spec["case"]:
            key=next(k for k,v in spec["case"]["declared_lengths"].items()
                     if v!=len(bytes.fromhex(spec["case"]["roots"][k])))
            edits.append(("full-u64-declared",lambda row,k=key:row["spec"]["case"]["declared_lengths"].update(
                {k:row["spec"]["case"]["declared_lengths"][k]^(1<<32)})))
        for key in ("srclen","delimiter"):
            edits.append(("full-u64-"+key,lambda row,k=key:row["spec"]["case"]["scalars"].update(
                {k:row["spec"]["case"]["scalars"][k]^(1<<32)})))
        for label,edit in edits:mutate("protected-%02d-"%protected_index+label,source,edit,check_child)
    for label,edit in (("missing-child",lambda row:row["records"].pop()),
        ("child-order",lambda row:row["records"].reverse()),
        ("child-identity",lambda row:row["records"][0]["child"].update(sha256="0"*64)),
        ("process-identity",lambda row:row["records"][0]["process"].update(sha256="0"*64))):
        mutate(label,report["protected"],edit,
               lambda row:h.memory.verify_protected(h,row,build,report["linux_reference"]))
    h.same(len({r["label"] for r in controls}),len(controls),"Malformed-control labels must be unique")
    h.native.require(all(r["rejected"] for r in controls),"A malformed saved record was accepted")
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
          ("target-library",lambda:C.CDLL("never-load-in4_pton-replay.so")),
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
