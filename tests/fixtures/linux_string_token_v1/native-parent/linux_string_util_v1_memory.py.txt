#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""String-utility geometry, same-allocation chains and protected observations.
Importing performs no target operation. Saved verification consumes only data.
"""
from collections import Counter
import ctypes as C
import gzip
import os
from pathlib import Path
import signal
import sys
import time

GEOMETRY_COUNT=264
REUSE_COUNT=21
REUSE_GROUPS=6
UPDATE_COUNT=6
PROTECTED_COUNT=67

def root_names(h,case):
    return ("first","second") if case["export"]==h.catalog.STREQ else ("first",)

def geometry_cases(h):
    c=h.catalog;rows=[]
    schedule=(
      ("skip-whitespace",c.SKIP,b" \t\xa0A \0TAIL",b"",{}),
      ("skip-missing-NUL",c.SKIP,b"xxxx",b"",{}),
      ("skip-shape",c.SKIP,b"A\0",b"",dict(first_length=0)),
      ("trim-mixed",c.TRIM,b" \tA \t\0TAIL",b"",{}),
      ("trim-all-whitespace",c.TRIM,b" \t\xa0\0TAIL",b"",{}),
      ("trim-empty",c.TRIM,b"\0TAIL",b"",{}),
      ("replace-insert-zero",c.REPLACE,b"aba\0a",b"",dict(raw_old=97,raw_new=0)),
      ("replace-same-byte",c.REPLACE,b"aba\0a",b"",dict(raw_old=97,raw_new=97)),
      ("replace-high-selector",c.REPLACE,b"\xffA\xff\0T",b"",dict(raw_old=h.MASK64,raw_new=256)),
      ("sysfs-extra-LF",c.STREQ,b"A\0TAIL",b"A\n\0TAIL",{}),
      ("sysfs-mismatch",c.STREQ,b"A\0TAIL",b"A\r\0TAIL",{}),
      ("sysfs-second-missing-NUL",c.STREQ,b"A\0TAIL",b"yyyy",{}),
    )
    for family,export,first_span,second_span,overrides in schedule:
        for slot in range(64 if export==c.STREQ else 8):
            index=len(rows);first_offset=3+slot%3
            first=c.poison(first_offset,index)+first_span+c.poison(7,index+1)
            second=b"";second_offset=0
            if export==c.STREQ:
                second_offset=5+slot%5
                second=c.poison(second_offset,index+2)+second_span+c.poison(9,index+3)
            arguments=dict(first_offset=first_offset,first_length=len(first_span),
                second_offset=second_offset,second_length=len(second_span))
            arguments.update(overrides)
            case=c.make_case("geometry-%03d"%index,"geometry/"+family,export,first,second,**arguments)
            rows.append(dict(case=case,buffer_index=h.ORDINARY_COUNT+3+index))
    h.same(len(rows),GEOMETRY_COUNT,"String geometry schedule changed")
    return rows

def _moving_alignment_index(base,first_delta,second_delta):
    return (base//64)*64+(((base//8)%8+second_delta)%8)*8+(base%8+first_delta)%8

def reuse_cases(h):
    rows=[];base=h.ORDINARY_COUNT+3+GEOMETRY_COUNT
    for sequence,spec in enumerate(h.catalog.reuse_sequences()):
        roots={"first":bytes.fromhex(spec["initial_first_hex"]),
               "second":bytes.fromhex(spec["initial_second_hex"])}
        original_offsets=None;allocation_index=base+sequence
        for step,description in enumerate(spec["steps"]):
            updates=description["update"]
            for name,value in updates.items():
                changed=bytes.fromhex(value);h.same(len(changed),len(roots[name]),"Caller resized a reuse root")
                roots[name]=changed
            case=h.catalog.reuse_case(spec,description,roots["first"],roots["second"],step)
            if original_offsets is None:original_offsets=(case["first_offset"],case["second_offset"])
            buffer_index=_moving_alignment_index(allocation_index,
                case["first_offset"]-original_offsets[0],case["second_offset"]-original_offsets[1])
            rows.append(dict(case=case,sequence=sequence,group=spec["name"],step=step,
                buffer_index=buffer_index,initial_buffer_index=allocation_index,
                caller_updates_hex=dict(updates),expected_return=description["expected_return"]))
            model=h.model(case)
            h.same(model["return_code"],description["expected_return"],"Frozen reuse literal/model differs")
            roots={"first":bytes.fromhex(model["first_after_hex"]),"second":bytes.fromhex(model["second_after_hex"])}
    h.same(len(rows),REUSE_COUNT,"Catalog reuse call count changed")
    h.same(len({r["sequence"] for r in rows}),REUSE_GROUPS,"Catalog reuse group count changed")
    h.same(sum(bool(r["caller_updates_hex"]) for r in rows),UPDATE_COUNT,"Caller update count changed")
    return rows

def summary_rows(h,rows):
    return dict(calls=len(rows),original_entries=sum(r["linux"]["original_entries"] for r in rows),
        fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in rows),
        allocation_observations=sum(2*len(r["hia"]["buffers"]["before"]) for r in rows),
        by_export=dict(Counter(r["export"] for r in rows)))

def verify_transition(h,transition,previous,item):
    h.same(sorted(transition),["hia","linux","requested_updates_hex"],"Incomplete caller update")
    h.same(transition["requested_updates_hex"],item["caller_updates_hex"],"Caller requested different bytes")
    case=item["case"];names=root_names(h,case)
    h.native.require(bool(item["caller_updates_hex"]) and set(item["caller_updates_hex"])<=set(names),"Invalid caller update roots")
    for side in ("hia","linux"):
        record=transition[side];h.same(sorted(record),["after","before"],"Unexpected caller update fields")
        before=record["before"];h.same(before,previous[side]["buffers"]["after"],"Previous actual full-root chain lost")
        h.same(sorted(before),sorted(names),"Caller changed actual root arity")
        after=dict(before)
        for name,hex_value in item["caller_updates_hex"].items():
            raw=bytes.fromhex(hex_value)
            h.same(len(raw),before[name]["root_bytes"],"Caller resized a root")
            after[name]=h.snapshot_value(before[name]["address"],raw,side+"-"+name,
                                        before[name]["alignment"],raw)
        h.same(record["after"],after,"Caller update changed another root/address/guard")
        for name in names:h.same(h.root_hex(after[name]),case[name+"_hex"],"Next call not bound to exact updated bytes")

_REUSE_FIELDS=frozenset(("sequence","group","step","transition","literal_return","actual_return_binding"))

def _reuse_base(row):
    return {key:value for key,value in row.items() if key not in _REUSE_FIELDS}

def _verify_reuse_chain(h,item,row,previous):
    h.same((row["sequence"],row["group"],row["step"]),
           (item["sequence"],item["group"],item["step"]),"Reuse schedule changed")
    h.same(row["literal_return"],item["expected_return"],"Reuse return literal changed")
    binding=dict(expected=item["expected_return"],hia=row["hia"]["result"],linux=row["linux"]["result"])
    h.same(row["actual_return_binding"],binding,"Actual reuse return binding changed")
    h.same((binding["hia"],binding["linux"]),(binding["expected"],binding["expected"]),"Actual reuse return differs")
    if item["step"]==0:
        h.same(row["transition"],None,"First call cannot have a caller update")
    elif not item["caller_updates_hex"]:
        h.same(row["transition"],None,"Unscheduled caller update")
        h.native.require(previous is not None and previous["sequence"]==item["sequence"],"Previous reuse group missing")
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],previous[side]["buffers"]["after"],
                   "Same-allocation chain reset bytes or addresses")
    else:
        h.native.require(previous is not None and previous["sequence"]==item["sequence"],"Previous reuse group missing")
        verify_transition(h,row["transition"],previous,item)
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],row["transition"][side]["after"],
                   "Target call did not follow actual caller update")

def owned_campaign(h,loaded,oracle,c_address,c_text,output,events,counts):
    output.mkdir(exist_ok=False);geometry=[];reuse=[]
    geometry_path=output/"geometry.jsonl.gz";reuse_path=output/"reuse.jsonl.gz"
    with gzip.open(geometry_path,"xt",encoding="utf-8") as journal:
        for index,item in enumerate(geometry_cases(h)):
            case=item["case"];buffer_index=item["buffer_index"]
            observed,linux=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,
                                         "geometry",index,case,buffer_index)
            row=dict(index=index,**h.public_case(case),model=h.model(case),hia=observed,linux=linux)
            journal.write(h.encoded(row)+"\n");journal.flush()
            h.verify_observation(row,index,case,buffer_index);geometry.append(row)
    previous=None;pairs=None
    with gzip.open(reuse_path,"xt",encoding="utf-8") as journal:
        for index,item in enumerate(reuse_cases(h)):
            case=item["case"];buffer_index=item["buffer_index"];transition=None
            if item["step"]==0:
                pairs=(h.buffer_pair(case,buffer_index,"hia"),h.buffer_pair(case,buffer_index,"linux"))
                previous=None
            elif item["caller_updates_hex"]:
                transition=dict(requested_updates_hex=item["caller_updates_hex"])
                for side,pair in zip(("hia","linux"),pairs,strict=True):
                    before=h.pair_snapshot(pair)
                    for name,hex_value in item["caller_updates_hex"].items():
                        raw=bytes.fromhex(hex_value);C.memmove(pair[name].pointer,raw,len(raw))
                    transition[side]=dict(before=before,after=h.pair_snapshot(pair))
                verify_transition(h,transition,previous,item)
                events.write(h.encoded(dict(phase="reuse-input-update",index=index,event="observed",buffers=transition))+"\n")
                events.flush()
            observed,linux=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,
                                         "reuse",index,case,buffer_index,pairs)
            base=dict(index=index,**h.public_case(case),model=h.model(case),hia=observed,linux=linux)
            row=dict(base,sequence=item["sequence"],group=item["group"],step=item["step"],transition=transition,
                literal_return=item["expected_return"],
                actual_return_binding=dict(expected=item["expected_return"],hia=observed["result"],linux=linux["result"]))
            journal.write(h.encoded(row)+"\n");journal.flush()
            h.verify_observation(base,index,case,buffer_index);_verify_reuse_chain(h,item,row,previous)
            reuse.append(row);previous=row
    return dict(geometry=h.identity(geometry_path),reuse=h.identity(reuse_path),
                geometry_summary=summary_rows(h,geometry),reuse_summary=summary_rows(h,reuse))

def verify_owned(h,report,events):
    h.same(sorted(report),["geometry","geometry_summary","reuse","reuse_summary"],"Unexpected owned report")
    for key in ("geometry","reuse"):h.same(h.identity(report[key]["path"]),report[key],"Memory journal changed")
    geometry=[];reuse=[]
    with gzip.open(report["geometry"]["path"],"rt",encoding="utf-8") as journal:
        for index,item in enumerate(geometry_cases(h)):
            raw=journal.readline();h.native.require(bool(raw),"Missing geometry record")
            row=h.strict(raw);h.verify_observation(row,index,item["case"],item["buffer_index"])
            h.verify_triplet_events(events,"geometry",index,item["case"],row);geometry.append(row)
        h.same(journal.read(),"","Extra geometry record")
    previous=None
    with gzip.open(report["reuse"]["path"],"rt",encoding="utf-8") as journal:
        for index,item in enumerate(reuse_cases(h)):
            raw=journal.readline();h.native.require(bool(raw),"Missing reuse record")
            row=h.strict(raw);case=item["case"]
            h.native.require(_REUSE_FIELDS<=set(row),"Incomplete reuse binding")
            h.verify_observation(_reuse_base(row),index,case,item["buffer_index"])
            _verify_reuse_chain(h,item,row,previous)
            if item["caller_updates_hex"]:
                raw_event=events.readline();h.native.require(bool(raw_event),"Missing caller update event")
                h.same(h.strict(raw_event),dict(phase="reuse-input-update",index=index,event="observed",
                       buffers=row["transition"]),"Caller update event changed")
            h.verify_triplet_events(events,"reuse",index,case,row);reuse.append(row);previous=row
        h.same(journal.read(),"","Extra reuse record")
    h.same(report["geometry_summary"],summary_rows(h,geometry),"Geometry summary changed")
    h.same(report["reuse_summary"],summary_rows(h,reuse),"Reuse summary changed")
    h.same(len(geometry),GEOMETRY_COUNT,"Incomplete geometry matrix")
    h.same(len(reuse),REUSE_COUNT,"Incomplete reuse schedule")
    h.same(sum(r["transition"] is not None for r in reuse),UPDATE_COUNT,"Caller update count changed")
    allocations=summary_rows(h,geometry)["allocation_observations"]+sum(
        2*len(row["hia"]["buffers"]["before"]) for row in reuse if row["step"]==0)
    return dict(calls=len(geometry)+len(reuse),geometry_calls=len(geometry),reuse_calls=len(reuse),
        catalog_reuse_calls=REUSE_COUNT,catalog_reuse_groups=REUSE_GROUPS,between_call_update_events=UPDATE_COUNT,
        original_entries=sum(r["linux"]["original_entries"] for r in geometry+reuse),
        fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in geometry+reuse),
        actual_allocations=allocations)

def protected_cases(h):
    c=h.catalog;rows=[]
    def add(family,export,first,second=b"",access=None,**kwargs):
        case=c.make_case("protected-%02d"%len(rows),family,export,first,second,**kwargs)
        names=root_names(h,case)
        placements={name:("head" if (len(rows)+slot)%2 else "tail") for slot,name in enumerate(names)}
        rows.append(dict(case,access_kind=access,root_placements=placements))
    for family,first in (
        ("empty",b"\0"),("mixed",b" \tA \0TAIL"),("NBSP",b"\xa0A\0"),
        ("byte85",b"\x85 \0"),("all-whitespace",b" \t\xa0\0"),
        ("ignored-suffix",b"A\0 \xffTAIL"),("long-spaces",b"\xa0"*4095+b"\0"),
        ("long-resident",b"A"*4095+b"\0")):
        add("resident-skip/"+family,c.SKIP,first,access="resident-skip")
    for family,first in (
        ("empty-readonly",b"\0"),("already-trimmed",b"A\0TAIL"),
        ("all-whitespace",b" \t\xa0\0"),("mixed",b" \tA \t\0TAIL"),
        ("NBSP",b"\xa0A\xa0\0"),("byte85",b"\x85\0"),
        ("long-allspace",b"\xa0"*4095+b"\0"),("long-resident",b"A"*4095+b"\0")):
        add("resident-trim/"+family,c.TRIM,first,
            access="empty-trim-readonly" if family=="empty-readonly" else "resident-trim")
    for family,first,old,new in (
        ("empty",b"\0",97,0),("inserted-zero",b"aba\0a",97,0),
        ("same-byte",b"aba\0a",97,97),("old-zero",b"aba\0a",0,122),
        ("high-selector",b"\xffA\xff\0T",h.MASK64,256),
        ("low-byte-projection",b"\x80x\x80\0",128+(1<<32),255+(1<<48)),
        ("ignored-suffix",b"aaa\0aaa",97,122),
        ("long-all-replaced",b"A"*4095+b"\0",65,0)):
        add("resident-replace/"+family,c.REPLACE,first,access="resident-replace",raw_old=old,raw_new=new)
    for family,left,right in (
        ("empty",b"\0",b"\0"),("right-LF",b"A\0",b"A\n\0"),
        ("left-LF",b"A\n\0",b"A\0"),("nontransitive-link",b"x\n\0",b"x\n\n\0"),
        ("multiple-extra-LF",b"x\0",b"x\n\n\0"),("CR",b"A\0",b"A\r\0"),
        ("high-byte",b"\xa0\xff\0",b"\xa0\xff\n\0"),
        ("long-resident",b"A"*4095+b"\0",b"A"*4095+b"\0")):
        add("resident-sysfs/"+family,c.STREQ,left,right,access="resident-sysfs")
    for export in c.EXPORTS:
        for length in (0,4097,1<<32,1<<63,h.MASK64):
            add("raw-first-shape",export,b"\0",b"\0" if export==c.STREQ else b"",
                access="shape-no-access",first_length=length)
    for length in (0,4097,1<<32,1<<63,h.MASK64):
        add("raw-second-shape",c.STREQ,b"A\0",b"\0",access="shape-no-access",second_length=length)
    for export in (c.SKIP,c.TRIM,c.REPLACE):
        for length in (1,4096):
            add("first-NUL-readonly-refusal",export,b"x"*length,access="first-NUL-readonly-refusal")
    for length in (1,4096):
        add("first-NUL-second-noaccess",c.STREQ,b"x"*length,b"A\0",access="first-NUL-second-noaccess")
        add("second-NUL",c.STREQ,b"A\0",b"x"*length,access="second-NUL")
    h.same(len(rows),PROTECTED_COUNT,"Protected string schedule changed")
    return rows

def protected_model(h,spec):
    fields={"id","family","export","first_hex","second_hex","first_length","second_length",
            "first_offset","second_offset","raw_old","raw_new"}
    h.same(sorted(spec),sorted(fields|{"access_kind","root_placements"}),"Protected field set changed")
    case={key:spec[key] for key in fields};names=root_names(h,case)
    h.same((spec["first_offset"],spec["second_offset"]),(0,0),"Protected view offsets changed")
    h.native.require(spec["export"] in h.catalog.EXPORTS,"Unknown protected export")
    for name in ("first_length","second_length","raw_old","raw_new"):
        h.exact_u64(spec[name],"Protected full raw scalar required")
    roots=dict(zip(("first","second"),h.case_inputs(case),strict=True))
    h.same(sorted(spec["root_placements"]),sorted(names),"Phantom protected placement")
    h.native.require(all(v in ("head","tail") for v in spec["root_placements"].values()),"Unknown placement")
    shape=all(1<=spec[name+"_length"]<=4096 for name in names)
    if not shape:kind="shape-no-access"
    else:
        for name in names:h.same(len(roots[name]),spec[name+"_length"],"Protected view is not fully resident")
        if b"\0" not in roots["first"]:
            kind="first-NUL-second-noaccess" if spec["export"]==h.catalog.STREQ else "first-NUL-readonly-refusal"
        elif spec["export"]==h.catalog.STREQ and b"\0" not in roots["second"]:kind="second-NUL"
        elif spec["export"]==h.catalog.TRIM and roots["first"][0]==0:kind="empty-trim-readonly"
        else:kind={h.catalog.SKIP:"resident-skip",h.catalog.TRIM:"resident-trim",
                   h.catalog.REPLACE:"resident-replace",h.catalog.STREQ:"resident-sysfs"}[spec["export"]]
    h.same(spec["access_kind"],kind,"Protected access-order category changed")
    return h.model(case)

def target_protection(spec,kind):
    access=spec["access_kind"]
    if access=="shape-no-access":return 0
    if access=="first-NUL-second-noaccess":return 1 if kind=="first" else 0
    if access in ("first-NUL-readonly-refusal","second-NUL","resident-skip","resident-sysfs","empty-trim-readonly"):return 1
    if access in ("resident-trim","resident-replace"):return 3
    raise ValueError("Unknown protected access category")

def protected_scope(spec):
    access=spec["access_kind"]
    return dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
        system_mapping_handle="ctypes.CDLL(None)",access_kind=access,root_placements=spec["root_placements"],
        raw_abi_access_order_probe=access in ("shape-no-access","first-NUL-second-noaccess"),
        raw_abi_readonly_no_store_probe=access in ("empty-trim-readonly","first-NUL-readonly-refusal"),
        resident_owned_admission_case=access in ("resident-skip","resident-trim","resident-replace","resident-sysfs"),
        resident_owned_rejection_case=access=="second-NUL",
        original_C_strim="same char[4097] private array at offset1; one final terminator byte published only for nonempty input",
        original_C_strim_not_executed_directly_on_caller_root=True,
        individual_native_or_C_store_events_observed=False,model_ordered_stores_are_predictions=True,
        guard_pages="both surrounding PROT_NONE; their inaccessible bytes are not claimed observed",
        accessible_page_bytes_fully_observed=True,guest_calls=0,physical_memory_operations=False)

def page_pattern(h,role,page_bytes):
    seed=h.hashlib.sha256(("string-util-v1/protected/"+role).encode("ascii")).digest()
    return (seed*((page_bytes+len(seed)-1)//len(seed)))[:page_bytes]

def page_snapshot(h,address,page_bytes,initial,role,complete,call_protection,placement="tail"):
    h.exact_u64(address,"Exact mapped address required")
    h.native.require(address>0 and type(page_bytes) is int and 4096<=page_bytes<=65536 and
                     page_bytes&(page_bytes-1)==0 and address%page_bytes==0 and
                     address+3*page_bytes<=1<<64,"Invalid actual page geometry")
    h.native.require(len(initial)==len(complete)<=page_bytes,"Resident protected root shape differs")
    h.native.require(placement in ("head","tail"),"Unknown protected root placement")
    offset=0 if placement=="head" else page_bytes-len(initial)
    raw=bytearray(page_pattern(h,role,page_bytes));raw[offset:offset+len(initial)]=complete
    return dict(role=role,mapping_address=address,mapping_bytes=3*page_bytes,page_bytes=page_bytes,
                observed_page_address=address+page_bytes,observed_page_bytes=page_bytes,
                root_offset=offset,root_address=address+page_bytes+offset,root_bytes=len(initial),
                root_alignment=(address+page_bytes+offset)%8,bytes_hex=bytes(raw).hex(),
                protection_during_target=call_protection,placement=placement,inaccessible_guard_pages_observed=False)

def protected_arguments(h,spec,before):
    result=[before["first"]["root_address"],spec["first_length"]]
    if spec["export"]==h.catalog.STREQ:
        result.extend((before["second"]["root_address"],spec["second_length"]))
    elif spec["export"]==h.catalog.REPLACE:
        result.extend((spec["raw_old"],spec["raw_new"]))
    for value in result:h.exact_u64(value,"Exact protected argument required")
    return result

def verify_protected_target(h,row,spec,side,expected):
    h.native.require(type(row) is dict and set(row)=={
        "result","first_after_hex","second_after_hex","buffers","arguments"},"Unexpected protected target")
    h.exact_u64(row["result"],"Protected result must be an exact u64")
    h.same(row["result"],expected["return_code"],"Protected actual return differs")
    memory=row["buffers"];h.same(sorted(memory),["after","before"],"Incomplete protected memory")
    before=memory["before"];names=root_names(h,spec)
    h.same(sorted(before),sorted(names),"Wrong protected roots")
    h.same(row["second_after_hex"],expected["second_after_hex"],"Complete second-root result differs")
    wanted_before={};wanted_after={}
    for kind in names:
        raw=bytes.fromhex(spec[kind+"_hex"]);complete=bytes.fromhex(expected[kind+"_after_hex"])
        h.same(row[kind+"_after_hex"],expected[kind+"_after_hex"],"Complete protected root differs")
        record=before[kind];protection=target_protection(spec,kind)
        wanted_before[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,
                                         side+"-"+kind,raw,protection,spec["root_placements"][kind])
        wanted_after[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,
                                        side+"-"+kind,complete,protection,spec["root_placements"][kind])
    h.same(memory,dict(before=wanted_before,after=wanted_after),"Protected root/page byte binding changed")
    h.same(row["arguments"],protected_arguments(h,spec,wanted_before),"Protected raw arguments changed")
def support_schedule(h,row):
    records=[]
    ordered=[]
    for side in ("hia","linux"):
        for kind in ("first","second"):
            if kind in row[side]["buffers"]["before"]:
                ordered.append(row[side]["buffers"]["before"][kind])
    for value in ordered:
        address=value["mapping_address"];page=value["page_bytes"]
        records.extend([dict(entry="mmap",arguments=[0,3*page,3,0x22,-1,0],result=address),
                        dict(entry="mprotect",arguments=[address,page,0],result=0),
                        dict(entry="mprotect",arguments=[address+2*page,page,0],result=0)])
    for side in ("hia","linux"):
        for kind in ("first","second"):
            if kind not in row[side]["buffers"]["before"]:continue
            value=row[side]["buffers"]["before"][kind]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],
                           value["protection_during_target"]],result=0))
        for kind in ("first","second"):
            if kind not in row[side]["buffers"]["before"]:continue
            value=row[side]["buffers"]["before"][kind]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],3],result=0))
    for value in reversed(ordered):
        records.append(dict(entry="munmap",arguments=[value["mapping_address"],value["mapping_bytes"]],result=0))
    return records

def verify_protected_record(h,row,index,spec,events):
    h.native.require(type(row) is dict and set(row)=={
        "status","index","spec","model","hia","linux","support_events","phase_counts","events",
        "loaded_subject","loaded_linux","scope"},"Unexpected protected child fields")
    expected=protected_model(h,spec)
    h.same(row["status"],"PASS","Incomplete protected child");h.same(row["index"],index,"Protected child order changed")
    h.same(row["spec"],spec,"Protected raw schedule changed");h.same(row["model"],expected,"Protected model changed")
    h.same(row["scope"],protected_scope(spec),"Protected scope changed")
    verify_protected_target(h,row["hia"],spec,"hia",expected)
    base={key:row["linux"][key] for key in ("result","first_after_hex","second_after_hex","buffers","arguments")}
    verify_protected_target(h,base,spec,"linux",expected)
    h.same(row["linux"],h.linux_observation(base,expected["original_entries"]),"Protected C counter differs")
    spans=[]
    for side in ("hia","linux"):
        for item in row[side]["buffers"]["before"].values():
            spans.append((item["mapping_address"],item["mapping_address"]+item["mapping_bytes"]))
    spans.sort();h.native.require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"Protected mappings overlap")
    h.same(row["support_events"],support_schedule(h,row),"Actual mmap/mprotect/munmap receipt differs")
    h.same(row["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},"Protected call counts changed")
    for side,entry,phase in (("hia",spec["export"],"protected-HIA"),
                             ("linux",h.ORACLE_MAP[spec["export"]],"protected-wrapper")):
        target=row[side]
        h.verify_event_pair(events,phase,index,entry,target["arguments"],target["result"],
                            target["buffers"]["before"],target["buffers"]["after"])
    h.verify_event_pair(events,"protected-getter",index,h.GETTER_EXPORT,[],row["linux"]["observations"])
    h.same(events.read(),"","Extra protected call event")
    return expected

def _mapping_support(h,receipts):
    library=C.CDLL(None,use_errno=True)
    library.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
    library.mmap.restype=C.c_void_p
    library.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];library.mprotect.restype=C.c_int
    library.munmap.argtypes=[C.c_void_p,C.c_size_t];library.munmap.restype=C.c_int
    def invoke(name,arguments):
        result=getattr(library,name)(*arguments);result=0 if result is None else int(result)
        receipts.append(dict(entry=name,arguments=list(arguments),result=result))
        if name=="mmap":h.native.require(result not in (0,h.MASK64),"mmap failed, errno="+str(C.get_errno()))
        else:h.same(result,0,name+" failed, errno="+str(C.get_errno()))
        return result
    return invoke

class _Mapping:
    def __init__(self,h,invoke,page,initial,role,protection,placement):
        self.h=h;self.invoke=invoke;self.initial=initial;self.role=role;self.page=page
        address=invoke("mmap",[0,3*page,3,0x22,-1,0])
        self.description=page_snapshot(h,address,page,initial,role,initial,protection,placement)
        raw=bytes.fromhex(self.description["bytes_hex"])
        C.memmove(address+page,raw,page)
        invoke("mprotect",[address,page,0]);invoke("mprotect",[address+2*page,page,0])
    def observe(self):
        raw=C.string_at(self.description["observed_page_address"],self.page)
        return dict(self.description,bytes_hex=raw.hex())
    def protect(self,protection):
        self.invoke("mprotect",[self.description["observed_page_address"],self.page,protection])
    def close(self):
        self.invoke("munmap",[self.description["mapping_address"],self.description["mapping_bytes"]])


def _protected_invoke(h,events,counts,index,entry,phase,spec,pair,function):
    before={name:value.observe() for name,value in pair.items()}
    arguments=protected_arguments(h,spec,before)
    for value in pair.values():value.protect(value.description["protection_during_target"])
    common=dict(phase=phase,index=index,entry=entry,arguments=arguments)
    events.write(h.encoded(dict(common,event="attempt",buffers=before))+"\n");events.flush()
    result=int(function(*arguments));h.exact_u64(result,"Actual protected return outside u64");counts[phase]+=1
    for value in pair.values():value.protect(3)
    after={name:value.observe() for name,value in pair.items()}
    events.write(h.encoded(dict(common,event="return",result=result,buffers=after))+"\n");events.flush()
    roots={"second_after_hex":""}
    for kind in root_names(h,spec):
        raw=bytes.fromhex(after[kind]["bytes_hex"]);start=after[kind]["root_offset"]
        roots[kind+"_after_hex"]=raw[start:start+after[kind]["root_bytes"]].hex()
    return dict(result=result,**roots,buffers=dict(before=before,after=after),arguments=arguments)

def _protected_child(h,loaded,oracle,c_address,c_text,index,spec,directory,build,reference):
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    for descriptor,name in ((1,"child.stdout"),(2,"child.stderr")):
        handle=os.open(str(directory/name),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.dup2(handle,descriptor);os.close(handle)
    counts=Counter();receipt=dict(status="FAIL",index=index,spec=spec);mappings=[]
    try:
        page=int(os.sysconf("SC_PAGE_SIZE"));receipts=[];invoke=_mapping_support(h,receipts)
        pairs={}
        for side in ("hia","linux"):
            pair={}
            for kind in root_names(h,spec):
                initial=bytes.fromhex(spec[kind+"_hex"])
                protection=target_protection(spec,kind)
                value=_Mapping(h,invoke,page,initial,side+"-"+kind,protection,spec["root_placements"][kind])
                pair[kind]=value;mappings.append(value)
            pairs[side]=pair
        subject_load=h.load_record(loaded,directory,"inherited-hia")
        c_before=directory/"inherited-linux.before.text";c_before.write_bytes(C.string_at(c_address,len(c_text)))
        h.c_check(c_address,c_text)
        event_path=directory/"call-events.jsonl.gz"
        with gzip.open(event_path,"xt",encoding="utf-8") as events:
            hia=_protected_invoke(h,events,counts,index,spec["export"],"protected-HIA",spec,
                                 pairs["hia"],loaded[spec["export"]])
            linux=_protected_invoke(h,events,counts,index,h.ORACLE_MAP[spec["export"]],"protected-wrapper",
                                   spec,pairs["linux"],getattr(oracle,h.ORACLE_MAP[spec["export"]]))
            # Only ordinary buffer observation/protection restoration separates wrapper and getter.
            word=h.invoke_getter(events,counts,"protected-getter",index,getattr(oracle,h.GETTER_EXPORT))
            for side,observed in (("hia",hia),("linux",linux)):
                h.same({k:v.observe() for k,v in pairs[side].items()},observed["buffers"]["after"],
                       "Another entry or getter changed an independent protected mapping")
        h.finish_load(loaded,subject_load,directory,"inherited-hia");h.c_check(c_address,c_text)
        c_after=directory/"inherited-linux.after.text";c_after.write_bytes(C.string_at(c_address,len(c_text)))
        for value in reversed(mappings):value.close()
        mappings=[]
        receipt.update(status="PASS",model=protected_model(h,spec),hia=hia,linux=h.linux_observation(linux,word),
            support_events=receipts,phase_counts=dict(counts),events=h.identity(event_path),
            loaded_subject=subject_load,
            loaded_linux=dict(library=reference["library"],load_address=c_address,
                              before=h.identity(c_before),after=h.identity(c_after)),
            scope=protected_scope(spec))
        with gzip.open(event_path,"rt",encoding="utf-8") as events:
            verify_protected_record(h,receipt,index,spec,events)
        h.verify_load(subject_load,build);h.verify_load(receipt["loaded_linux"],reference)
        h.saved(directory/"child.json",receipt)
        os._exit(0)
    except BaseException as error:
        receipt.update(status="FAIL",error=repr(error),phase_counts=dict(counts))
        if not (directory/"child.json").exists():h.saved(directory/"child.json",receipt)
        os.write(2,(repr(error)+"\n").encode())
        os._exit(1)

def protected_campaign(h,loaded,oracle,c_address,c_text,output,build,reference):
    output.mkdir(exist_ok=False);rows=[]
    for index,spec in enumerate(protected_cases(h)):
        directory=output/("%02d"%index);directory.mkdir(exist_ok=False)
        pid=os.fork()
        if pid==0:_protected_child(h,loaded,oracle,c_address,c_text,index,spec,directory,build,reference)
        deadline=time.monotonic()+20;timed_out=False
        while True:
            waited,status=os.waitpid(pid,os.WNOHANG)
            if waited==pid:break
            if time.monotonic()>=deadline:
                timed_out=True;os.kill(pid,signal.SIGKILL);_,status=os.waitpid(pid,0);break
            time.sleep(0.005)
        process=dict(pid=pid,wait_status=status,exit_code=os.waitstatus_to_exitcode(status),timed_out=timed_out,
                     timeout_seconds=20,stdout=h.identity(directory/"child.stdout") if (directory/"child.stdout").is_file() else None,
                     stderr=h.identity(directory/"child.stderr") if (directory/"child.stderr").is_file() else None)
        h.saved(directory/"process.json",process)
        h.native.require(not timed_out and process["exit_code"]==0,"Protected child failed")
        rows.append(dict(index=index,spec=spec,process=h.identity(directory/"process.json"),
                         child=h.identity(directory/"child.json")))
    result=dict(records=rows)
    result["summary"]=verify_protected(h,result,build,reference)
    return result


def verify_protected(h,report,build,reference):
    h.native.require(type(report) is dict and set(report) in ({"records"},{"records","summary"}),
                     "Unexpected protected campaign fields")
    entries=0;allocations=0;pages=0;upper=0;categories=Counter();placements=Counter()
    h.same(len(report["records"]),PROTECTED_COUNT,"Incomplete protected campaign")
    for index,(spec,record) in enumerate(zip(protected_cases(h),report["records"],strict=True)):
        h.same(sorted(record),["child","index","process","spec"],"Unexpected protected record")
        h.same(record["index"],index,"Protected record order changed");h.same(record["spec"],spec,"Protected schedule changed")
        for key in ("process","child"):h.same(h.identity(record[key]["path"]),record[key],"Protected artifact changed")
        process=h.strict(Path(record["process"]["path"]).read_bytes())
        h.same(sorted(process),["exit_code","pid","stderr","stdout","timed_out","timeout_seconds","wait_status"],
               "Unexpected protected process fields")
        h.native.require(type(process["pid"]) is int and process["pid"]>0,"Invalid actual child PID")
        h.same((process["wait_status"],process["exit_code"],process["timed_out"],process["timeout_seconds"]),
               (0,0,False,20),"Protected child did not exit normally")
        for key in ("stdout","stderr"):
            h.same(h.identity(process[key]["path"]),process[key],"Protected child stream changed")
            h.same(Path(process[key]["path"]).read_bytes().hex(),"","Protected child emitted an unexpected stream")
        row=h.strict(Path(record["child"]["path"]).read_bytes())
        h.same(h.identity(row["events"]["path"]),row["events"],"Protected child event stream changed")
        with gzip.open(row["events"]["path"],"rt",encoding="utf-8") as events:
            expected=verify_protected_record(h,row,index,spec,events)
        h.verify_load(row["loaded_subject"],build);h.verify_load(row["loaded_linux"],reference)
        entries+=expected["original_entries"];upper+=row["linux"]["observation_upper_word"]
        allocations+=2*len(row["hia"]["buffers"]["before"]);categories[spec["access_kind"]]+=1
        for side in ("hia","linux"):
            for item in row[side]["buffers"]["before"].values():
                pages+=item["observed_page_bytes"];placements[item["placement"]]+=1
    h.same(dict(categories),{"resident-skip":8,"resident-trim":7,"empty-trim-readonly":1,
        "resident-replace":8,"resident-sysfs":8,"shape-no-access":25,
        "first-NUL-readonly-refusal":6,"first-NUL-second-noaccess":2,"second-NUL":2},
        "Protected access categories changed")
    h.same(entries,32,"Protected original admission count changed")
    h.same(allocations,178,"Protected physical mapping count changed")
    h.same(upper,0,"Fixed-zero observation upper word changed")
    result=dict(calls=PROTECTED_COUNT,admitted_resident_owned_calls=31,
        raw_abi_empty_readonly_no_store_calls=1,resident_owned_rejection_calls=2,
        raw_abi_shape_no_access_calls=25,raw_abi_first_NUL_readonly_refusal_calls=6,
        raw_abi_first_NUL_second_no_access_calls=2,access_categories=dict(categories),
        original_entries=entries,fixed_zero_upper_word_sum=upper,actual_allocations=allocations,
        root_placement_observations=dict(placements),accessible_page_bytes_recorded_before=pages,
        accessible_page_bytes_recorded_after=pages,inaccessible_guard_bytes_claimed=0,
        child_processes=PROTECTED_COUNT,new_target_library_loads=0)
    if "summary" in report:h.same(report["summary"],result,"Protected summary changed")
    return result
