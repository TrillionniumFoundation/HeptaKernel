#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Helper geometry, real same-allocation chains and protected observations.
Importing this module performs no target operation. Saved verification is data-only.
"""
from collections import Counter
import ctypes as C
import gzip
import os
from pathlib import Path
import signal
import sys
import time

def geometry_cases(h):
    P=h.catalog.PARSE;N=h.catalog.NEXT
    schedule=(
      ("parse-empty",P,b"\0",b"\0",None),
      ("parse-comma-empty",P,b",\0",b"\0",None),
      ("parse-comma-continuation",P,b"a,a,a,\0",b"a,a,\0",None),
      ("parse-ignored-suffix",P,b"x,a\0\xfftail",b"a\0ignored",None),
      ("parse-equals-boundary",P,b"a=1\0",b"a\0",None),
      ("parse-first-no-NUL",P,b"xxxx",b"a\0",None),
      ("parse-second-no-NUL",P,b"\0",b"yyyy",None),
      ("parse-second-shape",P,b"a\0",b"a\0",0),
      ("next-empty",N,b"\0",h.catalog.poison(23,1),None),
      ("next-bare-quote",N,b'"\0',h.catalog.poison(24,2),None),
      ("next-quoted-value",N,b'x="a b" y\0',h.catalog.poison(31,3),None),
      ("next-equals-sentinel",N,b"==x\0",h.catalog.poison(16,4),None),
      ("next-NBSP",N,b"a\xa0b\0",h.catalog.poison(19,5),None),
      ("next-missing-NUL",N,b"x"*33,h.catalog.poison(23,6),None),
      ("next-short-metadata",N,b"a=b\0",h.catalog.poison(23,7),15),
      ("next-full-metadata-view",N,b'a="x"\0suffix',h.catalog.poison(4096,8),None),
    )
    rows=[]
    for family,export,a_view,b_view,b_declared in schedule:
        for slot in range(8):
            index=len(rows);a=3+slot%3;b=5+slot%2
            first=h.catalog.poison(a,index)+a_view+h.catalog.poison(5,index+1)
            second=h.catalog.poison(b,index+2)+b_view+h.catalog.poison(7,index+3)
            case=h.catalog.make_case("geometry-%03d"%index,"geometry/"+family,export,first,second,
                first_offset=a,second_offset=b,first_length=len(a_view),
                second_length=len(b_view) if b_declared is None else b_declared)
            rows.append(dict(case=case,buffer_index=h.ORDINARY_COUNT+3+index))
    h.same(len(rows),128,"Helper geometry schedule changed")
    return rows

def _moving_alignment_index(base,delta):
    # Root alignment stays fixed while the ABI view cursor advances.
    return (base//8)*8+(base%8+delta)%8

def reuse_cases(h):
    rows=[];base=h.ORDINARY_COUNT+3+128
    for sequence,group in enumerate(h.catalog.sequence_models()):
        allocation_index=base+sequence
        for item in group["calls"]:
            case=item["case"]
            rows.append(dict(case=case,sequence=sequence,step=item["step"],kind="original-KUnit",
                buffer_index=_moving_alignment_index(allocation_index,case["first_offset"]),
                initial_buffer_index=allocation_index,caller_update_hex=None,
                literal=item["literal"],model_cursor_before=item["allocation_cursor_before"],
                model_cursor_after=item["allocation_cursor_after"]))
    for sequence,group in enumerate(h.catalog.reuse_sequences(),3):
        first=bytes.fromhex(group["initial_first_hex"]);second=bytes.fromhex(group["initial_second_hex"])
        for step,update in enumerate(group["updates"]):
            if update is not None:
                changed=bytes.fromhex(update);h.same(len(changed),len(first),"Reuse root resized");first=changed
            case=h.catalog.make_case(group["name"]+"-%d"%step,"same-allocation-extra-reuse",
                                     group["export"],first,second)
            rows.append(dict(case=case,sequence=sequence,step=step,kind="extra-input-update",
                buffer_index=base+sequence,initial_buffer_index=base+sequence,caller_update_hex=update,
                literal=None,model_cursor_before=None,model_cursor_after=None))
            model=h.model(case);first=bytes.fromhex(model["first_after_hex"]);second=bytes.fromhex(model["second_after_hex"])
    h.same(len(rows),13,"Seven original and six extra reuse calls required")
    h.same(sum(x["caller_update_hex"] is not None for x in rows),4,"Exactly four input updates required")
    return rows

def summary_rows(h,rows):
    return dict(calls=len(rows),original_entries=sum(r["linux"]["original_entries"] for r in rows),
                fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in rows),
                allocation_observations=sum(2*len(r["hia"]["buffers"]["before"]) for r in rows),
                by_export=dict(Counter(r["export"] for r in rows)))

def verify_transition(h,transition,previous,case,buffer_index):
    h.same(sorted(transition),["hia","linux"],"Missing actual caller update")
    first,second=h.case_inputs(case)
    for side in ("hia","linux"):
        record=transition[side]
        h.same(sorted(record),["after","before"],"Unexpected update fields")
        h.same(record["before"],previous[side]["buffers"]["after"],"Previous actual root chain lost")
        before=record["before"];after=dict(before)
        after["first"]=h.snapshot_value(before["first"]["address"],first,side+"-first",
                                        before["first"]["alignment"],first)
        h.same(record["after"],after,"Update changed second root, guards or allocation")
        h.same(h.root_hex(after["second"]),second.hex(),"Metadata was reset instead of retained")


def _actual_literal(h,target,case):
    first=bytes.fromhex(target["first_after_hex"]);second=bytes.fromhex(target["second_after_hex"])
    start=case["first_offset"];out=case["second_offset"]
    parameter=int.from_bytes(second[out:out+8],"little")
    value=int.from_bytes(second[out+8:out+16],"little")
    def string_at(index):
        h.native.require(0<=index<len(first),"Original literal cursor outside complete root")
        stop=first.find(b"\0",index)
        h.native.require(stop>=index,"Original literal lacks NUL")
        return first[index:stop].decode("ascii")
    return dict(param=string_at(start+parameter),
                value=None if value==h.MASK64 else string_at(start+value),
                next=string_at(start+target["result"]))

def _reuse_extras(h,item,row,previous):
    if item["kind"]!="original-KUnit":
        return dict(cursor_binding=None,original_literal=None)
    case=item["case"]
    before_hia=0 if previous is None else previous["cursor_binding"]["actual_hia_after"]
    before_linux=0 if previous is None else previous["cursor_binding"]["actual_linux_after"]
    h.same((before_hia,before_linux),(case["first_offset"],case["first_offset"]),
           "Independent actual cursor did not select the next argument view")
    binding=dict(actual_hia_before=before_hia,actual_linux_before=before_linux,
        actual_hia_after=before_hia+row["hia"]["result"],
        actual_linux_after=before_linux+row["linux"]["result"],
        model_before=item["model_cursor_before"],model_after=item["model_cursor_after"])
    h.same((binding["actual_hia_after"],binding["actual_linux_after"]),
           (item["model_cursor_after"],item["model_cursor_after"]),"Original cursor chain differs")
    observed=dict(expected=item["literal"],hia=_actual_literal(h,row["hia"],case),
                  linux=_actual_literal(h,row["linux"],case))
    h.same(observed["hia"],item["literal"],"Actual HIA original literal differs")
    h.same(observed["linux"],item["literal"],"Actual C original literal differs")
    return dict(cursor_binding=binding,original_literal=observed)

_REUSE_FIELDS=frozenset(("sequence","step","kind","transition","cursor_binding","original_literal"))

def _reuse_base(row):
    return {key:value for key,value in row.items() if key not in _REUSE_FIELDS}

def _verify_reuse_chain(h,item,row,previous):
    h.same((row["sequence"],row["step"],row["kind"]),
           (item["sequence"],item["step"],item["kind"]),"Reuse schedule differs")
    if item["step"]==0:
        h.same(row["transition"],None,"First call cannot have a caller update")
        previous=None
    elif item["caller_update_hex"] is None:
        h.same(row["transition"],None,"Original sequence cannot reset argument or metadata roots")
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],previous[side]["buffers"]["after"],
                   "Original sequence reallocated or reset bytes")
    else:
        verify_transition(h,row["transition"],previous,item["case"],item["buffer_index"])
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],row["transition"][side]["after"],
                   "Reuse invocation not bound to actual caller update")
    extras=_reuse_extras(h,item,row,previous)
    h.same({key:row[key] for key in extras},extras,"Original actual cursor/literal evidence changed")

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
            elif item["caller_update_hex"] is not None:
                transition={};first,_=h.case_inputs(case)
                for side,pair in zip(("hia","linux"),pairs,strict=True):
                    before=h.pair_snapshot(pair)
                    C.memmove(pair["first"].pointer,first,len(first))
                    transition[side]=dict(before=before,after=h.pair_snapshot(pair))
                verify_transition(h,transition,previous,case,buffer_index)
                events.write(h.encoded(dict(phase="reuse-input-update",index=index,event="observed",buffers=transition))+"\n")
                events.flush()

            observed,linux=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,
                                         "reuse",index,case,buffer_index,pairs)
            base=dict(index=index,**h.public_case(case),model=h.model(case),hia=observed,linux=linux)
            row=dict(base,sequence=item["sequence"],step=item["step"],kind=item["kind"],transition=transition)
            row.update(_reuse_extras(h,item,row,previous))
            journal.write(h.encoded(row)+"\n");journal.flush()
            h.verify_observation(base,index,case,buffer_index)
            _verify_reuse_chain(h,item,row,previous)
            reuse.append(row);previous=row
    return dict(geometry=h.identity(geometry_path),reuse=h.identity(reuse_path),
                geometry_summary=summary_rows(h,geometry),reuse_summary=summary_rows(h,reuse))

def verify_owned(h,report,events):
    h.same(sorted(report),["geometry","geometry_summary","reuse","reuse_summary"],"Unexpected owned report")
    for key in ("geometry","reuse"):
        h.same(h.identity(report[key]["path"]),report[key],"Memory journal changed")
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
            if item["caller_update_hex"] is not None:
                raw_event=events.readline();h.native.require(bool(raw_event),"Missing caller update event")
                h.same(h.strict(raw_event),dict(phase="reuse-input-update",index=index,event="observed",
                       buffers=row["transition"]),"Caller update event differs")
            h.verify_triplet_events(events,"reuse",index,case,row);reuse.append(row);previous=row
        h.same(journal.read(),"","Extra reuse record")
    h.same(report["geometry_summary"],summary_rows(h,geometry),"Geometry summary changed")
    h.same(report["reuse_summary"],summary_rows(h,reuse),"Reuse summary changed")
    h.same(len(geometry),128,"Incomplete geometry matrix");h.same(len(reuse),13,"Incomplete reuse schedule")
    h.same(sum(r["kind"]=="original-KUnit" for r in reuse),7,"Original call count changed")
    h.same(sum(r["transition"] is not None for r in reuse),4,"Caller update count changed")
    allocations=summary_rows(h,geometry)["allocation_observations"]+sum(
        2*len(row["hia"]["buffers"]["before"]) for row in reuse if row["step"]==0)
    return dict(calls=len(geometry)+len(reuse),geometry_calls=len(geometry),reuse_calls=len(reuse),
        original_sequence_calls=7,extra_reuse_calls=6,between_call_update_events=4,
        original_entries=sum(r["linux"]["original_entries"] for r in geometry+reuse),
        fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in geometry+reuse),
        actual_allocations=allocations)

def protected_cases(h):
    rows=[]
    def add(family,export,first,second,access,first_length=None,second_length=None):
        case=h.catalog.make_case("protected-%02d"%len(rows),family,export,first,second,
              first_length=first_length,second_length=second_length)
        rows.append(dict(case,access_kind=access))
    P=h.catalog.PARSE;N=h.catalog.NEXT
    parse=(
      ("empty",b"\0",b"\0"),("comma-empty",b",\0",b"\0"),
      ("comma-continuation",b"a,a,a,\0",b"a,a,\0"),("comma-hit",b"a,b\0",b"b\0"),
      ("equals-boundary",b"a=1\0",b"a\0"),("high-bytes",b"\xa0\xff,\0",b"\xa0\xff\0"),
      ("ignored-suffix",b"a\0suffix",b"a\0tail"),
      ("long-resident",b"x"*4094+b",\0",b"v\0"))
    for family,first,second in parse:
        add("resident-parse/"+family,P,first,second,"resident-parse")
    nxt=(
      ("empty",b"\0"),("bare-quote",b'"\0'),("equals-sentinel",b"==x\0"),
      ("quoted-value",b'a="b c" d\0'),("NBSP",b"a\xa0b\0"),
      ("byte-85",b"a\x85b\0"),("ignored-suffix",b"a\0tail"),
      ("long-resident",b"x"*4095+b"\0"))
    for slot,(family,first) in enumerate(nxt):
        add("resident-next/"+family,N,first,h.catalog.poison(16+slot,len(rows)),"resident-next")
    for export in (P,N):
        for size in (0,4097,1<<32,1<<63,h.MASK64):
            second=b"a\0" if export==P else h.catalog.poison(16,len(rows))
            add("raw-first-shape",export,b"\0",second,"shape-no-access",first_length=size)
    for size in (0,4097,1<<32,1<<63,h.MASK64):
        add("raw-second-shape",P,b"a\0",b"a\0","shape-no-access",second_length=size)
    for size in (0,15,4097,1<<32,1<<63,h.MASK64):
        add("raw-second-shape",N,b"a\0",h.catalog.poison(16,len(rows)),
            "shape-no-access",second_length=size)
    for export in (P,N):
        for size in (1,4096):
            second=b"a\0" if export==P else h.catalog.poison(16,len(rows))
            add("first-NUL-before-second-access",export,b"x"*size,second,"first-NUL-second-noaccess")
    for size in (1,4096):
        add("second-NUL-required",P,b"\0" if size==1 else b"a\0",b"x"*size,"second-NUL")
    h.same(len(rows),43,"Protected helper schedule changed")
    return rows

def protected_model(h,spec):
    fields={"id","family","export","first_hex","second_hex","first_length","second_length",
            "first_offset","second_offset"}
    h.same(sorted(spec),sorted(fields|{"access_kind"}),"Protected field set changed")
    case={key:spec[key] for key in fields}
    h.same((spec["first_offset"],spec["second_offset"]),(0,0),"Protected roots start at actual pointers")
    h.native.require(spec["export"] in h.catalog.EXPORTS,"Unknown protected export")
    for name in ("first_length","second_length"):
        h.exact_u64(spec[name],"Raw protected length must be an exact u64")
    first=h.exact_hex(spec["first_hex"],"Exact protected first root")
    second=h.exact_hex(spec["second_hex"],"Exact protected second root")
    low=1 if spec["export"]==h.catalog.PARSE else 16
    shape=1<=spec["first_length"]<=4096 and low<=spec["second_length"]<=4096
    if not shape:
        h.same(spec["access_kind"],"shape-no-access","Raw shape category changed")
    else:
        h.same((len(first),len(second)),(spec["first_length"],spec["second_length"]),
               "Shape-admitted protected views are not fully resident")
        kind=("first-NUL-second-noaccess" if b"\0" not in first else
              "second-NUL" if spec["export"]==h.catalog.PARSE and b"\0" not in second else
              "resident-parse" if spec["export"]==h.catalog.PARSE else "resident-next")
        h.same(spec["access_kind"],kind,"Protected access-order category changed")
    return h.model(case)

def target_protection(spec,kind):
    access=spec["access_kind"]
    if access=="shape-no-access":return 0
    if access=="first-NUL-second-noaccess":return 1 if kind=="first" else 0
    if access in ("second-NUL","resident-parse"):return 1
    if access=="resident-next":return 3
    raise ValueError("Unknown protected access category")

def protected_scope(spec):
    return dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
        system_mapping_handle="ctypes.CDLL(None)",access_kind=spec["access_kind"],
        raw_abi_access_order_probe=spec["access_kind"] in ("shape-no-access","first-NUL-second-noaccess"),
        resident_owned_admission_case=spec["access_kind"] in ("resident-parse","resident-next"),
        resident_owned_rejection_case=spec["access_kind"]=="second-NUL",
        guard_pages="both surrounding PROT_NONE; their inaccessible bytes are not claimed observed",
        accessible_page_bytes_fully_observed=True,guest_calls=0,physical_memory_operations=False)

def page_pattern(h,role,page_bytes):
    seed=h.hashlib.sha256(("cmdline-helpers-v1/protected/"+role).encode("ascii")).digest()
    return (seed*((page_bytes+len(seed)-1)//len(seed)))[:page_bytes]

def page_snapshot(h,address,page_bytes,initial,role,complete,call_protection):
    h.exact_u64(address,"Exact mapped address required")
    h.native.require(address>0 and type(page_bytes) is int and 4096<=page_bytes<=65536 and
                     page_bytes&(page_bytes-1)==0 and address%page_bytes==0 and
                     address+3*page_bytes<=1<<64,"Invalid actual page geometry")
    h.native.require(len(initial)==len(complete)<=page_bytes,"Resident protected root shape differs")
    offset=page_bytes-len(initial);raw=bytearray(page_pattern(h,role,page_bytes));raw[offset:]=complete
    return dict(role=role,mapping_address=address,mapping_bytes=3*page_bytes,page_bytes=page_bytes,
                observed_page_address=address+page_bytes,observed_page_bytes=page_bytes,
                root_offset=offset,root_address=address+page_bytes+offset,root_bytes=len(initial),
                root_alignment=(address+page_bytes+offset)%8,bytes_hex=bytes(raw).hex(),
                protection_during_target=call_protection,inaccessible_guard_pages_observed=False)

def protected_arguments(h,spec,before):
    result=[before["first"]["root_address"],spec["first_length"],
            before["second"]["root_address"],spec["second_length"]]
    for value in result:h.exact_u64(value,"Exact protected argument required")
    return result

def verify_protected_target(h,row,spec,side,expected):
    h.native.require(type(row) is dict and set(row)=={
        "result","first_after_hex","second_after_hex","buffers","arguments"},"Unexpected protected target")
    h.exact_u64(row["result"],"Protected result must be an exact u64")
    h.same(row["result"],expected["return_code"],"Protected actual return differs")
    memory=row["buffers"];h.same(sorted(memory),["after","before"],"Incomplete protected memory")
    before=memory["before"];h.same(sorted(before),["first","second"],"Wrong protected roots")
    wanted_before={};wanted_after={}
    for kind in ("first","second"):
        raw=bytes.fromhex(spec[kind+"_hex"]);complete=bytes.fromhex(expected[kind+"_after_hex"])
        h.same(row[kind+"_after_hex"],expected[kind+"_after_hex"],"Complete protected root differs")
        record=before[kind];protection=target_protection(spec,kind)
        wanted_before[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,
                                         side+"-"+kind,raw,protection)
        wanted_after[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,
                                        side+"-"+kind,complete,protection)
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
    def __init__(self,h,invoke,page,initial,role,protection):
        self.h=h;self.invoke=invoke;self.initial=initial;self.role=role;self.page=page
        address=invoke("mmap",[0,3*page,3,0x22,-1,0])
        self.description=page_snapshot(h,address,page,initial,role,initial,protection)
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
    roots={}
    for kind in ("first","second"):
        raw=bytes.fromhex(after[kind]["bytes_hex"])
        roots[kind+"_after_hex"]=raw[after[kind]["root_offset"]:].hex()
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
            for kind,initial in (("first",bytes.fromhex(spec["first_hex"])),
                                 ("second",bytes.fromhex(spec["second_hex"]))):
                protection=target_protection(spec,kind)
                value=_Mapping(h,invoke,page,initial,side+"-"+kind,protection)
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
    entries=0;allocations=0;pages=0;upper=0;categories=Counter()
    h.same(len(report["records"]),43,"Incomplete protected campaign")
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
        pages+=sum(item["observed_page_bytes"] for side in ("hia","linux")
                   for item in row[side]["buffers"]["before"].values())
    h.same(dict(categories),{"resident-parse":8,"resident-next":8,"shape-no-access":21,
                             "first-NUL-second-noaccess":4,"second-NUL":2},
           "Protected access categories changed")
    h.same(entries,16,"Protected original admission count changed")
    h.same(upper,0,"Fixed-zero observation upper word changed")
    result=dict(calls=43,admitted_resident_owned_calls=16,resident_owned_rejection_calls=2,
                raw_abi_shape_no_access_calls=21,raw_abi_first_NUL_second_no_access_calls=4,
                access_categories=dict(categories),original_entries=entries,
                fixed_zero_upper_word_sum=upper,actual_allocations=allocations,
                accessible_page_bytes_recorded_before=pages,accessible_page_bytes_recorded_after=pages,
                inaccessible_guard_bytes_claimed=0,child_processes=43,new_target_library_loads=0)
    if "summary" in report:h.same(report["summary"],result,"Protected summary changed")
    return result
