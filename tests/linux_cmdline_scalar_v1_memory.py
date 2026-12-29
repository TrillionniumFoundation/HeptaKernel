#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary cmdline scalar memory campaigns and data-only saved verification.

Importing this module performs no native operation. Protected calls use inherited
ordinary host libraries in fork children; there is no guest or physical mapping.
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
    result=[]
    schedule=(
      (h.MEMPARSE,"empty",b"\0",0,h.catalog.POISON),
      (h.MEMPARSE,"suffix",b"1K\0",0,h.catalog.POISON),
      (h.MEMPARSE,"saturation-and-suffix",b"18446744073709551616K\0",0,h.catalog.POISON),
      (h.MEMPARSE,"ignored-suffix",b"2M\0\xffignored",0,h.catalog.POISON),
      (h.MEMPARSE,"missing-NUL",b"123",0,h.catalog.POISON),
      (h.MEMPARSE,"short-output",b"7\0",0,h.catalog.POISON[:15]),
      (h.GET_OPTION,"comma-and-value",b"17,\0",1,h.catalog.POISON),
      (h.GET_OPTION,"lone-minus",b"-\0",1,h.catalog.POISON),
      (h.GET_OPTION,"empty-value-preservation",b"\0",1,h.catalog.POISON),
      (h.GET_OPTION,"unrequested-value",b"-7,\0",0,h.catalog.POISON),
      (h.GET_OPTION,"full-width-flag-refusal",b"9,\0",(1<<32)|1,h.catalog.POISON),
      (h.GET_OPTION,"missing-NUL",b"777",1,h.catalog.POISON),
    )
    for export,family,captured,want,initial in schedule:
        for alignment in range(8):
            index=len(result)
            case=dict(id="geometry-%03d"%index,family="geometry/"+family,export=export,
                      captured_hex=captured.hex(),want_value=want,initial_output_hex=initial.hex())
            result.append(dict(case=case,buffer_index=h.ORDINARY_COUNT+3+index))
    h.same(len(result),96,"Geometry schedule changed")
    return result

def reuse_cases(h):
    result=[]
    sequences=(
      (h.MEMPARSE,(("success",b"1K\0",0),("missing-NUL-refusal",b"999",0),("recovery",b"2M\0",0))),
      (h.GET_OPTION,(("success",b"7,\0",1),("full-flag-refusal",b"9,\0",(1<<32)|1),("recovery",b"-1\0",1))),
      (h.GET_OPTION,(("success",b"9,\0",1),("empty-preserves-value",b"\0\xff\xff",1),
                     ("unrequested-preserves-value",b"-\0\xff",0),("requested-no-digit-writes-zero",b"-\0\xff",1))),
    )
    for sequence,(export,steps) in enumerate(sequences):
        initial=h.catalog.POISON
        for step,(family,captured,want) in enumerate(steps):
            case=dict(id="reuse-%d-%d"%(sequence,step),family="reuse/"+family,export=export,
                      captured_hex=captured.hex(),want_value=want,initial_output_hex=initial.hex())
            result.append(dict(case=case,buffer_index=h.ORDINARY_COUNT+3+96+sequence,
                               sequence=sequence,step=step))
            initial=bytes.fromhex(h.model(case)["output_hex"])
    h.same(len(result),10,"Reuse schedule changed")
    return result

def summary_rows(h,rows):
    return dict(calls=len(rows),original_entries=sum(r["linux"]["original_entries"] for r in rows),
                warning_requests=sum(r["linux"]["warning_requests"] for r in rows),
                allocation_observations=sum(2*len(r["hia"]["buffers"]["before"]) for r in rows),
                by_export=dict(Counter(r["export"] for r in rows)))

def verify_transition(h,transition,previous,case,buffer_index):
    h.native.require(type(transition) is dict and set(transition)=={"hia","linux"},"Missing actual reuse update")
    captured,initial=h.catalog.unpack_case(case)
    for side in ("hia","linux"):
        record=transition[side]
        h.native.require(set(record)=={"before","after"},"Unexpected reuse update fields")
        h.same(record["before"],previous[side]["buffers"]["after"],"Same allocation continuity lost")
        before=record["before"];after=dict(before);alignment,_=h.alignment_pair(buffer_index)
        after["input"]=h.snapshot_value(before["input"]["address"],captured,side+"-input",alignment,captured)
        h.same(record["after"],after,"Reuse update changed output, guards, address or extra input bytes")
        if "output" in after:h.same(h.root_hex(after["output"]),initial.hex(),"Reuse initial output is not prior actual output")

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
            else:
                transition={}
                captured,_=h.catalog.unpack_case(case)
                for side,pair in zip(("hia","linux"),pairs,strict=True):
                    before=h.pair_snapshot(pair)
                    C.memmove(pair["input"].pointer,captured,len(captured))
                    after=h.pair_snapshot(pair)
                    transition[side]=dict(before=before,after=after)
                verify_transition(h,transition,previous,case,buffer_index)
                events.write(h.encoded(dict(phase="reuse-input-update",index=index,event="observed",buffers=transition))+"\n")
                events.flush()
            observed,linux=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,
                                         "reuse",index,case,buffer_index,pairs)
            base=dict(index=index,**h.public_case(case),model=h.model(case),hia=observed,linux=linux)
            row=dict(base,sequence=item["sequence"],step=item["step"],transition=transition)
            journal.write(h.encoded(row)+"\n");journal.flush()
            h.verify_observation(base,index,case,buffer_index)
            if transition is not None:
                for side in ("hia","linux"):
                    h.same(row[side]["buffers"]["before"],transition[side]["after"],"Reuse invocation changed between observations")
            reuse.append(row);previous=row
    return dict(geometry=h.identity(geometry_path),reuse=h.identity(reuse_path),
                geometry_summary=summary_rows(h,geometry),reuse_summary=summary_rows(h,reuse))

def verify_owned(h,report,events):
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
            h.same((row["sequence"],row["step"]),(item["sequence"],item["step"]),"Reuse schedule changed")
            base={k:v for k,v in row.items() if k not in ("sequence","step","transition")}
            h.verify_observation(base,index,case,item["buffer_index"])
            if item["step"]==0:h.same(row["transition"],None,"Initial reuse call cannot claim a previous allocation")
            else:
                verify_transition(h,row["transition"],previous,case,item["buffer_index"])
                for side in ("hia","linux"):
                    h.same(row[side]["buffers"]["before"],row["transition"][side]["after"],"Reuse call/update binding changed")
                raw_event=events.readline();h.native.require(bool(raw_event),"Missing reuse update event")
                h.same(h.strict(raw_event),dict(phase="reuse-input-update",index=index,event="observed",buffers=row["transition"]),
                       "Reuse update event differs")
            h.verify_triplet_events(events,"reuse",index,case,row);reuse.append(row);previous=row
        h.same(journal.read(),"","Extra reuse record")
    h.same(report["geometry_summary"],summary_rows(h,geometry),"Geometry summary changed")
    h.same(report["reuse_summary"],summary_rows(h,reuse),"Reuse summary changed")
    h.same(len(geometry),96,"Incomplete geometry matrix");h.same(len(reuse),10,"Incomplete reuse matrix")
    # Allocations persist within each sequence; count allocations rather than repeated observations.
    allocations=summary_rows(h,geometry)["allocation_observations"]+sum(
        2*len(row["hia"]["buffers"]["before"]) for row in reuse if row["step"]==0)
    return dict(calls=106,geometry_calls=96,reuse_calls=10,
                original_entries=sum(r["linux"]["original_entries"] for r in geometry+reuse),
                warning_requests=sum(r["linux"]["warning_requests"] for r in geometry+reuse),
                actual_allocations=allocations,between_call_update_events=7)

def protected_cases(h):
    result=[]
    def add(export,family,captured,initial,want=0,in_length=None,out_length=None,raw_negative=False,missing_NUL=False):
        index=len(result)
        result.append(dict(id="protected-%02d"%index,family=family,export=export,
                           captured_hex=captured.hex(),want_value=want,initial_output_hex=initial.hex(),
                           declared_input_length=len(captured) if in_length is None else in_length,
                           declared_output_length=len(initial) if out_length is None else out_length,
                           raw_abi_no_access_negative=raw_negative,
                           missing_NUL_output_no_access_negative=missing_NUL))
    for family,captured in (
        ("empty",b"\0"),("suffix",b"1K\0"),
        ("integer-saturation-and-suffix",b"18446744073709551616K\0"),
        ("prefix-no-hex-digit",b"0x\0"),("ignored-after-first-NUL",b"1K\0\xfftail"),
        ("maximum-resident-input",b"9"*4095+b"\0")):
        add(h.MEMPARSE,family,captured,h.catalog.POISON)
    for family,captured,want in (
        ("lone-minus",b"-\0",1),("empty-requested-value",b"\0",1),
        ("comma-consumed",b"17,\0",1),("hyphen-not-consumed",b"17-\0",1),
        ("saturated-negation-and-narrowing",b"-18446744073709551616\0",1),
        ("unrequested-value",b"7,\0",0),("maximum-resident-input",b"9"*4095+b"\0",1)):
        add(h.GET_OPTION,family,captured,h.catalog.POISON,want)
    for export,captured,want in ((h.MEMPARSE,b"1"*4096,0),(h.MEMPARSE,b"K",0),
                                 (h.GET_OPTION,b"-",1),(h.GET_OPTION,b"9"*4096,0)):
        add(export,"missing-NUL-no-output-access",captured,h.catalog.POISON,want,missing_NUL=True)
    for export in h.EXPORTS:
        for length in (0,4097,1<<63,h.MASK64):
            captured=b"" if length==0 else b"7\0"
            add(export,"raw-input-shape-no-access",captured,h.catalog.POISON,
                in_length=length,raw_negative=True)
        for length in (0,15,17,h.MASK64):
            initial=(h.catalog.POISON+b"x")[:length] if length<=17 else h.catalog.POISON
            add(export,"raw-output-shape-no-access",b"7\0",initial,
                out_length=length,raw_negative=True)
    for flag in (2,1<<32,(1<<32)|1,h.MASK64):
        add(h.GET_OPTION,"raw-full-flag-no-access",b"7\0",h.catalog.POISON,flag,raw_negative=True)
    h.same(len(result),37,"Protected schedule changed")
    return result

def protected_model(h,spec):
    captured=bytes.fromhex(spec["captured_hex"]);initial=bytes.fromhex(spec["initial_output_hex"])
    for key in ("want_value","declared_input_length","declared_output_length"):
        h.exact_u64(spec[key],"Protected raw scalar must be a full u64")
    shape=(1<=spec["declared_input_length"]<=4096 and spec["declared_output_length"]==16 and
           (spec["export"]==h.MEMPARSE or spec["want_value"] in (0,1)))
    h.same(shape,not spec["raw_abi_no_access_negative"],"Raw shape/flag classification changed")
    if shape:
        h.same((len(captured),len(initial)),(spec["declared_input_length"],spec["declared_output_length"]),
               "Protected shape-admitted roots are not fully resident")
        h.same(b"\0" not in captured,spec["missing_NUL_output_no_access_negative"],
               "Protected first-NUL classification changed")
        return h.catalog.model(spec["export"],captured,spec["want_value"],initial)
    h.same(spec["missing_NUL_output_no_access_negative"],False,"Shape refusal must not claim NUL scanning")
    return dict(return_code=h.author.HIA_BAD_SHAPE,output_hex=initial.hex(),original_entries=0)

def target_protection(spec,kind):
    if spec["raw_abi_no_access_negative"]:return 0
    if kind=="input":return 1
    return 0 if spec["missing_NUL_output_no_access_negative"] else 3

def page_pattern(h,role,page_bytes):
    seed=h.hashlib.sha256(("cmdline-scalar-v1/protected/"+role).encode("ascii")).digest()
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
                protection_during_target=call_protection,
                inaccessible_guard_pages_observed=False)

def protected_arguments(h,spec,before):
    result=[before["input"]["root_address"],spec["declared_input_length"]]
    if spec["export"]==h.GET_OPTION:result.append(spec["want_value"])
    result.extend([before["output"]["root_address"],spec["declared_output_length"]])
    for value in result:h.exact_u64(value,"Exact protected argument required")
    return result

def verify_protected_target(h,row,spec,side,expected):
    h.native.require(type(row) is dict and set(row)=={"result","output_hex","buffers","arguments"},
                     "Unexpected protected target record")
    h.exact_u64(row["result"],"Protected result must be an exact u64")
    h.same(row["result"],expected["return_code"],"Protected actual return differs")
    h.same(row["output_hex"],expected["output_hex"],"Protected complete output differs")
    captured=bytes.fromhex(spec["captured_hex"]);initial=bytes.fromhex(spec["initial_output_hex"])
    memory=row["buffers"];h.same(sorted(memory),["after","before"],"Incomplete protected memory observation")
    before=memory["before"];h.same(sorted(before),["input","output"],"Wrong protected physical roots")
    wanted_before={};wanted_after={}
    for kind,raw in (("input",captured),("output",initial)):
        record=before[kind];protection=target_protection(spec,kind)
        wanted_before[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,side+"-"+kind,raw,protection)
        complete=raw if kind=="input" else bytes.fromhex(expected["output_hex"])
        wanted_after[kind]=page_snapshot(h,record["mapping_address"],record["page_bytes"],raw,side+"-"+kind,complete,protection)
    h.same(memory,dict(before=wanted_before,after=wanted_after),"Protected root/accessible guard bytes changed")
    h.same(row["arguments"],protected_arguments(h,spec,wanted_before),"Protected physical arguments changed")

def support_schedule(h,row):
    records=[]
    ordered=[]
    for side in ("hia","linux"):
        for kind in ("input","output"):
            if kind in row[side]["buffers"]["before"]:
                ordered.append(row[side]["buffers"]["before"][kind])
    for value in ordered:
        address=value["mapping_address"];page=value["page_bytes"]
        records.extend([dict(entry="mmap",arguments=[0,3*page,3,0x22,-1,0],result=address),
                        dict(entry="mprotect",arguments=[address,page,0],result=0),
                        dict(entry="mprotect",arguments=[address+2*page,page,0],result=0)])
    for side in ("hia","linux"):
        for kind in ("input","output"):
            if kind not in row[side]["buffers"]["before"]:continue
            value=row[side]["buffers"]["before"][kind]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],
                           value["protection_during_target"]],result=0))
        for kind in ("input","output"):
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
    h.same(row["scope"],dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
           system_mapping_handle="ctypes.CDLL(None)",raw_abi_negative=spec["raw_abi_no_access_negative"] or spec["missing_NUL_output_no_access_negative"],
           guard_pages="both surrounding PROT_NONE; their inaccessible bytes are not claimed observed",
           accessible_page_bytes_fully_observed=True,guest_calls=0,physical_memory_operations=False),
           "Protected scope changed")
    verify_protected_target(h,row["hia"],spec,"hia",expected)
    base={key:row["linux"][key] for key in ("result","output_hex","buffers","arguments")}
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
    output_hex=""
    if "output" in after:
        raw=bytes.fromhex(after["output"]["bytes_hex"]);output_hex=raw[after["output"]["root_offset"]:].hex()
    return dict(result=result,output_hex=output_hex,buffers=dict(before=before,after=after),arguments=arguments)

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
            for kind,initial in (("input",bytes.fromhex(spec["captured_hex"])),
                                 ("output",bytes.fromhex(spec["initial_output_hex"]))):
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
            scope=dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
                system_mapping_handle="ctypes.CDLL(None)",raw_abi_negative=spec["raw_abi_no_access_negative"] or spec["missing_NUL_output_no_access_negative"],
                guard_pages="both surrounding PROT_NONE; their inaccessible bytes are not claimed observed",
                accessible_page_bytes_fully_observed=True,guest_calls=0,physical_memory_operations=False))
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
    entries=0;allocations=0;pages=0;shape_refusals=0;nul_refusals=0
    h.same(len(report["records"]),37,"Incomplete protected campaign")
    for index,(spec,record) in enumerate(zip(protected_cases(h),report["records"],strict=True)):
        h.same(record["index"],index,"Protected record order changed");h.same(record["spec"],spec,"Protected schedule changed")
        for key in ("process","child"):h.same(h.identity(record[key]["path"]),record[key],"Protected artifact changed")
        process=h.strict(Path(record["process"]["path"]).read_bytes())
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
        entries+=expected["original_entries"];allocations+=2*len(row["hia"]["buffers"]["before"])
        shape_refusals+=int(spec["raw_abi_no_access_negative"])
        nul_refusals+=int(spec["missing_NUL_output_no_access_negative"])
        pages+=sum(item["observed_page_bytes"] for side in ("hia","linux")
                   for item in row[side]["buffers"]["before"].values())
    h.same((entries,shape_refusals,nul_refusals),(13,20,4),"Protected admission categories changed")
    result=dict(calls=37,admitted_owned_calls=13,raw_abi_shape_flag_no_access_calls=20,
                raw_abi_missing_NUL_no_output_access_calls=4,
                original_entries=entries,warning_requests=0,actual_allocations=allocations,
                accessible_page_bytes_recorded_before=pages,accessible_page_bytes_recorded_after=pages,
                inaccessible_guard_bytes_claimed=0,child_processes=37,new_target_library_loads=0)
    if "summary" in report:h.same(report["summary"],result,"Protected summary changed")
    return result

