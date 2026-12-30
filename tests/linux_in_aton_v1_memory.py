#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Readonly in_aton geometry, original reuse chain and protected saved evidence.
Importing starts no target operation; saved verification consumes bytes only.
"""
from collections import Counter
import ctypes as C
import gzip,os
from pathlib import Path
import signal,sys,time
GEOMETRY_COUNT=64
REUSE_COUNT=4
UPDATE_COUNT=2
PROTECTED_COUNT=24

def root_names(h,case):
    h.same(case["export"],h.EXPORT,"Unexpected protected export")
    return ("source",)

def poison(size,salt):
    return bytes((0xA5+37*salt+19*i)&255 for i in range(size))

def geometry_cases(h):
    rows=[]
    schedule=(("empty",b""),("NUL",b"\0"),("canonical",b"1.2.3.4\0"),
              ("fourth-dot",b"1.2.3.4."),("fourth-newline",b"1.2.3.4\n"),
              ("missing-terminator",b"1.2.3.4"),("signed-char",b"0.0.0.\x80."),
              ("full-group-OR",b"0.256.2.3."))
    for family,span in schedule:
        for alignment in range(8):
            index=len(rows);offset=3+index%5
            raw=poison(offset,index)+span+poison(11,index+1)
            case=h.make_case("geometry-%02d"%index,"geometry/"+family,raw,len(span),offset)
            base=h.ORDINARY_COUNT+3+index
            buffer_index=base-base%8+alignment
            rows.append(dict(case=case,buffer_index=buffer_index))
    h.same(len(rows),GEOMETRY_COUNT,"Geometry schedule differs")
    return rows

def reuse_cases(h):
    rows=[];initial=b"1.2.3.4."+b"\xa5"*24;raw=initial
    buffer_index=h.ORDINARY_COUNT+3+GEOMETRY_COUNT
    desired=[0x04030201,0x03020001,h.BAD_SHAPE,0x50ffffff]
    for step,prefix in enumerate((None,b"0.256.2.3.",None,b"0.0.0.\x80.")):
        updates={}
        if prefix is not None:
            raw=prefix+b"\xa5"*(len(initial)-len(prefix));updates={"source":raw.hex()}
        length=1<<63 if step==2 else len(raw)
        case=h.make_case("reuse-"+str(step),"original-same-allocation",raw,length)
        h.same(h.model(case)["return_code"],desired[step],"Original reused literal differs")
        rows.append(dict(case=case,sequence=0,group="original-four-call",step=step,
            buffer_index=buffer_index,initial_buffer_index=buffer_index,
            caller_updates_hex=updates,expected_return=desired[step]))
    h.same(sum(bool(row["caller_updates_hex"]) for row in rows),UPDATE_COUNT,"Caller update schedule differs")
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
    for key in ("geometry","reuse"):h.same(h.identity(report[key]["path"]),report[key],"Owned journal changed")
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
                       buffers=row["transition"]),"Actual caller update differs")
            h.verify_triplet_events(events,"reuse",index,case,row);reuse.append(row);previous=row
        h.same(journal.read(),"","Extra reuse record")
    h.same(report["geometry_summary"],summary_rows(h,geometry),"Geometry summary differs")
    h.same(report["reuse_summary"],summary_rows(h,reuse),"Reuse summary differs")
    h.same((len(geometry),len(reuse)),(GEOMETRY_COUNT,REUSE_COUNT),"Owned campaign count differs")
    h.same(sum(row["transition"] is not None for row in reuse),UPDATE_COUNT,"Caller event count differs")
    h.same(len({row["hia"]["buffers"]["before"]["source"]["address"] for row in reuse}),1,
           "HIA reused allocation changed")
    h.same(len({row["linux"]["buffers"]["before"]["source"]["address"] for row in reuse}),1,
           "C reused allocation changed")
    return dict(calls=GEOMETRY_COUNT+REUSE_COUNT,geometry_calls=GEOMETRY_COUNT,reuse_calls=REUSE_COUNT,
        original_same_allocation_calls=REUSE_COUNT,between_call_update_events=UPDATE_COUNT,
        original_entries=sum(row["linux"]["original_entries"] for row in geometry+reuse),
        fixed_zero_upper_word_sum=sum(row["linux"]["observation_upper_word"] for row in geometry+reuse),
        actual_allocations=2*GEOMETRY_COUNT+2)


def protected_cases(h):
    rows=[]
    def add(family,raw,placement,length=None,pointer_kind="mapped"):
        case=h.make_case("protected-%02d"%len(rows),family,raw,len(raw) if length is None else length)
        if case["source_length"]>h.INT64_MAX:access="shape-no-access"
        elif case["source_length"]==0:access="empty-no-access"
        elif h.classification(case).startswith("admitted-"):access="resident-readonly"
        else:access="required-byte-readonly-refusal"
        rows.append(dict(case,access_kind=access,root_placements={"source":placement},pointer_kind=pointer_kind))
    for name,raw in (("NUL",b"\0"),("one-group-NUL",b"1\0"),("canonical-NUL",b"1.2.3.4\0"),
                     ("fourth-dot",b"1.2.3.4."),("fourth-newline",b"1.2.3.4\n"),
                     ("four-dots",b"...."),("four-newlines",b"\n\n\n\n"),("signed-char",b"0.0.0.\x80.")):
        add("tail/"+name,raw,"tail")
    for index,raw in enumerate((b"1",b"1.",b"1.2",b"1.2.",b"1.2.3.",b"1.2.3.4")):
        add("missing-required-byte/"+str(index),raw,"tail")
    for name,raw in (("NUL",b"\0"),("canonical",b"1.2.3.4."),("overlap",b"0.256.2.3."),
                     ("high-first",b"\x80...\0")):
        add("head/"+name,raw,"head")
    add("raw-empty-null",b"\xa5","head",0,"null")
    add("raw-empty-PROT_NONE",b"\xa5","head",0)
    for length in (1<<63,(1<<63)+1,h.MASK64):
        add("raw-high-"+str(length),b"\xa5","head",length)
    add("raw-high-null",b"\xa5","head",h.MASK64,"null")
    h.same(len(rows),PROTECTED_COUNT,"Protected schedule differs")
    return rows

def protected_model(h,spec):
    fields=set(h.CASE_FIELDS)
    h.same(sorted(spec),sorted(fields|{"access_kind","root_placements","pointer_kind"}),
           "Protected field set differs")
    case={key:spec[key] for key in fields}
    h.same(case["source_offset"],0,"Protected source offset differs")
    raw=h.case_inputs(case)
    h.same(sorted(spec["root_placements"]),["source"],"Protected root membership differs")
    h.native.require(spec["root_placements"]["source"] in ("head","tail"),"Unknown root placement")
    h.native.require(spec["pointer_kind"] in ("mapped","null"),"Unknown protected pointer kind")
    length=case["source_length"]
    if length>h.INT64_MAX:kind="shape-no-access"
    elif length==0:kind="empty-no-access"
    else:
        h.same(length,len(raw),"Protected declared extent is not fully resident")
        kind="resident-readonly" if h.classification(case).startswith("admitted-") else "required-byte-readonly-refusal"
    h.same(spec["access_kind"],kind,"Protected admission category differs")
    if spec["pointer_kind"]=="null":
        h.native.require(kind in ("shape-no-access","empty-no-access"),"Null pointer admitted to source access")
    return h.model(case)

def target_protection(spec,kind):
    if kind!="source":raise ValueError("No second root")
    if spec["access_kind"] in ("shape-no-access","empty-no-access"):return 0
    if spec["access_kind"] in ("resident-readonly","required-byte-readonly-refusal"):return 1
    raise ValueError("Unknown protected access category")

def protected_scope(spec):
    return dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
        system_mapping_handle="ctypes.CDLL(None)",access_kind=spec["access_kind"],
        root_placements=spec["root_placements"],pointer_kind=spec["pointer_kind"],
        raw_abi_no_access_probe=spec["access_kind"] in ("shape-no-access","empty-no-access"),
        null_pointer_with_unused_observed_control_mapping=spec["pointer_kind"]=="null",
        resident_owned_admission_case=spec["access_kind"]=="resident-readonly",
        resident_owned_rejection_case=spec["access_kind"]=="required-byte-readonly-refusal",
        source_readonly_during_resident_target=True,original_entry_counter_volatile=True,
        original_function_inlining_disabled=True,individual_machine_access_trace_claimed=False,
        guard_pages="surrounding PROT_NONE; inaccessible guard bytes are never observed",
        accessible_page_bytes_fully_observed=True,guest_calls=0,physical_memory_operations=False)

def page_pattern(h,role,page_bytes):
    seed=h.hashlib.sha256(("in-aton-v1/protected/"+role).encode("ascii")).digest()
    return (seed*((page_bytes+len(seed)-1)//len(seed)))[:page_bytes]

def page_snapshot(h,address,page_bytes,initial,role,complete,call_protection,placement="tail"):
    h.exact_u64(address,"Exact mapped address required")
    h.native.require(address>0 and type(page_bytes) is int and page_bytes==4096 and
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
    h.same(sorted(before),["source"],"Protected actual source mapping differs")
    pointer=0 if spec["pointer_kind"]=="null" else before["source"]["root_address"]
    result=[pointer,spec["source_length"]]
    for value in result:h.exact_u64(value,"Full protected argument required")
    return result

def verify_protected_target(h,row,spec,side,expected):
    h.same(sorted(row),["arguments","buffers","result","source_after_hex"],"Unexpected protected target")
    h.exact_u64(row["result"],"Protected result must be exact u64")
    h.same(row["result"],expected["return_code"],"Protected return differs")
    h.same(row["source_after_hex"],expected["source_after_hex"],"Protected source changed")
    h.same(sorted(row["buffers"]),["after","before"],"Incomplete protected memory")
    before=row["buffers"]["before"];h.same(sorted(before),["source"],"Protected root set differs")
    raw=bytes.fromhex(spec["source_hex"]);value=before["source"]
    wanted=page_snapshot(h,value["mapping_address"],value["page_bytes"],raw,side+"-source",raw,
                         target_protection(spec,"source"),spec["root_placements"]["source"])
    h.same(row["buffers"],dict(before={"source":wanted},after={"source":wanted}),
           "Complete readonly page/root/protection changed")
    h.same(row["arguments"],protected_arguments(h,spec,{"source":wanted}),"Protected raw ABI arguments differ")

def support_schedule(h,row):
    records=[]
    ordered=[]
    for side in ("hia","linux"):
        for kind in ("source",):
            if kind in row[side]["buffers"]["before"]:
                ordered.append(row[side]["buffers"]["before"][kind])
    for value in ordered:
        address=value["mapping_address"];page=value["page_bytes"]
        records.extend([dict(entry="mmap",arguments=[0,3*page,3,0x22,-1,0],result=address),
                        dict(entry="mprotect",arguments=[address,page,0],result=0),
                        dict(entry="mprotect",arguments=[address+2*page,page,0],result=0)])
    for side in ("hia","linux"):
        for kind in ("source",):
            if kind not in row[side]["buffers"]["before"]:continue
            value=row[side]["buffers"]["before"][kind]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],
                           value["protection_during_target"]],result=0))
        for kind in ("source",):
            if kind not in row[side]["buffers"]["before"]:continue
            value=row[side]["buffers"]["before"][kind]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],3],result=0))
    for value in reversed(ordered):
        records.append(dict(entry="munmap",arguments=[value["mapping_address"],value["mapping_bytes"]],result=0))
    return records


def verify_protected_record(h,row,index,spec,events):
    h.same(sorted(row),sorted({"status","index","spec","model","hia","linux","support_events","phase_counts",
        "events","loaded_subject","loaded_linux","scope"}),"Unexpected protected child fields")
    expected=protected_model(h,spec)
    h.same(row["status"],"PASS","Incomplete protected child")
    h.same(row["index"],index,"Protected child order differs")
    h.same(row["spec"],spec,"Protected raw schedule differs")
    h.same(row["model"],expected,"Protected independent model differs")
    h.same(row["scope"],protected_scope(spec),"Protected scope differs")
    verify_protected_target(h,row["hia"],spec,"hia",expected)
    base={key:row["linux"][key] for key in ("result","source_after_hex","buffers","arguments")}
    verify_protected_target(h,base,spec,"linux",expected)
    h.same(row["linux"],h.linux_observation(base,expected["original_entries"]),"Protected volatile entry count differs")
    spans=[]
    for side in ("hia","linux"):
        value=row[side]["buffers"]["before"]["source"]
        spans.append((value["mapping_address"],value["mapping_address"]+value["mapping_bytes"]))
    spans.sort();h.native.require(spans[0][1]<=spans[1][0],"Protected mappings overlap")
    h.same(row["support_events"],support_schedule(h,row),"Actual memory support sequence differs")
    h.same(row["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},
           "Protected target counts differ")
    for side,entry,phase in (("hia",h.EXPORT,"protected-HIA"),("linux",h.ORACLE_MAP[h.EXPORT],"protected-wrapper")):
        target=row[side]
        h.verify_event_pair(events,phase,index,entry,target["arguments"],target["result"],
                            target["buffers"]["before"],target["buffers"]["after"])
    h.verify_event_pair(events,"protected-getter",index,h.GETTER_EXPORT,[],row["linux"]["observations"])
    h.same(events.read(),"","Extra protected event")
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
    value=after["source"];raw=bytes.fromhex(value["bytes_hex"])
    complete=raw[value["root_offset"]:value["root_offset"]+value["root_bytes"]].hex()
    return dict(result=result,source_after_hex=complete,buffers=dict(before=before,after=after),arguments=arguments)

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
    h.same(len(report["records"]),PROTECTED_COUNT,"Incomplete protected campaign")
    entries=upper=pages=0;categories=Counter();placements=Counter()
    for index,(spec,record) in enumerate(zip(protected_cases(h),report["records"],strict=True)):
        h.same(sorted(record),["child","index","process","spec"],"Unexpected protected record")
        h.same(record["index"],index,"Protected order differs");h.same(record["spec"],spec,"Protected specification differs")
        for key in ("child","process"):h.same(h.identity(record[key]["path"]),record[key],"Protected artifact changed")
        process=h.strict(Path(record["process"]["path"]).read_bytes())
        h.same(sorted(process),["exit_code","pid","stderr","stdout","timed_out","timeout_seconds","wait_status"],
               "Unexpected protected process fields")
        h.native.require(type(process["pid"]) is int and process["pid"]>0,"Invalid actual fork PID")
        h.same((process["wait_status"],process["exit_code"],process["timed_out"],process["timeout_seconds"]),
               (0,0,False,20),"Protected process did not finish successfully")
        for key in ("stdout","stderr"):
            h.same(h.identity(process[key]["path"]),process[key],"Protected stream changed")
            h.same(Path(process[key]["path"]).read_bytes().hex(),"","Unexpected protected stream output")
        row=h.strict(Path(record["child"]["path"]).read_bytes())
        h.same(h.identity(row["events"]["path"]),row["events"],"Protected event bytes changed")
        with gzip.open(row["events"]["path"],"rt",encoding="utf-8") as events:
            expected=verify_protected_record(h,row,index,spec,events)
        h.verify_load(row["loaded_subject"],build);h.verify_load(row["loaded_linux"],reference)
        entries+=expected["original_entries"];upper+=row["linux"]["observation_upper_word"]
        categories[spec["access_kind"]]+=1
        for side in ("hia","linux"):
            value=row[side]["buffers"]["before"]["source"]
            pages+=value["observed_page_bytes"];placements[value["placement"]]+=1
    h.same(dict(categories),{"resident-readonly":12,"required-byte-readonly-refusal":6,
        "empty-no-access":2,"shape-no-access":4},"Protected access categories differ")
    h.same(entries,12,"Protected original entry count differs")
    h.same(upper,0,"Reference high word is not fixed zero")
    h.same(dict(placements),{"tail":28,"head":20},"Protected boundary placement differs")
    result=dict(calls=PROTECTED_COUNT,admitted_resident_owned_calls=12,resident_owned_rejection_calls=6,
        raw_abi_empty_no_access_calls=2,raw_abi_shape_no_access_calls=4,
        null_pointer_no_access_calls=2,access_categories=dict(categories),
        original_entries=entries,fixed_zero_upper_word_sum=upper,actual_allocations=48,
        root_placement_observations=dict(placements),accessible_page_bytes_recorded_before=pages,
        accessible_page_bytes_recorded_after=pages,inaccessible_guard_bytes_claimed=0,
        child_processes=PROTECTED_COUNT,new_target_library_loads=0)
    if "summary" in report:h.same(report["summary"],result,"Protected summary differs")
    return result
