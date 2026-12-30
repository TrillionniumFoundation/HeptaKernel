#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned two-root IPv4 packet reuse and ordinary protected-page observations."""
from collections import Counter
import ctypes as C
import gzip, os
from pathlib import Path
import signal, sys, time
GEOMETRY_COUNT=64
RAW_SHAPE_COUNT=17
REUSE_COUNT=8
REUSE_GROUPS=2
UPDATE_COUNT=2

def root_names(h,case):return h.root_names(case["case"] if "case" in case else case)

def raw_shape_cases(h):
    rows=[dict(case=case,buffer_index=h.ORDINARY_COUNT+3+index)
          for index,case in enumerate(h.raw_shape_cases())]
    h.same(len(rows),RAW_SHAPE_COUNT,"Frozen raw shape/integer schedule changed")
    for row in rows:
        h.native.require(h.classification(row["case"]) in ("refused-shape","refused-noncanonical-int"),
                         "Raw metadata probe must refuse before data")
    return rows

def geometry_cases(h):
    c=h.catalog
    prototypes=(
        c.case("geometry-success",b"1.2.3.4",7),
        c.case("geometry-failure-end",b"1.2.3",5,result=bytes(range(12))),
        c.case("geometry-required-byte",b"1.2.3.4",8),
        c.case("geometry-negative-NUL",b"1.2.3.4:9",-1),
        c.case("geometry-minimum-negative",b"01.02.003.4\0tail",-(1<<31)),
        c.case("geometry-zero-length",b"unread",0),
        c.case("geometry-signed-delimiter",b"1.2.3.4\xfe",8,-2),
        c.case("geometry-digit-delimiter",b"1.2.3.4",7,50),
    )
    rows=[]
    for prototype in prototypes:
        for slot in range(8):
            case=dict(prototype,id=prototype["id"]+"-%d"%slot,family="native-geometry")
            rows.append(dict(case=case,buffer_index=h.ORDINARY_COUNT+3+RAW_SHAPE_COUNT+len(rows)))
    h.same(len(rows),GEOMETRY_COUNT,"Geometry schedule changed")
    pairs=sorted((h.alignments(row["case"],row["buffer_index"])["source"],
                  h.alignments(row["case"],row["buffer_index"])["result"]) for row in rows)
    h.same(pairs,[(a,b) for a in range(8) for b in range(8)],"All sixty-four alignment pairs required")
    return rows

def reuse_cases(h):
    c=h.catalog
    base=h.ORDINARY_COUNT+3+RAW_SHAPE_COUNT+GEOMETRY_COUNT
    definitions=[
      dict(group="success-failure-refusal-recovery",source=b"1.2.3.4\0"+b"\xa5"*12,
        steps=[
          dict(count=-1,delimiter=10,wanted=1),
          dict(count=-1,delimiter=10,wanted=0,source=b"999.2.3.4\0"),
          dict(count=-1,delimiter=10,wanted=h.BAD_SHAPE,declared_lengths={"source":1<<31,"result":12}),
          dict(count=-1,delimiter=10,wanted=1,source=b"5.6.7.8\0")]),
      dict(group="signed-delimiter-and-zero-length",source=b"1.2.3.4\xfe",
        steps=[
          dict(count=8,delimiter=254,wanted=0),
          dict(count=8,delimiter=-2,wanted=1),
          dict(count=-1,delimiter=-2,wanted=h.BAD_SHAPE),
          dict(count=0,delimiter=-2,wanted=0)])
    ]
    rows=[]
    for sequence,definition in enumerate(definitions):
        roots={"source":definition["source"].hex(),"result":(b"\xa5"*12).hex()}
        for step,spec in enumerate(definition["steps"]):
            changes={}
            if "source" in spec:
                size=len(bytes.fromhex(roots["source"]));raw=spec["source"]
                h.native.require(len(raw)<=size,"Caller update may not resize source")
                changes["source"]=(raw+b"\xa5"*(size-len(raw))).hex()
            roots=dict(roots);roots.update(changes)
            case=dict(id="reuse-%d-%d"%(sequence,step),family="reuse/"+definition["group"],
                      export=h.EXPORT,roots=dict(roots),
                      scalars={"srclen":c.encode(spec["count"]),"delimiter":c.encode(spec["delimiter"])})
            if "declared_lengths" in spec:case["declared_lengths"]=dict(spec["declared_lengths"])
            predicted=h.model(case)
            h.same(predicted["return_code"],spec["wanted"],"Reuse literal differs from independent model")
            rows.append(dict(case=case,sequence=sequence,group=definition["group"],step=step,
                             buffer_index=base+sequence,caller_updates_hex=changes,expected_return=spec["wanted"]))
            roots=dict(predicted["roots_after"])
    h.same((len(rows),len(definitions),sum(bool(row["caller_updates_hex"]) for row in rows)),
           (REUSE_COUNT,REUSE_GROUPS,UPDATE_COUNT),"Reuse schedule changed")
    return rows

def packet_values(h,hex_value):
    raw=h.exact_hex(hex_value,"Complete actual packet required")
    h.same(len(raw),12,"Actual packet must have twelve bytes")
    return dict(IPv4_octets_hex=raw[:4].hex(),end_offset=int.from_bytes(raw[4:],"little"))

def summary_rows(h,rows):
    return dict(calls=len(rows),original_entries=sum(r["linux"]["original_entries"] for r in rows),
                fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in rows),
                allocation_observations=sum(2*len(r["hia"]["buffers"]["before"]) for r in rows),
                by_export=dict(Counter(r["export"] for r in rows)))

def verify_transition(h,transition,previous,item):
    h.same(sorted(transition),["hia","linux","requested_updates_hex"],"Incomplete caller repair")
    h.same(transition["requested_updates_hex"],item["caller_updates_hex"],"Caller repaired different bytes")
    h.native.require(bool(item["caller_updates_hex"]) and set(item["caller_updates_hex"])<={"source"},
                     "Only scheduled caller source repair is admitted")
    for side in ("hia","linux"):
        record=transition[side];h.same(sorted(record),["after","before"],"Unexpected repair fields")
        h.same(record["before"],previous[side]["buffers"]["after"],"Repair lost previous actual allocation")
        after=dict(record["before"])
        for name,value in item["caller_updates_hex"].items():
            raw=bytes.fromhex(value);old=after[name]
            h.same(len(raw),old["root_bytes"],"Repair resized allocation")
            after[name]=h.snapshot_value(old["address"],raw,side+"-"+name,old["alignment"],raw)
        h.same(record["after"],after,"Repair changed unscheduled root/address/guard")
        for name in h.root_names(item["case"]):
            h.same(h.root_hex(after[name]),item["case"]["roots"][name],"Next call not bound to repaired bytes")

_REUSE_FIELDS=frozenset(("sequence","group","step","transition","literal_return","actual_return_binding","actual_packets"))

def _reuse_base(row):return {k:v for k,v in row.items() if k not in _REUSE_FIELDS}

def _verify_reuse_chain(h,item,row,previous):
    h.same((row["sequence"],row["group"],row["step"]),(item["sequence"],item["group"],item["step"]),
           "Reuse order changed")
    h.same(row["literal_return"],item["expected_return"],"Reuse literal changed")
    h.same(row["actual_return_binding"],
           dict(expected=item["expected_return"],hia=row["hia"]["result"],linux=row["linux"]["result"]),
           "Actual reuse return binding differs")
    h.same(row["hia"]["result"],item["expected_return"],"HIA status differs from literal")
    h.same(row["linux"]["result"],item["expected_return"],"C status differs from literal")
    packets={}
    for side in ("hia","linux"):
        packets[side]={when:packet_values(h,h.root_hex(row[side]["buffers"][when]["result"]))
                       for when in ("before","after")}
    h.same(row["actual_packets"],packets,"Actual packet value binding differs")
    if previous is None:
        h.same(item["step"],0,"First reuse record is not group entry")
        h.same(row["transition"],None,"First reuse record fabricated caller update")
        return
    h.same(previous["sequence"],item["sequence"],"Reuse crossed an allocation group")
    if item["caller_updates_hex"]:
        verify_transition(h,row["transition"],previous,item)
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],row["transition"][side]["after"],"Updated chain changed before call")
    else:
        h.same(row["transition"],None,"Unscheduled caller update")
        for side in ("hia","linux"):
            h.same(row[side]["buffers"]["before"],previous[side]["buffers"]["after"],
                   "Same allocation root/guards/address continuity lost")
    for side in ("hia","linux"):
        h.same(packets[side]["before"],previous["actual_packets"][side]["after"],
               "The previous actual packet was replaced by a reset or predicted value")

def owned_campaign(h,loaded,oracle,c_address,c_text,output,events,counts):
    output.mkdir(parents=True,exist_ok=False);result={};all_rows={}
    for key,phase,schedule in (("raw_shape","raw-shape",raw_shape_cases(h)),("geometry","geometry",geometry_cases(h))):
        path=output/(key+".jsonl.gz");rows=[]
        with gzip.open(path,"xt",encoding="utf-8") as stream:
            for index,item in enumerate(schedule):
                case=item["case"]
                actual,original=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,phase,index,
                                               case,item["buffer_index"])
                row=dict(index=index,**h.public_case(case),model=h.model(case),hia=actual,linux=original)
                stream.write(h.encoded(row)+"\n");stream.flush()
                h.verify_observation(row,index,case,item["buffer_index"]);rows.append(row)
        result[key]=h.identity(path);all_rows[key]=rows
    path=output/"reuse.jsonl.gz";rows=[];pairs=None;previous=None;previous_sequence=None
    with gzip.open(path,"xt",encoding="utf-8") as stream:
        for index,item in enumerate(reuse_cases(h)):
            case=item["case"];transition=None
            if item["sequence"]!=previous_sequence:
                h.same(item["step"],0,"New allocation must start at group entry")
                pairs=(h.buffer_pair(case,item["buffer_index"],"hia"),h.buffer_pair(case,item["buffer_index"],"linux"))
                previous=None;previous_sequence=item["sequence"]
            elif item["caller_updates_hex"]:
                transition=dict(requested_updates_hex=item["caller_updates_hex"])
                for side,pair in zip(("hia","linux"),pairs,strict=True):
                    before=h.pair_snapshot(pair)
                    for name,value in item["caller_updates_hex"].items():
                        raw=bytes.fromhex(value);h.same(len(raw),pair[name].description["root_bytes"],"Caller root resized")
                        C.memmove(pair[name].pointer,raw,len(raw))
                    transition[side]=dict(before=before,after=h.pair_snapshot(pair))
                verify_transition(h,transition,previous,item)
                events.write(h.encoded(dict(event="between-calls",phase="reuse-input-update",index=index,
                                            buffers=transition))+"\n");events.flush()
            actual,original=h.call_triplet(loaded,oracle,c_address,c_text,events,counts,"reuse",index,
                                           case,item["buffer_index"],pairs=pairs)
            packets={side:{when:packet_values(h,h.root_hex(target["buffers"][when]["result"]))
                           for when in ("before","after")}
                     for side,target in (("hia",actual),("linux",original))}
            row=dict(index=index,**h.public_case(case),model=h.model(case),hia=actual,linux=original,
                     sequence=item["sequence"],group=item["group"],step=item["step"],transition=transition,
                     literal_return=item["expected_return"],
                     actual_return_binding=dict(expected=item["expected_return"],hia=actual["result"],linux=original["result"]),
                     actual_packets=packets)
            stream.write(h.encoded(row)+"\n");stream.flush()
            h.verify_observation(_reuse_base(row),index,case,item["buffer_index"])
            _verify_reuse_chain(h,item,row,previous);rows.append(row);previous=row
    result["reuse"]=h.identity(path);all_rows["reuse"]=rows
    for key,rows in all_rows.items():result[key+"_summary"]=summary_rows(h,rows)
    result["summary"]=owned_summary(h,all_rows)
    h.saved(output/"report.json",result)
    return result

def owned_summary(h,all_rows):
    raw=all_rows["raw_shape"];geometry=all_rows["geometry"];reuse=all_rows["reuse"]
    rows=raw+geometry+reuse
    allocations=sum(2*len(r["hia"]["buffers"]["before"]) for r in raw+geometry)
    allocations+=sum(2*len(r["hia"]["buffers"]["before"]) for r in reuse if r["step"]==0)
    return dict(calls=len(rows),raw_shape_calls=len(raw),geometry_calls=len(geometry),reuse_calls=len(reuse),
                reuse_groups=sum(r["step"]==0 for r in reuse),
                original_entries=sum(r["linux"]["original_entries"] for r in rows),
                fixed_zero_upper_word_sum=sum(r["linux"]["observation_upper_word"] for r in rows),
                between_call_update_events=sum(r["transition"] is not None for r in reuse),
                actual_allocations=allocations)

def verify_owned(h,report,events):
    h.same(sorted(report),["geometry","geometry_summary","raw_shape","raw_shape_summary","reuse","reuse_summary","summary"],
           "Unexpected owned-memory report")
    all_rows={}
    for key,phase,schedule in (("raw_shape","raw-shape",raw_shape_cases(h)),("geometry","geometry",geometry_cases(h)),
                                ("reuse","reuse",reuse_cases(h))):
        h.same(h.identity(report[key]["path"]),report[key],"Owned journal identity changed")
        rows=[];previous=None;sequence=None
        with gzip.open(report[key]["path"],"rt",encoding="utf-8") as stream:
            for index,item in enumerate(schedule):
                raw=stream.readline();h.native.require(bool(raw),"Missing owned observation")
                row=h.strict(raw);case=item["case"]
                if key=="reuse":
                    if sequence!=item["sequence"]:sequence=item["sequence"];previous=None
                    h.verify_observation(_reuse_base(row),index,case,item["buffer_index"])
                    _verify_reuse_chain(h,item,row,previous)
                    if item["caller_updates_hex"]:
                        raw_event=events.readline();h.native.require(bool(raw_event),"Missing actual caller repair event")
                        h.same(h.strict(raw_event),dict(event="between-calls",phase="reuse-input-update",index=index,
                                                      buffers=row["transition"]),"Actual repair event differs")
                    previous=row
                else:h.verify_observation(row,index,case,item["buffer_index"])
                h.verify_triplet_events(events,phase,index,case,row);rows.append(row)
            h.same(stream.read(),"","Extra owned observations")
        h.same(report[key+"_summary"],summary_rows(h,rows),"Owned sub-summary changed")
        all_rows[key]=rows
    summary=owned_summary(h,all_rows)
    h.same((summary["raw_shape_calls"],summary["geometry_calls"],summary["reuse_calls"],
            summary["reuse_groups"],summary["between_call_update_events"]),
           (RAW_SHAPE_COUNT,GEOMETRY_COUNT,REUSE_COUNT,REUSE_GROUPS,UPDATE_COUNT),"Incomplete owned schedule")
    h.same(report["summary"],summary,"Owned complete summary changed")
    return summary

PROTECTED_COUNT=33

def protected_cases(h):
    c=h.catalog;rows=[]
    def add(case,kind,source_protection,result_protection,placement="tail"):
        case=dict(case,family="protected/"+kind)
        rows.append(dict(id="protected-%02d"%len(rows),case=case,access_kind=kind,
            protections={"source":source_protection,"result":result_protection},
            root_placements={"source":placement,"result":placement}))
    add(c.case("page-zero-empty",b"",0),"raw-zero-length",0,3)
    add(c.case("page-zero-nonempty",b"unused",0),"raw-zero-length",0,3,"head")
    add(c.case("page-virtual-NUL",b"1.2.3.4",7),"resident-explicit-success",1,3)
    add(c.case("page-colon-short-view",b"1.2.3.4:",h.MAX_VIEW),"resident-explicit-success",1,3)
    add(c.case("page-early-NUL",b"1.2.3.4\0",h.MAX_VIEW),"resident-explicit-success",1,3)
    add(c.case("page-negative-empty",b"\0",-2),"resident-negative-length",1,3,"head")
    add(c.case("page-negative-minimum",b"1.2.3.4\0",-(1<<31)),"resident-negative-length",1,3)
    add(c.case("page-signed-byte-delimiter",b"1.2.3.4\xfe",8,-2),"resident-signed-delimiter",1,3)
    add(c.case("page-positive-high-delimiter",b"1.2.3.4\xfe",8,254),"resident-signed-delimiter",1,3)
    add(c.case("page-overflow-before-bound",b"256",h.MAX_VIEW),"resident-parse-failure",1,3)
    add(c.case("page-partial-address",b"1.2.3",5),"resident-parse-failure",1,3)
    add(c.case("page-required-explicit-byte",b"1.2.3.4",8),"readonly-required-refusal",1,0)
    add(c.case("page-negative-NUL-before-colon",b"1.2.3.4:9",-1),"readonly-required-refusal",1,0)
    add(c.case("page-full-wrapping-tag-success",b"0"*(4096-6)+b".0.0.0",4096),
        "resident-explicit-success",1,3)
    add(c.case("page-full-negative-NUL",b"0"*4095+b"\0",-(1<<31)),
        "resident-negative-length",1,3)
    add(c.case("page-empty-negative-required",b"",-1),"raw-empty-required-refusal",0,0)
    for item in raw_shape_cases(h):
        kind="shape-no-access" if "declared_lengths" in item["case"] else "integer-no-access"
        add(item["case"],kind,0,0)
    h.same(len(rows),PROTECTED_COUNT,"Protected schedule changed")
    return rows

def protected_model(h,spec):return h.model(spec["case"])
def target_protection(spec,kind):return spec["protections"][kind]

def protected_scope(spec):
    kind=spec["access_kind"]
    return dict(inherited_ordinary_libraries=True,new_target_library_loads=0,
                system_mapping_handle="ctypes.CDLL(None)",access_kind=kind,root_placements=spec["root_placements"],
                raw_abi_access_order_probe=kind.startswith("raw-") or kind.endswith("-no-access"),
                raw_abi_readonly_no_store_probe=kind=="readonly-required-refusal",
                resident_owned_admission_case=kind.startswith("resident-"),
                individual_native_or_C_store_events_observed=False,
                complete_accessible_pages_observed_before_and_after=True,
                inaccessible_guard_pages_observed=False,
                original_C_uses_actual_result_root=True,actual_original_end_pointer_observed=True,
                first_C_result_read_follows_all_required_source_read_admission=True,
                result_packet_bytes=12,source_readonly=True,
                ordinary_failure_and_bounded_refusal_distinguished=True,
                guest_calls=0,physical_memory_operations=False)

def page_pattern(h,role,page_bytes):
    seed=h.hashlib.sha256(("in4-pton-v1/protected/"+role).encode("ascii")).digest()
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
    return h.physical_arguments(spec["case"],before)

def verify_protected_target(h,row,spec,side,expected):
    h.native.require(type(row) is dict and set(row)=={"result","roots_after","buffers","arguments"},
                     "Unexpected protected target")
    h.exact_u64(row["result"],"Exact protected return required")
    h.same(row["result"],expected["return_code"],"Protected return differs")
    h.same(row["roots_after"],expected["roots_after"],"Protected complete final roots differ")
    h.same(sorted(row["buffers"]),["after","before"],"Incomplete protected memory")
    before=row["buffers"]["before"];case=spec["case"];names=h.root_names(case)
    h.same(sorted(before),sorted(names),"Protected root set differs")
    wanted_before={};wanted_after={}
    for name in names:
        initial=bytes.fromhex(case["roots"][name]);final=bytes.fromhex(expected["roots_after"][name])
        value=before[name];protection=target_protection(spec,name);placement=spec["root_placements"][name]
        wanted_before[name]=page_snapshot(h,value["mapping_address"],value["page_bytes"],initial,
                                         side+"-"+name,initial,protection,placement)
        wanted_after[name]=page_snapshot(h,value["mapping_address"],value["page_bytes"],initial,
                                        side+"-"+name,final,protection,placement)
    h.same(row["buffers"],dict(before=wanted_before,after=wanted_after),"Complete protected page binding differs")
    h.same(row["arguments"],protected_arguments(h,spec,wanted_before),"Protected full-width ABI arguments differ")

def support_schedule(h,row):
    names=h.root_names(row["spec"]["case"]);ordered=[]
    for side in ("hia","linux"):
        for name in names:ordered.append(row[side]["buffers"]["before"][name])
    records=[]
    for value in ordered:
        address=value["mapping_address"];page=value["page_bytes"]
        records.extend([dict(entry="mmap",arguments=[0,3*page,3,0x22,-1,0],result=address),
                        dict(entry="mprotect",arguments=[address,page,0],result=0),
                        dict(entry="mprotect",arguments=[address+2*page,page,0],result=0)])
    for side in ("hia","linux"):
        for name in names:
            value=row[side]["buffers"]["before"][name]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],
                           value["page_bytes"],value["protection_during_target"]],result=0))
        for name in names:
            value=row[side]["buffers"]["before"][name]
            records.append(dict(entry="mprotect",arguments=[value["observed_page_address"],value["page_bytes"],3],result=0))
    for value in reversed(ordered):
        records.append(dict(entry="munmap",arguments=[value["mapping_address"],value["mapping_bytes"]],result=0))
    return records

def verify_protected_record(h,row,index,spec,events):
    h.native.require(type(row) is dict and set(row)=={
        "status","index","spec","model","hia","linux","support_events","phase_counts","events",
        "loaded_subject","loaded_linux","scope"},"Unexpected protected child fields")
    expected=protected_model(h,spec);case=spec["case"]
    h.same(row["status"],"PASS","Incomplete protected child");h.same(row["index"],index,"Wrong child order")
    h.same(row["spec"],spec,"Protected schedule differs");h.same(row["model"],expected,"Protected model differs")
    h.same(row["scope"],protected_scope(spec),"Protected scope changed")
    verify_protected_target(h,row["hia"],spec,"hia",expected)
    base={k:row["linux"][k] for k in ("result","roots_after","buffers","arguments")}
    verify_protected_target(h,base,spec,"linux",expected)
    h.same(row["linux"],h.linux_observation(base,expected["original_entries"]),"Protected C entry counter differs")
    spans=sorted((r["mapping_address"],r["mapping_address"]+r["mapping_bytes"])
                 for side in ("hia","linux") for r in row[side]["buffers"]["before"].values())
    h.native.require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"Protected allocations overlap")
    h.same(row["support_events"],support_schedule(h,row),"Actual mapping/protection/release sequence differs")
    h.same(row["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},"Protected count differs")
    for side,entry,phase in (("hia",case["export"],"protected-HIA"),
                             ("linux",h.ORACLE_MAP[case["export"]],"protected-wrapper")):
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
    result=int(function(*arguments));h.exact_u64(result,"Exact actual protected return required");counts[phase]+=1
    for value in pair.values():value.protect(3)
    after={name:value.observe() for name,value in pair.items()}
    events.write(h.encoded(dict(common,event="return",result=result,buffers=after))+"\n");events.flush()
    roots={}
    for name,value in after.items():
        raw=bytes.fromhex(value["bytes_hex"]);begin=value["root_offset"]
        roots[name]=raw[begin:begin+value["root_bytes"]].hex()
    return dict(result=result,roots_after=roots,buffers=dict(before=before,after=after),arguments=arguments)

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
                initial=bytes.fromhex(spec["case"]["roots"][kind])
                protection=target_protection(spec,kind)
                value=_Mapping(h,invoke,page,initial,side+"-"+kind,protection,spec["root_placements"][kind])
                pair[kind]=value;mappings.append(value)
            pairs[side]=pair
        subject_load=h.load_record(loaded,directory,"inherited-hia")
        c_before=directory/"inherited-linux.before.text";c_before.write_bytes(C.string_at(c_address,len(c_text)))
        h.c_check(c_address,c_text)
        event_path=directory/"call-events.jsonl.gz"
        with gzip.open(event_path,"xt",encoding="utf-8") as events:
            hia=_protected_invoke(h,events,counts,index,spec["case"]["export"],"protected-HIA",spec,
                                 pairs["hia"],loaded[spec["case"]["export"]])
            linux=_protected_invoke(h,events,counts,index,h.ORACLE_MAP[spec["case"]["export"]],"protected-wrapper",
                                   spec,pairs["linux"],getattr(oracle,h.ORACLE_MAP[spec["case"]["export"]]))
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
                     "Unexpected protected campaign")
    schedule=protected_cases(h);h.same(len(report["records"]),len(schedule),"Incomplete protected campaign")
    entries=upper=allocations=pages=0;categories=Counter();placements=Counter()
    for index,(spec,record) in enumerate(zip(schedule,report["records"],strict=True)):
        h.same(sorted(record),["child","index","process","spec"],"Unexpected protected file record")
        h.same(record["index"],index,"Protected order differs");h.same(record["spec"],spec,"Protected specification differs")
        for key in ("process","child"):h.same(h.identity(record[key]["path"]),record[key],"Protected file identity differs")
        process=h.strict(Path(record["process"]["path"]).read_bytes())
        h.same(sorted(process),["exit_code","pid","stderr","stdout","timed_out","timeout_seconds","wait_status"],
               "Unexpected child process fields")
        h.native.require(type(process["pid"]) is int and process["pid"]>0,"Invalid actual child PID")
        h.same((process["wait_status"],process["exit_code"],process["timed_out"],process["timeout_seconds"]),
               (0,0,False,20),"Protected child did not exit normally")
        for key in ("stdout","stderr"):
            h.same(h.identity(process[key]["path"]),process[key],"Child stream identity differs")
            h.same(Path(process[key]["path"]).read_bytes().hex(),"","Child emitted unexpected bytes")
        row=h.strict(Path(record["child"]["path"]).read_bytes())
        h.same(h.identity(row["events"]["path"]),row["events"],"Child event identity differs")
        with gzip.open(row["events"]["path"],"rt",encoding="utf-8") as stream:
            expected=verify_protected_record(h,row,index,spec,stream)
        h.verify_load(row["loaded_subject"],build);h.verify_load(row["loaded_linux"],reference)
        entries+=expected["original_entries"];upper+=row["linux"]["observation_upper_word"]
        allocations+=2*len(row["hia"]["buffers"]["before"]);categories[spec["access_kind"]]+=1
        for side in ("hia","linux"):
            for value in row[side]["buffers"]["before"].values():
                pages+=value["observed_page_bytes"];placements[value["placement"]]+=1
    h.same(entries,13,"Protected original-entry schedule changed")
    h.same(allocations,132,"Protected mapping count changed")
    h.same(upper,0,"Protected fixed-zero upper word changed")
    expected_categories=dict(Counter(spec["access_kind"] for spec in schedule))
    h.same(dict(categories),expected_categories,"Protected access categories differ")
    result=dict(calls=len(schedule),access_categories=dict(categories),original_entries=entries,
                fixed_zero_upper_word_sum=upper,actual_allocations=allocations,
                root_placement_observations=dict(placements),
                accessible_page_bytes_recorded_before=pages,accessible_page_bytes_recorded_after=pages,
                inaccessible_guard_bytes_claimed=0,child_processes=len(schedule),new_target_library_loads=0)
    if "summary" in report:h.same(report["summary"],result,"Protected summary changed")
    return result
