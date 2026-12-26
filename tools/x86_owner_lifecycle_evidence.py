#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read complete sequential CPL0 lifecycle observations; never execute a subject."""
from __future__ import annotations
import hashlib,json,re,struct
from pathlib import Path
import x86_owner_lifecycle_cases as cases
import runtime103_qmp_binding as qmp
import x86_owner_current_frame_guest_evidence as cpu_trace


def require(ok,message):
    if not ok:raise ValueError(message)


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(type(row) is dict and set(row)=={"path","bytes","sha256"} and identity(row["path"])==row,
            "Artifact identity changed: "+str(row.get("path")))
    return Path(row["path"]).read_bytes()


def core_words(value):
    require(set(value)=={"registration_words","epoch_value","triad_words"} and
        len(value["registration_words"])==10 and len(value["triad_words"])==3,"Predicted core inventory differs")
    words=[int(v) for v in value["registration_words"]]+[int(value["epoch_value"])]+[int(v) for v in value["triad_words"]]
    require(all(0<=v<=cases.U64 for v in words),"Predicted full-width word is outside u64")
    return words


def initial_region(ordinal,base,symbols):
    words=[0x5aa5000000000000^(ordinal<<24)^i for i in range(cases.REGION_BYTES//8)]
    words[4:14]=[0]*10;words[18]=0
    words[22:25]=[0,base+cases.OFFSETS["t1"]-160,0]
    for task,key in enumerate(("t0","t1")):
        top=base+cases.OFFSETS[key];offset=(top-base-160)//8
        frame=[0]*20
        for index in range(15):frame[14-index]=((task+1)<<20)+1+273*index
        frame[15:]=[symbols["owner_lifecycle_unused_task"],24,0x202,top,16]
        words[offset:offset+20]=frame
    return struct.pack("<%dQ"%len(words),*words)


def apply_core(raw,words):
    result=bytearray(raw)
    result[cases.OFFSETS["r"]:cases.OFFSETS["r"]+80]=struct.pack("<10Q",*words[:10])
    result[cases.OFFSETS["e"]:cases.OFFSETS["e"]+8]=struct.pack("<Q",words[10])
    result[cases.OFFSETS["c"]:cases.OFFSETS["c"]+24]=struct.pack("<3Q",*words[11:])
    return bytes(result)


def kernel_cpu(state,symbols,interrupts=False,halted=False):
    require((state["cpl"],state["cs"],state["ss"],state["smm"],state["hlt"])==
            (0,24,16,0,int(halted)),"Execution is outside the observer CPL0 contract")
    require(state["rfl"]&0x200==(0x200 if interrupts else 0) and not state["rfl"]&0x400,
            "Actual IF/DF state differs")
    require(state["cr0"]&0x80010001==0x80010001 and state["cr2"]==0 and
        state["cr3"]==symbols["pml4"] and state["cr4"]==0x20 and state["efer"]==0x500 and
        state["gs_base"]==0,"Actual paging/control state differs")
    require(symbols["control_stack"]+32<=state["rsp"]<=symbols["control_stack_top"],
            "Execution left the independent control stack")


def context(words,mode,baseline,symbols):
    require(len(words)==32 and words[31]==cases.MODE_CODES[mode],"Context inventory or mode differs")
    require(symbols["control_stack"]+32<words[0]<symbols["control_stack_top"],
            "Recorded context left the control stack")
    require(words[1]&0x200==(0x200 if mode=="if-enabled" else 0) and not words[1]&0x400,
            "Recorded actual IF/DF differs")
    require(words[2]&0x80010001==0x80010001 and words[3]==0 and words[4]==symbols["pml4"] and
        words[5]==0x20 and words[6]==0x500,"Recorded paging/control state differs")
    disabled=mode=="apic-disabled"
    require(words[7]==(baseline[7]&~0x800 if disabled else baseline[7]),"Actual APIC MSR mode differs")
    if disabled:
        require(words[8:31]==[0]*23,"Disabled APIC fixture claims MMIO observations")
    else:
        require(words[8:15]==[1,0,0x10051,0,0,0x1ff,0],"Local APIC is not masked, unarmed and quiet")
        require(words[15:31]==[0]*16,"Local APIC ISR or IRR contains an outstanding vector")
    return dict(rsp=words[0],rflags=str(words[1]),apic_msr=str(words[7]),
        mmio_observed=not disabled,masked_unarmed_timer_observed=not disabled,
        isr_irr_empty_observed=not disabled)


def qmp_binding(machine):
    encoded,wire=read(machine["qmp.jsonl"]),read(machine["qmp-wire.jsonl"])
    rows,raw_rows=encoded.decode().splitlines(),wire.decode().splitlines()
    require(len(rows)==len(raw_rows),"QMP wire and parsed journal inventory differs")
    for line,raw_line in zip(rows,raw_rows,strict=True):
        row,raw=qmp.strict_json(line),qmp.strict_json(raw_line)
        require(set(raw)=={"kind","monotonic_ns","raw"} and type(raw["raw"]) is str and
            raw["raw"].endswith("\n") and row==dict(kind=raw["kind"],monotonic_ns=raw["monotonic_ns"],
            value=qmp.strict_json(raw["raw"])),"QMP raw message differs from retained parsed message")
    parsed=qmp.read_journal(encoded,machine["started_monotonic_ns"],machine["finished_monotonic_ns"])
    result=qmp.bind_observations(parsed,[machine["snapshot"]])
    return dict(**result,raw_wire_json_reparsed_strictly=True)


def physical(machine,binding,elf_sections):
    symbols=binding["symbols"];snapshot=machine["snapshot"]
    require(len(snapshot["dumps"])==1,"Expected one complete stopped physical image")
    dump=snapshot["dumps"][0];raw=read(dump["file"])
    start,end=symbols["__kernel_start"],symbols["__kernel_end"]
    require((dump["address"],dump["bytes"])==(start,end-start) and len(raw)==end-start,
            "Complete stopped physical image extent differs")
    def at(address,size):
        require(start<=address<=address+size<=end,"Physical read is outside retained whole image")
        return raw[address-start:address-start+size]
    def sym(name,size):return at(symbols[name],size)
    def u64(name):return struct.unpack("<Q",sym(name,8))[0]
    final=cpu_trace.cpu_state(snapshot["cpu_text"]);kernel_cpu(final,symbols,halted=True)
    require(final["rip"]==symbols["owner_lifecycle_halt"]+1 and
        final["rsp"]==symbols["control_stack_top"],"Stopped CPU is not the final control-stack HLT")
    require(u64("owner_lifecycle_fault")==0 and u64("owner_lifecycle_done_flag")==0x4c494645444f4e45 and
        u64("owner_lifecycle_record_count")==len(cases.plans()),"Guest did not complete the exact observation plan")
    text=elf_sections[".text"]["data"]
    require(u64("owner_lifecycle_text_size")==len(text) and at(symbols["__text_start"],len(text))==text,
            "Stopped executable text differs from the linked image")
    for name in ("owner_lifecycle_text_before","owner_lifecycle_text_after"):
        snapshot_text=sym(name,cases.TEXT_CAPACITY)
        require(snapshot_text[:len(text)]==text and not any(snapshot_text[len(text):]),
                "Whole executable text changed or snapshot padding differs")
    immutable=[]
    for name,section in elf_sections.items():
        if not section["size"] or not section["flags"]&2 or section["type"]==8:continue
        expected=bytearray(section["data"])
        if section["address"]<=symbols["gdt"]<section["address"]+section["size"]:
            offset=symbols["gdt"]-section["address"]
            exact=struct.pack("<4Q",0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff)
            require(symbols["gdt_end"]-symbols["gdt"]==32 and expected[offset:offset+32]==exact,
                    "Original GDT geometry or descriptors differ")
            expected[offset+21]=0x93
        require(at(section["address"],section["size"])==expected,"Loaded immutable section differs: "+name)
        immutable.append(dict(name=name,address=section["address"],bytes=len(expected),
                              loaded_sha256=hashlib.sha256(expected).hexdigest()))
    page_tables={}
    for name in ("pml4","pdpt","pd0","pd3"):
        values=list(struct.unpack("<512Q",sym(name,4096)));expected=[0]*512
        if name=="pml4":expected[0]=symbols["pdpt"]|3
        elif name=="pdpt":expected[0]=symbols["pd0"]|3;expected[3]=symbols["pd3"]|3
        elif name=="pd0":expected=[i*0x200000|0x83 for i in range(512)]
        else:expected[503]=0xfee0009b
        for actual,wanted in zip(values,expected,strict=True):
            require((actual&~0x60)==wanted if wanted else actual==0,
                    "Identity/APIC page table differs: "+name)
        page_tables[name]=dict(address=symbols[name],sha256=hashlib.sha256(sym(name,4096)).hexdigest())
    handler=symbols["exception_stop"]
    gate=struct.pack("<HHBBHII",handler&0xffff,24,0,0x8e,(handler>>16)&0xffff,handler>>32,0)
    require(sym("idt",4096)==gate*256,"An interrupt gate targets another continuation")
    for name,seed in (("control_stack",0x1234567800000000),("control_stack_top",0x8765432100000000)):
        require(sym(name,32)==struct.pack("<4Q",*(seed+i for i in range(4))),"Control stack canary differs")
    baseline=list(struct.unpack("<32Q",sym("owner_lifecycle_baseline_context",256)))
    require(baseline[7]&0xfffffffffffffc00==0xfee00800,"Baseline APIC mode differs")
    context(baseline,"quiet",baseline,symbols)
    records=[list(row) for row in struct.iter_unpack("<%dQ"%cases.RECORD_WORDS,
        sym("owner_lifecycle_records",len(cases.plans())*cases.RECORD_WORDS*8))]
    size=len(cases.cases())*cases.REGION_BYTES
    initial,final_regions=sym("owner_initial",size),sym("owner_regions",size)
    # The fixed legacy PIC is masked. Retain the full raw monitor response for
    # exact-controller evidence instead of inferring it from the native result.
    pic=snapshot["pic_text"]
    masks=re.findall(r"pic[01]:[^\r\n]*\bimr=([0-9a-f]+)",pic,re.I)
    require(len(masks)==2 and all(int(value,16)==255 for value in masks),"Legacy PIC masks differ")
    return dict(baseline=baseline,records=records,initial=initial,final=final_regions,cpu=final,
        immutable=immutable,page_tables=page_tables,complete_region_bytes=size,
        whole_loaded_text_sha256=hashlib.sha256(text).hexdigest(),
        gdt_data_accessed_byte_observed=True,control_stack_canaries_unchanged=True)


def executions(raw,points,symbols,records):
    text=raw.decode("utf-8");traces=list(cpu_trace.TRACE.finditer(text));events=list(cpu_trace.EVENT.finditer(text))
    require(len(traces)==len(re.findall(r"^[ \t]*Trace\b",text,re.M|re.I)),"Malformed filtered CPU trace")
    boundaries=sorted([(m.start(),"trace",m) for m in traces]+[(m.start(),"event",m) for m in events])
    by_address={address:name for name,address in points.items()};observed=[];unexecuted=[];ignored_events=[]
    for index,(_,kind,match) in enumerate(boundaries):
        end=boundaries[index+1][0] if index+1<len(boundaries) else len(text)
        block=text[match.end():end]
        if kind=="event":
            ip=int(match[7],16)
            require(not symbols["__kernel_start"]<=ip<symbols["__kernel_end"],
                    "Unexpected hardware exception or IRQ entered the lifecycle guest")
            require(not observed,"Execution left the lifecycle image after native observations")
            ignored_events.append(dict(log_offset=match.start(),vector=int(match[2],16),ip=ip))
            continue
        require(int(match[1])==0 and int(match[3],16) in by_address,"Undeclared trace CPU or instruction")
        address=int(match[3],16);name=by_address[address];state=cpu_trace.cpu_state(block)
        require(state["rip"]==address and name!="exception_stop","Native observation entered the fault path")
        stopped=list(cpu_trace.STOPPED_TB.finditer(block))
        if stopped:
            require(len(stopped)==1 and not block[stopped[0].end():].strip() and
                stopped[0][1]==match[0].split()[2] and int(stopped[0][2],16)==address and
                index+1<len(boundaries),"Unbound stopped-before-TB notification")
            _,next_kind,following=boundaries[index+1]
            next_end=boundaries[index+2][0] if index+2<len(boundaries) else len(text)
            next_block=text[following.end():next_end];next_markers=list(cpu_trace.STOPPED_TB.finditer(next_block))
            next_cpu=next_block[:next_markers[0].start()] if next_markers else next_block
            before_arch,before_lazy=cpu_trace.architectural_dump(block[:stopped[0].start()])
            after_arch,after_lazy=cpu_trace.architectural_dump(next_cpu)
            require(next_kind=="trace" and following[0].rstrip()==match[0].rstrip() and before_arch==after_arch,
                    "Stopped TB was not retried with identical architectural CPU state")
            unexecuted.append(dict(boundary=name,cpu=state,log_offset=match.start(),marker=stopped[0][0],
                execution_credit=0,qemu_internal_lazy_flags_before=before_lazy,qemu_internal_lazy_flags_after=after_lazy))
            continue
        observed.append(dict(boundary=name,cpu=state,log_offset=match.start()))
    require(len(unexecuted)==len(re.findall("Stopped execution of TB chain before",text)),
            "Unaccounted stopped-before-TB notification")
    native=[(p,r) for p,r in zip(cases.plans(),records,strict=True) if p["kind"]=="call"]
    expected=[]
    for plan,_ in native:expected.extend(["hia_owner_lease_initialize" if plan["export"]==19 else "hia_owner_lease_step",
                                         "owner_lifecycle_call_return"])
    expected.append("owner_lifecycle_done")
    require([row["boundary"] for row in observed]==expected,"Actual native call/return trace inventory differs")
    calls=[];argument_names=("rdi","rsi","rdx","rcx","r8","r9")
    for index,(plan,record) in enumerate(native):
        entry,returned=observed[2*index:2*index+2];cpu,result=entry["cpu"],returned["cpu"]
        kernel_cpu(cpu,symbols,interrupts=plan["mode"]=="if-enabled")
        kernel_cpu(result,symbols,interrupts=plan["mode"]=="if-enabled")
        require([cpu[name] for name in argument_names]==record[4:10],"Actual native argument registers differ")
        require(result["rax"]==record[38] and result["rsp"]==cpu["rsp"]+8 and cpu["rsp"]%16==8,
                "Full RAX or native call/return stack relation differs")
        require(all(cpu[name]==result[name] for name in ("rbx","rbp","r12","r13","r14","r15")),
                "Native operation changed a SysV callee-preserved register")
        calls.append(dict(ordinal=plan["ordinal"],case=plan["case"],action=plan["action_index"],
            export=plan["export"],mode=plan["mode"],entry=entry,returned=returned))
    kernel_cpu(observed[-1]["cpu"],symbols)
    require(observed[-1]["cpu"]["rsp"]==symbols["control_stack_top"],"Completed guest retained a task continuation")
    return dict(status="PASS",actual_native_calls=len(calls),calls=calls,completion=observed[-1],
        unexecuted_tb_notifications=unexecuted,ignored_pre_kernel_events=ignored_events,
        unexpected_guest_interrupts=0,actual_guest_executions=1,
        generated_observer_replaced_native_subject=False,whole_qualified_object_used=True)


def sequence(physical_state,binding,prediction):
    require(prediction["schema"]=="heptakernel.owner-lifecycle-prediction.v1" and prediction["status"]=="AGREED" and
        prediction["independent_specifications"]==2 and prediction["subject_executions"]==0,
            "Independent prediction schema or scope differs")
    symbols=binding["symbols"];all_cases=cases.cases();plans=cases.plans();records=physical_state["records"]
    require(len(prediction["cases"])==len(all_cases),"Independent case inventory differs")
    cursor=0;checked=[];total_returned=0;initializers=acquires=releases=refusals=0
    for case,predicted in zip(all_cases,prediction["cases"],strict=True):
        require(predicted["ordinal"]==case["ordinal"] and predicted["id"]==case["id"] and
            len(predicted["observations"])==len(case["actions"]),"Predicted case identity differs")
        base=symbols["owner_regions"]+case["ordinal"]*cases.REGION_BYTES
        initial=initial_region(case["ordinal"],base,symbols);offset=case["ordinal"]*cases.REGION_BYTES
        require(physical_state["initial"][offset:offset+cases.REGION_BYTES]==initial,
                "Complete original region or raw task frame differs: "+case["id"])
        expected=initial;observations=[]
        for index,(action,wanted) in enumerate(zip(case["actions"],predicted["observations"],strict=True)):
            plan,record=plans[cursor],records[cursor]
            require(record[:4]==[cursor,case["ordinal"],index,1 if action["kind"]=="call" else 2] and
                record[103]==0x4c49464552454331 and wanted["action_index"]==index and wanted["kind"]==action["kind"] and
                wanted["reference_subject_executed"] is False,"Observation metadata differs")
            args=action["arguments"] if action["kind"]=="call" else [action["value"]]
            arguments=[cases.resolve(arg,base) for arg in args]
            require([int(v) for v in wanted["arguments"]]==arguments and record[4:10]==arguments+[0]*(6-len(arguments)),
                    "Full argument binding differs")
            before,after=core_words(wanted["before"]),core_words(wanted["after"])
            require(record[10:24]==before and record[24:38]==after,"Actual state differs from independent predicted state")
            require(apply_core(expected,before)==expected,"Independent predicted sequence is not continuous")
            is_call=action["kind"]=="call";mode=action["mode"] if is_call else "quiet"
            before_context=context(record[39:71],mode,physical_state["baseline"],symbols)
            after_context=context(record[71:103],"quiet",physical_state["baseline"],symbols)
            returned=int(wanted["expected_return_u64"]) if is_call else cases.U64
            require(record[38]==returned,"Full native RAX differs from independent prediction")
            if is_call:
                total_returned+=1
                if returned==0:refusals+=1;require(before==after,"Refused native operation changed state")
                elif action["export"]==19:initializers+=1;require(returned==2,"Initial epoch is not free token two")
                else:
                    require(action["export"]==21 and returned==arguments[1]+1 and
                        after[:10]==before[:10] and after[11:]==before[11:] and after[10]==returned,
                        "Successful epoch operation changed immutable registration or triad")
                    if arguments[2]==0:acquires+=1
                    else:
                        releases+=1
                        require(arguments[2]==1 and mode=="quiet" and arguments[1]&1,
                                "A release lacks its exact held-token or quiet physical premises")
            else:
                require(wanted["expected_return_u64"] is None,"Observer fixture write carries a native result")
                changed=[i for i,(left,right) in enumerate(zip(before,after,strict=True)) if left!=right]
                target=action["index"] if action["field"]=="r" else 10 if action["field"]=="e" else 11+action["index"]
                require(set(changed)<={target} and after[target]==arguments[0],"Fixture write changed another state field")
            expected=apply_core(expected,after)
            observations.append(dict(ordinal=cursor,kind=action["kind"],label=action["label"],
                actual_return_u64=str(returned),before=before,after=after,
                before_context=before_context,after_context=after_context,
                native_execution_credit=int(is_call)))
            cursor+=1
        require(physical_state["final"][offset:offset+cases.REGION_BYTES]==expected,
                "Complete final region, raw frame or canary differs: "+case["id"])
        checked.append(dict(id=case["id"],category=case["category"],observations=observations,
            original_region_sha256=hashlib.sha256(initial).hexdigest(),
            final_region_sha256=hashlib.sha256(expected).hexdigest(),
            all_outside_core_bytes_unchanged=True,owned_stacks_never_entered=True))
    require(cursor==len(records) and total_returned==134 and len(checked)==71,"Whole sequence count differs")
    return dict(status="PASS",cases=checked,fresh_regions=len(checked),observer_actions=len(records),
        actual_native_calls=total_returned,successful_initializations=initializers,
        successful_acquisitions=acquires,successful_releases=releases,native_refusals=refusals,
        complete_original_and_final_region_bytes_checked=2*physical_state["complete_region_bytes"],
        independent_reference_implementations=2,fixture_seeded_boundary_states=3,
        physical_scope="Single CPU, independent bootstrap/control stack; managed task stacks never entered",
        actual_task_exit_witness=False,concurrent_execution=False,smp_proved=False,
        physical_memory_reclamation_proved=False,epoch_wraparound_permitted=False)


def verify_machine(machine,binding,elf_sections,prediction):
    require(read(machine["debug.log"])==b"L" and not read(machine["qemu.stdout"]) and
        not read(machine["qemu.stderr"]),"Guest output differs from its completion-only protocol")
    qmp_result=qmp_binding(machine)
    state=physical(machine,binding,elf_sections)
    native=executions(read(machine["hardware.log"]),binding["points"],binding["symbols"],state["records"])
    checked=sequence(state,binding,prediction)
    require(native["actual_native_calls"]==checked["actual_native_calls"],"CPU trace and raw state call counts differ")
    return dict(status="PASS",machine=machine["machine"],qmp=qmp_result,sequence=checked,execution=native,
        stopped_cpu=state["cpu"],immutable=state["immutable"],page_tables=state["page_tables"],
        whole_loaded_text_sha256=state["whole_loaded_text_sha256"],
        control_stack_canaries_unchanged=state["control_stack_canaries_unchanged"],
        gdt_data_accessed_byte_observed=state["gdt_data_accessed_byte_observed"],
        live_physical_quiescence_bound_per_call=True)

