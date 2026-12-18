#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Repository-relative accounting leaf host and independent saved replay.

Prepare binds current sources and computes the supplied-data inventory.
Host requires an explicit compiled report. Saved loads and calls no subject.
The local191/194 results are provenance, not qualification of these new tools.
"""
from __future__ import annotations
import argparse
import ast
import collections
import ctypes as C  # Standard-library bootstrap, including PyDLL(None), before hook.
import hashlib
import json
import os
from pathlib import Path
import struct
import shutil
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Accounting host requires assertions")
ROOT=Path(__file__).resolve().parents[1]
NATIVE_REPORT=None
NATIVE_ROOT=None
NATIVE_ORIGINAL=None
OPERATIONS=("init","apply","snapshot")
OP_EXPORTS={op:"native_task_accounting_leaf_"+op for op in OPERATIONS}
OP_SHAPES={"init":(64,160),"apply":(136,160),"snapshot":(160,40,96)}
OP_ROLES={"init":("config","state"),"apply":("event","state"),"snapshot":("state","current","sample")}
ROLE_SIZES={"config":64,"event":136,"state":160,"current":40,"sample":96}
GUARD=64
SCHEMA="heptakernel.task-accounting-leaf-host.v1"
PLAN_SCHEMA="heptakernel.task-accounting-leaf-owned-campaign.v1"
COUNTER_SCHEMA="heptakernel.task-accounting-leaf-fact-prefix.v1"
DISPOSITIONS=("success","invalid","stale","closed","exhausted")
SCRIPT_ORIGINAL=Path(__file__).read_bytes()
SCRIPT_AST=hashlib.sha256(ast.dump(ast.parse(SCRIPT_ORIGINAL),include_attributes=False).encode()).hexdigest()
AUDIT={"mode":None,"subject_library_loads":0,"readonly_decoder_processes":0,"rejected_events":[]}
native=None
oracle=None
freeze=None
freeze_bytes=None

def sha(raw):return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw

def json_line(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()

def append_line(path,value):
    raw=json_line(value)
    with Path(path).open("ab")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)

def read_lines(path):
    raw=Path(path).read_bytes()
    assert not raw or raw.endswith(b"\n"),"Incomplete original JSONL record"
    rows=[]
    for line in raw.splitlines(keepends=True):
        value=json.loads(line)
        assert line==json_line(value),"Noncanonical or changed original record"
        rows.append((value,sha(line)))
    return rows

def reject_event(event,args):
    """No compilation; an unbound bootstrap permits no process or library load."""
    if event=="ctypes.dlopen":
        expected=freeze.get("shared_library")
        permitted=(type(expected)is dict and AUDIT["mode"]=="host"
            and AUDIT["subject_library_loads"]==0 and args and args[0]==expected["path"])
        if permitted:
            assert identity(args[0])==expected
            AUDIT["subject_library_loads"]+=1
            return
    elif event=="subprocess.Popen":
        executable,argv,_,_=args
        expected=freeze.get("objdump")
        permitted=(type(expected)is dict and AUDIT["mode"]in ("host","saved")
            and type(argv)in (list,tuple)and len(argv)==13 and str(executable)==expected["path"]
            and list(argv[:12])==[expected["path"],"-D","-z","-w","-b","binary",
                "-m","i386:x86-64","-M","intel","--insn-width=16",
                "--adjust-vma="+str(freeze["native_text_address"])])
        if permitted:
            path=Path(argv[-1])
            assert path.is_absolute()and path.name=="text.bin"
            assert path.parent.name.startswith("hepta-boot-stack-")
            assert sha(path.read_bytes())==freeze["native_text_sha256"]
            assert identity(expected["path"])==expected
            AUDIT["readonly_decoder_processes"]+=1
            return
    elif not(event in ("os.system","os.fork","os.forkpty","os.posix_spawn","os.posix_spawnp")
             or event.startswith("os.exec")or event.startswith("os.spawn")):
        return
    AUDIT["rejected_events"].append(dict(event=event,args=repr(args)))
    raise RuntimeError("Execution outside this fixed validation mode: "+event)

def bootstrap(mode,native_report=None):
    """Bind the current checkout before project imports; no build is implicit."""
    global native,oracle,freeze,freeze_bytes,NATIVE_REPORT,NATIVE_ROOT,NATIVE_ORIGINAL
    assert AUDIT["mode"]is None and mode in ("prepare","host","saved")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12)
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert (native_report is None)==(mode=="prepare")
    critical_names=("tests/task_accounting_leaf_build_support.py",
        "tests/task_accounting_leaf_oracle.py","tests/test_task_accounting_leaf.py")
    critical=[identity(ROOT/name)for name in critical_names]
    assert critical[1]["sha256"]=="91ffcb4a4be29975f8e0ccbee37694567f9aee1ca740fbdd5cbb211dac9cc429"
    compiled=None
    if native_report is not None:
        NATIVE_REPORT=Path(native_report).resolve();NATIVE_ROOT=NATIVE_REPORT.parent
        assert NATIVE_REPORT.name=="report.json"
        NATIVE_ORIGINAL=NATIVE_REPORT.read_bytes();compiled=json.loads(NATIVE_ORIGINAL)
        assert compiled["schema"]=="heptakernel.task-accounting-leaf-native.v1"
        assert compiled["status"]=="COMPILED"and compiled["output"]==str(NATIVE_ROOT)
        rows=compiled["source_inputs"];assert type(rows)is dict and rows
        for name,row in rows.items():
            relative=Path(name)
            assert not relative.is_absolute()and ".."not in relative.parts and relative.as_posix()==name
            path=ROOT/relative
            assert not path.is_symlink()and path.resolve().is_relative_to(ROOT)
            assert identity(path)==row
            assert path.read_bytes()==(NATIVE_ROOT/"inputs"/relative).read_bytes()
        for name,row in zip(critical_names,critical,strict=True):assert rows[name]==row
        assert identity(sys.executable)==compiled["tools"]["python"]
    # The hook is present before any repository module can execute.
    freeze={"shared_library":None,"objdump":None}
    AUDIT["mode"]=mode;sys.addaudithook(reject_event)
    sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
    import task_accounting_leaf_build_support as build_module
    import task_accounting_leaf_oracle as oracle_module
    native=build_module;oracle=oracle_module
    assert Path(native.__file__).resolve()==ROOT/"tests/task_accounting_leaf_build_support.py"
    assert Path(oracle.__file__).resolve()==ROOT/"tests/task_accounting_leaf_oracle.py"
    assert native.ROOT==ROOT and native.EXPORTS==tuple(OP_EXPORTS[op]for op in OPERATIONS)
    assert oracle.MASK==(1<<64)-1
    assert (oracle.CONFIG.size,oracle.EVENT.size,oracle.STATE.size,oracle.CURRENT.size,oracle.SAMPLE.size)==(64,136,160,40,96)
    for row in critical:assert identity(row["path"])==row
    binding=native.source_binding()
    rows={str(path.relative_to(ROOT)):identity(path)for path in native.source_paths()}
    freeze=dict(schema="heptakernel.task-accounting-leaf-host-inputs.v1",
        host=identity(__file__),host_ast_sha256=SCRIPT_AST,python=identity(sys.executable),
        critical_before_import=critical,source_inputs=rows,source_binding=binding,
        whole_checkout_claimed=False,original_compiler_files=[],
        native_report=None,shared_library=None,objdump=None,
        native_text_address=None,native_text_bytes=None,native_text_sha256=None)
    if compiled is not None:
        assert rows==compiled["source_inputs"]and binding==compiled["binding"]
        assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
        shared=compiled["shared_library"];assert identity(shared["path"])==shared
        text=native.elf(Path(shared["path"]).read_bytes())["sections"][".text"]
        decoder_path=shutil.which("objdump");assert decoder_path
        decoder=identity(decoder_path)
        assert decoder==compiled["tools"]["objdump"]==compiled["stack"]["decoder"]
        assert decoder==identity(str(Path(decoder_path).resolve()))
        directory=Path(compiled["compilers"]["disjoint"]["path"]).parent
        names=("compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2",
            "candidate/candidate-seed.hepta","candidate/candidate-self.hepta","report.json")
        compilers=[Path(compiled["compilers"]["core"]["path"])]
        compilers.extend(directory/name for name in names)
        original_files=[dict(identity(path),mode=oct(path.stat().st_mode&0o777))for path in compilers]
        assert len(original_files)==8 and len({row["path"]for row in original_files})==8
        freeze.update(native_report=identity(NATIVE_REPORT),shared_library=shared,objdump=decoder,
            original_compiler_files=original_files,native_text_address=text["address"],
            native_text_bytes=text["size"],native_text_sha256=sha(text["data"]))
    freeze_bytes=(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert not AUDIT["rejected_events"]

def guard(root_id,side):
    return bytes.fromhex(sha(("accounting194:"+root_id+":"+side).encode()))*2

def envelope(root_id,payload):
    return guard(root_id,"before")+payload+guard(root_id,"after")

def scope():
    return dict(validation_tool_not_production_host=True,real_task_accounting_sampled=False,
        actual_kernel_accounting_events=0,actual_accounting_syscall_calls=0,
        group_membership_or_identity_authority_implemented=False,
        real_scheduler_or_device_event_acquisition=False,
        group_and_waited_child_aggregation_implemented=False,
        user_memory_access=False,protected_pointers_tested=False,fault_behavior_qualified=False,
        syscall_complete=False,full_linux_acceptance="HOLD",additional_object_compiles=0,
        additional_prelink_gate_calls=0,concurrent_access_qualified=False,
        intermediate_store_order_observed=False,provider_control_objects_used=False,
        resource_formatter_subject_calls=0,cpu_adjustment_subject_calls=0)

def oracle_outputs(operation,payloads):
    """The frozen independent188 bytes oracle; no subject evaluation."""
    if operation=="init":
        code,state=oracle.initialize(*payloads)
        return code,(payloads[0],state)
    if operation=="apply":
        code,state=oracle.apply(*payloads)
        return code,(payloads[0],state)
    assert operation=="snapshot"
    code,current,sample=oracle.snapshot(*payloads)
    return code,(payloads[0],current,sample)

def campaign():
    """Finite correctly sized numeric records; boundary states are labelled inputs."""
    roots={};state={};calls=[];uses=collections.Counter();M=oracle.MASK
    dispositions={0:"success",oracle.INVALID:"invalid",oracle.STALE:"stale",
        oracle.CLOSED:"closed",oracle.EXHAUSTED:"exhausted"}
    def root(label,role,raw,origin="supplied_numeric_record"):
        assert type(raw)is bytes and len(raw)==ROLE_SIZES[role]
        name=f"r{len(roots):04d}"
        roots[name]=dict(id=name,label=label,role=role,bytes=len(raw),initial_hex=raw.hex(),origin=origin)
        state[name]=raw;return name
    def poison(size,seed):
        return bytes((0xA7+seed*13+j*29)&255 for j in range(size))
    def outputs(label,seed):
        return (root(label+":current","current",poison(40,seed)),
                root(label+":sample","sample",poison(96,seed+1)))
    def call(label,operation,names,*,refresh=None,history=None):
        assert operation in OPERATIONS
        assert len(names)==len(set(names))==len(OP_SHAPES[operation])
        assert tuple(len(state[name])for name in names)==OP_SHAPES[operation]
        assert tuple(roots[name]["role"]for name in names)==OP_ROLES[operation]
        pre_refresh={name:state[name].hex()for name in names}
        refresh={}if refresh is None else refresh
        assert set(refresh)<=set(names)
        for name,raw in refresh.items():
            assert roots[name]["role"]in ("config","event")
            assert type(raw)is bytes and len(raw)==ROLE_SIZES[roots[name]["role"]]
            state[name]=raw
        before={name:state[name].hex()for name in names}
        code,after=oracle_outputs(operation,tuple(state[name]for name in names))
        assert code in dispositions
        for name,raw in zip(names,after,strict=True):state[name]=raw
        calls.append(dict(index=len(calls),label=label,operation=operation,
            export=OP_EXPORTS[operation],roots=list(names),history=history,
            refresh_inputs={name:raw.hex()for name,raw in refresh.items()},
            pre_refresh=pre_refresh,before=before,after={name:state[name].hex()for name in names},
            expected_return=code,disposition=dispositions[code]))
        uses.update(names)
    def supplied_state(*,sequence=1,phase=1,values=(0,)*10,cfg=None):
        cfg=oracle.config()if cfg is None else cfg
        code,initial=oracle.initialize(cfg,bytes(160));assert code==0
        words=list(oracle.STATE.unpack(initial));words[1]=phase;words[6]=sequence
        words[10:]=values;raw=oracle.STATE.pack(*words)
        assert oracle.valid_state(words);return raw
    def leaf(label,cfg,*,origin="constructor_zero"):
        c=root(label+":config","config",cfg)
        e=root(label+":event","event",oracle.event(1))
        s=root(label+":state","state",bytes(160),origin)
        x,y=outputs(label,len(roots))
        return c,e,s,x,y
    def apply_step(label,record,names,history):
        _,event_name,state_name,_,_=names
        call(label,"apply",(event_name,state_name),refresh={event_name:record},history=history)
    def snap(label,names,history):
        _,_,s,x,y=names;call(label,"snapshot",(s,x,y),history=history)

    h="live_replay_then_seal";n=leaf(h,oracle.config())
    call(h+":init","init",n[:1]+n[2:3],history=h)
    snap(h+":empty_projection",n,h)
    first=(1,2,3,7,4,5,256,255,6,7)
    apply_step(h+":first",oracle.event(1,first),n,h)
    snap(h+":first_projection",n,h)
    apply_step(h+":duplicate",oracle.event(1,first),n,h)
    apply_step(h+":skip",oracle.event(3),n,h)
    apply_step(h+":same_low_incarnation",oracle.event(2,incarnation=(1<<32)+3),n,h)
    second=(11,13,17,5,19,23,256,257,29,31)
    apply_step(h+":second",oracle.event(2,second),n,h)
    snap(h+":512_bytes_each",n,h)
    call(h+":init_live_refused","init",n[:1]+n[2:3],history=h)
    apply_step(h+":high_version_refused",oracle.event(3,version=(1<<32)+1),n,h)
    apply_step(h+":high_kind_refused",oracle.event(3,kind=(1<<32)+1),n,h)
    apply_step(h+":add_and_seal",oracle.event(3,(0,0,0,11,0,0,0,0,0,0),kind=1),n,h)
    snap(h+":sealed_projection",n,h)
    apply_step(h+":sealed_update_refused",oracle.event(4,first),n,h)
    apply_step(h+":sealed_precedes_identity",oracle.event(M,tid=1),n,h)
    call(h+":init_sealed_refused","init",n[:1]+n[2:3],history=h)
    snap(h+":sealed_repeated_projection",n,h)

    h="precise_disabled_io";cfg=oracle.config(tid=2147483647,incarnation=M,tgid=1,
        group_incarnation=1<<63,page_shift=63,io_enabled=0,mode=1)
    n=leaf(h,cfg)
    call(h+":init","init",n[:1]+n[2:3],history=h)
    evkw=dict(tid=2147483647,incarnation=M,tgid=1,group_incarnation=1<<63)
    apply_step(h+":first",oracle.event(1,(M-2,1<<63,M,1<<63,M,8,M,M,5,M),**evkw),n,h)
    snap(h+":first_projection",n,h)
    apply_step(h+":wrap_and_max",oracle.event(2,(9,M,2,M,2,5,M,M,M,7),**evkw),n,h)
    snap(h+":second_projection",n,h)
    apply_step(h+":bad_version",oracle.event(3,version=M,**evkw),n,h)
    apply_step(h+":recovery_seal",oracle.event(3,(1,2,3,4,5,6,7,8,9,10),kind=1,**evkw),n,h)
    snap(h+":sealed_projection",n,h)
    apply_step(h+":closed",oracle.event(4,**evkw),n,h)

    for sealing in (False,True):
        h="sequence_max_sealed"if sealing else"sequence_max_live"
        s=root(h+":state","state",supplied_state(sequence=M-1),
               "supplied_canonical_sequence_boundary")
        e=root(h+":event","event",oracle.event(M,kind=int(sealing)))
        c=None if sealing else root(h+":config","config",oracle.config());x,y=outputs(h,len(roots))
        n=(c,e,s,x,y)
        call(h+":last_event","apply",(e,s),history=h)
        snap(h+":projection",n,h)
        apply_step(h+":no_wrap",oracle.event(0),n,h)
        if not sealing:
            apply_step(h+":identity_precedes_exhaustion",oracle.event(0,incarnation=4),n,h)
            apply_step(h+":invalid_header_precedes_exhaustion",oracle.event(0,version=0),n,h)
            call(h+":cannot_reinitialize","init",(c,s),history=h)
            snap(h+":unchanged_projection",n,h)
    h="full_width_sequence"
    s=root(h+":state","state",supplied_state(sequence=1<<32),"supplied_canonical_sequence_boundary")
    e=root(h+":event","event",oracle.event(1));x,y=outputs(h,len(roots))
    call(h+":low_word_only_refused","apply",(e,s),history=h)
    call(h+":next_full_width","apply",(e,s),refresh={e:oracle.event((1<<32)+1)},history=h)
    call(h+":projection","snapshot",(s,x,y),history=h)

    h="all_nine_wrap"
    old=tuple(M-(i+1)*17 for i in range(10));delta=tuple((i+1)*17+100+i for i in range(10))
    delta=delta[:3]+(5,)+delta[4:]
    s=root(h+":state","state",supplied_state(values=old),"supplied_canonical_counter_boundary")
    e=root(h+":event","event",oracle.event(2,delta));x,y=outputs(h,len(roots))
    call(h+":add","apply",(e,s),history=h)
    call(h+":projection","snapshot",(s,x,y),history=h)

    h="minimum_page_maximum_group"
    cfg=oracle.config(tid=1,tgid=2147483647,incarnation=1<<32,
        group_incarnation=M,page_shift=10)
    c=root(h+":config","config",cfg);s=root(h+":state","state",bytes(160),"constructor_zero")
    x,y=outputs(h,len(roots))
    call(h+":init","init",(c,s),history=h)
    call(h+":projection","snapshot",(s,x,y),history=h)

    for offset in (0,79,159):
        raw=bytearray(160);raw[offset]=1
        label=f"init_nonzero_byte_{offset}"
        c=root(label+":config","config",oracle.config())
        s=root(label+":state","state",bytes(raw),"supplied_nonzero_constructor_record")
        call(label,"init",(c,s))
    bad_config={0:(0,(1<<32)+1,M),1:(0,1<<31,(1<<32)+29),2:(0,),
        3:(0,1<<31,(1<<32)+29),4:(0,),5:(9,64,(1<<32)+12),
        6:(2,(1<<32)+1),7:(2,1<<32)}
    for word,values in bad_config.items():
        for value in values:
            label=f"config_word_{word}_{value}"
            c=root(label+":config","config",oracle.replace_word(oracle.config(),word,value))
            s=root(label+":state","state",bytes(160),"constructor_zero")
            call(label,"init",(c,s))
    c=root("invalid_config_before_nonzero:config","config",oracle.config(version=0))
    s=root("invalid_config_before_nonzero:state","state",b"\xff"*160,"supplied_nonzero_constructor_record")
    call("invalid_config_before_nonzero","init",(c,s))

    bad_events=[]
    for word,low in ((2,29),(3,3),(4,29),(5,7)):
        bad_events.append((f"identity_word_{word}_same_low",
            oracle.replace_word(oracle.event(2),word,(1<<32)+low)))
    for sequence in (0,(1<<32)+2,M):
        bad_events.append((f"wrong_sequence_{sequence}",oracle.event(sequence)))
    for version in (0,(1<<32)+1):
        bad_events.append((f"event_version_{version}",oracle.event(2,version=version)))
    for kind in (2,1<<32,(1<<32)+1):
        bad_events.append((f"event_kind_{kind}",oracle.event(2,kind=kind)))
    for label,record in bad_events:
        e=root(label+":event","event",record)
        s=root(label+":state","state",supplied_state(),"supplied_canonical_state")
        call(label,"apply",(e,s))

    base=supplied_state()
    bad_states=[("zero_record",bytes(160))]
    for word,value in ((0,(1<<32)+1),(1,(1<<32)+1),(2,(1<<32)+29),(3,0),
        (4,(1<<32)+29),(5,0),(7,(1<<32)+12),(8,(1<<32)+1),(9,1<<32)):
        bad_states.append((f"state_word_{word}_{value}",oracle.replace_word(base,word,value)))
    bad_states.extend([
        ("zero_sequence_nonzero_counter",oracle.replace_word(oracle.replace_word(base,6,0),10,1)),
        ("zero_sequence_sealed",oracle.replace_word(oracle.replace_word(base,6,0),1,2)),
        ("disabled_read_nonzero",oracle.replace_word(oracle.replace_word(base,8,0),16,1)),
        ("disabled_write_nonzero",oracle.replace_word(oracle.replace_word(base,8,0),17,1)),
    ])
    for label,bad in bad_states:
        assert not oracle.valid_state(oracle.STATE.unpack(bad))
        s=root(label+":state","state",bad,"supplied_invalid_numeric_record")
        e=root(label+":event","event",oracle.event(2))
        x,y=outputs(label,len(roots));h="invalid_state:"+label
        call(h+":apply","apply",(e,s),history=h)
        call(h+":snapshot","snapshot",(s,x,y),history=h)
    s=root("invalid_header_before_closed:state","state",supplied_state(phase=2),"supplied_canonical_sealed_record")
    e=root("invalid_header_before_closed:event","event",oracle.event(2,kind=M))
    call("invalid_header_before_closed","apply",(e,s))

    h="same_outputs_across_distinct_state_records";x,y=outputs(h,len(roots))
    a=root(h+":live","state",supplied_state(values=(1,2,3,4,5,6,7,8,9,10)),"supplied_canonical_state")
    b=root(h+":invalid","state",oracle.replace_word(base,9,M),"supplied_invalid_numeric_record")
    c=root(h+":sealed","state",supplied_state(phase=2,values=(11,12,13,14,15,16,17,18,19,20)),
        "supplied_canonical_sealed_record")
    for label,s in (("success",a),("refusal",b),("recovery",c)):
        call(h+":"+label,"snapshot",(s,x,y),history=h)
    for index in (0,1):
        h=f"separate_leaf_256_{index}";n=leaf(h,oracle.config())
        call(h+":init","init",n[:1]+n[2:3],history=h)
        apply_step(h+":add",oracle.event(1,(0,0,0,0,0,0,256,256,0,0)),n,h)
        snap(h+":projection",n,h)

    assert set(uses)==set(roots)
    totals=dict(entries=len(calls),allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(v-1 for v in uses.values()),
        reused_state_uses=sum(uses[name]-1 for name,row in roots.items()if row["role"]=="state"),
        reused_snapshot_output_uses=sum(uses[name]-1 for name,row in roots.items()if row["role"]in ("current","sample")),
        chained_histories=len({row["history"]for row in calls if row["history"]is not None}),
        history_entries=sum(row["history"]is not None for row in calls),
        input_refreshes=sum(len(row["refresh_inputs"])for row in calls),
        successes=sum(row["expected_return"]==0 for row in calls),
        refusals=sum(row["expected_return"]!=0 for row in calls),
        operations={op:sum(row["operation"]==op for row in calls)for op in OPERATIONS},
        dispositions={kind:sum(row["disposition"]==kind for row in calls)for kind in DISPOSITIONS},
        journal_records=4*len(calls),entry_source_checks=2*len(calls))
    assert all(totals["operations"].values())and all(totals["dispositions"].values())
    assert 100<=len(calls)<=140
    def projection(label):
        row=next(c for c in calls if c["label"]==label);assert row["operation"]=="snapshot"
        return oracle.SAMPLE.unpack(bytes.fromhex(row["after"][row["roots"][2]]))
    assert projection("live_replay_then_seal:512_bytes_each")[8:10]==(512,512)
    assert all(projection(f"separate_leaf_256_{i}:projection")[8:10]==(256,256)for i in (0,1))
    assert (512>>9)==1 and (256>>9)+(256>>9)==0
    wrapped=next(c for c in calls if c["label"]=="all_nine_wrap:add")
    vals=oracle.STATE.unpack(bytes.fromhex(wrapped["after"][wrapped["roots"][1]]))[10:]
    assert vals==tuple(old[i]if i==3 else 99+i for i in range(10))
    return dict(schema=PLAN_SCHEMA,roots=roots,calls=calls,totals=totals,
        final_payloads={name:raw.hex()for name,raw in state.items()},
        expected_values_computed_before_subject_entries=True,oracle=identity(oracle.__file__),
        correctly_sized_numeric_records_only=True,subject_call_counts_are_planned_only=True,
        state_or_outputs_never_refreshed=True,source188_oracle_not_rerun_selftest=True,
        supplied_boundary_states_are_not_claimed_as_native_histories=True,
        same_task_io_accumulated_in_bytes=True,
        resource_formatter_and_cpu_adjustment_subject_calls=0)

def full_source_basis():
    """Discover the complete current dependency set again; no cached validation."""
    expected=freeze["source_inputs"]
    paths=native.source_paths()
    actual={str(path.relative_to(ROOT)):path for path in paths}
    assert set(actual)==set(expected)
    for name,path in actual.items():
        assert not path.is_symlink()and path.resolve().is_relative_to(ROOT)
        assert identity(path)==expected[name]
    return dict(component_source_count=len(actual),all_original_files_equal=True,
        fresh_complete_dependency_set_checked=True,whole_checkout_claimed=False)

def immutable_phase_inputs():
    assert freeze_bytes==(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert identity(sys.executable)==freeze["python"]
    for row in freeze["original_compiler_files"]:
        path=Path(row["path"]);actual=identity(path)
        assert all(actual[k]==row[k]for k in actual)
        assert oct(path.stat().st_mode&0o777)==row["mode"]
    if NATIVE_REPORT is not None:
        assert identity(NATIVE_REPORT)==freeze["native_report"]
        assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
        assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
    else:
        assert not freeze["original_compiler_files"]and freeze["native_report"]is None
    return dict(source_root=full_source_basis(),original_compiler_files=len(freeze["original_compiler_files"]),
        original_native_report_bound=NATIVE_REPORT is not None,
        original_native_report_unchanged=True if NATIVE_REPORT is not None else None,
        host_original_unchanged=True)

def source_check(output,inputs):
    """Fresh complete current/saved bytes plus host, builder, and oracle ASTs."""
    output=Path(output)
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert freeze_bytes==(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert(output/"tool/host.py").read_bytes()==SCRIPT_ORIGINAL
    assert(output/"tool/host-freeze.json").read_bytes()==freeze_bytes
    fresh_host_ast=sha(ast.dump(ast.parse(Path(__file__).read_bytes()),include_attributes=False).encode())
    assert fresh_host_ast==SCRIPT_AST==freeze["host_ast_sha256"]
    assert inputs==freeze["source_inputs"]
    current=native.verify_inputs(output,inputs)
    native_copy_equal=None
    if NATIVE_REPORT is not None:
        original=NATIVE_REPORT.read_bytes()
        assert original==NATIVE_ORIGINAL and identity(NATIVE_REPORT)==freeze["native_report"]
        assert original==(output/"native-report.original.json").read_bytes()
        native_result=json.loads(original)
        assert inputs==native_result["source_inputs"]and current==native_result["source_check"]
        for name in inputs:
            assert(NATIVE_ROOT/"inputs"/name).read_bytes()==(output/"inputs"/name).read_bytes()
        assert native.source_binding()==native_result["binding"]
        assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
        native_copy_equal=True
    return dict(component_sources=current,host_AST=fresh_host_ast,
        host_current_and_saved_equal=True,original_native_saved_inputs_equal=native_copy_equal,
        available_sources=full_source_basis())

def initial_prefix(plan):
    return dict(schema=COUNTER_SCHEMA,planned_entries=plan["totals"]["entries"],
        phase="INITIAL",attempts=0,returns=0,raw_records=0,verified=0,source_checks=0,
        verified_successes=0,verified_refusals=0,
        verified_dispositions=dict.fromkeys(DISPOSITIONS,0),
        verified_operations=dict.fromkeys(OPERATIONS,0),last_entry=None)

def validate_prefix(prefix,plan,*,complete=False):
    assert type(prefix)is dict and set(prefix)==set(initial_prefix(plan))
    assert prefix["schema"]==COUNTER_SCHEMA and prefix["planned_entries"]==plan["totals"]["entries"]
    for name in ("planned_entries","attempts","returns","raw_records","verified","source_checks",
                 "verified_successes","verified_refusals"):
        assert type(prefix[name])is int and prefix[name]>=0
    a,r,w,v=(prefix[name]for name in ("attempts","returns","raw_records","verified"))
    assert 0<=v<=w<=r<=a<=plan["totals"]["entries"] and a-v<=1
    phase=prefix["phase"]
    assert phase in ("INITIAL","ATTEMPT","RETURN","RAW","VERIFIED","DONE")
    if phase=="INITIAL":assert (a,r,w,v,prefix["last_entry"])==(0,0,0,0,None)
    elif phase=="ATTEMPT":assert (a,r,w)==(v+1,v,v)
    elif phase=="RETURN":assert (a,r,w)==(v+1,v+1,v)
    elif phase=="RAW":assert (a,r,w)==(v+1,v+1,v+1)
    else:assert a==r==w==v
    if phase!="INITIAL":assert prefix["last_entry"]==a-1
    assert a+v<=prefix["source_checks"]<=a+v+1
    assert prefix["verified_successes"]==sum(row["expected_return"]==0 for row in plan["calls"][:v])
    assert prefix["verified_refusals"]==v-prefix["verified_successes"]
    assert prefix["verified_dispositions"]=={
        kind:sum(row["disposition"]==kind for row in plan["calls"][:v])for kind in DISPOSITIONS}
    assert prefix["verified_operations"]=={
        op:sum(row["operation"]==op for row in plan["calls"][:v])for op in OPERATIONS}
    if complete or phase=="DONE":
        assert phase=="DONE" and a==r==w==v==plan["totals"]["entries"]
        assert prefix["source_checks"]==2*v
        assert prefix["verified_successes"]==plan["totals"]["successes"]
        assert prefix["verified_refusals"]==plan["totals"]["refusals"]
        assert prefix["verified_dispositions"]==plan["totals"]["dispositions"]
        assert prefix["verified_operations"]==plan["totals"]["operations"]
    return prefix

def next_prefix(prefix,phase,call):
    updated=json.loads(json.dumps(prefix));index=call["index"]
    if phase=="ATTEMPT":
        assert prefix["phase"]in ("INITIAL","VERIFIED")and index==prefix["verified"]
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["attempts"]+=1
    elif phase=="RETURN":
        assert prefix["phase"]=="ATTEMPT" and prefix["last_entry"]==index
        updated["returns"]+=1
    elif phase=="RAW":
        assert prefix["phase"]=="RETURN" and prefix["last_entry"]==index
        updated["raw_records"]+=1
    elif phase=="VERIFIED":
        assert prefix["phase"]=="RAW" and prefix["last_entry"]==index
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["verified"]+=1
        updated["verified_successes"if call["expected_return"]==0 else"verified_refusals"]+=1
        updated["verified_dispositions"][call["disposition"]]+=1
        updated["verified_operations"][call["operation"]]+=1
    else:raise AssertionError("Unknown fact phase")
    updated.update(phase=phase,last_entry=index)
    return updated

def persisted_prefix(path,plan):
    path=Path(path)
    try:
        if not path.is_file():
            return dict(state="UNKNOWN",counts=None,reason="No original counters")
        raw=path.read_bytes()
        original=dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw))
    except OSError as error:
        return dict(state="UNKNOWN",counts=None,reason=repr(error),
            counter_io_outcome="ORIGINAL_COUNTER_UNREADABLE")
    try:value=validate_prefix(json.loads(raw),plan)
    except (AssertionError,ValueError,TypeError,KeyError)as error:
        return dict(state="INVALID",counts=None,original=original,reason=repr(error))
    return dict(state="LAST_PERSISTED_PREFIX",counts=value,original=original,
        subject_terminal_result="PASS"if value["phase"]=="DONE"else"UNKNOWN")

class Root:
    """Owned ordinary allocation with exact payload and two complete canaries."""
    def __init__(self,row):
        self.id=row["id"];self.length=row["bytes"]
        payload=bytes.fromhex(row["initial_hex"]);assert len(payload)==self.length
        raw=envelope(self.id,payload);self.owner=C.create_string_buffer(raw,len(raw))
        self.base=C.addressof(self.owner);self.address=self.base+GUARD
        self.metadata=dict(id=self.id,bytes=self.length,allocation_address=self.base,
            address=self.address,allocation_bytes=len(raw))
        assert self.address%8==0 and self.full()==raw
    def full(self):return bytes(self.owner)
    def arguments(self):return [self.address,self.length]
    def refresh_input(self,raw):
        assert self.length in (64,136) and type(raw)is bytes and len(raw)==self.length
        C.memmove(self.address,raw,self.length)

def validate_allocations(plan,allocations):
    assert type(allocations)is dict and set(allocations)==set(plan["roots"])
    spans=[]
    for name,row in allocations.items():
        assert set(row)=={"id","bytes","allocation_address","address","allocation_bytes"}
        assert row["id"]==name and row["bytes"]==plan["roots"][name]["bytes"]
        for key in ("bytes","allocation_address","address","allocation_bytes"):
            assert type(row[key])is int and 0<row[key]<(1<<64)
        assert row["address"]==row["allocation_address"]+GUARD and row["address"]%8==0
        assert row["allocation_bytes"]==row["bytes"]+2*GUARD
        end=row["allocation_address"]+row["allocation_bytes"];assert end<(1<<64)
        spans.append((row["allocation_address"],end))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(allocations=len(spans),all_live_allocations_disjoint=True,
        guard_bytes_each_side=GUARD,exact_logical_lengths=True)

def load_library(native_result):
    path=Path(native_result["shared_library"]["path"]);parsed=native.elf(path.read_bytes())
    section=parsed["sections"][".text"];library=C.CDLL(str(path));functions={};exports={};bases=set()
    for operation in OPERATIONS:
        name=OP_EXPORTS[operation];function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_size_t]*len(OP_SHAPES[operation])
        function.restype=C.c_uint64
        address=C.cast(function,C.c_void_p).value;assert address
        offset=parsed["symbols"][name]["value"];bases.add(address-offset)
        functions[operation]=function
        exports[name]=dict(function_address=address,export_offset=offset)
    assert len(bases)==1;base=bases.pop()
    loaded=dict(library=identity(path),load_base=base,text_address=base+section["address"],
        text_bytes=section["size"],text_sha256=sha(section["data"]),exports=exports)
    verify_loaded_record(loaded,native_result);check_loaded(loaded,section["data"])
    return library,functions,loaded,section["data"]

def check_loaded(loaded,expected):
    assert identity(loaded["library"]["path"])==loaded["library"]
    assert len(expected)==loaded["text_bytes"] and sha(expected)==loaded["text_sha256"]
    assert C.string_at(loaded["text_address"],loaded["text_bytes"])==expected
    return loaded["text_sha256"]

def verify_loaded_record(loaded,native_result):
    parsed=native.elf(Path(native_result["shared_library"]["path"]).read_bytes())
    section=parsed["sections"][".text"]
    assert loaded["library"]==native_result["shared_library"]==freeze["shared_library"]
    assert type(loaded["load_base"])is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+section["address"]
    assert set(loaded["exports"])==set(OP_EXPORTS.values())
    for name,row in loaded["exports"].items():
        offset=parsed["symbols"][name]["value"]
        assert row==dict(function_address=loaded["load_base"]+offset,export_offset=offset)
        assert native_result["native_text_binding"]["exports"][name]["address"]==offset
    assert (loaded["text_bytes"],loaded["text_sha256"])==(section["size"],sha(section["data"]))
    assert native_result["native_text_binding"]["text_sha256"]==loaded["text_sha256"]
    assert native_result["native_text_binding"]["text_bytes"]==loaded["text_bytes"]
    assert (native_result["object_count"],native_result["record_count"],
        native_result["export_count"],native_result["external_relocations"],
        native_result["metadata_bytes"])==(1,3,3,0,992)

def validate_observation(call,observed,allocations,checked,loaded):
    assert set(observed)=={"index","label","operation","export","roots","history",
        "refresh_inputs","return_code","source_check_before","loaded_text_sha256_before",
        "function_address","buffers"}
    for field in ("index","label","operation","export","roots","history","refresh_inputs"):
        assert observed[field]==call[field]
    assert type(observed["return_code"])is int and observed["return_code"]==call["expected_return"]
    assert observed["source_check_before"]==checked
    assert observed["loaded_text_sha256_before"]==loaded["text_sha256"]
    assert observed["function_address"]==loaded["exports"][call["export"]]["function_address"]
    assert set(observed["buffers"])==set(call["roots"])
    for name in call["roots"]:
        row=observed["buffers"][name]
        assert set(row)=={"allocation","pre_refresh_hex","before_hex","after_hex"}
        assert row["allocation"]==allocations[name]
        for observed_key,expected_key in (("pre_refresh_hex","pre_refresh"),("before_hex","before"),("after_hex","after")):
            assert row[observed_key]==envelope(name,bytes.fromhex(call[expected_key][name])).hex()
    return True

def verify_records(plan,allocations,observations,journal,prefix,checked,loaded,final_roots):
    """Replay all three operations and global root continuity without native loads."""
    validate_allocations(plan,allocations);validate_prefix(prefix,plan,complete=True)
    assert len(observations)==len(plan["calls"])and len(journal)==4*len(observations)
    expected=initial_prefix(plan);uses=collections.Counter();operations=collections.Counter()
    dispositions=collections.Counter();refreshes=state_reuses=output_reuses=0
    successes=refusals=wrap_fields=rss_increases=sealed_applies=successful_snapshots=0
    prior={name:envelope(name,bytes.fromhex(row["initial_hex"])).hex()for name,row in plan["roots"].items()}
    per_task_io_observations={}
    for call,(observed,raw_sha)in zip(plan["calls"],observations,strict=True):
        validate_observation(call,observed,allocations,checked,loaded)
        op=call["operation"];names=call["roots"];operations[op]+=1;dispositions[call["disposition"]]+=1
        before=[];after=[]
        for name in names:
            row=observed["buffers"][name];role=plan["roots"][name]["role"];size=ROLE_SIZES[role]
            assert row["pre_refresh_hex"]==prior[name]
            if name in call["refresh_inputs"]:
                assert role in ("config","event")
                assert row["before_hex"]==envelope(name,bytes.fromhex(call["refresh_inputs"][name])).hex()
            else:assert row["before_hex"]==row["pre_refresh_hex"]
            before.append(bytes.fromhex(row["before_hex"])[GUARD:GUARD+size])
            after.append(bytes.fromhex(row["after_hex"])[GUARD:GUARD+size])
            if uses[name]:
                state_reuses+=int(role=="state")
                output_reuses+=int(role in ("current","sample"))
            uses[name]+=1;prior[name]=row["after_hex"]
        code,answer=oracle_outputs(op,tuple(before))
        assert observed["return_code"]==code and tuple(after)==answer
        assert before[0]==after[0],"Every operation preserves its complete read root"
        refreshes+=len(call["refresh_inputs"])
        if code:
            refusals+=1
            assert tuple(after)==tuple(before),"All outputs and state preserved on numeric refusal"
        else:
            successes+=1
            if op=="init":
                cfg=oracle.CONFIG.unpack(before[0]);new=oracle.STATE.unpack(after[1])
                assert before[1]==bytes(160)
                assert new==(1,1,*cfg[1:5],0,*cfg[5:],*([0]*10))
            elif op=="apply":
                ev=oracle.EVENT.unpack(before[0]);old=oracle.STATE.unpack(before[1])
                new=oracle.STATE.unpack(after[1])
                assert ev[0]==old[0]==1 and ev[1]in (0,1)and old[1]==1
                assert ev[2:6]==old[2:6] and old[6]<oracle.MASK and ev[6]==old[6]+1
                assert new[:1]==old[:1] and new[2:6]==old[2:6] and new[7:10]==old[7:10]
                assert new[1]==ev[1]+1 and new[6]==ev[6]
                for index in range(10):
                    if index==3:
                        assert new[10+index]==max(old[10+index],ev[7+index])
                        rss_increases+=int(new[10+index]>old[10+index])
                    elif index in (6,7)and old[8]==0:
                        assert new[10+index]==0
                    else:
                        total=old[10+index]+ev[7+index]
                        assert new[10+index]==total%(1<<64)
                        wrap_fields+=int(total>oracle.MASK)
                sealed_applies+=int(new[1]==2)
            else:
                state=oracle.STATE.unpack(before[0]);current=oracle.CURRENT.unpack(after[1])
                sample=oracle.SAMPLE.unpack(after[2])
                assert current==(1,state[9],state[10],state[11],state[12])
                assert sample==(1,state[7],state[8],state[10],state[11],state[13],
                    state[14],state[15],state[16],state[17],state[18],state[19])
                successful_snapshots+=1
                if call["label"]in ("live_replay_then_seal:512_bytes_each",
                    "separate_leaf_256_0:projection","separate_leaf_256_1:projection"):
                    per_task_io_observations[call["label"]]=list(sample[8:10])
        for offset,phase in enumerate(("ATTEMPT","RETURN","RAW","VERIFIED")):
            if phase in ("ATTEMPT","VERIFIED"):expected["source_checks"]+=1
            expected=next_prefix(expected,phase,call);validate_prefix(expected,plan)
            wanted=dict(entry=call["index"],phase=phase,counters=expected)
            if phase in ("RAW","VERIFIED"):wanted["raw_record_sha256"]=raw_sha
            if phase=="VERIFIED":
                wanted.update(source_check_after=checked,loaded_text_sha256_after=loaded["text_sha256"])
            assert journal[4*call["index"]+offset][0]==wanted
    expected["phase"]="DONE";assert prefix==expected
    assert final_roots==prior=={name:envelope(name,bytes.fromhex(raw)).hex()for name,raw in plan["final_payloads"].items()}
    assert set(uses)==set(plan["roots"])
    assert (state_reuses,output_reuses,successes,refusals,refreshes)==(
        plan["totals"]["reused_state_uses"],plan["totals"]["reused_snapshot_output_uses"],
        plan["totals"]["successes"],plan["totals"]["refusals"],plan["totals"]["input_refreshes"])
    assert dict(operations)==plan["totals"]["operations"]
    assert dict(dispositions)==plan["totals"]["dispositions"]
    assert per_task_io_observations=={
        "live_replay_then_seal:512_bytes_each":[512,512],
        "separate_leaf_256_0:projection":[256,256],
        "separate_leaf_256_1:projection":[256,256]}
    assert wrap_fields>=9 and sealed_applies>=3 and successful_snapshots>0
    return dict(status="PASS",observed_entries=len(observations),observed_successes=successes,
        observed_refusals=refusals,operations=dict(operations),dispositions=dict(dispositions),
        reused_state_uses=state_reuses,reused_snapshot_output_uses=output_reuses,
        input_refreshes=refreshes,numeric_counter_wrap_fields=wrap_fields,
        rss_maximum_increases=rss_increases,successful_seal_events=sealed_applies,
        successful_snapshots=successful_snapshots,per_task_io_byte_observations=per_task_io_observations,
        io_block_projection_is_integer_reasoning_only=True,
        resource_formatter_subject_calls=0,real_kernel_sampling_calls=0,
        journal_records=len(journal),full_u64_return_values_and_fields=True,
        full_original_buffers_and_canaries=True,full_current_and_saved_inputs=True,
        all_expected_values_recomputed=True,global_root_continuity=True)

def output_files(output):
    output=Path(output)
    assert not any(p.is_symlink()for p in output.rglob("*"))
    return {str(p.relative_to(output)):identity(p)for p in sorted(output.rglob("*"))
            if p.is_file()and p!=output/"report.json"}

def prepare(output):
    """Write only source bindings and pure-data expectations into a new directory."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="PREPARING",output=str(output),subject_entry_calls=0,
        native_library_loaded=False,host_runtime_qualified=False,model_only=True,
        **scope())
    try:
        plan=campaign();basis=immutable_phase_inputs()
        (output/"tool").mkdir()
        (output/"tool/host.py").write_bytes(SCRIPT_ORIGINAL)
        (output/"tool/host-freeze.json").write_bytes(freeze_bytes)
        if NATIVE_REPORT is not None:
            assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
            (output/"native-report.original.json").write_bytes(NATIVE_ORIGINAL)
        inputs=native.save_inputs(output);assert inputs==freeze["source_inputs"]
        checked=source_check(output,inputs)
        write_json(output/"campaign.json",plan)
        result.update(status="PREPARED",source_inputs=inputs,source_check=checked,
            binding=native.source_binding(),phase_inputs=basis,host=identity(__file__),
            host_freeze=identity(output/"tool/host-freeze.json"),host_ast_sha256=SCRIPT_AST,
            python=identity(sys.executable),campaign=identity(output/"campaign.json"),totals=plan["totals"],
            native_report=identity(NATIVE_REPORT)if NATIVE_REPORT is not None else None,
            native_report_saved=identity(output/"native-report.original.json")if NATIVE_REPORT is not None else None,
            actual_facts=initial_prefix(plan),audit=dict(AUDIT))
        assert not AUDIT["rejected_events"]and AUDIT["subject_library_loads"]==0
        result["all_artifacts"]=output_files(output)
        write_json(output/"report.json",result)
        return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),audit=dict(AUDIT))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Source preparation failure report save failed: "+repr(save_error))
        raise

def run(output):
    assert AUDIT["mode"]=="host"and NATIVE_REPORT is not None
    result=prepare(output);output=Path(result["output"])
    plan=json.loads((output/"campaign.json").read_bytes());facts=initial_prefix(plan)
    result.update(status="STARTED",subject_entry_calls=None,model_only=False)
    write_json(output/"report.json",result)
    try:
        native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
        assert identity(NATIVE_REPORT)==freeze["native_report"]
        library,functions,loaded,text=load_library(native_result)
        result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row)for name,row in plan["roots"].items()}
        allocations={name:root.metadata for name,root in roots.items()}
        result["ownership"]=validate_allocations(plan,allocations)
        write_json(output/"allocations.json",allocations)
        write_json(output/"counters.json",facts)
        (output/"observations.jsonl").write_bytes(b"");(output/"journal.jsonl").write_bytes(b"")
        def persist(phase,call,**extra):
            nonlocal facts
            updated=next_prefix(facts,phase,call);validate_prefix(updated,plan)
            row=dict(entry=call["index"],phase=phase,counters=updated,**extra)
            # Returned/raw/verified facts advance in memory before journal I/O.
            # ATTEMPT must be durably recorded before crossing the call boundary.
            if phase!="ATTEMPT":facts=updated
            append_line(output/"journal.jsonl",row)
            write_json(output/"counters.json",updated)
            if phase=="ATTEMPT":facts=updated
        for call in plan["calls"]:
            names=call["roots"]
            pre_refresh={name:roots[name].full().hex()for name in names}
            assert pre_refresh=={name:envelope(name,bytes.fromhex(call["pre_refresh"][name])).hex()for name in names}
            for name,raw in call["refresh_inputs"].items():
                assert plan["roots"][name]["role"]in ("config","event")
                roots[name].refresh_input(bytes.fromhex(raw))
            before_check=source_check(output,result["source_inputs"])
            assert before_check==result["source_check"]
            before_text=check_loaded(loaded,text);facts["source_checks"]+=1
            before={name:roots[name].full().hex()for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call["before"][name])).hex()for name in names}
            arguments=[value for name in names for value in roots[name].arguments()]
            persist("ATTEMPT",call)
            code=functions[call["operation"]](*arguments)
            persist("RETURN",call)
            observed={key:call[key]for key in ("index","label","operation","export","roots","history","refresh_inputs")}
            observed.update(return_code=code,buffers={
                name:dict(allocation=allocations[name],pre_refresh_hex=pre_refresh[name],
                    before_hex=before[name],after_hex=roots[name].full().hex())for name in names},
                source_check_before=before_check,loaded_text_sha256_before=before_text,
                function_address=loaded["exports"][call["export"]]["function_address"])
            # No output assertion before the complete original record is fsynced.
            raw_sha=append_line(output/"observations.jsonl",observed)
            persist("RAW",call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result["source_check"],loaded)
            after_check=source_check(output,result["source_inputs"])
            assert after_check==result["source_check"]
            after_text=check_loaded(loaded,text);facts["source_checks"]+=1
            persist("VERIFIED",call,raw_record_sha256=raw_sha,
                    source_check_after=after_check,loaded_text_sha256_after=after_text)
        final_roots={name:root.full().hex()for name,root in roots.items()}
        write_json(output/"final-roots.json",final_roots)
        complete=dict(facts,phase="DONE");validate_prefix(complete,plan,complete=True)
        verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
            read_lines(output/"journal.jsonl"),complete,result["source_check"],loaded,final_roots)
        native.verify(native_result)
        assert source_check(output,result["source_inputs"])==result["source_check"]
        check_loaded(loaded,text)
        assert immutable_phase_inputs()==result["phase_inputs"]
        assert len(roots)==len(plan["roots"]) and library is not None
        assert set(functions)==set(OPERATIONS)
        assert AUDIT["subject_library_loads"]==1 and not AUDIT["rejected_events"]
        facts=complete;write_json(output/"counters.json",complete)
        result.update(status="PASS",subject_entry_calls=facts["returns"],
            host_runtime_qualified=True,verification=verified,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),
            all_roots_retained_to_final_readback=True,audit=dict(AUDIT),
            all_artifacts=output_files(output))
        assert result["subject_entry_calls"]==verified["observed_entries"]==facts["verified"]
        write_json(output/"report.json",result)
        return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),
            subject_entry_calls=None,host_runtime_qualified=False,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),audit=dict(AUDIT))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise

def verify_saved(report_path):
    """Read original bytes and recompute; audit mode forbids all library loads."""
    assert AUDIT["mode"]=="saved" and AUDIT["subject_library_loads"]==0
    report_path=Path(report_path).resolve();original_report=report_path.read_bytes()
    report_identity=identity(report_path);result=json.loads(original_report)
    assert result["schema"]==SCHEMA and result["status"]=="PASS"and result["model_only"]is False
    output=Path(result["output"]);assert report_path==output/"report.json"
    assert result["host"]==identity(__file__) and result["host_freeze"]==identity(output/"tool/host-freeze.json")
    assert result["host_ast_sha256"]==SCRIPT_AST and result["python"]==identity(sys.executable)
    assert result["phase_inputs"]==immutable_phase_inputs()
    assert result["source_check"]==source_check(output,result["source_inputs"])
    assert result["campaign"]==identity(output/"campaign.json")
    plan=json.loads((output/"campaign.json").read_bytes())
    assert plan==campaign() and result["totals"]==plan["totals"]
    assert result["all_artifacts"]==output_files(output)
    assert result["native_report"]==identity(NATIVE_REPORT)==freeze["native_report"]
    assert result["native_report_saved"]==identity(output/"native-report.original.json")
    assert NATIVE_REPORT.read_bytes()==(output/"native-report.original.json").read_bytes()
    native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
    assert result["binding"]==native_result["binding"]
    verify_loaded_record(result["loaded"],native_result)
    allocations=json.loads((output/"allocations.json").read_bytes())
    assert result["ownership"]==validate_allocations(plan,allocations)
    facts=json.loads((output/"counters.json").read_bytes())
    verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
        read_lines(output/"journal.jsonl"),facts,result["source_check"],result["loaded"],
        json.loads((output/"final-roots.json").read_bytes()))
    assert result["verification"]==verified and result["actual_facts"]==facts
    assert result["last_persisted_prefix"]==persisted_prefix(output/"counters.json",plan)
    assert result["subject_entry_calls"]==verified["observed_entries"]==facts["returns"]==facts["verified"]
    assert result["native_library_loaded"]is result["host_runtime_qualified"]is result["all_roots_retained_to_final_readback"]is True
    assert result["audit"]["mode"]=="host" and result["audit"]["subject_library_loads"]==1
    assert not result["audit"]["rejected_events"]
    for key,value in scope().items():assert result[key]==value
    native.verify(native_result)
    assert source_check(output,result["source_inputs"])==result["source_check"]
    assert immutable_phase_inputs()==result["phase_inputs"]
    assert result["all_artifacts"]==output_files(output)
    assert report_path.read_bytes()==original_report and identity(report_path)==report_identity
    assert AUDIT["subject_library_loads"]==0 and not AUDIT["rejected_events"]
    return dict(status="SAVED_VERIFIED",saved_phase_subject_entries=0,
        saved_phase_subject_library_loads=0,original_host_report=report_identity,
        original_host_actual_entries=facts["returns"],original_actual_facts=facts,
        verification=verified,audit=dict(AUDIT),additional_object_compiles=0,
        actual_kernel_accounting_events=0,syscall_complete=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only",action="store_true")
    parser.add_argument("--native-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.prepare_only:
        assert args.output is not None and args.native_report is None and args.verify_only is None
        bootstrap("prepare");result=prepare(args.output)
        result=dict(status=result["status"],model_only=True,host_runtime_qualified=False,
            subject_entry_calls=0,actual_facts=result["actual_facts"],source_check=result["source_check"],
            planned_inventory=result["totals"],compiler_executions=0,
            original_prepared_report=identity(Path(args.output)/"report.json"),full_linux_acceptance="HOLD")
    elif args.verify_only:
        assert args.output is None and args.native_report is None
        preliminary=json.loads(args.verify_only.read_bytes())
        assert preliminary["schema"]==SCHEMA and preliminary["status"]=="PASS"
        bootstrap("saved",Path(preliminary["native_report"]["path"]))
        result=verify_saved(args.verify_only)
    else:
        assert args.output is not None and args.native_report is not None
        bootstrap("host",args.native_report);result=run(args.output)
        result=dict(status=result["status"],subject_entry_calls=result["subject_entry_calls"],
            actual_facts=result["actual_facts"],verification=result["verification"],
            original_host_report=identity(Path(args.output)/"report.json"),
            additional_object_compiles=0,actual_kernel_accounting_events=0,syscall_complete=False)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()

