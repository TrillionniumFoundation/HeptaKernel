#!/usr/bin/env python3
"""Targeted Python HIA source-model checks of the inactive initial-owner guard.

Only the frozen guard source is interpreted. The previously checked owner
format oracle is reused from verified Python bytes; its campaign/main is not
called. No compiler, native object, provider, coordinator, library or guest runs.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import types

EXPORT="native_disk_init_task_owner_guard"
SOURCE="src/disk_init_task_owner_guard.hepta"
MAX=(1<<64)-1
GUARD=32

SOURCE_PINS=json.loads(r'''{
  "arch/x86_64/disk_init_boot.S": {
    "bytes": 22101,
    "git_blob": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5",
    "sha256": "6f7a99506b8b09f75a577c0a24078073077e515ff686ba341ab2f99e5a71ea0f"
  },
  "compatibility/disk-init-callback-observe-abi.json": {
    "bytes": 2398,
    "git_blob": "3bdfb0cced9e5ea0268ae9d312409208fda64da8",
    "sha256": "5038c0aeae0eced90cafd81b15b9ff823a0eb46b70e75febab99248a347713cf"
  },
  "compatibility/disk-init-task-owner-abi.json": {
    "bytes": 18177,
    "git_blob": "f27505b15b3914081ab7afa8bf740e6e37a23b51",
    "sha256": "620ebe5c130addf6cd00beac0ac6a3b460371f01bf4c941faf081ee8c9c9b2b2"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  },
  "src/disk_init_task_owner.hepta": {
    "bytes": 29656,
    "git_blob": "5594894c1e37ddae5c0b8bfe52c1730364e10817",
    "sha256": "3d3ed671fda131876993f23323fd3974901a471d6d07f4ef87236f383ed8aa5c"
  },
  "compatibility/disk-init-task-owner-guard-abi.json": {
    "bytes": 2932,
    "git_blob": "166a0584254927597f696c622dc25b87568b8559",
    "sha256": "b3e8617e6ef6114dc53a62ec81c69feef5e1fea9491f2ed10cb7af9c92517b15"
  },
  "compatibility/disk-init-task-owner-guard-static-proof.json": {
    "bytes": 2707,
    "git_blob": "34ad6f9a18ff09f7d228600da4646cc4c8c13d37",
    "sha256": "a9206e66538d3c60a64835d61114f5163134660c40d1d310251b6bfa5a8c5343"
  },
  "docs/disk-init-task-owner-guard.md": {
    "bytes": 4839,
    "git_blob": "fd665c73134087db79af5bfa33ac025b5ce0b1a3",
    "sha256": "6c27cbbbcc1ce7f4526938488dc06edf1e94a06f921488ca023aa602f3a79969"
  },
  "src/disk_init_task_owner_guard.hepta": {
    "bytes": 8253,
    "git_blob": "f2f90698ce13311347c4d02f1e67b9ffc486f8bf",
    "sha256": "7bd50db9c13ecc67104ee34a92babb7a8637242b92c80e65f2cd33eb2d5b46db"
  },
  "tools/author_disk_init_task_owner_guard.py": {
    "bytes": 15602,
    "git_blob": "80aacc7a1e5eec7c0f66dc0a67a3ae2dfa78be6e",
    "sha256": "fbbcdedf24f5b413186947560d0e6e2bd8c4565b74ad210d89f99c525e8f1cf4"
  }
}''')
SOURCE_REVIEW_PIN={"bytes":13903,"sha256":"e668236c9a5260ba4aebae984e6dbea1655ce58d012de57e118c5175e65c7629","git_blob":"330f9c4dceaaba3b067d31a5fe124ce8c53c462b"}
ORACLE_REVIEW_PIN={"bytes":4961,"sha256":"300ef6037fb98be1659302bc2d527881a87f69cb5a7c0442efdb971e780a0b7c","git_blob":"4f1d42abb46379757af9d2e2cfd1bfd5aba152a6"}
CORE_PIN={"bytes":44786,"sha256":"df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b","git_blob":"17640f77dd5ccaeb1a67042ca2006145cf1b286d"}
ORACLE_PIN={"bytes":56973,"sha256":"fb37a05147a121315e21a2bc7f1e94979c04e28329ea09d3db2e8834e196d365","git_blob":"34823f9219835ba0cc8bf95a41c6cb18bf34412d"}


def require(ok,message):
    if not ok:raise ValueError(message)


def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")


def read_pin(path,pin):
    require(path.is_file() and not path.is_symlink(),"missing regular input "+str(path))
    raw=path.read_bytes()
    require(identity(raw)==pin,"frozen input differs "+str(path))
    return raw


def load_python(raw,path,pin,name):
    require(identity(raw)==pin and name not in sys.modules,"verified Python module identity")
    module=types.ModuleType(name)
    module.__file__=str(path)
    module.__package__=""
    sys.modules[name]=module
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module


def word_replace(raw,index,value):
    result=bytearray(raw)
    struct.pack_into("<Q",result,index*8,value)
    return bytes(result)


def valid_owner(oracle,stack=0x200000,context=0x180000,callback=0x110000,entry=0x40000040):
    top=stack+262144
    raw=struct.pack("<16Q",int.from_bytes(b"HIATOW01","little"),1,1,1,1,1,0,0,
                    context,stack,top,context+192,callback,context+32,entry,1073753920)
    require(oracle.owner_format_valid(raw),"synthetic guard fixture must match reused owner format")
    return raw,(top-160,top-224,callback)


def expected(oracle,owner,scalars):
    require(len(scalars)==3 and all(type(v) is int and 0<=v<=MAX for v in scalars),"u64 fixture arguments")
    if len(owner)!=128:return 1
    if not oracle.owner_format_valid(owner):return 2
    top=struct.unpack_from("<Q",owner,80)[0]
    callback=struct.unpack_from("<Q",owner,96)[0]
    frame,rsp,entry=scalars
    if frame!=top-160:return 3
    if rsp!=top-224:return 4
    if entry!=callback:return 5
    return 0


def cases(oracle):
    owner,values=valid_owner(oracle)
    yield "baseline","ordinary",owner,values,0
    for length in (0,1,127,129,256):
        raw=(owner+bytes(256))[:length]
        yield "shape/"+str(length),"shape-first",raw,(MAX,0,MAX),1
    invalid_specs=[
        (0,0),(1,0),(1,2),(2,0),(2,2),(2,MAX),(3,0),(3,MAX),
        (4,0),(4,2),(5,0),(5,2),(6,1),(7,1),
        (8,0),(8,6155009),(9,0),(10,MAX),(11,0),(12,0),(13,0),
        (14,0x40001000),(15,0)]
    for index,value in invalid_specs:
        yield f"record/{index}/{value}","owner-before-scalars",word_replace(owner,index,value),(0,MAX,0),2
    yield "record/all-zero","owner-before-scalars",bytes(128),(0,0,0),2
    yield "record/all-ones","owner-before-scalars",bytes([255])*128,(MAX,MAX,MAX),2
    for arg in range(3):
        for bit in range(64):
            changed=list(values);changed[arg]^=1<<bit
            yield f"scalar/{arg}/bit/{bit}","scalar-all-bits",owner,tuple(changed),3+arg
        for value in (0,1,MAX-1,MAX,values[arg]-1,values[arg],values[arg]+1):
            changed=list(values);changed[arg]=value
            yield f"scalar/{arg}/boundary/{value}","scalar-boundaries",owner,tuple(changed),None
    for label,args,status in (
        ("frame-before-rsp-and-callback",(0,0,0),3),
        ("rsp-before-callback",(values[0],0,0),4),
        ("callback-last",(values[0],values[1],0),5)):
        yield "priority/"+label,"scalar-priority",owner,args,status
    for tag,stack,callback in (("minimum-top",1048576,0x150000),
                               ("maximum-top",6156288-262144,0x110000)):
        edge,edge_values=valid_owner(oracle,stack=stack,callback=callback)
        yield "geometry/"+tag+"/exact","top-boundaries",edge,edge_values,0
        for arg in range(3):
            for delta in (-1,1):
                changed=list(edge_values);changed[arg]+=delta
                yield f"geometry/{tag}/argument-{arg}/{delta}","top-boundaries",edge,tuple(changed),3+arg
        top=struct.unpack_from("<Q",edge,80)[0]
        yield "geometry/"+tag+"/guard-inside-CALL-rsp","wrong-role",edge,(edge_values[0],top-232,edge_values[2]),4
        initial=struct.unpack_from("<Q",edge,104)[0]
        yield "geometry/"+tag+"/initial-frame-substitute","wrong-role",edge,(initial,edge_values[1],edge_values[2]),3
    for top in (0,159,160,223,224,225,6156288+16,MAX):
        invalid=word_replace(owner,10,top)
        matching_wrapped=((top-160)&MAX,(top-224)&MAX,values[2])
        yield "geometry/invalid-top-"+str(top),"invalid-owner-before-arithmetic",invalid,matching_wrapped,2
    # This value is a synthetic high-alias return-role surrogate, not an observed runtime RIP.
    yield "wrong-role/synthetic-high-alias-return-RIP","wrong-role",owner,(values[0],values[1],0xffffffff80123456),5
    yield "wrong-role/current-frame-as-rsp","wrong-role",owner,(values[0],values[0],values[2]),4
    yield "wrong-role/observation-rsp-as-frame","wrong-role",owner,(values[1],values[1],values[2]),3
    # An internally consistent fabricated record plus matching numbers can pass.
    # The source guard is conditional on a real trusted root/callsite; this does not establish one.
    fabricated,fabricated_args=valid_owner(oracle,stack=0x400000,context=0x300000,callback=0x120000,entry=0x40000180)
    yield "authority/coordinated-synthetic-metadata-and-scalars","authority-boundary",fabricated,fabricated_args,0


def write_checked(path,raw):
    require(not path.exists(),"fresh output required "+str(path))
    try:
        path.write_bytes(raw)
        require(path.read_bytes()==raw,"output reread mismatch")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def inventory(root):
    return {str(p.relative_to(root)):identity(p.read_bytes())
            for p in sorted(root.rglob("*")) if p.is_file() and p.name!="report.json"}


def replay(oracle,path):
    counts=Counter();total=0;size=0
    for line in path.read_bytes().splitlines():
        row=json.loads(line)
        require(row["index"]==total,"transcript row order")
        before=bytes.fromhex(row["allocation_before_hex"]);after=bytes.fromhex(row["allocation_after_hex"])
        owner=bytes.fromhex(row["owner_hex"])
        prefix,suffix=guard_bytes(total)
        require(before==after and before[GUARD:-GUARD]==owner
                and before[:GUARD]==prefix and before[-GUARD:]==suffix
                and row["prefix_hex"]==prefix.hex() and row["suffix_hex"]==suffix.hex(),
                "readonly transcript bytes and actual guards")
        require(identity(before)==row["allocation_before"] and identity(after)==row["allocation_after"],"transcript identities")
        wanted=expected(oracle,owner,tuple(row["scalars"]))
        require(wanted==row["expected_status"]==row["observed_status"],"transcript route oracle")
        m=row["source_model"]
        require(not m["buffer_byte_writes"] and not m["written_positions"],"readonly transcript wrote")
        wanted_reads={} if wanted==1 else {"owner":128 if wanted==2 else 144}
        require(m["buffer_byte_reads"]==wanted_reads,"guard read order/count")
        require(row["full_allocation_bytes_compared"]==len(before) and row["readonly_payload_bytes_compared"]==len(owner), "trace byte counters")
        counts[str(wanted)]+=1;total+=1;size+=len(before)
    return {"rows":total,"status_counts":dict(sorted(counts.items())),
            "allocation_bytes_replayed":size,"full_raw_before_after_bytes_replayed":True,
            "HIA_or_provider_entries_during_replay":0}


def guard_bytes(index):
    return (bytes((index*31+i*7+17)&255 for i in range(GUARD)),
            bytes((index*13+i*19+193)&255 for i in range(GUARD)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",type=Path,required=True)
    parser.add_argument("--model",type=Path,required=True)
    parser.add_argument("--owner-oracle",type=Path,required=True)
    parser.add_argument("--source-review",type=Path,required=True)
    parser.add_argument("--oracle-review",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    require(sys.flags.isolated==1,"use Python -I")
    output=args.output.resolve()
    require(not output.exists(),"fresh output directory")
    output.mkdir(parents=True)
    own=Path(__file__).resolve();own_raw=own.read_bytes()
    source_root=args.source_root.resolve()
    base={"schema":"heptakernel.disk-init-task-owner-guard-source-model.v1",
          "driver":{"path":str(own),**identity(own_raw)},"source_root":str(source_root),
          "execution_scope":{"compiler_invocations":0,"linker_invocations":0,
               "native_subject_entries":0,"native_library_loads":0,"prelink_entries":0,
               "provider_entries":0,"coordinator_entries":0,"guest_runs":0,
               "privileged_operations":0,"runtime_activation":False},
          "scope":["This enumerated campaign interprets only frozen guard f2f90698 in core17640.",
                   "The owner-format oracle is reused from driver34823f92; its normal helper AST is unchanged from the original driver8da762fe campaign. Its main/campaign never runs here.",
                   "Input records and scalars are synthetic ordinary data. Numerical agreement cannot establish actual task/storage/entry authority.",
                   "A passing coordinated synthetic record/scalar case explicitly demonstrates the remaining trusted-root requirement.",
                   "The high-alias return-RIP role case is synthetic, not an observed runtime address.",
                   "No current-task resolution, native behavior, full caller stack, SMP/nesting, physical effect or architectural return is qualified."]}
    rows=[];attempts=0;attempt_file=None;last_case=None;last_machine=None;last_storage=None
    try:
        inputs={name:read_pin(source_root/name,pin) for name,pin in sorted(SOURCE_PINS.items())}
        aux_paths={"model":args.model.resolve(),"owner_oracle":args.owner_oracle.resolve(),
                   "source_review":args.source_review.resolve(),"oracle_review":args.oracle_review.resolve()}
        aux_pins={"model":CORE_PIN,"owner_oracle":ORACLE_PIN,
                  "source_review":SOURCE_REVIEW_PIN,"oracle_review":ORACLE_REVIEW_PIN}
        aux={name:read_pin(path,aux_pins[name]) for name,path in aux_paths.items()}
        base.update(source_inputs={name:identity(raw) for name,raw in inputs.items()},
                    auxiliary_inputs={name:{"path":str(aux_paths[name]),**identity(raw)} for name,raw in aux.items()},
                    source_input_count=len(inputs),verified_python_source_bytes_used=True,cached_code_used=False)
        abi=json.loads(inputs["compatibility/disk-init-task-owner-guard-abi.json"])
        require(abi["source_identity"]==identity(inputs[SOURCE])
                and abi["parameters"]==["readbuf","u64","u64","u64"]
                and abi["result"]=="u32" and abi["effects"]==["read","trap"],
                "frozen guard ABI")
        oracle=load_python(aux["owner_oracle"],aux_paths["owner_oracle"],ORACLE_PIN,"guard_fixed_owner_oracle")
        core=load_python(aux["model"],aux_paths["model"],CORE_PIN,"guard_fixed_hia_source_model")
        program=core.parse_program(inputs[SOURCE])
        require(program.exports==(EXPORT,) and program.structure["functions"]==3
                and program.structure["blocks"]==19 and program.structure["statements"]==168
                and program.structure["internal_call_sites"]==19 and program.structure["imports"]==0,
                "closed guard program structure")
        attempt_file=(output/"attempts.jsonl").open("xb")
        expected_case_names=set()
        counts=Counter();phases=Counter();largest_steps=0;largest_depth=0;total_bytes=0
        for index,(name,phase,owner,scalars,explicit) in enumerate(cases(oracle)):
            require(name not in expected_case_names,"duplicate case")
            expected_case_names.add(name)
            wanted=expected(oracle,owner,scalars)
            if explicit is not None:require(wanted==explicit,"independent case intent differs "+name)
            prefix,suffix=guard_bytes(index)
            storage=bytearray(prefix+owner+suffix)
            before=bytes(storage)
            view=core.View(storage,GUARD,len(owner),False,"owner")
            machine=core.Machine(program)
            last_machine,last_storage=machine,storage
            last_case={"index":index,"name":name,"phase":phase,"owner_hex":owner.hex(),
                       "scalars":scalars,"expected_status":wanted,"allocation_before_hex":before.hex()}
            attempt_file.write(encoded(last_case));attempt_file.flush();attempts+=1
            observed=machine.call_export(EXPORT,(view,)+tuple(scalars))
            after=bytes(storage)
            require(type(observed) is int and observed==wanted,"guard return differs "+name)
            require(before==after and after[:GUARD]==prefix and after[-GUARD:]==suffix
                    and after[GUARD:-GUARD]==owner,"complete readonly root/guard mismatch "+name)
            require(not machine.write_counts and not machine.write_positions,"readonly source wrote "+name)
            read_wanted={} if wanted==1 else {"owner":128 if wanted==2 else 144}
            require(dict(machine.read_counts)==read_wanted,"read admission order differs "+name)
            row={**last_case,"observed_status":observed,
                 "allocation_before":identity(before),"allocation_after":identity(after),
                 "allocation_after_hex":after.hex(),"guard_side_bytes":GUARD,
                 "prefix_hex":prefix.hex(),"suffix_hex":suffix.hex(),
                 "full_allocation_bytes_compared":len(before),"readonly_payload_bytes_compared":len(owner),
                 "no_store_on_any_result":True,"source_model":machine.receipt(),
                 "actual_owner_authority_observed":False,"actual_provider_calls":0}
            rows.append(row);counts[str(observed)]+=1;phases[phase]+=1
            largest_steps=max(largest_steps,machine.steps);largest_depth=max(largest_depth,machine.depth_peak)
            total_bytes+=len(before)
        attempt_file.close();attempt_file=None
        require(len(rows)==277 and attempts==277 and set(counts)==set("012345"),"targeted case inventory")
        require(phases["authority-boundary"]==1,"authority boundary case")
        case_raw=b"".join(encoded(row) for row in rows)
        write_checked(output/"cases.jsonl",case_raw)
        replayed=replay(oracle,output/"cases.jsonl")
        require(replayed["rows"]==len(rows) and replayed["status_counts"]==dict(sorted(counts.items()))
                and replayed["allocation_bytes_replayed"]==total_bytes,"saved full-byte replay")
        before_attempts=(output/"attempts.jsonl").read_bytes()
        decoded_attempts=[json.loads(line) for line in before_attempts.splitlines()]
        require(len(decoded_attempts)==attempts and all(row["index"]==i for i,row in enumerate(decoded_attempts)),
                "attempt ledger readback")
        for name,raw in inputs.items():require((source_root/name).read_bytes()==raw,"source changed "+name)
        for name,raw in aux.items():require(aux_paths[name].read_bytes()==raw,"auxiliary input changed "+name)
        require(own.read_bytes()==own_raw,"driver changed")
        artifacts=inventory(output)
        require(inventory(output)==artifacts,"complete artifact reread")
        report={**base,"status":"SOURCE_MODEL_CHECKS_PASS","source_structure":program.structure,
                "component_export_source_model_attempts":attempts,"component_export_source_model_returns":len(rows),
                "status_counts":dict(sorted(counts.items())),"phase_counts":dict(sorted(phases.items())),
                "largest_case_steps":largest_steps,"largest_case_depth":largest_depth,
                "full_allocation_bytes_compared":total_bytes,
                "readonly_payload_bytes_compared":sum(row["readonly_payload_bytes_compared"] for row in rows),
                "guard_bytes_compared":len(rows)*2*GUARD,"stores_observed":0,
                "full_transcript_replay":replayed,"complete_raw_transcript":identity(case_raw),
                "source_model_attempt_ledger":identity(before_attempts),
                "artifact_inventory":artifacts,"all_input_driver_and_artifact_bytes_reread":True,
                "source_model_calls_to_original_owner_component":0,
                "reused_oracle_functions":["owner_format_valid"],
                "oracle_qualification_reference":{"original_driver":"8da762fe771d7a837d98b226eb0bedb31876aab2",
                    "corrected_driver":"34823f9219835ba0cc8bf95a41c6cb18bf34412d",
                    "original_full_campaign_report":"3564efdfbf2bbcfea809dfda6882d1b566923b34",
                    "independent_review":"4f1d42abb46379757af9d2e2cfd1bfd5aba152a6"},
                "authority_established":False,"actual_frame_RSP_callback_origin_bound":False,
                "full_linux_acceptance":"HOLD"}
        raw=encoded(report);write_checked(output/"report.json",raw)
        require((output/"report.json").read_bytes()==raw and inventory(output)==artifacts,"final complete receipt readback")
        print(json.dumps({k:report[k] for k in ("status","component_export_source_model_returns","status_counts",
              "largest_case_steps","largest_case_depth","stores_observed","execution_scope")},sort_keys=True))
        return 0
    except BaseException as error:
        path=output/"report.json"
        path.unlink(missing_ok=True)
        secondary=[]
        if attempt_file is not None:
            for operation in (attempt_file.flush,attempt_file.close):
                try:operation()
                except BaseException as e:secondary.append(type(e).__name__+": "+str(e))
        try:artifacts=inventory(output)
        except BaseException as e:
            artifacts={};secondary.append(type(e).__name__+": "+str(e))
        failed={**base,"status":"FAILED","error":type(error).__name__+": "+str(error),
                "component_export_source_model_attempts":attempts,"completed_case_rows":len(rows),
                "last_case":last_case,"last_source_model":None if last_machine is None else last_machine.receipt(),
                "last_allocation_after_hex":None if last_storage is None else bytes(last_storage).hex(),
                "artifact_inventory":artifacts,"secondary_io_errors":secondary}
        try:write_checked(path,encoded(failed))
        except BaseException:path.unlink(missing_ok=True)
        print(json.dumps({"status":"FAILED","error":failed["error"]},sort_keys=True))
        return 1


if __name__=="__main__":
    raise SystemExit(main())
