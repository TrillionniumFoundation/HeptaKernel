#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret full-width dispatch and the exact original finish on owned byte roots."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
from callback_fullwidth_source_model_v1 import VM,Root
FULL="native_disk_init_callback_dispatch_fullwidth_v1"
OLD="native_disk_init_callback_dispatch"
PROVIDER="native_disk_init_callback_finish"
MASK=(1<<64)-1
SOURCE_SHA="0aefe0bb23d8f0ada3f2922f302bedc1e940c4c016f9af869928e384ca702bc8"
ORIGINAL_SHA="f854552c4cd42f543e643f0c79fbd2f0aafcab26ebab8975e434d19aa0bd35f1"
PROVIDER_SHA="ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330"
sha=lambda b:hashlib.sha256(b).hexdigest()
def dump(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def write64(data,at,value):data[at:at+8]=value.to_bytes(8,"little")
def fixture(frame_n=160,runtime_n=512,result=0xfedcba9876543210,count=0x1020304050607080):
    frame=bytearray((i*29+7)%256 for i in range(frame_n))
    runtime=bytearray((i*31+11)%256 for i in range(runtime_n))
    if frame_n>=120:write64(frame,112,result)
    if runtime_n>=48:write64(runtime,40,count)
    return bytes(frame),bytes(runtime)
def expected_finished(frame,runtime,address):
    expected=bytearray(runtime)
    write64(expected,16,11)
    expected[112:120]=frame[112:120]
    write64(expected,40,(int.from_bytes(runtime[40:48],"little")+1)&MASK)
    write64(expected,200,address)
    return bytes(expected)
def execute(directory,source,provider,entry,status,*,frame_n=160,runtime_n=512,
            result=0xfedcba9876543210,count=0x1020304050607080,address=0x8123456789abcdef,
            override=None,deny=False):
    directory.mkdir()
    f0,r0=fixture(frame_n,runtime_n,result,count)
    frame=Root(f0,False,"captured-frame",deny)
    runtime=Root(r0,True,"exclusive-runtime",deny)
    vm=VM(source+b"\n"+provider,PROVIDER,provider_return=override)
    for name,raw in (("dispatch.hepta",source),("finish.hepta",provider),("frame.before.bin",f0),("runtime.before.bin",r0)):
        (directory/name).write_bytes(raw)
    inputs=dict(entry=entry,bridge_status=status,frame_address=address,frame_bytes=frame_n,runtime_bytes=runtime_n,
                provider_return_override=override,deny_all_descriptor_and_payload_access=deny,shared_instruction_limit=vm.limit)
    dump(directory/"inputs.json",inputs)
    returned=vm.run(entry,[frame,runtime,address,status])
    f1,r1=bytes(frame.data),bytes(runtime.data)
    (directory/"frame.after.bin").write_bytes(f1);(directory/"runtime.after.bin").write_bytes(r1)
    record=dict(inputs=inputs,returned_status=returned,instructions=vm.instructions,
        exact_original_provider_calls=vm.provider_calls,
        frame=dict(length_reads=frame.length_reads,payload_reads=frame.reads,writes=frame.writes),
        runtime=dict(length_reads=runtime.length_reads,payload_reads=runtime.reads,writes=runtime.writes),
        frame_unchanged=f0==f1,runtime_unchanged=r0==r1,
        source_sha256=sha(source),provider_sha256=sha(provider))
    dump(directory/"execution.json",record)
    return record,(f0,r0,f1,r1)
def assess(record,roots,expected_status,expected_calls,expect_writes=False,shape_invalid=False):
    f0,r0,f1,r1=roots;issues=[]
    if record["returned_status"]!=expected_status:issues.append("exact_full_width_return")
    calls=record["exact_original_provider_calls"]
    if len(calls)!=expected_calls:issues.append("exact_provider_call_count")
    if f0!=f1 or record["frame"]["writes"]:issues.append("frame_read_only")
    if not expect_writes:
        if r0!=r1 or record["runtime"]["writes"]:issues.append("failure_does_not_publish")
        if expected_calls==0 and any(record[root][field] for root in ("frame","runtime") for field in ("length_reads","payload_reads")):
            issues.append("nonzero_zero_root_access")
        if shape_invalid and (record["frame"]["payload_reads"] or record["runtime"]["payload_reads"]):
            issues.append("invalid_shape_zero_payload_access")
    else:
        expected=expected_finished(f0,r0,record["inputs"]["frame_address"])
        if r1!=expected:issues.append("exact_original_provider_bytes")
        writes=record["runtime"]["writes"]
        offsets=[16,112,40,200,16]
        values=[13,int.from_bytes(f0[112:120],"little"),(int.from_bytes(r0[40:48],"little")+1)&MASK,record["inputs"]["frame_address"],11]
        expected_trace=[(offset+i,(value>>(8*i))&255) for offset,value in zip(offsets,values,strict=True) for i in range(8)]
        if [(x["offset"],x["after"]) for x in writes]!=expected_trace:issues.append("original_publication_order")
        if [x["sequence"] for x in writes]!=list(range(1,41)):issues.append("complete_store_sequence")
        if record["frame"]["payload_reads"]!=8 or record["runtime"]["payload_reads"]!=8:issues.append("original_provider_reads")
        if record["frame"]["length_reads"]!=1 or record["runtime"]["length_reads"]!=1:issues.append("original_provider_shape_reads")
        if len({x["offset"] for x in writes})!=32:issues.append("preserve_other_480_runtime_bytes")
    for c in calls:
        if (c["exact_frame_name"],c["exact_runtime_name"],c["frame_scalar"])!=("captured-frame","exclusive-runtime",record["inputs"]["frame_address"]):
            issues.append("original_provider_root_scalar_identity")
    return issues
def main():
    def source_only(event,args):
        if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","ctypes.dlopen","mmap.__new__"):
            raise RuntimeError("source-only runner rejects external execution or native loading: "+event)
    sys.addaudithook(source_only)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    source=(ROOT/"src/disk_init_callback_dispatch_fullwidth_v1.hepta").read_bytes()
    original=(ROOT/"src/disk_init_callback_dispatch.hepta").read_bytes()
    provider=(ROOT/"src/disk_init_callback_finish.hepta").read_bytes()
    assert (sha(source),sha(original),sha(provider))==(SOURCE_SHA,ORIGINAL_SHA,PROVIDER_SHA)
    spec=importlib.util.spec_from_file_location("author_fullwidth",ROOT/"tools/author_disk_init_callback_dispatch_fullwidth_v1.py")
    author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
    authored,abi=author.compose()
    assert authored==source and abi==(ROOT/"compatibility/disk-init-callback-dispatch-fullwidth-v1-abi.json").read_bytes()
    records=[];cases=[]
    def case(name,status,expected_status,expected_calls,expect_writes=False,shape_invalid=False,**kw):
        record,roots=execute(a.output/name,source,provider,FULL,status,**kw)
        issues=assess(record,roots,expected_status,expected_calls,expect_writes,shape_invalid)
        result=dict(name=name,kind="fixed_source",issues=issues,passed=not issues)
        dump(a.output/name/"assessment.json",result);records.append(record);cases.append(result)
        assert not issues,(name,issues)
    statuses=[1,2,5,11,16,22,71,0x7fffffff,0x80000000,0xffffffff,
        1<<32,(1<<32)|1,(1<<32)|16,(1<<32)|71,(1<<40),(1<<40)|16,
        (1<<63),(1<<63)|16,(1<<63)|71,0xffffffff00000000,0xffffffff00000010,
        MASK,MASK-4,MASK-10,MASK-21,MASK-70,0x1234567800000000,0x1234567800000010]
    for i,status in enumerate(statuses):case(f"nonzero-{i:02d}",status,status,0)
    for i,status in enumerate([16,1<<32,(1<<32)|16,MASK-70]):
        case(f"no-access-{i:02d}",status,status,0,frame_n=0,runtime_n=0,deny=True)
    for i,opts in enumerate([{},dict(result=0,count=0,address=0),dict(result=MASK-21,count=MASK,address=MASK),
                            dict(result=1<<32,count=MASK-1,address=1<<63)]):
        case(f"zero-finish-{i:02d}",0,0,1,True,**opts)
    for i,(fn,rn) in enumerate([(159,512),(161,512),(160,511),(160,513),(0,0)]):
        case(f"zero-shape-{i:02d}",0,MASK-21,1,shape_invalid=True,frame_n=fn,runtime_n=rn)
    for i,status in enumerate([0,16,1<<32,(1<<32)|16,MASK-4,MASK-70,MASK]):
        case(f"provider-return-{i:02d}",0,MASK-70 if status==16 else status,1,True,override=status)
    # Source-only explicit weakening controls: the selected compiled source is not altered.
    variants=[
      ("low32-zero",b"  normal:bool = compare.eq(classify_status,zero)",
       b'  low:u32 = int.cast(classify_status) {"mode":"wrap"}\n  widened:u64 = int.cast(low) {"mode":"wrap"}\n  normal:bool = compare.eq(widened,zero)',1<<32,None,1<<32,0,False,"exact_provider_call_count"),
      ("low32-exit",b"  terminal:bool = compare.eq(bridge_status,terminal_full)",
       b'  low:u32 = int.cast(bridge_status) {"mode":"wrap"}\n  widened:u64 = int.cast(low) {"mode":"wrap"}\n  terminal:bool = compare.eq(widened,terminal_full)',(1<<32)|16,None,(1<<32)|16,0,False,"exact_full_width_return"),
      ("always-finish",b"  normal:bool = compare.eq(classify_status,zero)",
       b"  normal:bool = compare.eq(zero,zero)",5,None,5,0,False,"failure_does_not_publish"),
      ("truncate-diagnostic",b"  ret(refused_status)",
       b'  low:u32 = int.cast(refused_status) {"mode":"wrap"}\n  widened:u64 = int.cast(low) {"mode":"wrap"}\n  ret(widened)',(1<<32)|5,None,(1<<32)|5,0,False,"exact_full_width_return"),
      ("drop-provider-collision",b"  branch collision provider_protocol_error() refused(status)",
       b"  jump refused(status)",0,16,MASK-70,1,True,"exact_full_width_return")]
    controls=[]
    for name,before,after,status,override,expected,ncalls,writes,needed in variants:
        assert source.count(before)==1
        weakened=source.replace(before,after,1)
        record,roots=execute(a.output/("control-"+name),weakened,provider,FULL,status,override=override)
        issues=assess(record,roots,expected,ncalls,writes)
        result=dict(name=name,kind="source_weakening_control",detected=needed in issues,required_detection=needed,observed_issues=issues,
                    compiled=False,generated_subject_executed=False)
        dump(a.output/("control-"+name)/"assessment.json",result);records.append(record);controls.append(result)
        assert result["detected"],result
    before_witnesses=[]
    for i,status in enumerate([1<<32,(1<<32)|16,0xffffffff00000000,0xffffffff00000010]):
        record,roots=execute(a.output/f"original-witness-{i:02d}",original,provider,OLD,status)
        expected=16 if (status&0xffffffff)==16 else 0
        calls=0 if expected==16 else 1
        issues=assess(record,roots,expected,calls,bool(calls))
        assert not issues,issues
        result=dict(status=status,observed_return=record["returned_status"],provider_calls=calls,
                    original_declared_bridge_contract="u32",out_of_domain_full_u64_input=True,
                    implication="Directly wiring a future full-u64 bridge without classification adaptation is unsafe.",
                    passed_observation=not issues)
        dump(a.output/f"original-witness-{i:02d}"/"assessment.json",result);records.append(record);before_witnesses.append(result)
    paths=["tests/callback_fullwidth_source_model_v1.py","tests/test_disk_init_callback_dispatch_fullwidth_source_v1.py",
           "tools/author_disk_init_callback_dispatch_fullwidth_v1.py","src/disk_init_callback_dispatch_fullwidth_v1.hepta",
           "compatibility/disk-init-callback-dispatch-fullwidth-v1-abi.json",
           "src/disk_init_callback_dispatch.hepta","src/disk_init_callback_finish.hepta"]
    inp=a.output/"source-inputs";inp.mkdir();inputs=[]
    for i,path in enumerate(paths):
        raw=(ROOT/path).read_bytes();copy=f"{i:02d}-{Path(path).name}";(inp/copy).write_bytes(raw)
        inputs.append(dict(path=path,copy="source-inputs/"+copy,bytes=len(raw),sha256=sha(raw)))
    report=dict(schema="heptakernel.disk-init-callback-dispatch-fullwidth-source.v1",status="SOURCE_DATA_PASS",
        fixed_cases=cases,source_weakening_controls=controls,original_width_witnesses=before_witnesses,
        total_executions=len(records),fixed_case_count=len(cases),control_count=len(controls),witness_count=len(before_witnesses),
        original_finish_interpretation_calls=sum(len(r["exact_original_provider_calls"]) for r in records),
        maximum_shared_instructions=max(r["instructions"] for r in records),shared_instruction_limit=20000,
        source_inputs=inputs,source_sha256=SOURCE_SHA,original_dispatch_sha256=ORIGINAL_SHA,
        original_finish_sha256=PROVIDER_SHA,universal_nonzero_claim_basis="Exact u64 branch operands in pinned source; finite tests are examples and controls.",
        provider_faults="Only explicitly listed return overrides after actual original finish interpretation; effects retained.",
        interpreter_scope="Concrete owned bytes and pure integer HIA operations; no memory addresses dereferenced.",
        object_execution_qualified=False,closed_graph_qualified=False,runtime_qualified=False,default_runtime_adopted=False,
        generated_subject_executions=0,guest_executions=0,hardware_publications=0)
    dump(a.output/"report.json",report)
    print(json.dumps({k:report[k] for k in ("status","fixed_case_count","control_count","witness_count","total_executions","original_finish_interpretation_calls","maximum_shared_instructions")},sort_keys=True))
if __name__=="__main__":main()
