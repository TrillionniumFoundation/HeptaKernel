#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute real HIA brk attachment and non-publishing paths in host buffers.

The linked library contains the real zero/publish terminals. This campaign
admits only calls whose input-only reference cannot reach either terminal.
Physical successes belong to the separate real guest campaign.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,hashlib,importlib,json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("brk qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.disk-init-brk-coordinator-host.v1"
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def load(native_report):
    native_report=Path(native_report).resolve();raw=json.loads(native_report.read_bytes())
    origin=Path(raw["binding"]["source"]["path"]).resolve().parents[1]
    sys.path[:0]=[str(origin/"tools"),str(origin/"tests"),str(Path(__file__).resolve().parent)]
    native=importlib.import_module("disk_init_brk_coordinator_build_support")
    assert Path(native.__file__).resolve()==origin/"tests/disk_init_brk_coordinator_build_support.py"
    built=native.verify_saved(native_report)
    reference=importlib.import_module("disk_init_brk_coordinator_reference")
    assert Path(reference.__file__).resolve()==Path(__file__).with_name("disk_init_brk_coordinator_reference.py").resolve()
    return native,reference,built
def changed(raw,offset,value):
    data=bytearray(raw);struct.pack_into("<Q",data,offset,value);return bytes(data)
def source_paths(native,reference):
    return sorted({Path(__file__).resolve(),*native.source_paths(),*reference.source_paths()})
def sources(native,reference):
    return {str(p):identity(p) for p in source_paths(native,reference)}
def freeze_sources(output,rows):
    copied={}
    for index,(name,row) in enumerate(sorted(rows.items())):
        path=output/"source-inputs"/(str(index).zfill(4)+"-"+Path(name).name)
        path.parent.mkdir(exist_ok=True)
        raw=Path(name).read_bytes();assert hashlib.sha256(raw).hexdigest()==row["sha256"]
        path.write_bytes(raw);copied[name]=identity(path)
    return copied

def cases(r):
    result=[]
    def add(name,entry,roots,scalar=0,lengths=None,category="boundary",history=None,patches=()):
        assert name not in {row["name"] for row in result}
        result.append(dict(name=name,entry=entry,roots=tuple(map(bytes,roots)),scalar=scalar,
            lengths=tuple(map(len,roots)) if lengths is None else tuple(lengths),
            category=category,history=history,patches=tuple(patches)))
    original=r.original_fixture(seed=1)
    base=original["owner"]
    for limit in (r.HEAP,r.HEAP+1,r.HEAP_END-1,r.HEAP_END):
        add("attach-limit-"+str(limit),"attach",(r.RANGES,base),limit,category="attachment")
    for i in range(4):
        add("attach-range-"+str(i),"attach",(changed(r.RANGES,i*8,r.get(r.RANGES,i*8)+1),base),
            r.HEAP_END,category="loader-ranges")
    for limit in (0,r.HEAP-1,r.HEAP_END+1,r.MASK):
        add("attach-bad-limit-"+str(limit),"attach",(r.RANGES,base),limit,category="loader-ranges")
    for index,size in enumerate((32,r.OWNER_BYTES)):
        for length in (0,size-1,size+1):
            sizes=[32,r.OWNER_BYTES];sizes[index]=length
            add("attach-shape-%d-%d"%(index,length),"attach",(r.RANGES,base),r.HEAP_END,
                sizes,category="root-shape")
    for at in (0,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128,136,144,152,
               160,168,176,184,248,256,264,272,280,288,296,304,312,352,360,752,8736):
        add("attach-word-"+str(at),"attach",(r.RANGES,changed(base,at,r.get(base,at)^1)),
            r.HEAP_END,category="attachment-rejection")
    for at in (4096,8192,8208,8216,8224,32768,32768+511*8):
        add("attach-owner-"+str(at),"attach",(r.RANGES,changed(base,at,r.get(base,at)^1)),
            r.HEAP_END,category="attachment-ownership")
    for source_offset in (r.POOL_AT,r.CLAIM_AT):
        add("attach-input-receipt-"+str(source_offset),"attach",
            (r.RANGES,changed(base,source_offset,r.get(base,source_offset)^1)),
            r.HEAP_END,category="attachment-ownership")
    valid=r.attach(r.RANGES,base,r.HEAP_END)["owner"]
    add("attach-twice","attach",(r.RANGES,valid),r.HEAP_END,category="attachment-rejection")
    f=r.v2_fixture(seed=3)
    def syscall(name,fixture,requested,category="boundary",**kw):
        add(name,"syscall",(fixture["pool"],fixture["claim"],r.request(fixture["context"],requested)),
            category=category,**kw)
    for value in (0,r.HEAP,r.HEAP-1,r.HEAP_END+1,r.MASK):
        syscall("empty-"+str(value),f,value)
    # Continue actual native buffers; only the next input request may be written.
    def history(name,fixture,requests):
        expected=[fixture["pool"],fixture["claim"],fixture["context"]]
        for ordinal,value in enumerate(requests):
            before=list(expected);before[2]=r.request(before[2],value,ignored=(ordinal,r.MASK,1,2,3))
            patches=() if ordinal==0 else ((2,384,before[2][384:448]),)
            add(name+"-"+str(ordinal),"syscall",before,category="byte-history",
                history=name,patches=patches)
            predicted=r.transition(*before)
            assert not predicted["physical_transition"]
            expected=[predicted["pool"],predicted["claim"],predicted["context"]]
    history("one-page",r.v2_fixture(seed=4,heap_pages=1,current=r.HEAP+1,ceiling=r.HEAP+127),
            (0,r.HEAP+2,r.HEAP+127,r.HEAP+1,r.HEAP+128,r.HEAP-1,r.MASK,r.HEAP+1,0))
    history("sixty-four-pages",r.v2_fixture(seed=5,heap_pages=64,current=r.HEAP_END-9),
            (0,r.HEAP_END-1,r.HEAP_END,r.HEAP_END-8,r.HEAP_END+1,0))
    available=sorted(r.original_fixture()["fixture"]["available"])
    for ag in (2,3):
        slots=[available[-1],0,available[-2]]
        fixture=r.v2_fixture(seed=6+ag,heap_pages=1,current=r.HEAP+7,
            anonymous_slots=slots,anonymous_generation=ag)
        history("retained-anon-"+str(ag),fixture,(0,r.HEAP+8,r.HEAP+99,r.HEAP+7,0))
    for epoch in (r.MASK-1,r.MASK):
        fixture=r.v2_fixture(seed=10,heap_pages=1,current=r.HEAP+1,byte_epoch=epoch)
        history("byte-epoch-"+str(epoch),fixture,(0,r.HEAP+2,r.HEAP+3,r.HEAP+1,0))
    exhausted=r.v2_fixture(seed=12,pool_pages=6)
    for value in (r.HEAP+1,r.HEAP_END):
        syscall("physical-free-refusal-"+str(value),exhausted,value,category="pre-provider-refusal")
    at_max=r.v2_fixture(seed=13,anonymous_generation=r.MASK)
    syscall("global-epoch-refusal",at_max,r.HEAP+1,category="pre-provider-refusal")
    at_max2=r.v2_fixture(seed=14,heap_pages=1,current=r.HEAP+1,
                         anonymous_generation=2,heap_generation=r.MASK-1,byte_epoch=r.MASK-1)
    syscall("composed-epoch-refusal-grow",at_max2,r.HEAP+r.PAGE+1,category="pre-provider-refusal")
    syscall("composed-epoch-refusal-shrink",at_max2,r.HEAP,category="pre-provider-refusal")
    stable=r.v2_fixture(seed=20,heap_pages=1,current=r.HEAP+1)
    good=r.request(stable["context"],0)
    for index,size in enumerate((12288,12288,40960)):
        for length in (0,size-1,size+1):
            lengths=[12288,12288,40960];lengths[index]=length
            add("syscall-shape-%d-%d"%(index,length),"syscall",
                (stable["pool"],stable["claim"],good),lengths=lengths,category="root-shape")
    for op,nr in ((1,12),(0,0),(0,9),(0,12+(1<<32)),(r.MASK,12)):
        add("request-%d-%d"%(op,nr),"syscall",(stable["pool"],stable["claim"],
            r.request(good,0,operation=op,number=nr)),category="request-admission")
    for at in list(range(0,256,8))+[256,264,272,280,288,296,304,312,352,360,368,376,
                                  752,760,768,776,784,792,800,808,4096,8208,8216,
                                  8736,8744,8752,8760,8768,8776,32768,32768+511*8]:
        add("syscall-corrupt-"+str(at),"syscall",(stable["pool"],stable["claim"],
            changed(good,at,r.get(good,at)^1)),category="canonical-rejection")
    # Valid-range frame substitution still violates the exact two-book ledger.
    for at,pa in ((8768,min(stable["fixture"]["initial"])),(8776,stable["heap_frames"][0])):
        add("syscall-owner-alias-"+str(at),"syscall",(stable["pool"],stable["claim"],
            changed(good,at,pa)),category="owner-uniqueness")
    for root_index in (0,1):
        roots=[stable["pool"],stable["claim"],good]
        roots[root_index]=changed(roots[root_index],0,r.get(roots[root_index],0)^1)
        add("syscall-receipt-"+str(root_index),"syscall",roots,category="read-only-receipt")
    for row in result:
        expected=predict(r,row)
        assert expected["physical_transition"] is False,row["name"]
    return result

def predict(reference,row):
    if row["entry"]=="attach":
        return reference.attach(*row["roots"],row["scalar"],lengths=row["lengths"])
    return reference.transition(*row["roots"],lengths=row["lengths"])
def expected_roots(row,predicted):
    keys=("ranges","owner") if row["entry"]=="attach" else ("pool","claim","context")
    return [predicted[k] for k in keys]
def plan_row(row):
    return {k:row[k] for k in ("name","entry","scalar","lengths","category","history")}|{
        "roots":[dict(bytes=len(x),sha256=hashlib.sha256(x).hexdigest()) for x in row["roots"]],
        "patches":[dict(root=i,offset=at,bytes=raw.hex()) for i,at,raw in row["patches"]]}
class Buffer:
    def __init__(self,raw,index):
        self.guard=bytes([0x91+index*7])*64;self.size=len(raw)
        self.storage=C.create_string_buffer(self.guard+raw+self.guard,self.size+128)
        self.address=C.addressof(self.storage)+64
    def read(self):
        raw=self.storage.raw
        assert raw[:64]==self.guard and raw[-64:]==self.guard,"native root canary changed"
        return raw[64:-64]
    def write(self,at,raw):
        assert 0<=at<=at+len(raw)<=self.size
        C.memmove(self.address+at,raw,len(raw))
def loaded_text(library,built,native):
    parsed=native.elf(Path(built["library"]["path"]).read_bytes());text=parsed["sections"][".text"]
    symbol=parsed["symbols"]["native_disk_init_brk_attach"]["value"]
    entry=C.cast(library.native_disk_init_brk_attach,C.c_void_p).value
    base=entry-symbol;raw=C.string_at(base+text["address"],text["size"])
    assert raw==text["data"],"loaded HIA text differs from sealed linked library"
    return raw,dict(load_base=base,entry=entry,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def artifact_rows(output):
    output=Path(output).resolve()
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}

def run(output,native_report):
    output=Path(output).resolve();native_report=Path(native_report).resolve()
    native,reference,built=load(native_report)
    assert output!=native_report.parent and not output.is_relative_to(native_report.parent)
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),native_report=identity(native_report),
        native_library=built["library"],source_inputs=sources(native,reference),started_ns=time.time_ns(),
        privileged_host_calls=0,physical_commits=0,guest_executions=0,default_syscall_12_route=False,
        ordinary_component_only=True,runtime_qualified=False,physical_commit_qualified=False,
        full_linux_acceptance="HOLD",completed_native_calls=0)
    trace=None
    try:
        report["source_snapshots"]=freeze_sources(output,report["source_inputs"])
        campaign=cases(reference);save(output/"input-plan.json",[plan_row(x) for x in campaign])
        library=C.CDLL(built["library"]["path"])
        attach=library.native_disk_init_brk_attach
        attach.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64]
        attach.restype=C.c_uint64
        syscall=library.native_disk_init_brk_syscall
        syscall.argtypes=[C.c_void_p,C.c_uint64]*3;syscall.restype=C.c_uint64
        original_text,text_binding=loaded_text(library,built,native)
        (output/"loaded-text-before.bin").write_bytes(original_text);report["loaded_text"]=text_binding
        histories={};counts=collections.Counter();trace=gzip.open(output/"native-trace.jsonl.gz","wt",encoding="utf-8")
        for ordinal,row in enumerate(campaign):
            predicted=predict(reference,row);assert predicted["physical_transition"] is False
            if row["history"] and row["history"] in histories:
                buffers=histories[row["history"]]
                for index,at,raw in row["patches"]:buffers[index].write(at,raw)
                assert [x.read() for x in buffers]==list(row["roots"]),"history continuation changed unrequested bytes"
            else:
                buffers=[Buffer(raw,i) for i,raw in enumerate(row["roots"])]
                if row["history"]:histories[row["history"]]=buffers
            before=dict(stage="before",ordinal=ordinal,plan=plan_row(row),
                roots=[x.read().hex() for x in buffers],addresses=[x.address for x in buffers])
            trace.write(json.dumps(before,sort_keys=True)+"\n");trace.flush()
            args=[item for buffer,length in zip(buffers,row["lengths"],strict=True)
                  for item in (buffer.address,length)]
            status=attach(*args,row["scalar"]) if row["entry"]=="attach" else syscall(*args)
            after=[x.read() for x in buffers]
            observed=dict(stage="after",ordinal=ordinal,name=row["name"],status=status,
                          roots=[x.hex() for x in after],guards_intact=True)
            trace.write(json.dumps(observed,sort_keys=True)+"\n");trace.flush()
            report["completed_native_calls"]+=1
            assert status==predicted["status"],(row["name"],"status",status,predicted["status"])
            assert after==expected_roots(row,predicted),(row["name"],"complete roots")
            counts[row["category"]]+=1
        trace.close();trace=None
        final_text,final_binding=loaded_text(library,built,native)
        assert final_text==original_text and final_binding==text_binding
        (output/"loaded-text-after.bin").write_bytes(final_text)
        assert sources(native,reference)==report["source_inputs"]
        native.verify_saved(native_report);assert identity(native_report)==report["native_report"]
        report.update(status="PASS",case_count=len(campaign),category_counts=dict(counts),
            complete_roots_and_canaries_checked=True,input_only_reference=True,
            continuous_byte_histories=len(histories),all_real_eight_object_text_preserved=True,
            successful_attachment_calls=sum(x["entry"]=="attach" and predict(reference,x)["status"]==0 for x in campaign),
            subject_native_entry_calls=len(campaign),host_loaded_text_read_back=True)
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:
        if trace is not None:trace.close()
        report["ended_ns"]=time.time_ns();report["artifacts"]=artifact_rows(output)
        save(output/"report.json",report)
    verify_saved(output/"report.json")
    return report

def verify_saved(path):
    path=Path(path).resolve();before=identity(path);report=json.loads(path.read_bytes())
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    output=Path(report["output"]).resolve();assert path==output/"report.json"
    native,reference,built=load(report["native_report"]["path"])
    assert identity(report["native_report"]["path"])==report["native_report"]
    assert report["native_library"]==built["library"]
    assert report["source_inputs"]==sources(native,reference)
    assert set(report["source_snapshots"])==set(report["source_inputs"])
    for name,row in report["source_snapshots"].items():
        assert identity(row["path"])==row and Path(row["path"]).is_relative_to(output/"source-inputs")
        assert Path(row["path"]).read_bytes()==Path(name).read_bytes()
    campaign=cases(reference)
    saved=json.loads((output/"input-plan.json").read_bytes())
    assert saved==json.loads(json.dumps([plan_row(x) for x in campaign]))
    with gzip.open(output/"native-trace.jsonl.gz","rt",encoding="utf-8") as f:
        rows=[json.loads(line) for line in f]
    assert len(rows)==2*len(campaign)
    histories={};counts=collections.Counter()
    for ordinal,row in enumerate(campaign):
        first,last=rows[2*ordinal:2*ordinal+2]
        assert first["stage"]=="before" and first["ordinal"]==ordinal
        assert first["plan"]==json.loads(json.dumps(plan_row(row)))
        assert [bytes.fromhex(x) for x in first["roots"]]==list(row["roots"])
        assert len(first["addresses"])==len(row["roots"])
        assert all(type(x) is int and x>0 for x in first["addresses"])
        if row["history"]:
            if row["history"] in histories:
                previous,addresses=histories[row["history"]];assert addresses==first["addresses"]
                current=list(previous)
                for index,at,raw in row["patches"]:
                    mutated=bytearray(current[index]);mutated[at:at+len(raw)]=raw;current[index]=bytes(mutated)
                assert current==list(row["roots"])
        expected=predict(reference,row);assert expected["physical_transition"] is False
        assert last["stage"]=="after" and last["ordinal"]==ordinal and last["name"]==row["name"]
        assert type(last["status"]) is int and last["status"]==expected["status"]
        assert last["guards_intact"] is True
        actual=[bytes.fromhex(x) for x in last["roots"]]
        assert actual==expected_roots(row,expected)
        if row["history"]:histories[row["history"]]=(actual,first["addresses"])
        counts[row["category"]]+=1
    parsed=native.elf(Path(built["library"]["path"]).read_bytes())
    for name in ("loaded-text-before.bin","loaded-text-after.bin"):
        assert (output/name).read_bytes()==parsed["sections"][".text"]["data"]
    raw=(output/"loaded-text-before.bin").read_bytes()
    assert report["loaded_text"]["bytes"]==len(raw) and report["loaded_text"]["sha256"]==hashlib.sha256(raw).hexdigest()
    assert report["artifacts"]==artifact_rows(output)
    for key in ("case_count","completed_native_calls","subject_native_entry_calls"):
        assert type(report[key]) is int and report[key]==len(campaign)
    assert report["category_counts"]==dict(counts) and report["continuous_byte_histories"]==len(histories)
    assert report["successful_attachment_calls"]==sum(x["entry"]=="attach" and predict(reference,x)["status"]==0 for x in campaign)
    for key in ("complete_roots_and_canaries_checked","input_only_reference","all_real_eight_object_text_preserved",
                "host_loaded_text_read_back","ordinary_component_only"):assert report[key] is True
    for key in ("privileged_host_calls","physical_commits","guest_executions"):
        assert type(report[key]) is int and report[key]==0
    for key in ("default_syscall_12_route","runtime_qualified","physical_commit_qualified"):assert report[key] is False
    assert report["full_linux_acceptance"]=="HOLD" and identity(path)==before
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--verify-saved",action="store_true")
    args=parser.parse_args()
    result=verify_saved(args.output/"report.json") if args.verify_saved else run(args.output,args.native_report)
    print(json.dumps({k:result[k] for k in ("status","case_count","subject_native_entry_calls",
        "continuous_byte_histories","privileged_host_calls","physical_commits","guest_executions")},sort_keys=True))
if __name__=="__main__":main()
