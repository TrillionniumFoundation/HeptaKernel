#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check retirement accounting with actual HIA over owned byte buffers only."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,lzma,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_disk_init_exec_old_mm_retire_plan_v1 as author
FIXTURE=ROOT/"tests/test_disk_init_current_mm_source_v1.py"
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(FIXTURE.read_bytes())=="2a0ae0dcd8413dbb24a85497ba7618326a45350f70648ecdcf0a4afbd41050bf"
spec=importlib.util.spec_from_file_location("retire_current_mm_fixture",FIXTURE)
fixture=importlib.util.module_from_spec(spec);sys.modules[spec.name]=fixture;spec.loader.exec_module(fixture)
model=fixture.model
SOURCE=author.SOURCE.read_bytes()
OWNER=author.OWNER_SOURCE.read_bytes()
assert sha(SOURCE)=="5bbed635c8393b307b17c8386e942f4f2b610cd57b82b575fa7a85cfbaa2b7d9"
assert sha(OWNER)==author.OWNER_SHA
MASK=(1<<64)-1
NEG=lambda n:(-n)&MASK
word=fixture.word;put=fixture.put
RESULTS=[]


def boot(o):return [word(o,53440+8*i) for i in range(6)]
def current(o):return [word(o,10368+8*i) for i in range(8)]


def occupied(o):
    raw=o[4096:8192];answer=set()
    for i,(base,pages) in enumerate(fixture.geometry(raw)):
        at=word(raw,24+8*i)
        for page in range(pages):
            if raw[at+64+page//8]&(1<<(page%8)):answer.add(base+4096*page)
    return answer


def change_bits(o,add=(),remove=()):
    o=bytearray(o);rows=fixture.geometry(o[4096:8192])
    desired=(occupied(o)|set(add))-set(remove)
    o[4096:8192]=fixture.allocated(rows,sorted(desired))
    return bytes(o)


def with_anonymous(o,slots):
    o=bytearray(o);rows=fixture.geometry(o[4096:8192])
    reserved=set(boot(o)+current(o));free=[b+4096*i for b,n in rows for i in range(n) if b+4096*i not in reserved]
    assert len(set(slots))==len(slots) and all(0<=i<64 for i in slots) and len(free)>=len(slots)
    o[8224:8736]=bytes(512)
    for slot,pa in zip(slots,free,strict=False):put(o,8224+8*slot,pa)
    o[4096:8192]=fixture.allocated(rows,sorted(reserved|set(free[:len(slots)])))
    return bytes(o)


def changed_word(o,at,value):
    b=bytearray(o);put(b,at,value);return bytes(b)


class VM(model.SourceInterpreter):
    def __init__(self,source,owners,returned=None):
        super().__init__(source=source+OWNER)
        self.owners=owners;self.owner_records=[];self.returned=returned

    def run(self,name,args):
        if name!=author.PROVIDER:return super().run(name,args)
        assert len(args)==3 and all(a.storage is self.owners.storage for a in args)
        assert [(a.start,a.size,a.writable) for a in args]==[(40960,12288,False),(53312,12288,False),(4096,8192,False)]
        assert len(self.owners.storage.loans)==3
        before=bytes(self.owners.storage.data);writes=len(self.owners.storage.writes)
        actual=super().run(name,args)
        assert bytes(self.owners.storage.data)==before and len(self.owners.storage.writes)==writes
        returned=actual if self.returned is None else self.returned
        self.owner_records.append(dict(actual_status=actual,returned_status=returned,
            explicit_return_fault=self.returned,same_input_storage=True,complete_original_provider=True,
            views=[dict(offset=a.start,bytes=a.size) for a in args]))
        return returned


def expected_plan(o):
    rows=fixture.geometry(o[4096:8192])
    expected=[(1,i,pa,fixture.location(rows,pa)[0]) for i,pa in enumerate(boot(o))]
    expected += [(2,i,word(o,8224+8*i),fixture.location(rows,word(o,8224+8*i))[0])
                 for i in range(64) if word(o,8224+8*i)]
    addresses={r[2] for r in expected}
    assert len(addresses)==len(expected)<=70 and not addresses&set(current(o))
    out=bytearray(author.OUTPUT_BYTES)
    fields={0:author.MAGIC,8:1,16:36864,24:32,32:70,40:len(expected),48:len(expected)-6,56:8,
        64:word(o,8208),72:word(o,10304),80:1,88:4096,96:16384,104:28672,112:256,120:65600,
        128:word(o,40992),136:word(o,10416),144:word(o,10424),160:word(o,10312),
        168:word(o,10320),176:word(o,10328)}
    for at,value in fields.items():put(out,at,value)
    for i,row in enumerate(expected):out[256+32*i:288+32*i]=struct.pack("<QQQQ",*row)
    out[4096:16384]=o[40960:53248]
    out[16384:28672]=o[53312:65600]
    out[28672:36864]=o[4096:12288]
    return bytes(out),expected


def run_case(out,label,owners,expected=0,plan_bytes=36864,source=SOURCE,
             provider_return=None,control_error=None,origin="Explicit synthetic owned bytes"):
    p=out/label;p.mkdir()
    before=(bytes(owners),bytes([0xa5])*plan_bytes)
    ov=model.root(before[0],"owners",False);pv=model.root(before[1],"plan",True)
    vm=VM(source,ov,provider_return);model.WRITE_CLOCK=0
    status=None;failure=None;detected=False
    try:
        status=vm.run(author.EXPORT,[ov,pv])
        assert status==expected,"current return mismatch"
        assert bytes(ov.storage.data)==before[0] and not ov.storage.writes,"input mutation"
        assert not ov.storage.loans and not pv.storage.loans,"unended loan"
        assert not vm.provider_calls,"unexpected PMM operation"
        shape=len(owners)==65600 and plan_bytes==36864
        after=bytes(pv.storage.data)
        if not shape:
            assert expected==NEG(22) and after==before[1]
            assert ov.storage.reads==pv.storage.reads==0 and not pv.storage.writes
            assert not vm.owner_records
        else:
            assert len(vm.owner_records)==1,"owner not called once"
            if expected:
                assert after==bytes(36864),"failure published data"
            else:
                wanted,inventory=expected_plan(before[0])
                count=word(after,40)
                observed=[struct.unpack_from("<QQQQ",after,256+32*i) for i in range(count)]
                assert observed==inventory,"retirement inventory mismatch"
                assert after==wanted,"complete plan mismatch"
                assert [w[0] for w in pv.storage.writes[-8:]]==list(range(8)),"magic not last"
                assert not {r[2] for r in observed}&set(current(before[0])),"prospective frame retired"
        if control_error:raise RuntimeError("Source weakening was not detected")
    except AssertionError as error:
        failure=str(error)
        if not control_error:raise
        assert failure==control_error,(failure,control_error)
        detected=True
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        roots=(ov,pv)
        for name,raw in [("owners.before",before[0]),("plan.before",before[1]),
                         ("owners.after",bytes(ov.storage.data)),("plan.after",bytes(pv.storage.data))]:
            (p/name).write_bytes(raw)
        trace=dict(label=label,status=status,expected=expected,verification_error=failure,
            source_control=control_error is not None,control_detected=detected,
            source_sha256=sha(source),owner_sha256=sha(OWNER),instructions=vm.instructions,
            original_shared_instruction_limit=20000000,instruction_budget_reset=False,
            owner_calls=vm.owner_records,pmm_provider_calls=vm.provider_calls,
            roots=[dict(name=r.storage.name,bytes=r.size,reads=r.storage.reads,
                        remaining_loans=len(r.storage.loans),ordered_writes=r.storage.writes) for r in roots],
            fixture_origin=origin,generated_subject_executions=0,guest_executions=0,physical_frame_releases=0)
        (p/"trace.json").write_text(json.dumps(trace,indent=2,sort_keys=True)+"\n")
        if source!=SOURCE:(p/"source-control.hepta").write_bytes(source)
    row=dict(label=label,status=status,instructions=vm.instructions,source_control=control_error is not None,
        control_detected=detected,actual_owner_calls=len(vm.owner_records),pmm_operations=len(vm.provider_calls))
    RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    generated,abi=author.compose()
    assert generated==SOURCE and json.loads(author.ABI.read_bytes())==abi
    cfg=model.reachable_blocks(SOURCE);assert len(cfg)==7
    names=["src/disk_init_exec_old_mm_retire_plan_v1.hepta","tools/author_disk_init_exec_old_mm_retire_plan_v1.py",
        "compatibility/disk-init-exec-old-mm-retire-plan-v1-abi.json",
        "src/disk_init_current_mm_ownership_v1.hepta","tools/author_disk_init_current_mm_ownership_v1.py",
        "compatibility/disk-init-current-mm-ownership-v1-abi.json","src/disk_init_anon_ownership.hepta",
        "src/disk_init_usercopy_plan.hepta","src/pmm_multi_arena.hepta","tools/author_disk_init_usercopy_plan.py",
        "tools/disk_init_resource_layout.py","tools/author_disk_init_exec_joint_frames_v1.py",
        "tests/test_disk_init_exec_joint_frames_source_v1.py","tests/test_disk_init_current_mm_source_v1.py",
        "tests/test_disk_init_exec_old_mm_retire_plan_source_v1.py",
        "tools/author_disk_init_current_mm_usercopy_plan_v1.py",
        "tests/fixtures/runtime105-current-mm-owned-bytes-v1.json",
        "tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz"]
    inputs={name:(ROOT/name).read_bytes() for name in names}
    for name,raw in inputs.items():
        dest=out/"inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    (out/"cfg-reachability.json").write_text(json.dumps(cfg,indent=2,sort_keys=True)+"\n")
    pending,_=fixture.current(fixture.synthetic([(0xc01000,96)]),phase=1)
    sparse=with_anonymous(pending,[0,7,63])
    run_case(out,"six-old-no-anonymous",pending)
    run_case(out,"sparse-anonymous-slots",sparse)
    run_case(out,"complete-seventy-retirements",with_anonymous(pending,list(range(64))))
    multi,_=fixture.current(fixture.synthetic([(0xc01000,6),(0xd00000,8),(0xe00000,64)]),phase=1)
    run_case(out,"three-arena-accounting",with_anonymous(multi,[0,31,63]))
    desc=json.loads(inputs["tests/fixtures/runtime105-current-mm-owned-bytes-v1.json"])
    compressed=inputs["tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz"]
    assert sha(compressed)==desc["window"]["compressed_sha256"]
    original=lzma.decompress(compressed);assert len(original)==65600 and sha(original)==desc["window"]["sha256"]
    saved,_=fixture.current(original,phase=1)
    run_case(out,"saved-runtime105-derived-pending",saved,
        origin="Original runtime105 saved 65,600-byte context, explicitly derived private pending bytes; no new guest.")
    for delta in (-1,1):
        altered=pending[:delta] if delta==-1 else pending+b"\0"
        run_case(out,"owners-extent-"+str(delta),altered,NEG(22))
        run_case(out,"plan-extent-"+str(delta),pending,NEG(22),plan_bytes=36864+delta)
    committed,_=fixture.current(fixture.synthetic([(0xc01000,96)]),phase=2)
    run_case(out,"committed-refused",committed,NEG(16))
    run_case(out,"unknown-phase-refused",changed_word(pending,10256,3),NEG(22))
    run_case(out,"prospective-overlap-old",changed_word(pending,10368,boot(pending)[0]),NEG(5))
    run_case(out,"prospective-overlap-anonymous",changed_word(pending,8224,current(pending)[0]),NEG(5))
    rows=fixture.geometry(pending[4096:8192])
    extra=next(b+4096*i for b,n in rows for i in range(n) if b+4096*i not in occupied(pending))
    extra_owned=change_bits(pending,add=[extra])
    run_case(out,"unlisted-allocation",extra_owned,NEG(5))
    run_case(out,"missing-old-allocation",change_bits(pending,remove=[boot(pending)[0]]),NEG(5))
    run_case(out,"duplicate-anonymous-entry",changed_word(sparse,8224+8,word(sparse,8224)),NEG(22))
    run_case(out,"boot-claim-magic",changed_word(pending,53312,0),NEG(22))
    run_case(out,"current-record-magic",changed_word(pending,10240,0),NEG(22))
    run_case(out,"pending-generation-mismatch",changed_word(pending,10304,word(pending,8208)+2),NEG(22))
    run_case(out,"provider-high32-forwarded",pending,1<<32,provider_return=1<<32)
    run_case(out,"provider-wide-negative-forwarded",pending,NEG(0x100000005),provider_return=NEG(0x100000005))
    text=SOURCE.decode()
    lines=[line for line in text.splitlines() if '{"function":"'+author.PROVIDER+'"}' in line]
    assert len(lines)==1
    line=lines[0];prefix=line[:line.index(" = ")]
    weakened=text.replace(line,prefix+' = const() {"value":0}',1).encode()
    run_case(out,"control-skip-owner",extra_owned,NEG(5),source=weakened,control_error="current return mismatch")
    lines=[line for line in text.splitlines() if line.startswith("  branch ") and " records(" in line and " busy()" in line]
    assert len(lines)==1
    weakened=text.replace(lines[0],"  jump "+lines[0].split(" ",4)[4].split(" busy()")[0],1).encode()
    run_case(out,"control-skip-pending-phase",committed,NEG(16),source=weakened,control_error="current return mismatch")
    assert SOURCE.count(b'{"value":53440}')==1
    weakened=SOURCE.replace(b'{"value":53440}',b'{"value":10368}',1)
    run_case(out,"control-retire-prospective-frame",pending,source=weakened,control_error="retirement inventory mismatch")
    assert len(RESULTS)==24
    assert all((ROOT/name).read_bytes()==raw for name,raw in inputs.items()),"input source changed"
    summary=dict(schema="heptakernel.exec-old-mm-retire-plan-source-data.v1",status="PASS",
        source_sha256=sha(SOURCE),owner_sha256=sha(OWNER),cases=len(RESULTS),
        fixed_source_cases=sum(not r["source_control"] for r in RESULTS),
        source_weakening_controls=sum(r["source_control"] for r in RESULTS),
        actual_owner_calls=sum(r["actual_owner_calls"] for r in RESULTS),
        maximum_instructions=max(r["instructions"] for r in RESULTS),
        original_shared_instruction_limit=20000000,instruction_budget_reset=False,
        maximum_retirements=70,preserved_prospective_frames=8,complete_input_snapshots_checked=True,
        whole_output_bytes_checked=True,original_saved_fixture_checked=True,
        cfg_reachability=cfg,source_inputs_unchanged=True,
        inputs=[dict(path=name,bytes=len(raw),sha256=sha(raw)) for name,raw in inputs.items()],
        cases_summary=RESULTS,generated_subject_executions=0,guest_executions=0,
        pmm_operations=0,physical_frame_releases=0,hardware_publications=0,
        runtime_qualified=False,default_runtime_adopted=False,terminal_authority_established=False)
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if k not in ("inputs","cases_summary","cfg_reachability")},sort_keys=True),flush=True)


if __name__=="__main__":main()

