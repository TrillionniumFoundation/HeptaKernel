#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate complete retirement bytes with original HIA over owned buffers."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,lzma,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_disk_init_exec_old_mm_retire_validate_v1 as author
sha=lambda b:hashlib.sha256(b).hexdigest()
prior=ROOT/"tests/test_disk_init_exec_old_mm_retire_plan_source_v1.py"
assert sha(prior.read_bytes())=="76915017eb362f23b267890911d9d19cde51e4cd0690dddc9906e79534c0ba1a"
spec=importlib.util.spec_from_file_location("original_retire_fixture",prior)
retire=importlib.util.module_from_spec(spec);sys.modules[spec.name]=retire;spec.loader.exec_module(retire)
model=retire.model;fixture=retire.fixture;NEG=retire.NEG
SOURCE=author.SOURCE.read_bytes()
assert sha(SOURCE)=="58824f6498bf60f1bfc5acd8d8da6702a1ce2f729e044658ec402da462e856ab"
RESULTS=[]
class VM(retire.VM):
    def __init__(self,source,roots,returned=None):
        super().__init__(source+retire.SOURCE,roots[0])
        self.roots=roots;self.producer_records=[];self.producer_return=returned
    def run(self,name,args):
        if name!=author.PROVIDER:return super().run(name,args)
        assert len(args)==2 and args[0] is self.roots[0] and args[1] is self.roots[2]
        assert self.roots[1].storage.reads==0,"plan read before provider"
        assert not self.roots[2].storage.loans
        actual=super().run(name,args)
        returned=actual if self.producer_return is None else self.producer_return
        self.producer_records.append(dict(actual_status=actual,returned_status=returned,
            explicit_return_fault=self.producer_return,same_ownership_and_scratch_roots=True,
            complete_original_producer=True,scratch_after_sha256=sha(bytes(self.roots[2].storage.data))))
        return returned
def run_case(out,label,owners,plan,expected=0,scratch_bytes=36864,source=SOURCE,
             provider_return=None,control_error=None,origin="Synthetic owned bytes"):
    path=out/label;path.mkdir()
    before=(bytes(owners),bytes(plan),bytes([0xa5])*scratch_bytes)
    roots=[model.root(before[0],"owners",False),model.root(before[1],"plan",False),model.root(before[2],"scratch",True)]
    assert len({id(r.storage) for r in roots})==3
    vm=VM(source,roots,provider_return);model.WRITE_CLOCK=0
    status=None;failure=None;detected=False
    try:
        status=vm.run(author.EXPORT,roots)
        assert status==expected,"current return mismatch"
        assert all(bytes(roots[i].storage.data)==before[i] and not roots[i].storage.writes for i in (0,1)),"readonly input changed"
        assert all(not r.storage.loans for r in roots),"unended loan"
        assert not vm.provider_calls,"unexpected PMM operation"
        shape=len(owners)==65600 and len(plan)==scratch_bytes==36864
        if not shape:
            assert expected==NEG(22) and bytes(roots[2].storage.data)==before[2]
            assert all(r.storage.reads==0 and not r.storage.writes for r in roots)
            assert not vm.producer_records and not vm.owner_records
        else:
            assert len(vm.producer_records)==len(vm.owner_records)==1,"complete providers not called once"
            if expected:
                assert bytes(roots[2].storage.data)==bytes(36864),"failed scratch not zero"
                if vm.producer_records[0]["returned_status"]:
                    assert roots[1].storage.reads==0,"failed producer read plan"
            else:
                assert bytes(roots[2].storage.data)==before[1],"canonical scratch mismatch"
                assert roots[1].storage.reads==36864,"complete plan not read"
        if control_error:raise RuntimeError("Source weakening was not detected")
    except AssertionError as error:
        failure=str(error)
        if not control_error:raise
        assert failure==control_error,(failure,control_error)
        detected=True
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        for i,name in enumerate(("owners","plan","scratch")):
            (path/(name+".before")).write_bytes(before[i])
            (path/(name+".after")).write_bytes(bytes(roots[i].storage.data))
        trace=dict(label=label,status=status,expected=expected,verification_error=failure,
            source_control=control_error is not None,control_detected=detected,
            source_sha256=sha(source),instructions=vm.instructions,original_shared_instruction_limit=20000000,
            instruction_budget_reset=False,producer_calls=vm.producer_records,owner_calls=vm.owner_records,
            pmm_provider_calls=vm.provider_calls,
            roots=[dict(name=r.storage.name,bytes=r.size,reads=r.storage.reads,
                remaining_loans=len(r.storage.loans),ordered_writes=r.storage.writes) for r in roots],
            fixture_origin=origin,generated_subject_executions=0,guest_executions=0,physical_frees=0)
        (path/"trace.json").write_text(json.dumps(trace,indent=2,sort_keys=True)+"\n")
        if source!=SOURCE:(path/"source-control.hepta").write_bytes(source)
    row=dict(label=label,status=status,instructions=vm.instructions,actual_producer_calls=len(vm.producer_records),
        actual_owner_calls=len(vm.owner_records),source_control=control_error is not None,control_detected=detected)
    RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True)
    out=p.parse_args().output.resolve();out.mkdir(parents=True,exist_ok=False)
    generated,abi=author.compose();assert generated==SOURCE and json.loads(author.ABI.read_bytes())==abi
    cfg=model.reachable_blocks(SOURCE);assert len(cfg)==2
    inputs={p.relative_to(ROOT).as_posix():p.read_bytes() for p in sorted(ROOT.rglob("*")) if p.is_file()}
    assert all("__pycache__" not in n and ".git/" not in n for n in inputs)
    for name,raw in inputs.items():
        dest=out/"inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    pending,_=fixture.current(fixture.synthetic([(0xc01000,96)]),phase=1)
    plan,_=retire.expected_plan(pending)
    run_case(out,"complete-minimum-plan",pending,plan)
    sparse=retire.with_anonymous(pending,[0,7,63]);sparse_plan,_=retire.expected_plan(sparse)
    run_case(out,"complete-sparse-anonymous",sparse,sparse_plan)
    maximum=retire.with_anonymous(pending,list(range(64)));maximum_plan,_=retire.expected_plan(maximum)
    run_case(out,"complete-seventy-records",maximum,maximum_plan)
    desc=json.loads(inputs["tests/fixtures/runtime105-current-mm-owned-bytes-v1.json"])
    compressed=inputs["tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz"]
    assert sha(compressed)==desc["window"]["compressed_sha256"]
    original=lzma.decompress(compressed);assert sha(original)==desc["window"]["sha256"] and len(original)==65600
    saved,_=fixture.current(original,phase=1);saved_plan,_=retire.expected_plan(saved)
    run_case(out,"saved-runtime105-derived-pending",saved,saved_plan,
        origin="Original saved runtime105 bytes with explicit synthetic pending state; no new guest.")
    for delta in (-1,1):
        changed=pending[:-1] if delta<0 else pending+b"\0"
        run_case(out,"owners-extent-"+str(delta),changed,plan,NEG(22))
        changed=plan[:-1] if delta<0 else plan+b"\0"
        run_case(out,"plan-extent-"+str(delta),pending,changed,NEG(22))
        run_case(out,"scratch-extent-"+str(delta),pending,plan,NEG(22),scratch_bytes=36864+delta)
    mutations={"magic":0,"generation":64,"reserved-header":152,"record-kind":256,
               "record-address":272,"record-arena":280,"unused-record":448,"padding-end":4095,
               "pool-snapshot":12345,"claim-snapshot":23456,"state-snapshot":32000,"last-byte":36863}
    for name,at in mutations.items():
        changed=bytearray(plan);changed[at]^=1
        run_case(out,"reject-"+name,pending,changed,NEG(5))
    changed_owners=retire.with_anonymous(pending,[63])
    run_case(out,"reject-plan-for-prior-owners",changed_owners,plan,NEG(5))
    committed,_=fixture.current(fixture.synthetic([(0xc01000,96)]),phase=2)
    run_case(out,"forward-committed-refusal",committed,plan,NEG(16))
    unknown=retire.changed_word(pending,10256,3)
    run_case(out,"forward-unknown-phase-refusal",unknown,plan,NEG(22))
    for name,status in [("high32",1<<32),("wide-negative",NEG(0x100000005))]:
        run_case(out,"forward-provider-"+name,pending,plan,status,provider_return=status)
    text=SOURCE.decode()
    provider_line='  v_status:u64 = call(i_owners,i_scratch) {"function":"'+author.PROVIDER+'"}'
    assert text.count(provider_line)==1
    weak=text.replace(provider_line,'  v_status:u64 = const() {"value":0}',1).encode()
    run_case(out,"control-skip-provider",pending,bytes([0xa5])*36864,NEG(5),source=weak,control_error="current return mismatch")
    compare_line='  v_equal:u64 = call(c_plan,v_view) {"function":"retire_validate_equal"}'
    assert text.count(compare_line)==1
    changed=bytearray(plan);changed[-1]^=1
    weak=text.replace(compare_line,'  v_equal:u64 = const() {"value":0}',1).encode()
    run_case(out,"control-skip-byte-comparison",pending,changed,NEG(5),source=weak,control_error="current return mismatch")
    limit='  e_limit:usize = const() {"value":36864}'
    assert text.count(limit)==1
    weak=text.replace(limit,'  e_limit:usize = const() {"value":256}',1).encode()
    run_case(out,"control-header-only-comparison",pending,changed,NEG(5),source=weak,control_error="current return mismatch")
    clear='  _ = buffer.fill_range(f_scratch,v_begin,v_extent,v_clear)\n'
    assert text.count(clear)==1
    weak=text.replace(clear,"",1).encode()
    run_case(out,"control-keep-failed-canonical-scratch",pending,changed,NEG(5),source=weak,control_error="failed scratch not zero")
    assert len(RESULTS)==31
    assert all((ROOT/n).read_bytes()==raw for n,raw in inputs.items())
    summary=dict(schema="heptakernel.exec-old-mm-retire-validate-source-data.v1",status="PASS",
        source_sha256=sha(SOURCE),source_bytes=len(SOURCE),provider_sha256=sha(retire.SOURCE),
        owner_sha256=sha(retire.OWNER),cases=len(RESULTS),fixed_source_cases=27,source_weakening_controls=4,
        actual_producer_calls=sum(r["actual_producer_calls"] for r in RESULTS),
        actual_owner_calls=sum(r["actual_owner_calls"] for r in RESULTS),
        maximum_instructions=max(r["instructions"] for r in RESULTS),
        original_shared_instruction_limit=20000000,instruction_budget_reset=False,
        complete_plan_bytes=36864,complete_output_and_readonly_roots_checked=True,
        inputs=[dict(path=n,bytes=len(raw),sha256=sha(raw)) for n,raw in inputs.items()],
        isolated_frozen_source_tree=True,source_inputs_unchanged=True,cfg_reachability=cfg,cases_summary=RESULTS,
        pmm_operations=0,physical_frees=0,generated_subject_executions=0,guest_executions=0,
        runtime_qualified=False,default_runtime_adopted=False,terminal_authority_established=False)
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if k not in ("inputs","cfg_reachability","cases_summary")},sort_keys=True),flush=True)
if __name__=="__main__":main()
