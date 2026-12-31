#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back completed owned-byte HIA evidence and stream a bounded capsule.

No project module, generated object, compiler, native provider or guest is run.
The input root must be the isolated v2 source/data campaign, not a full checkout.
"""
from __future__ import annotations
import argparse,hashlib,json,lzma,stat,tarfile
from pathlib import Path

CHUNK=65536
SOURCE_SHA="2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f"
TEST_SHA="5d3736665b85eea41c1ba8fdada06b4063462d43f52bea8792aa48b4d77009b6"
BOUND_SHA="a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f"
LIVE_SHA="ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3"
SHADOW_SHA="42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f"
PREFIX="validation/exec-joint-path-admit-v1-20261231/completed-source-data"
COUNTS=dict(cases=24,fixed_source_cases=19,source_weakening_controls=5,
    provider_boundary_calls=201,original_pmm_interpretations=200,
    full_bound_gate_entry_attempts=13,actual_full_bound_gate_calls=12,
    actual_live_gate_calls=12,explicit_abort_entry_attempts=9,
    actual_explicit_abort_calls=8,actual_shadow_calls=13)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def ident(path):
    h=hashlib.sha256();n=0
    with path.open("rb") as f:
        while block:=f.read(CHUNK): h.update(block);n+=len(block)
    return dict(bytes=n,sha256=h.hexdigest())
def read(path): return json.loads(path.read_text())
def write(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def u64(raw,at): return int.from_bytes(raw[at:at+8],"little")
def reg(path):
    assert path.is_file() and not path.is_symlink(),str(path)
    assert stat.S_ISREG(path.stat().st_mode),str(path)

def validate_case(data,row):
    d=data/row["label"]; t=read(d/"trace.json")
    assert t["label"]==row["label"]
    assert t["source_control"]==row["source_control"]
    assert t["control_detected"]==row["control_detected"]
    assert t["status"]==row["status"] and t["expected"]==row["expected"]
    if t["source_control"]:
        assert t["control_detected"] and t["verification_error"]
        assert sha((d/"source-control.hepta").read_bytes())==t["source_sha256"]
        assert (d/"verification-error.txt").read_text()==t["verification_error"]+"\n"
    else:
        assert t["source_sha256"]==SOURCE_SHA and t["status"]==t["expected"]
        assert t["verification_error"] is None
    assert all(t[k]==0 for k in ("native_subject_executions","guest_executions","hardware_publications"))
    assert [r["name"] for r in t["roots"]]==["raw","context","workspace"]
    roots={}
    writes=0
    for r in t["roots"]:
        before=(d/(r["name"]+".before")).read_bytes()
        after=(d/(r["name"]+".after")).read_bytes()
        assert len(before)==len(after)==r["bytes"]
        rebuilt=bytearray(before); last=0
        for at,count,payload,clock in r["ordered_writes"]:
            value=bytes.fromhex(payload)
            assert isinstance(at,int) and 0<=at<=at+count<=len(rebuilt)
            assert len(value)==count and clock>last
            rebuilt[at:at+count]=value;last=clock;writes+=1
        assert rebuilt==after,"ordered write replay mismatch: "+row["label"]+"/"+r["name"]
        if not t["source_control"]: assert r["remaining_loans"]==0
        roots[r["name"]]=(before,after)
    assert roots["raw"][0]==roots["raw"][1] and not t["roots"][0]["ordered_writes"]
    faults={f["clock"]:(f["offset"],1,f["after"]) for f in t["boundary_data_faults"] if f["root"]=="context"}
    for at,count,payload,clock in t["roots"][1]["ordered_writes"]:
        assert (4096<=at and at+count<=8192) or faults.get(clock)==(at,count,payload)
    if t["check"]=="shape":
        assert all(r["reads"]==0 and not r["ordered_writes"] for r in t["roots"])
    used=u64(roots["context"][0],40960+32)
    pmm=t["pmm_provider_calls"]
    interpreted=0
    for i,c in enumerate(pmm,1):
        assert c["index"]==i
        request=bytes.fromhex(c["request"]);reply=bytes.fromhex(c["reply"])
        assert len(request)==32 and len(reply)==len(bytes.fromhex(c["reply_before"]))==24
        assert c["request"]==c["request_after"] and u64(request,0)==c["operation"]
        before=bytes.fromhex(c["before"]);after=bytes.fromhex(c["after"])
        assert len(before)==len(after)==used
        assert sha(before)==c["before_sha256"] and sha(after)==c["after_sha256"]
        if c["original_pmm_interpreted"]:
            interpreted+=1
        else:
            assert c["injected_boundary_fault"] is not None
    assert interpreted==t["original_pmm_interpretations"]==row["original_pmm_interpretations"]
    assert len(pmm)==row["provider_boundary_calls"]
    shadow=t["shadow_provider_calls"]
    for c in shadow:
        assert c["original_source_interpreted"] and c["source_sha256"]==SHADOW_SHA
        before=bytes.fromhex(c["lease_before"]);after=bytes.fromhex(c["lease_after"])
        assert len(before)==20480 and before==after
        tables=bytes.fromhex(c["tables_after"]);assert len(tables)==8192
        assert len(bytes.fromhex(c["tables_before"]))==8192
        assert c["current_status"]==c["actual_status"]==c["returned_status"]==0
        assert c["injected_offset"] is None and c["injected_status"] is None
        pa=[u64(before,128+8*i) for i in range(8)]
        expected=bytearray(8192);nx=1<<63
        values={0:pa[7]|7,4096:pa[1]|5,4096+2*8:pa[0]|nx|7}
        values.update({4096+(4+i)*8:pa[2+i]|nx|7 for i in range(4)})
        for at,value in values.items():expected[at:at+8]=value.to_bytes(8,"little")
        assert tables==expected
    gates=t["gate_calls"]
    for c in gates:
        assert c["complete_original_gate_interpreted"] and c["current_roots_identical"] and c["full_root_readonly"]
        assert c["current_status"]==0 and c["context_loans"]==c["workspace_loans"]==1
        assert c["source_sha256"]==BOUND_SHA and c["live_source_sha256"]==LIVE_SHA
    if gates:
        for r in ("context","workspace"):
            assert (d/("gate."+r+".before")).read_bytes()==(d/("gate."+r+".after")).read_bytes()
    cleanup=t["cleanup_calls"]
    for c in cleanup:
        assert c["original_abort_interpreted"] and c["loans_ended_before_cleanup"]
        assert c["original_source_name"]=="native_disk_init_exec_joint_path_reserve_abort_v1"
        before=(d/"cleanup.workspace.before").read_bytes();after=(d/"cleanup.workspace.after").read_bytes()
        context_after=(d/"cleanup.context.after").read_bytes()
        if c["status"]==0:
            assert context_after[4096:8192]==before[12288:16384]
            assert after[:256]==bytes(256)
            assert u64(after,20480)==u64(after,132096)==0
            assert u64(after,65536+16)==8 and u64(after,65536+56)==0
        else:
            assert before[:256]==after[:256]
            assert before[12288:20480]==after[12288:20480]
            assert before[65536:65600]==after[65536:65600]
    ledger=t["phase_instruction_ledger"]
    phases=[x["phase"] for x in ledger]
    assert len(phases)==len(set(phases))<=3
    assert set(phases)<=set(("retained-caller","complete-bound-gate","original-explicit-abort"))
    assert len(ledger)==t["phase_entries"]==t["phase_exits"]
    for i,p in enumerate(ledger,1):
        assert p["entry_index"]==p["exit_index"]==i and p["completed"]
        assert p["same_vm_root_loan_write_event_identities"]
        assert p["original_instruction_limit"]==20000000 and p["instructions"]<20000000
        assert p["parent_wrapper_instructions"]<4096
        loans=[0,1,1] if p["phase"]=="complete-bound-gate" else [0,0,0]
        assert p["before"]["loans"]==p["after"]["loans"]==loans
        assert all(a<=b for a,b in zip(p["before"]["writes"],p["after"]["writes"],strict=True))
        assert p["before"]["provider_calls"]<=p["after"]["provider_calls"]
        if p["phase"]=="complete-bound-gate": assert p["before"]==p["after"]
    assert t["wrapper_instructions"]<4096
    assert t["instructions"]==t["wrapper_instructions"]+sum(p["instructions"] for p in ledger)
    assert t["instructions"]==row["instructions"]<60004096
    assert row["full_bound_gate_entry_attempts"]==t["original_calls"]["full_bound_gate"]
    assert row["explicit_abort_entry_attempts"]==t["original_calls"]["explicit_abort"]
    assert row["actual_full_bound_gate_calls"]==len(gates)
    assert row["actual_explicit_abort_calls"]==len(cleanup)
    assert row["actual_live_gate_calls"]==t["original_calls"]["live_context_gate"]
    assert row["actual_shadow_calls"]==len(shadow)
    return dict(label=row["label"],trace=ident(d/"trace.json"),ordered_writes_replayed=writes,
        original_pmm_interpretations=interpreted,provider_boundary_calls=len(pmm),
        full_gate_calls=len(gates),cleanup_calls=len(cleanup),shadow_calls=len(shadow),
        phases=phases,instructions=t["instructions"],retained_loans=[r["remaining_loans"] for r in t["roots"]],
        source_control=t["source_control"],status="PASS")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",required=True,type=Path)
    args=parser.parse_args();base=args.root.resolve()
    data=base/"attempt-01-data";process=base/"process-full-v4"
    out=base/"source"/PREFIX;out.mkdir(parents=True,exist_ok=False)
    summary=read(data/"summary.json");command=read(process/"command.json")
    assert summary["schema"]=="heptakernel.disk-init-exec-joint-path-admit-source-data.v1"
    assert summary["status"]=="PASS" and summary["smoke"] is False
    assert summary["source_sha256"]==SOURCE_SHA and summary["source_bytes"]==69895
    assert command["status"]=="COMPLETED" and command["returncode"]==0 and command["source_sha256"]==TEST_SHA
    assert command["previous_attempt_status"]=="INTERRUPTED_TERMINAL_UNKNOWN"
    assert len(summary["inputs"])==20 and len(summary["cases_summary"])==24
    for key,value in COUNTS.items():assert summary[key]==value,(key,summary[key],value)
    for key in ("native_subject_executions","guest_executions","hardware_publications","physical_frame_accesses"):
        assert summary[key]==0
    assert summary["prepare_boundary_model"] and not summary["privileged_prepare_executed"]
    assert not summary["runtime_qualified"] and not summary["default_runtime_adopted"]
    for stream in ("stdout","stderr"):assert ident(process/stream)==command["streams"][stream]
    assert (process/"stderr").stat().st_size==0
    output=[json.loads(line) for line in (process/"stdout").read_text().splitlines()]
    assert output[:-1]==summary["cases_summary"]
    assert output[-1]=={k:v for k,v in summary.items() if k not in ("cases_summary","inputs")}
    for item in summary["inputs"]:
        expected=dict(bytes=item["bytes"],sha256=item["sha256"])
        assert ident(data/"inputs"/item["path"])==ident(base/"source"/item["path"])==expected
    assert ident(data/"inputs/tests/test_disk_init_exec_joint_path_admit_source_v1.py")["sha256"]==TEST_SHA
    cases=[validate_case(data,row) for row in summary["cases_summary"]]
    checks=dict(schema="heptakernel.disk-init-exec-joint-path-admit-data-readback.v1",
        status="PASS",source_inputs=20,cases=24,case_readback=cases,
        all_raw_roots_readonly=True,ordered_writes_reconstruct_all_after_roots=True,
        gate_before_after_identical=True,original_pmm_request_reply_used_prefix_retained=True,
        all_shadow_1024_entries_recomputed=True,phase_budget_and_identity_ledger_readback=True,
        actual_source_run_exit=0,compiled_or_executed_subjects=0,
        source_scope="Isolated 20-file root; original source interpreter unchanged; prepare is boundary model.",
        prior_failure_and_unknown_git="1df4b52b3e23d6f50f83b3fbdc0071227ae63093",
        counts=COUNTS,runtime_qualified=False,default_runtime_adopted=False)
    write(out/"data-readback.json",checks)
    inputs=[(p,"source-data/"+p.relative_to(data).as_posix()) for p in sorted(data.rglob("*")) if p.is_file()]
    inputs.extend((process/name,"process/"+name) for name in ("command.json","stdout","stderr"))
    inputs.extend([(base/"run_source_suite_v4.py","commands/run_source_suite_v4.py"),
        (Path(__file__).resolve(),"commands/pack_completed_source_v2.py"),
        (out/"data-readback.json","checks/data-readback.json")])
    history=base/"pack-failure-01"
    inputs.extend((p,"history/pack-attempt-01/"+p.relative_to(history).as_posix()) for p in sorted(history.rglob("*")) if p.is_file())
    assert len({name for _,name in inputs})==len(inputs)
    provenance=[]
    for p,name in inputs:
        reg(p);provenance.append(dict(path=name,original_mode=f"{stat.S_IMODE(p.stat().st_mode):04o}",archive_mode="0600",**ident(p)))
    write(out/"file-mode-provenance.json",dict(schema="heptakernel.capsule-file-mode-provenance.v1",
        policy="Regular evidence snapshots normalized to 0600; original observed modes are recorded, never asserted identical.",files=provenance))
    inputs.append((out/"file-mode-provenance.json","checks/file-mode-provenance.json"))
    members=[dict(path=name,mode="0600",**ident(p)) for p,name in inputs]
    archive=out/"evidence.tar.xz"
    with lzma.open(archive,"wb",preset=1) as compressed:
        with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.GNU_FORMAT) as tar:
            for (p,name),record in zip(inputs,members,strict=True):
                reg(p);info=tarfile.TarInfo(name);info.size=record["bytes"];info.mode=0o600
                info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
                with p.open("rb") as source:tar.addfile(info,source)
                assert ident(p)=={k:record[k] for k in ("bytes","sha256")}
    manifest=dict(schema="heptakernel.disk-init-exec-joint-path-admit-source-capsule.v1",
        archive=dict(path="evidence.tar.xz",**ident(archive)),member_count=len(members),
        member_bytes=sum(x["bytes"] for x in members),members=members)
    write(out/"manifest.json",manifest)
    readback=[];seen=set()
    with tarfile.open(archive,"r|xz") as tar:
        for expected,member in zip(members,tar,strict=True):
            assert member.isfile() and member.name==expected["path"] and member.name not in seen
            assert not member.name.startswith("/") and ".." not in Path(member.name).parts
            assert member.size==expected["bytes"] and member.mode==0o600
            assert member.uid==member.gid==member.mtime==0 and member.uname==member.gname==""
            stream=tar.extractfile(member);assert stream is not None
            h=hashlib.sha256();count=0
            while block:=stream.read(CHUNK):h.update(block);count+=len(block)
            assert count==expected["bytes"] and h.hexdigest()==expected["sha256"]
            seen.add(member.name);readback.append(expected)
    assert len(seen)==len(members)
    final=dict(schema="heptakernel.disk-init-exec-joint-path-admit-source-capsule-readback.v1",
        status="PASS",counts=COUNTS,archive=manifest["archive"],member_count=len(members),
        member_bytes=manifest["member_bytes"],full_archive_member_bytes_modes_readback=True,
        stream_chunk_bytes=CHUNK,archive_compression_preset=1,duplicate_extraction_tree_created=False,
        source_input_count=20,isolated_source_root=True,original_test_unchanged=True,
        original_shared_20m_result="FAIL retained separately",
        first_full_campaign_result="INTERRUPTED_TERMINAL_UNKNOWN retained separately",
        completed_campaign_result="PASS; new v2 attempt only",runtime_qualified=False,default_runtime_adopted=False)
    write(out/"summary.json",final)
    print(json.dumps(final,sort_keys=True),flush=True)

if __name__=="__main__":main()
