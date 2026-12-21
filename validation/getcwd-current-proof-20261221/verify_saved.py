#!/usr/bin/env python3
"""Replay saved callback evidence only. Never imports project code or runs tools."""
import hashlib, json, pathlib, sys, tarfile
if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved-evidence replay requires assertions")
def sha(raw): return hashlib.sha256(raw).hexdigest()
def document(raw):
    def unique(pairs):
        out={}
        for key,value in pairs:
            assert key not in out,("duplicate JSON key",key)
            out[key]=value
        return out
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
def verify(path):
    with tarfile.open(path,"r:xz") as archive:
        members=archive.getmembers()
        names=[member.name for member in members]
        assert len(names)==len(set(names))
        assert all(member.isfile() and not pathlib.PurePosixPath(member.name).is_absolute()
            and ".." not in pathlib.PurePosixPath(member.name).parts for member in members)
        raw={member.name:archive.extractfile(member).read() for member in members}
    manifest=document(raw["manifest.json"])
    assert manifest["schema"]=="heptakernel.owned-getcwd-callback-evidence-manifest.v1"
    assert set(raw)==set(manifest["files"])|{"manifest.json"}
    for name,row in manifest["files"].items():
        assert row["bytes"]==len(raw[name]) and row["sha256"]==sha(raw[name]),name
    report=document(raw["report.json"]);proof=document(raw["proof.json"])
    assert report["status"]==proof["status"]=="PASS" and report["stage"]=="complete"
    assert sha(raw["proof.json"])==report["proof"]["sha256"]
    assert len(raw["proof.json"])==report["proof"]["bytes"]
    assert sha(raw["driver.py"])==report["driver"]["sha256"]
    assert len(raw["driver.py"])==report["driver"]["bytes"]
    assert sha(raw["inputs/link-report.json"])==report["input_report"]["sha256"]=="40edc3f00f5e4facaf94960ac4126623b8806336c00078a5a73e48f2fe61128c"
    linked=document(raw["inputs/link-report.json"])
    assert linked["status"]=="LINKED" and linked["linked_object_count"]==report["native_objects"]==proof["native_regions"]==102
    prior=json.dumps(linked["static_proofs"]["syscall_stack"],sort_keys=True,separators=(",",":")).encode()
    assert sha(prior)==proof["terminal_exit_proof_sha256"]
    for key,member in (("linked","inputs/guest.elf"),("image","inputs/guest32.elf")):
        row=report["image_inputs"][key]
        assert row==linked[key]
        assert len(raw[member])==row["bytes"] and sha(raw[member])==row["sha256"]
    for name,row in proof["source_inputs"].items():
        content=raw["inputs/source/"+name]
        assert len(content)==row["bytes"] and sha(content)==row["sha256"],name
    derivation=report["derivation"]
    for name,row in derivation["pins"].items():
        content=raw["inputs/source/"+name]
        assert len(content)==row["bytes"] and sha(content)==row["sha256"],name
    original=raw["inputs/source/tools/check_disk_init_callback_dispatch_stack.py"]
    derived=raw["inputs/source/tools/check_disk_init_getcwd_owned_callback_stack.py"]
    replacements=(
        (b"import check_disk_init_syscall_exit_stack as prior\n",b"import check_disk_init_getcwd_owned_current_stack as prior\n"),
        (b"SCHEMA='heptakernel.disk-init-callback-dispatch-stack-proof.v1'\n",b"SCHEMA='heptakernel.disk-init-getcwd-owned-callback-stack-proof.v1'\n"),
        (b"import disk_init_callback_dispatch_build_support as component\n",b"import disk_init_callback_dispatch_build_support as component\nimport author_disk_init_getcwd_owned_callback_stack as derivation\n"),
        (b"def source_paths():\n    return ",b"def source_paths():\n    return derivation.source_paths()|"),
        (b"def prove(executable,physical_binding):\n",b"def prove(executable,physical_binding):\n    derivation.check()\n"))
    for before,after in reversed(replacements):
        assert derived.count(after)==1
        derived=derived.replace(after,before,1)
    assert derived==original and sha(original)=="b72dac917a9a3bc9ac277d29a8237bd39b16d1f434ed20a21948827905418a1c"
    assert proof["maximum_stack_bytes"]==max(proof["component_bounds"].values())==report["maximum_stack_bytes"]==59984
    assert proof["minimum_capacity_multiple"]==3 and proof["additional_reserve_bytes"]==4096
    assert 3*proof["maximum_stack_bytes"]+4096==proof["required_stack_bytes"]==report["required_stack_bytes"]==184048
    assert proof["required_stack_bytes"]<=proof["configured_stack_bytes"]==report["configured_stack_bytes"]==262144
    assert proof["transport"]["bytes"]==report["callback_ret_bytes"]==22
    assert proof["transport"]["stack_debt_after_ret"]==report["stack_debt_after_callback_ret"]==160
    assert proof["all_inputs_reread"] is True and report["all_original_frozen_sources_unchanged"] is True
    assert report["actual_copy_refusals"]==len(report["negative_controls"])==12
    assert all(row["result"]=="REJECTED" for row in report["negative_controls"])
    assert report["source_frozen_files_checked"]==len(document(raw["original-frozen-source-hashes.json"]))==553
    for value in (report,proof):
        assert value["runtime_qualified"] is False and type(value["guest_executions"]) is int and value["guest_executions"]==0
        assert value["full_linux_acceptance"]=="HOLD"
    assert report["compiler_invocations"]==0 and report["host_objdump_invocations"]==2
    assert report["original_input_files_mutated"] is False and report["original_101_full_verifier_chain_reexecuted"] is False
    receipt=document(raw["execution-receipt.json"])
    assert receipt["job_id"]=="1a29a058eb0-d253-54a5"
    assert receipt["status"]["state"]=="succeeded" and receipt["status"]["exit_code"]==0
    assert receipt["status"]["output_complete"] is True
    assert receipt["stdout"].encode()==raw["execution.stdout"] and receipt["stderr"].encode()==raw["execution.stderr"]==b""
    observed=document(raw["execution.stdout"])
    assert observed["report"]["sha256"]==sha(raw["report.json"]) and observed["report"]["bytes"]==len(raw["report.json"])
    recovery=document(raw["recovery/validation-report.json"])
    assert recovery["status"]=="PASS" and recovery["total_tests"]==28
    callback=next(row for row in recovery["commands"] if row["label"]=="callback")
    assert callback["exit_code"]==0 and callback["tests"]==12
    for stream in ("stdout","stderr"):
        content=raw["recovery/callback."+stream];row=callback[stream]
        assert len(content)==row["bytes"] and sha(content)==row["sha256"]
    return dict(status="SAVED_EVIDENCE_REPLAY_PASS",archive=str(pathlib.Path(path).resolve()),
        members=len(raw),source_inputs=len(proof["source_inputs"]),runtime_qualified=False,
        default_runtime_integrated=False,compiler_invocations=0,guest_executions=0,
        new_static_proof_executions=0,full_linux_acceptance="HOLD")
if __name__=="__main__":
    assert len(sys.argv)==2,"usage: verify_saved.py ARCHIVE.tar.xz"
    print(json.dumps(verify(sys.argv[1]),sort_keys=True))
