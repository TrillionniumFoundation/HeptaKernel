"""Seal completed original seed model bytes; no model import or entry."""
from pathlib import Path
import base64
import hashlib
import json
import shutil
import zipfile

ROOT=Path("/workspace/scratch/8180d1087e74/heptakernel-8180/shared-vm-seed-model-work")
OUTPUT=ROOT/"results/model-02"

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")

def main():
    raw=(OUTPUT/"report.json").read_bytes()
    report=json.loads(raw)
    assert report["status"]=="SOURCE_MODEL_CHECKS_PASS"
    assert report["component_export_source_model_attempts"]==2486
    assert report["component_export_source_model_returns"]==2483
    assert report["pre_entry_contract_refusals"]==3
    assert report["driver"]["git_blob"]=="f19825580a47f42a6aa53c5881751368df8e681f"
    actual={p.relative_to(OUTPUT).as_posix():identity(p.read_bytes()) for p in OUTPUT.rglob("*")
            if p.is_file() and p.name!="report.json"}
    assert actual==report["artifact_inventory"],"complete original artifact directory"
    source=ROOT/"source"
    for name,pin in report["source_inputs"].items():
        assert identity((source/name).read_bytes())==pin,name
        assert (source/name).read_bytes()==(OUTPUT/"inputs"/name).read_bytes(),name
    assert (ROOT/"tools/check_disk_init_shared_vm_seed_source.py").read_bytes()==(OUTPUT/"inputs/driver.py").read_bytes()
    review=(ROOT/"driver-independent-review.json").read_bytes()
    assert identity(review)["git_blob"]=="e5c928c9839e62e6974ebdac6b9ff969fc818120"
    assert not (ROOT/"model-02.stderr").read_bytes(),"unexpected Python stderr"
    evidence=ROOT/"evidence"
    paths=[ROOT/"tools/check_disk_init_shared_vm_seed_source.py",ROOT/"source-review.json",
           ROOT/"driver-independent-review.json",ROOT/"model-02.launch.json",
           ROOT/"disk-estimate.json",ROOT/"preparation-delivery.json",
           ROOT/"model-02.stdout",ROOT/"model-02.stderr",Path(__file__)]
    outer=(ROOT/"invocation/model-02/finished.json").read_bytes()
    outer_value=json.loads(outer)
    assert outer_value["original_process_exit_code"]==0 and outer_value["complete_driver_result"] is True
    assert outer_value["original_raw_report"]==identity(raw)
    paths += [ROOT/"checks/run_model_once.py",ROOT/"model-02.supervisor.stdout",
              ROOT/"model-02.supervisor.stderr",ROOT/"model-02.wrapper.stdout",
              ROOT/"model-02.wrapper.stderr",ROOT/"model-02-outer-invocation-note.json"]
    paths += sorted((ROOT/"invocation/model-02").glob("*.json"))
    paths+=sorted(p for p in OUTPUT.rglob("*") if p.is_file())
    archive=evidence/"seed-source-model-qualified-02.zip"
    transfer=evidence/"seed-source-model-qualified-02.transfer.json"
    assert not archive.exists() and not transfer.exists()
    assert shutil.disk_usage(ROOT).free>350*1024*1024
    rows={}
    with zipfile.ZipFile(archive,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as zipped:
        for path in paths:
            item=path.read_bytes()
            name=path.relative_to(ROOT).as_posix()
            rows[name]=identity(item)
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100600<<16
            zipped.writestr(info,item)
    with zipfile.ZipFile(archive) as zipped:
        assert sorted(zipped.namelist())==sorted(rows)
        for name,pin in rows.items():
            item=zipped.read(name)
            assert identity(item)==pin,name
            assert item==(ROOT/name).read_bytes(),name
    archive_raw=archive.read_bytes()
    value={"schema":"heptakernel.raw-artifact-base64-transfer.v1","archive_format":"zip",
           "archive":identity(archive_raw),"entries":rows,
           "archive_base64":base64.b64encode(archive_raw).decode("ascii"),
           "qualification":"bounded HIA source model only; no emitted subject/provider/guest",
           "original_raw_report":identity(raw),"outer_finished_receipt":identity(outer)}
    encoded_transfer=encoded(value)
    transfer.write_bytes(encoded_transfer)
    assert transfer.read_bytes()==encoded_transfer
    assert base64.b64decode(json.loads(encoded_transfer)["archive_base64"])==archive_raw
    assert shutil.disk_usage(ROOT).free>350*1024*1024
    result={"status":"COMPLETE_MODEL_02_BYTES_SEALED","original_report":identity(raw),"outer_finished_receipt":identity(outer),
            "archive":identity(archive_raw),"transfer":identity(encoded_transfer),
            "members":len(rows),"uncompressed_member_bytes":sum(pin["bytes"] for pin in rows.values()),
            "all_member_bytes_reread":True,"all_original_sources_and_artifacts_reread":True,
            "raw_u64_reports_not_reserialized":True,
            "source_model_calls_during_sealing":0,"native_compiler_provider_guest_calls":0,
            "workspace_free_bytes_after_seal":shutil.disk_usage(ROOT).free}
    result_raw=encoded(result)
    (evidence/"model-02-seal-receipt.json").write_bytes(result_raw)
    assert (evidence/"model-02-seal-receipt.json").read_bytes()==result_raw
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()

