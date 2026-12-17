"""One fixed bounded Python source-model invocation, with durable outer receipts."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,subprocess,sys,time

ROOT=Path("/workspace/scratch/8180d1087e74/heptakernel-8180/shared-vm-seed-model-work")
JOB=ROOT/"invocation/model-02"
DRIVER=ROOT/"tools/check_disk_init_shared_vm_seed_source.py"
OUTPUT=ROOT/"results/model-02"
STDOUT=ROOT/"model-02.stdout"
STDERR=ROOT/"model-02.stderr"
COMMAND=[sys.executable,"-B","-I",str(DRIVER),"--source-root",str(ROOT/"source"),
         "--source-review",str(ROOT/"source-review.json"),"--output",str(OUTPUT),"--mode","model"]

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def save(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    with path.open("xb") as stream:stream.write(raw)
    assert path.read_bytes()==raw

def main():
    assert not OUTPUT.exists() and not STDOUT.exists() and not STDERR.exists()
    JOB.mkdir(parents=True,exist_ok=False)
    original=DRIVER.read_bytes()
    assert identity(original)["git_blob"]=="f19825580a47f42a6aa53c5881751368df8e681f"
    review=(ROOT/"driver-independent-review.json").read_bytes()
    assert identity(review)["git_blob"]=="e5c928c9839e62e6974ebdac6b9ff969fc818120"
    started=time.monotonic()
    request={"schema":"heptakernel.bounded-source-model-invocation.v1","state":"PREPARED",
             "command":COMMAND,"cwd":str(ROOT),"driver":identity(original),
             "review":identity(review),"runner":identity(Path(__file__).read_bytes()),
             "interpreter":identity(Path(sys.executable).read_bytes()),
             "created_utc":datetime.now(timezone.utc).isoformat(),
             "prior_interrupted_output_not_reused":str(ROOT/"results/model-01"),
             "compiler_native_subject_provider_guest_commands":0}
    save(JOB/"request.json",request)
    errors=[];child=None;exit_code=None
    with STDOUT.open("xb") as out,STDERR.open("xb") as err:
        try:
            child=subprocess.Popen(COMMAND,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err)
            save(JOB/"launched.json",{"state":"RUNNING","child_pid":child.pid,
                 "request":identity((JOB/"request.json").read_bytes()),
                 "started_utc":datetime.now(timezone.utc).isoformat()})
            exit_code=child.wait()
        except BaseException as error:
            errors.append(type(error).__name__+": "+str(error))
            if child is not None:
                exit_code=child.wait()
    report_path=OUTPUT/"report.json"
    report_identity=None;report_fields={}
    try:
        if report_path.exists():
            report_raw=report_path.read_bytes()
            report_identity=identity(report_raw)
            report=json.loads(report_raw)
            report_fields={key:report[key] for key in
                ("status","driver","component_export_source_model_attempts",
                 "component_export_source_model_returns","pre_entry_contract_refusals") if key in report}
        if DRIVER.read_bytes()!=original:errors.append("driver bytes changed")
    except BaseException as error:errors.append(type(error).__name__+": "+str(error))
    completed=(exit_code==0 and not errors and report_fields.get("status")=="SOURCE_MODEL_CHECKS_PASS"
               and report_fields.get("driver")==request["driver"])
    finished={"schema":request["schema"],"state":"FINISHED",
        "original_process_exit_code":exit_code,"complete_driver_result":completed,
        "child_pid":None if child is None else child.pid,
        "request":identity((JOB/"request.json").read_bytes()),
        "finished_utc":datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds":round(time.monotonic()-started,6),
        "stdout":identity(STDOUT.read_bytes()),"stderr":identity(STDERR.read_bytes()),
        "original_raw_report":report_identity,"report_fields":report_fields,
        "errors":errors,"compiler_native_subject_provider_guest_commands":0}
    save(JOB/"finished.json",finished)
    print(json.dumps(finished,sort_keys=True))
    return 0 if completed else 1

if __name__=="__main__":
    raise SystemExit(main())

