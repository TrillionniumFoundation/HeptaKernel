#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,os,shutil,signal,subprocess,sys,time
BASE=Path(__file__).resolve().parent
SOURCE=BASE/"source"
RECORDS=BASE/"campaign-records-r1"
RECORDS.mkdir(mode=0o700)
def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=path.stat().st_mode&0o777)
manifest=json.loads((BASE/"review-freeze-v2.json").read_bytes())
for row in manifest["files"]:
    p=SOURCE/row["path"];actual=identity(p)
    if (actual["bytes"],actual["sha256"],actual["mode"])!=(row["bytes"],row["sha256"],0o444):raise SystemExit("Frozen source differs: "+str(p))
compiler=Path(manifest["qualification_compiler"]);ci=identity(compiler)
if (ci["bytes"],ci["sha256"])!=(870835,"b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78") or not os.access(compiler,os.X_OK):raise SystemExit("Qualified r2 compiler differs")
restore=identity(Path("/tmp/heptakernel-a10c-kernel-restore-local-r2/restored/report.json"))
if (restore["bytes"],restore["sha256"])!=(24287,"267e27b61509801aeb7efad9bdd9fe0203beb2c2765cf7cc2e102e2e9b8d13d8"):raise SystemExit("r2 restoration receipt differs")
make=Path(shutil.which("make")).resolve(strict=True)
argv=[str(make),"-k","-j1","-f",str(BASE/"qualification.mk"),"qualification"]
row=dict(schema="heptakernel.linux-llist-local-make-campaign.v1",status="RUNNING",argv=argv,cwd=str(SOURCE),
    environment={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C"},make=identity(make),compiler=ci,
    r2_restoration_report=restore,freeze=identity(BASE/"review-freeze-v2.json"),
    independent_make=identity(BASE/"qualification.mk"),launcher=identity(__file__),started=False,
    exit_code=None,timeout_seconds=900,timed_out=False)
def save():
    tmp=RECORDS/"command.json.pending";tmp.write_text(json.dumps(row,indent=2,sort_keys=True)+"\n");os.replace(tmp,RECORDS/"command.json")
save()
try:
    p=subprocess.Popen(argv,cwd=SOURCE,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env=row["environment"],start_new_session=True)
    row["started"]=True;row["start_monotonic_ns"]=time.monotonic_ns();save()
    try:stdout,stderr=p.communicate(timeout=900)
    except subprocess.TimeoutExpired:
        row["timed_out"]=True;os.killpg(p.pid,signal.SIGKILL);stdout,stderr=p.communicate()
    row["exit_code"]=p.returncode;row["end_monotonic_ns"]=time.monotonic_ns()
    for channel,raw in (("stdout",stdout),("stderr",stderr)):
        path=RECORDS/("make."+channel);path.write_bytes(raw);row[channel]=identity(path)
    row["status"]="PASS" if p.returncode==0 and not row["timed_out"] else "FAIL"
    variants={}
    for variant in ("correct","dropped-tail-link","inverted-empty"):
        result={}
        for kind in ("build","native"):
            path=BASE/"campaign-r1"/variant/kind/"report.json"
            if path.exists():
                report=json.loads(path.read_bytes());result[kind]={k:report.get(k) for k in
                    ("status","hia_compiler_invocations","c_compiler_invocations","native_driver_invocations",
                     "candidate_native_calls_returned","reference_c_calls_returned","actual_return_count_known","native_qualified","error")}
                result[kind]["report"]=identity(path)
        variants[variant]=result
    row["variants"]=variants
except BaseException as error:
    row["status"]="FAIL";row["error"]=repr(error)
finally:save()
print(json.dumps(dict(status=row["status"],exit_code=row["exit_code"],variants=row.get("variants",{})),sort_keys=True))
sys.exit(0 if row["status"]=="PASS" else 1)
