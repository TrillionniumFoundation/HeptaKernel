#!/usr/bin/env python3
"""One actual dry-route review of the rational public Make entry."""
import hashlib, json, os, re, shlex, subprocess, time
from pathlib import Path

STAGE = Path("/workspace/scratch/0095a5ad5451/heptakernel-api-stage-g7/memory-rational-entry-v1")
SOURCE = STAGE.parent / "crc7-v1/worktree"
OUT = STAGE / "root-route-review-r1"
ROOT = OUT / "make-closure"
PIN = "8b3a8a234bfed89ef1e0063456f7066bafa42310"

def ident(p):
    b=p.read_bytes()
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}

def require(v,m):
    if not v: raise RuntimeError(m)

def save():
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")

OUT.mkdir()
ROOT.mkdir()
report={"schema":"heptakernel.rational-public-entry-dry-routes.v1","status":"RUNNING","base_commit":PIN,"started_unix_ns":time.time_ns(),"commands":[],"parse_side_effects":[],"recipe_executions":0,"target_calls":0,"compiler_calls":0,"decoder_calls":0,"library_loads":0,"guests":0,"saved_replays":0}
save()
try:
    require(ident(SOURCE/"Makefile")["sha256"]=="1f73f738b7f75084a3502d52caddb7541ebf7885fc97c10465332de20ecd4735","root Make identity")
    cp=STAGE/"review-inputs/linux_crc_native_v1.mk"
    require(ident(cp)["sha256"]=="540020689cc0666d056761ec63e6a0f8e6aa2647cbf919d0d6f1af0df98d7428","current CRC include identity")
    scalar=STAGE/"worktree/tools/linux_scalar_native_v2.mk"
    require(ident(scalar)["sha256"]=="05299deb40496191d606d8ce0a4e537d390827c1f38a6eaced1043934eebf8b8","candidate scalar identity")
    pending=["Makefile"];seen={}
    while pending:
        rel=pending.pop()
        if rel in seen:continue
        src=cp if rel=="tools/linux_crc_native_v1.mk" else scalar if rel=="tools/linux_scalar_native_v2.mk" else SOURCE/rel
        b=src.read_bytes();text=b.decode()
        for number,line in enumerate(text.splitlines(),1):
            require(not any(t in line for t in ("$(shell","${shell","$(file","${file")) and not re.match(r"^[^#\t].*\s!=",line),"make parse-time side effect")
            m=re.match(r"^\s*(-?include|sinclude)\s+(.+)$",line)
            if m:
                for q in m.group(2).split():
                    require("$" not in q,"dynamic include")
                    pending.append(q)
        dst=ROOT/rel;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(b)
        seen[rel]=ident(dst)
    report["closure"]={"files":len(seen),"logical_bytes":sum(x["bytes"] for x in seen.values()),"inputs":seen}
    report["make"]=ident(Path("/usr/bin/make"))
    work=OUT/"no recipe output"
    core="/qualified Core/tool with spaces"
    disjoint="/qualified disjoint/tool directory"
    history="/original saved batch/report.json"
    archive="/original saved batch/evidence.tar.xz"
    common=["HIA_SCALAR_NATIVE_WORK="+str(work),"HIA_SCALAR_CORE_COMPILER="+core,"HIA_SCALAR_DISJOINT_DIR="+disjoint,"HIA_SCALAR_REPLAY_REPORT="+history,"HIA_SCALAR_REPLAY_WORK="+str(work/"saved"),"HIA_RATIONAL_ARCHIVE="+archive]
    scenarios=[]
    for mode in ("root","standalone"):
        prefix=["/usr/bin/make","--no-print-directory","-n"]
        if mode=="standalone":prefix+=["-f","tools/linux_scalar_native_v2.mk"]
        for target in ("qualify-linux-rational-v1","replay-linux-rational-v1","verify-linux-rational-archive-v1","qualify-linux-scalar-v2"):
            scenarios.append((mode+"-"+target,prefix+[target]+common,0))
    scenarios.append(("missing-compiler",["/usr/bin/make","--no-print-directory","-n","qualify-linux-rational-v1"],2))
    scenarios.append(("missing-report",["/usr/bin/make","--no-print-directory","-n","-f","tools/linux_scalar_native_v2.mk","replay-linux-rational-v1"],2))
    outputs={}
    for name,argv,code in scenarios:
        require(not work.exists(),"dry run created recipe directory")
        t=time.monotonic_ns()
        p=subprocess.run(argv,cwd=ROOT,env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TZ":"UTC"},capture_output=True,text=True,timeout=45)
        row={"name":name,"argv":argv,"exit":p.returncode,"elapsed_seconds":(time.monotonic_ns()-t)/1e9,"stdout":p.stdout,"stderr":p.stderr}
        report["commands"].append(row);save()
        require(p.returncode==code,"unexpected Make result: "+name)
        require(not work.exists(),"dry run executed recipe: "+name)
        if code==0:
            require(p.stderr=="","unexpected Make stderr")
            outputs[name]=[shlex.split(line) for line in p.stdout.splitlines()]
    for target in ("qualify-linux-rational-v1","replay-linux-rational-v1","verify-linux-rational-archive-v1","qualify-linux-scalar-v2"):
        require(outputs["root-"+target]==outputs["standalone-"+target],"root/fragment routing differs")
    python=["/usr/bin/python3","-I","-S","-B"]
    native=str(work/"rational-v1/native")
    qualify=[["mkdir","-p",str(work)],["mkdir",str(work/"rational-v1")],
        python+["tools/author_linux_rational_v1.py","--check","--report",str(work/"rational-v1/author.json")],
        python+["tests/test_linux_rational_v1_native.py","--core-compiler",core,"--disjoint-compiler-dir",disjoint,"--output",native],
        python+["tests/replay_linux_rational_v1.py","--report",native+"/report.json","--output",str(work/"rational-v1/replay")]]
    require(outputs["root-qualify-linux-rational-v1"]==qualify,"rational qualification argv")
    require(outputs["root-replay-linux-rational-v1"]==[python+["tests/replay_linux_rational_v1.py","--report",history,"--output",str(work/"saved/rational-v1")]],"rational saved argv")
    require(outputs["root-verify-linux-rational-archive-v1"]==[python+["tools/retain_linux_rational_v1_evidence.py","--verify-archive",archive,"--expected-sha256","8f30863199995dbb6df17f4accacf029ea98a5ca7e1c419de74e2f24cb5ae627"]],"rational archive argv")
    agg=outputs["root-qualify-linux-scalar-v2"]
    require(len(agg)==45 and agg[-5:]==qualify,"aggregate omits or repeats rational")
    names=["reciprocal_scale_v2","int_sqrt_v2","hweight_v2","gcd_v2","lcm_v2"]
    for index,name in enumerate(names):
        body=agg[index*8:(index+1)*8]
        require(len(body)==8 and body[2][4]=="tools/author_linux_"+name+".py" and body[5][4]=="tests/test_linux_"+name+"_native.py","existing scalar aggregate routing")
    require(all(ident(ROOT/k)==v for k,v in seen.items()),"Make closure changed")
    report.update(status="PASS",finished_unix_ns=time.time_ns(),make_processes=10,root_and_standalone_routes=8,missing_argument_refusals=2,previous_scalar_components=5,current_scalar_components=6,space_preservation=True,root_make_unchanged=True,candidate_inputs_unchanged=True)
except BaseException as error:
    report.update(status="FAIL",error_type=type(error).__name__,error=repr(error),finished_unix_ns=time.time_ns())
    save()
    raise
save()
print(json.dumps({k:v for k,v in report.items() if k not in ("closure","commands")},sort_keys=True))
