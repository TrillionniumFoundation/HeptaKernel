#!/usr/bin/env python3
import hashlib,json,os,subprocess
from pathlib import Path
BASE=Path(__file__).resolve().parent
SOURCE=BASE/"source"
OUT=BASE/"optimization-controls-v1"
OUT.mkdir(mode=0o700)
rows=[]
def digest(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
frozen={str(p):digest(p) for p in SOURCE.rglob("*") if p.is_file()}
for flag in ("-O","-OO"):
    for name,relative,message in (
        ("author","tools/author_linux_llist_v1.py","Linux llist author requires assertions"),
        ("builder","tools/build_linux_llist_v1.py","Linux llist qualification requires assertions"),
        ("native","tests/test_linux_llist_v1.py","Linux llist native qualification requires assertions")):
        label=name+"-"+flag[1:];target=OUT/(label+".forbidden-output")
        if name=="author":args=["--check"]
        elif name=="builder":args=["--compiler-dir",str(OUT/"missing-compiler"),"--qualification-root",str(OUT/"missing-qualification"),"--output",str(target)]
        else:args=["--build-report",str(OUT/"missing-report"),"--library",str(OUT/"missing-library"),"--output",str(target)]
        argv=["/usr/bin/python3","-I","-S","-B",flag,str(SOURCE/relative),*args]
        row=dict(label=label,argv=argv,cwd=str(SOURCE),started=False,exit_code=None,output_before=target.exists())
        rows.append(row)
        (OUT/"report.json").write_text(json.dumps(dict(status="RUNNING",commands=rows),indent=2)+"\n")
        p=subprocess.Popen(argv,cwd=SOURCE,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        row["started"]=True
        stdout,stderr=p.communicate(timeout=15);row["exit_code"]=p.returncode
        for channel,raw in (("stdout",stdout),("stderr",stderr)):
            dest=OUT/(label+"."+channel);dest.write_bytes(raw);row[channel]=digest(dest)
        row["output_after"]=target.exists()
        row["pass"]=p.returncode==1 and stdout==b"" and stderr==(message+"\n").encode() and not row["output_before"] and not row["output_after"]
        if not row["pass"]:
            (OUT/"report.json").write_text(json.dumps(dict(status="FAIL",commands=rows),indent=2)+"\n")
            raise SystemExit("Unexpected optimization guard outcome: "+label)
unchanged=all(digest(Path(p))==identity for p,identity in frozen.items())
report=dict(schema="heptakernel.linux-llist-optimization-controls.v1",status="PASS" if unchanged else "FAIL",
    checks_passed=sum(row["pass"] for row in rows),commands=rows,source_unchanged=unchanged,
    hia_compiler_invocations=0,c_compiler_invocations=0,native_library_calls=0,
    evidence_scope="Exact entry-point assertion diagnostic, exit 1, no output directory; deliberately missing downstream inputs")
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({key:report[key] for key in ("status","checks_passed","source_unchanged","hia_compiler_invocations","c_compiler_invocations","native_library_calls")},sort_keys=True))
raise SystemExit(0 if report["status"]=="PASS" else 1)
