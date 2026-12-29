#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the pinned ordinary capture reuse observations and replay without native execution."""
from __future__ import annotations
import argparse,base64,gzip,hashlib,json,subprocess,sys
from pathlib import Path
EXPECTED_SHA256="2e1129ff8c9120c3c337425847f58ff9b76fcf8e46dbffed47315025b6dc7f78"
EXPECTED_BYTES=1921745
def require(ok,message):
    if not ok:raise AssertionError(message)
def digest(data):return hashlib.sha256(data).hexdigest()
def main():
    require(__debug__ and not sys.flags.optimize,"Assertions required")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args();source=args.report.resolve();raw=source.read_bytes()
    require(len(raw)==EXPECTED_BYTES and digest(raw)==EXPECTED_SHA256,"exact published observation report")
    data=gzip.decompress(raw);require(len(data)<=128*1024*1024,"bounded report")
    report=json.loads(data)
    require(report["schema"]=="heptakernel.exec-capture-workspace-reuse.v1" and report["status"]=="PASS","report scope")
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    frozen=out/"frozen";frozen.mkdir();seen=set();restored=[]
    for row in report["dependencies"]:
        payload=base64.b64decode(row["data"]["base64"],validate=True)
        require(len(payload)==row["data"]["bytes"]==row["identity"]["bytes"],"dependency length")
        require(digest(payload)==row["data"]["sha256"]==row["identity"]["sha256"],"dependency digest")
        rel=row["repository_relative"]
        if rel is None:continue
        path=Path(rel)
        require(not path.is_absolute() and ".." not in path.parts and rel not in seen,"unique confined path")
        seen.add(rel);destination=frozen/path
        destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(payload)
        require(destination.read_bytes()==payload,"complete restored source")
        restored.append(dict(path=rel,bytes=len(payload),sha256=digest(payload)))
    reader=frozen/"tests/test_disk_init_exec_capture_workspace_reuse_v1.py"
    require(reader.is_file(),"frozen saved reader")
    command=[sys.executable,"-I","-S","-B",str(reader),"--replay-report",str(source),
        "--output",str(out/"replay")]
    with (out/"stdout.log").open("wb") as so,(out/"stderr.log").open("wb") as se:
        call=subprocess.run(command,cwd=frozen,stdout=so,stderr=se,check=False)
    result=dict(schema="heptakernel.exec-capture-workspace-reuse-portable.v1",status="FAIL",
        report_sha256=EXPECTED_SHA256,report_bytes=EXPECTED_BYTES,reader_exit_code=call.returncode,
        restored_sources=restored,orchestrator_reader_subprocesses=1,new_native_calls=0,
        guest_executions=0,new_compilations=0,runtime_qualified=False,default_runtime_adopted=False)
    try:
        require(call.returncode==0,"saved reader exit")
        replay=json.loads((out/"replay/report.json").read_bytes())
        require(replay["status"]=="PASS" and replay["new_native_calls"]==replay["target_library_loads"]==0,"saved-only replay")
        result["replay"]=replay;result["status"]="PASS"
    finally:
        (out/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:v for k,v in result.items() if k not in {"restored_sources","replay"}}
            |{"restored_source_count":len(restored)},sort_keys=True),flush=True)
if __name__=="__main__":main()
