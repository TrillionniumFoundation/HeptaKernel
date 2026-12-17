#!/usr/bin/env python3
"""Read fixed completed Actions artifacts; export original archive bytes only."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
CONFIG = "validation/completed-ci-recovery-8180/fixed-inputs.json"
REPO = "TrillionniumFoundation/HeptaKernel"
API = "https://api.github.com/repos/" + REPO + "/"
MIB = 1024 * 1024
def need(value, message):
    if not value:
        raise RuntimeError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def save(path, raw):
    with path.open("xb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    need(path.read_bytes()==raw, "saved full original readback")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
def get_api(suffix, token):
    need(re.fullmatch(r"actions/(?:artifacts/\d+|runs/\d+|jobs/\d+)", suffix), "fixed API resource")
    request=urllib.request.Request(API+suffix,headers={
        "Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
        "X-GitHub-Api-Version":"2022-11-28"})
    with urllib.request.build_opener(NoRedirect).open(request,timeout=30) as response:
        raw=response.read(2*MIB+1)
    need(len(raw)<=2*MIB, "bounded API metadata")
    return raw
def main():
    os.umask(0o077)
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize, "isolated unchanged Python")
    need(os.environ.get("GITHUB_REPOSITORY")==REPO
         and os.environ.get("GITHUB_REF")=="refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME")=="push", "development branch only")
    name=os.environ["RECOVERY_MODULE"]
    config_raw=Path(CONFIG).read_bytes()
    need(identity(config_raw)["git_blob"]==os.environ["EXPECTED_CONFIG_GIT_BLOB"], "exact HEAD configuration")
    config=json.loads(config_raw)
    need(config["repository"]==REPO and name in config["artifacts"], "fixed recovery module")
    item=config["artifacts"][name]
    output=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/("heptakernel-completed-ci-recovery-"+name)
    need(not output.exists() and not output.is_symlink(), "fresh recovery output")
    output.mkdir(mode=0o700)
    save(output/"fixed-inputs.json",config_raw)
    token=os.environ.pop("GITHUB_TOKEN")
    need(token and "\n" not in token and "\r" not in token, "Actions read token")
    artifact_raw=get_api("actions/artifacts/"+str(item["artifact_id"]),token)
    run_raw=get_api("actions/runs/"+str(item["run_id"]),token)
    job_raw=get_api("actions/jobs/"+str(item["job_id"]),token)
    for filename,raw in [("api-artifact.json",artifact_raw),("api-run.json",run_raw),("api-job.json",job_raw)]:
        save(output/filename,raw)
    artifact,run,job=map(json.loads,(artifact_raw,run_raw,job_raw))
    need(artifact["id"]==item["artifact_id"] and not artifact["expired"]
         and artifact["size_in_bytes"]==item["zip_bytes"]
         and artifact["digest"]=="sha256:"+item["zip_sha256"], "fixed original artifact metadata")
    need(artifact["workflow_run"]["id"]==run["id"]==item["run_id"]
         and artifact["workflow_run"]["head_sha"]==run["head_sha"]==item["head"], "fixed original head and run")
    need(job["id"]==item["job_id"] and job["run_id"]==item["run_id"]
         and job["status"]==run["status"]=="completed"
         and job["conclusion"]==run["conclusion"]=="success", "completed successful original run and job")
    request=urllib.request.Request(API+"actions/artifacts/"+str(item["artifact_id"])+"/zip",headers={
        "Authorization":"Bearer "+token,"Accept":"application/vnd.github+json"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request,timeout=30):
            raise RuntimeError("expected a single GitHub signed artifact redirect")
    except urllib.error.HTTPError as exc:
        need(exc.code==302, "GitHub artifact redirect status")
        location=exc.headers.get("Location","")
        exc.close()
    parsed=urllib.parse.urlsplit(location)
    need(parsed.scheme=="https" and parsed.hostname is not None and parsed.username is None
         and parsed.password is None and parsed.port in (None,443)
         and (parsed.hostname.endswith(".blob.core.windows.net")
              or parsed.hostname.endswith(".actions.githubusercontent.com")),
         "expected GitHub artifact storage host")
    # Never forward the token to storage or record the signed URL.
    del token,request
    with urllib.request.build_opener(NoRedirect).open(location,timeout=60) as response:
        zip_raw=response.read(40*MIB+1)
    need(len(zip_raw)<=40*MIB, "bounded original ZIP")
    need(len(zip_raw)==item["zip_bytes"]
         and hashlib.sha256(zip_raw).hexdigest()==item["zip_sha256"], "whole fixed original ZIP digest")
    save(output/"original.zip",zip_raw)
    with zipfile.ZipFile(io.BytesIO(zip_raw)) as archive:
        infos=archive.infolist()
        need(len(infos)<=1000 and len({x.filename for x in infos})==len(infos), "bounded unique ZIP names")
        need(sum(x.file_size for x in infos)<=128*MIB, "bounded ZIP declared contents")
        selected=[]
        suffix=item["directory"]+"/evidence.tar.gz"
        for info in infos:
            path=PurePosixPath(info.filename)
            need(not path.is_absolute() and ".." not in path.parts and "\\" not in info.filename
                 and "\0" not in info.filename and not stat.S_ISLNK(info.external_attr>>16),
                 "ordinary safe archive names")
            if info.filename==suffix or info.filename.endswith("/"+suffix):
                selected.append(info)
        need(len(selected)==1, "one original top-level evidence archive")
        member=selected[0]
        need(not member.is_dir() and member.file_size<=12*MIB, "bounded original archive")
        raw=archive.read(member)
    original=identity(raw)
    if item["archive"] is not None:
        need(original==item["archive"], "exact previously logged whole archive")
    need(raw[:3]==b"\x1f\x8b\x08", "original gzip member")
    save(output/"evidence.tar.gz",raw)
    receipt={"schema":"heptakernel.completed-ci-original-archive-recovery.v1",
             "status":"ORIGINAL_SAVED_ARCHIVE_RECOVERED",
             "module":name,"fixed_original":item,"zip":identity(zip_raw),
             "member":member.filename,"archive":original,
             "API_metadata":{n:identity(b) for n,b in [("artifact",artifact_raw),("run",run_raw),("job",job_raw)]},
             "recovery_head":os.environ["GITHUB_SHA"],
             "source_execution":0,"compiler_execution":0,"solver_execution":0,"native_execution":0,
             "original_test_rerun":False,"signed_URL_or_token_recorded":False}
    receipt_raw=json.dumps(receipt,sort_keys=True,indent=2).encode()+b"\n"
    save(output/"recovery.json",receipt_raw)
    for filename,data in [("evidence.tar.gz",raw),("recovery.json",receipt_raw)]:
        encoded=base64.b64encode(data).decode("ascii")
        parts=(len(encoded)+4095)//4096
        print("HEPTAKERNEL_SAVED_ARCHIVE_FILE_V1 "+json.dumps(
            {**identity(data),"name":filename,"encoding":"base64","part_chars":4096,"parts":parts},sort_keys=True),flush=True)
        for i in range(parts):
            print("HEPTAKERNEL_SAVED_ARCHIVE_PART_V1 "+json.dumps(
                {"name":filename,"index":i,"parts":parts,"base64":encoded[i*4096:(i+1)*4096]},sort_keys=True),flush=True)
    print(json.dumps({"module":name,"status":receipt["status"],"archive":original},sort_keys=True),flush=True)
if __name__=="__main__":
    try:
        main()
    except Exception as error:
        # Network exception messages can contain signed URLs. Keep only the type.
        print(json.dumps({"status":"RECOVERY_NOT_COMPLETED","exception_type":type(error).__name__}),file=sys.stderr)
        sys.exit(1)
