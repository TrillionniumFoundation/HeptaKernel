#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore exact106 component archives; verify every member without execution."""
import argparse,base64,hashlib,io,json,tarfile
from pathlib import Path,PurePosixPath
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def relative(path):
    p=PurePosixPath(path)
    assert not p.is_absolute() and p.parts and ".." not in p.parts
    return p
def restore(evidence,output):
    evidence=Path(evidence).resolve();output=Path(output).resolve()
    index=json.loads((evidence/"transport-index.json").read_bytes())
    assert index["schema"]=="heptakernel.fionbio106-complete-artifact-transport.v1"
    assert not output.is_relative_to(evidence) and not evidence.is_relative_to(output)
    assert not output.exists()
    for spec in index["files"]:
        assert not output.is_relative_to(Path(spec["path"]).parent)
    names={"archive":"binding-artifacts.tar.gz","artifact_manifest":"binding-artifact-manifest.json",
        "report":"binding-report.json","stack_failed_archive":"stack-failed-artifacts.tar.gz",
        "stack_passed_archive":"stack-passed-artifacts.tar.gz"}
    assert {s["kind"] for s in index["files"]}==set(names)
    assert len(index["files"])==len(names)
    payloads={};files={}
    for spec in index["files"]:
        result=bytearray();offset=0
        assert spec["bytes"]>0 and spec["chunks"]
        for part in spec["chunks"]:
            path=evidence/relative(part["evidence_path"])
            assert path.resolve().is_relative_to(evidence)
            raw=path.read_bytes();assert git_blob(raw)==part["git_blob_sha1"]
            row=json.loads(raw)
            assert row["path"]==spec["path"] and row["version"]==spec["version"]
            assert row["size"]==spec["bytes"]
            assert row["offset"]==part["offset"]==offset
            data=base64.b64decode(row["data_base64"],validate=True)
            assert len(data)==part["bytes"]==row["next_offset"]-offset
            assert sha(data)==row["chunk_sha256"]==part["sha256"]
            result.extend(data);offset+=len(data)
        data=bytes(result)
        assert len(data)==spec["bytes"] and sha(data)==spec["sha256"]
        payloads[spec["kind"]]=data
        files[spec["kind"]]=dict(filename=names[spec["kind"]],bytes=len(data),sha256=sha(data))
    archives=[]
    for spec in index["archives"]:
        data=payloads[spec["kind"]]
        with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as tar:
            members=tar.getmembers();member_names=[m.name for m in members]
            assert len(member_names)==len(set(member_names))==spec["files"]+1
            assert all(m.isfile() for m in members)
            for name in member_names:relative(name)
            manifest_raw=tar.extractfile("artifact-manifest.json").read()
            assert len(manifest_raw)==spec["manifest"]["bytes"]
            assert sha(manifest_raw)==spec["manifest"]["sha256"]
            if spec["kind"]=="archive":assert manifest_raw==payloads["artifact_manifest"]
            manifest=json.loads(manifest_raw)
            assert len(manifest["files"])==spec["files"]
            assert set(member_names)==set(manifest["files"])|{"artifact-manifest.json"}
            total=len(manifest_raw)
            for name,row in manifest["files"].items():
                raw=tar.extractfile(name).read()
                assert len(raw)==tar.getmember(name).size==row["bytes"]
                assert sha(raw)==row["sha256"],name
                total+=len(raw)
            if spec["kind"]=="archive":assert tar.extractfile("output/report.json").read()==payloads["report"]
            archives.append(dict(kind=spec["kind"],members=len(members),all_member_bytes=total))
    output.mkdir(parents=True,exist_ok=False)
    for kind,raw in payloads.items():
        path=output/names[kind];path.write_bytes(raw)
        assert path.read_bytes()==raw
    return dict(status="RESTORED_AND_HASH_VERIFIED",files=files,archives=archives,
        new_native_compilations=0,new_native_calls=0,new_guest_executions=0,
        runtime_qualified=False,full_linux_acceptance="HOLD")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence-dir",type=Path,required=True)
    p.add_argument("--output-dir",type=Path,required=True)
    a=p.parse_args();print(json.dumps(restore(a.evidence_dir,a.output_dir),sort_keys=True))
if __name__=="__main__":main()
