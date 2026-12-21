#!/usr/bin/env python3
"""Verify retained owned-fstat R2 and R1-history evidence bytes without execution."""
import argparse,hashlib,importlib.util,json
from pathlib import Path
import tarfile
spec=importlib.util.spec_from_file_location("fresh_evidence_bytes",Path(__file__).with_name("fresh_archive_byte_verifier.py"))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
require,same,parse=v.require,v.same_identity,v.parse
SCHEMA="heptakernel.current102-owned-fstat-r2-evidence.v1"

def member(path):
    require(Path(path).is_absolute(),"Expected original absolute path")
    return "payload/"+path.lstrip("/")

def read_member(archive,name):
    with tarfile.open(archive,mode="r|xz") as tar:
        for item in tar:
            if item.name==name:
                require(item.isfile(),"Expected regular metadata member")
                return tar.extractfile(item).read()
    raise ValueError("Missing metadata member: "+name)

def verify(archive,archive_sha,manifest_sha,fresh_archive=None,compilers13=None,qualified_tools=None):
    before=v.digest(archive);require(before["sha256"]==archive_sha,"Archive identity differs")
    raw=read_member(archive,"manifest.json")
    require(hashlib.sha256(raw).hexdigest()==manifest_sha,"Manifest identity differs")
    m=parse(raw)
    require(m["schema"]==SCHEMA and m["status"]=="CAPTURED","Unsupported manifest")
    require(m["fresh_guest_executions"]==m["fresh_compiler_invocations"]==0 and
        m["runtime_qualified"] is False and m["default_runtime_integrated"] is False and
        m["owned_getcwd_semantics_qualified"] is False and m["full_linux_acceptance"]=="HOLD","Scope differs")
    rows={member(p):row for p,row in m["payload"].items()}
    rows["manifest.json"]=dict(bytes=len(raw),sha256=manifest_sha,mode=0o644)
    result=v.read_archive(archive,rows,before)
    fresh_raw=read_member(archive,member(m["external_fresh_manifest"]["path"]))
    same(dict(bytes=len(fresh_raw),sha256=hashlib.sha256(fresh_raw).hexdigest()),m["external_fresh_manifest"],"Fresh manifest")
    fresh=parse(fresh_raw)
    require(fresh["schema"]=="heptakernel.owned-getcwd-current-source-transport-archive.v1" and
        fresh["status"]=="CAPTURED","External fresh manifest differs")
    require(set(m["source_versions"])=={"r1","r2"},"Source version domains differ")
    distinct={}
    for version,source in m["source_versions"].items():
        require(source["logical_origin"]==version and len(source["inputs"])==606,"Source domain differs")
        require(source["live_current_identity_required"] is (version=="r2"),"Historical source currentness differs")
        for name,row in source["inputs"].items():
            require(row["path"]==m["source_root"]+"/"+name,"Logical source path differs")
            snapshot=source["snapshots"][name]
            require(snapshot["path"]==m["cohorts"][version]["output"]+"/inputs/source/"+name,"Snapshot path differs")
            same(m["payload"][snapshot["path"]],row,"Versioned source snapshot")
            same(snapshot,row,"Versioned source identity")
            if version=="r2":
                same(m["payload"][row["path"]],row,"Current R2 source")
            key=(row["path"],row["bytes"],row["sha256"])
            distinct.setdefault(key,set()).add(version)
    require(len(distinct)==608 and len(m["changed_source_paths"])==2,"Source version count differs")
    for prior in m["prior_source_backups"]:
        name=prior["source_name"]
        same(m["payload"][prior["backup"]["path"]],m["source_versions"]["r1"]["inputs"][name],"Prior source backup")
        same(prior["original"],m["source_versions"]["r1"]["inputs"][name],"Prior source logical identity")
    require(len(m["prior_source_backups"])==3,"Prior source inventory differs")
    sections={(x["path"],x["bytes"],x["sha256"]) for x in fresh["metadata_section_receipts"]}
    indexes=dict(payload=m["payload"],external_fresh=fresh["groups"]["evidence"],
        external_tools=fresh["groups"]["external_tools"],host_requirement=m["host_requirements"])
    for item in m["typed_receipt_bindings"]:
        row,kind=item["receipt"],item["kind"];key=(row["path"],row["bytes"],row["sha256"])
        if kind=="versioned_source":
            require(set(item["version_bindings"])==distinct[key],"Typed source domains differ")
            for version,binding in item["version_bindings"].items():
                name=binding["source_name"];source=m["source_versions"][version]
                same(source["inputs"][name],row,"Logical source receipt")
                same(source["snapshots"][name],row,"Historical snapshot identity")
                require(binding["archive_member"]==member(source["snapshots"][name]["path"]),"Source archive member differs")
        elif kind=="elf_metadata_section":
            require(key in sections and row["path"] in fresh["groups"]["evidence"],"Unbound ELF metadata section")
        else:
            require(kind in indexes and row["path"] in indexes[kind],"Unbound typed receipt")
            same(indexes[kind][row["path"]],row,"Typed receipt binding")
    require(len(m["typed_receipt_bindings"])==1172,"Typed receipt inventory differs")
    r1,r2=m["cohorts"]["r1"],m["cohorts"]["r2"]
    require(r1["status"]=="FAIL" and r1["qualified"] is False and len(r1["cases"])==2 and
        r1["case_bindings_completed"]==1 and r1["saved_replay_claimed"] is False,"R1 history scope differs")
    require(r2["status"]=="PASS" and r2["qualified"] is True and len(r2["cases"])==4 and
        r2["case_bindings_completed"]==4 and r2["saved_replay_claimed"] is True,"R2 cohort differs")
    require([x["case"]["name"] for x in r1["cases"]]==["pc-a","pc-b"],"R1 retained case inventory differs")
    require([x["case"]["name"] for x in r2["cases"]]==["pc-a","pc-b","q35-a","q35-b"],"R2 case inventory differs")
    for cohort in (r1,r2):
        same(m["payload"][cohort["report"]["path"]],cohort["report"],"Cohort report")
        for case in cohort["cases"]:
            require(case["status"]=="PASS" and case["qemu_returncode"]==0,"Retained original case differs")
            same(m["payload"][case["report"]["path"]],case["report"],"Case report")
    require(sum(x["actual_syscalls"] for x in r2["cases"])==140 and
        sum(x["completed_returns"] for x in r2["cases"])==140 and
        sum(x["fstat_calls"] for x in r2["cases"])==70 and
        sum(x["native_copied_bytes"] for x in r2["cases"])==3324,"R2 totals differ")
    require(set(fresh["external_tool_archives"])=={"compilers13","qualified_tools"},"Tool archives differ")
    covered=set()
    for name,entry in fresh["external_tool_archives"].items():
        same(entry["archive"],m["external_archives"][name]["archive"],"External archive identity")
        require(len(entry["members"])==m["external_archives"][name]["complete_member_count"],"Tool member count differs")
        for archive_member,required in entry["required_members"].items():
            require(archive_member in entry["members"],"Missing required tool member")
            destination=required["destination"]
            require(destination in fresh["groups"]["external_tools"],"Missing tool destination")
            for k in ("bytes","sha256","mode"):
                require(required[k]==entry["members"][archive_member][k]==fresh["groups"]["external_tools"][destination][k],
                    "Tool destination identity differs")
            covered.add(destination)
    require(covered==set(fresh["groups"]["external_tools"]),"External tool mapping incomplete")
    for row in m["qemu_required_files"].values():
        same(fresh["groups"]["external_tools"][row["path"]],row,"Fixed QEMU dependency")
    external={}
    if fresh_archive is not None:
        entry=m["external_archives"]["fresh_current102"]
        erows={member(p):row for p,row in fresh["groups"]["evidence"].items()}
        erows["manifest.json"]=dict(bytes=len(fresh_raw),sha256=hashlib.sha256(fresh_raw).hexdigest(),mode=0o644)
        checked=v.read_archive(fresh_archive,erows,entry["archive"])
        require(checked["tar_bytes"]==entry["tar_bytes"] and checked["tar_sha256"]==entry["tar_sha256"],"Fresh tar stream differs")
        external["fresh_current102"]=checked
    tools=dict(compilers13=compilers13,qualified_tools=qualified_tools)
    require(all(x is None for x in tools.values()) or all(x is not None for x in tools.values()),"Supply both tool archives")
    for name,path in tools.items():
        if path is not None:
            entry=fresh["external_tool_archives"][name];checked=v.read_archive(path,entry["members"],entry["archive"])
            require(checked["tar_bytes"]==entry["tar_bytes"] and checked["tar_sha256"]==entry["tar_sha256"],"Tool tar stream differs")
            external[name]=checked
    same(v.digest(archive),before,"Archive changed")
    result.update(schema=SCHEMA+".readback",artifact_identity_only=True,typed_receipts=1172,
        source_versions=dict(r1=606,r2=606),distinct_source_identities=608,changed_source_paths=2,
        historical_failed_case_count=2,qualified_r2_case_count=4,
        external_manifest_bindings_checked=True,external_archives=external,
        fresh_compiler_invocations=0,fresh_guest_executions=0,native_oracle_reexecuted=False,
        fstat_oracle_reexecuted=False,self_contained_execution_environment=False,full_linux_acceptance="HOLD")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--expected-archive-sha256",required=True)
    p.add_argument("--expected-manifest-sha256",required=True);p.add_argument("--fresh-archive",type=Path)
    p.add_argument("--compilers13",type=Path);p.add_argument("--qualified-tools",type=Path)
    a=p.parse_args()
    print(json.dumps(verify(a.archive,a.expected_archive_sha256,a.expected_manifest_sha256,
        a.fresh_archive,a.compilers13,a.qualified_tools),sort_keys=True))
if __name__=="__main__":main()
