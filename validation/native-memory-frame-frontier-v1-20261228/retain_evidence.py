#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete ordinary memory/frame observations and their original byte identities."""
from pathlib import Path
import argparse, hashlib, io, json, stat, subprocess, sys, tarfile
assert __debug__ and not sys.flags.optimize
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_saved import SCHEMA,NAMES,COUNTS,SCOPE,check_package,check_report,identity,read_json,safe

def full(path):
    path=Path(path).resolve()
    return dict(path=str(path),**identity(path))

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runs","source-root","factor-recipe","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();runs,root,output=map(lambda x:x.resolve(),(a.runs,a.source_root,a.output))
    assert not output.exists();output.mkdir(parents=True)
    payload,aliases,originals,sources,external_tools={},{},{},{},{}
    def add(member,path,expected=None):
        member=safe(member);path=Path(path).resolve()
        assert path.is_file() and not path.is_symlink()
        st=path.stat();assert stat.S_ISREG(st.st_mode)
        row=full(path)
        if expected is not None:
            assert row["sha256"]==expected["sha256"]
            if "bytes" in expected:assert row["bytes"]==expected["bytes"]
        if member in payload:
            assert identity(payload[member])==identity(path)
        else:payload[member]=path
        prior=aliases.get(str(path))
        if prior is not None:assert prior["bytes"]==row["bytes"] and prior["sha256"]==row["sha256"]
        else:aliases[str(path)]=dict(member=member,bytes=row["bytes"],sha256=row["sha256"])
        originals[str(path)]=row
        return row
    def external(path,expected=None):
        path=Path(path).resolve()
        if str(path) in aliases:
            row=full(path);old=aliases[str(path)]
            assert identity(path)=={key:old[key] for key in ("bytes","sha256")}
            if expected is not None:
                assert row["sha256"]==expected["sha256"]
                if "bytes" in expected:assert row["bytes"]==expected["bytes"]
            return row
        row=full(path)
        suffix=path.suffix if len(path.suffix)<12 else ".bin"
        return add("external/"+row["sha256"]+suffix,path,expected)
    recipe=read_json(a.factor_recipe.read_bytes())
    assert recipe["schema"]=="heptakernel.exact-gzip-factor.v1" and recipe["exact_original_gzip_reconstructed"]
    assert identity(recipe["original_path"])==recipe["original"]
    assert identity(recipe["reconstructed_path"])==recipe["original"]
    assert identity(recipe["payload_path"])==recipe["payload"]
    original_gzip=Path(recipe["original_path"]).resolve()
    assert original_gzip==runs/"frame-bridge/host/calls.jsonl.gz"
    complete_dirs=[]
    for name in (*NAMES,"acquisition"):
        folder=runs/name;assert folder.is_dir()
        complete_dirs.append(name)
        for path in sorted(folder.rglob("*")):
            assert not path.is_symlink()
            if path.is_dir():continue
            member="runs/"+str(path.relative_to(runs))
            if path==original_gzip:
                row=full(path);originals[str(path)]=row
                aliases[str(path)]=dict(member=member,bytes=row["bytes"],sha256=row["sha256"])
            else:add(member,path)
    add("streams/frame-bridge.calls.jsonl",recipe["payload_path"],recipe["payload"])
    add("streams/frame-bridge.gzip-recipe.json",a.factor_recipe)
    reports={}
    for name in NAMES:
        path=runs/name/"host/report.json";report=read_json(path.read_bytes());check_report(name,report)
        reports[name]=dict(member=f"runs/{name}/host/report.json",**identity(path))
    def source(relative,row,copy_member=None):
        relative=safe(relative);assert row["path"]==str(root/relative)
        actual=full(root/relative);assert actual==row
        member="frozen/"+relative
        add(member,root/relative,row)
        if relative not in sources:sources[relative]=dict(original=row,copies=[member])
        assert sources[relative]["original"]==row
        if copy_member is not None:
            assert identity(payload[copy_member])=={key:row[key] for key in ("bytes","sha256")}
            if copy_member not in sources[relative]["copies"]:sources[relative]["copies"].append(copy_member)
    def tool(row):
        actual=full(row["path"]);assert actual==row
        external_tools[actual["path"]]=actual
    binding=read_json((runs/"acquisition/candidate-binding.json").read_bytes())
    assert binding["status"]=="BOUND"
    for key in ("candidate_report","baseline_report"):
        row=binding[key];external(row["path"],row)
        runtime=read_json(Path(row["path"]).read_bytes())
        for relative,entry in runtime["source_inputs"].items():
            frozen=Path(runtime["output"])/"inputs"/relative
            assert identity(frozen)=={key:entry[key] for key in ("bytes","sha256")}
            source(relative,entry)
        for image in runtime["executable"].values():
            if isinstance(image,dict) and "path" in image and "sha256" in image:
                external(image["path"],image)
    base=read_json(Path(binding["baseline_report"]["path"]).read_bytes())
    for row in binding["candidate_objects"]:
        external(row["path"],row)
        adjacent=Path(row["path"]).with_suffix(".hepta")
        if adjacent.is_file():external(adjacent)
    for subject in binding["subjects"].values():
        external(subject["candidate_source_snapshot"]["path"],subject["candidate_source_snapshot"])
        external(subject["ordinary_graph"]["path"],subject["ordinary_graph"])
    def retained_identity_rows(value):
        if isinstance(value,dict):
            if set(("path","sha256"))<=set(value):
                yield value
            else:
                for child in value.values():yield from retained_identity_rows(child)
        elif isinstance(value,list):
            for child in value:yield from retained_identity_rows(child)
    for name in NAMES:
        host=read_json((runs/name/"host/report.json").read_bytes())
        for relative,row in host["source_inputs"].items():
            source(relative,row,f"runs/{name}/host/inputs/{relative}")
        orchestration=read_json((runs/name/"orchestration.json").read_bytes())
        tool(orchestration["interpreter"])
        for relative,row in orchestration["source_inputs"].items():
            source(relative,row,f"runs/{name}/driver-inputs/{relative}")
        if name!="frame-bridge":
            native=read_json((runs/name/"native/report.json").read_bytes())
            for relative,row in native["source_inputs"].items():
                source(relative,row,f"runs/{name}/native/inputs/{relative}")
            for row in native["compilers"].values():tool(row)
            for row in host["tools"].values():tool(row)
            for old in native["predecessor"]["providers"].values():
                external(old["object"]["path"],old["object"])
                external(old["source"]["path"],old["source"])
            if name=="memory-admit":
                old_id=native["predecessor"]["provider_report"]
                external(old_id["path"],old_id)
                old=read_json(Path(old_id["path"]).read_bytes())
                external(old["shared_library"]["path"],old["shared_library"])
                for row in old["gate_files"].values():external(row["path"],row)
                for row in old["tools"].values():tool(row)
        else:
            for row in retained_identity_rows(host["native_frame_bridge"]):
                external(row["path"],row)
            for path,digest in zip(base["native"]["ordinary_graph"]["object_paths"],
                                   base["native"]["ordinary_graph"]["object_sha256"],strict=True):
                external(path,dict(sha256=digest))
    scripts={}
    here=Path(__file__).resolve().parent
    for name in ("run_original.py","bind_candidate.py","gzip_stream_factor.py","retain_evidence.py","verify_saved.py"):
        row=add("readers/"+name,here/name)
        scripts[name]=dict(member="readers/"+name,**identity(here/name))
    package=dict(schema=SCHEMA,source_root=str(root),run_root=str(runs),
        checkout_head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),
        old_tests_or_gates_changed=False,reports=reports,source_files=len(sources),scripts=scripts,
        trace_calls=COUNTS,trace_records=7820,direct_provider_calls=51,total_original_hia_entries=7871,
        real_coordinator_or_frame_calls=7290,controlled_coordinator_calls=530,new_native_calls=0,new_compilations=0,
        external_tools=external_tools,complete_compiler_payload_duplicated=False,
        compiler_qualification="Original locked compiler/profile checks passed in the original CLIs; complete qualification receipts remain in the original reports.",
        complete_original_directories=complete_dirs,
        factored_gzip=dict(original_member="runs/frame-bridge/host/calls.jsonl.gz",
            payload="streams/frame-bridge.calls.jsonl",recipe="streams/frame-bridge.gzip-recipe.json",
            original=recipe["original"],payload_identity=recipe["payload"],
            preservation="Entire original gzip is exactly reconstructible; no observation or field is omitted."),
        baseline_retention="Both runtime reports, all 102 complete candidate objects, tested ordinary libraries, source closure and image identities/bytes; not every intermediate baseline build directory.",
        canary_scope="memory-admit retains full guarded allocations. memory-start and frame retain payloads; canary preservation there is an original runtime assertion.",
        scope=SCOPE)
    check_package(package)
    generated={
        "PACKAGE.json":package,
        "SOURCE_BINDINGS.json":dict(schema=SCHEMA+".sources",source_root=str(root),files=sources),
        "PATH_BINDINGS.json":dict(schema=SCHEMA+".paths",files=aliases)}
    for name,value in generated.items():
        path=output/name;path.write_bytes(encoded(value));payload[name]=path
    manifest=dict(schema=SCHEMA+".manifest",files={name:dict(**identity(path),mode=0o644) for name,path in sorted(payload.items())},
        exact_gzip_derived_members=["runs/frame-bridge/host/calls.jsonl.gz"])
    manifest_path=output/"MANIFEST.json";manifest_path.write_bytes(encoded(manifest));payload["MANIFEST.json"]=manifest_path
    archive=output/"raw-evidence.tar.xz"
    print(json.dumps(dict(stage="ARCHIVING",members=len(payload),source_files=len(sources),
        uncompressed_file_bytes=sum(identity(path)["bytes"] for path in payload.values())),sort_keys=True),flush=True)
    with tarfile.open(archive,"x:xz",format=tarfile.PAX_FORMAT,preset=6) as stream:
        for name,path in sorted(payload.items()):
            info=tarfile.TarInfo(name);info.size=path.stat().st_size
            info.mode,info.uid,info.gid,info.mtime=0o644,0,0,0;info.uname=info.gname=""
            with path.open("rb") as incoming:stream.addfile(info,incoming)
    for path,row in originals.items():assert full(path)==row,("original changed",path)
    for path,row in external_tools.items():assert full(path)==row
    receipt=dict(schema=SCHEMA+".pack",status="PACKED",archive=full(archive),members=len(payload),
        uncompressed_file_bytes=sum(row["bytes"] for row in manifest["files"].values())+manifest_path.stat().st_size,
        source_files=len(sources),original_paths=len(aliases),external_tools=len(external_tools),
        original_directories_complete_and_exactly_restorable=True,original_inputs_reread=True,
        original_frame_gzip=recipe["original"],frame_trace_payload=recipe["payload"],
        native_calls_added_by_packaging=0,guest_executions=0,privileged_executions=0,
        default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance="HOLD")
    with (output/"pack-report.json").open("xb") as target:target.write(encoded(receipt))
    print(json.dumps(receipt,sort_keys=True),flush=True)

if __name__=="__main__":main()
