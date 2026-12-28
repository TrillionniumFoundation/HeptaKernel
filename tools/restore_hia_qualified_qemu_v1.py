#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the exact published QEMU 10.0.13 runtime without installing packages.

The complete pinned three-part archive is admitted before any destination is
created. Only its 171 runtime files are written. Verification rechecks every
archive member and every runtime file and executes no QEMU, guest or compiler.
"""
from __future__ import annotations
import argparse,contextlib,hashlib,io,json,os,re,stat,subprocess,sys,tarfile,time
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualified QEMU restoration requires assertions")
ROOT=Path(__file__).resolve().parents[1]
CAPSULE=ROOT/"validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2"
SCHEMA="heptakernel.hia-qualified-qemu-restoration.v1"
PREFIX="payload/r2/qualified-qemu/runtime/"
PARTS=((9000000,"68be296ee22fe5518f103cefd4d02b8c2784789bc130bddf668e3283ce8f8fc5"),
       (9000000,"4a8e2d08aac247c5cf61343092c58e44fbd161bcd379653d1e7ee79bd6830475"),
       (6656740,"e68d39f9975909c50272395ad54aad0370a849b69570841c78157908355355ad"))
ARCHIVE_SHA="5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e"
MANIFEST_SHA="8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb"
RUNTIME_MANIFEST_SHA="05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24"
WRAPPER_SHA="ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
BINARY_SHA="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
QUALIFIER_SHA="abc2e3e32dc105d1680cafe024e161ab1a8a4d6f99cea74bce1c9bbc907a0d9d"
VERSION="QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)"
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def pairs(items):
    out={}
    for key,value in items:
        assert key not in out,("duplicate JSON key",key)
        out[key]=value
    return out

def parse(raw):
    return json.loads(raw,object_pairs_hook=pairs)

def safe(name):
    assert type(name) is str and name and "\\" not in name and "\0" not in name
    path=PurePosixPath(name)
    assert not path.is_absolute() and str(path)==name
    assert all(part not in ("",".","..") for part in path.parts)
    return path

def read_regular(path,expected=None):
    path=Path(path)
    assert path.is_absolute() and path==path.resolve(strict=True),"canonical regular path required"
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        before=os.fstat(f.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
        if expected is not None:assert before.st_size==expected["bytes"]
        raw=f.read();after=os.fstat(f.fileno())
    fields=("st_dev","st_ino","st_size","st_mode","st_mtime_ns","st_ctime_ns")
    assert all(getattr(before,key)==getattr(after,key) for key in fields)
    assert len(raw)==before.st_size
    row=dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(before.st_mode))
    if expected is not None:
        assert row["sha256"]==expected["sha256"]
        if "mode" in expected:assert row["mode"]==expected["mode"]
    return raw,row

def identity(path):
    return read_regular(path)[1]

def save(path,value):
    with Path(path).open("x") as f:
        f.write(json.dumps(value,sort_keys=True,indent=2)+"\n")

def archive_members(raw,expected):
    seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r|xz") as archive:
        for member in archive:
            safe(member.name)
            assert member.name in expected and member.name not in seen
            assert member.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not member.issparse()
            row=expected[member.name]
            assert member.size==row["bytes"] and member.mode==row["mode"]
            stream=archive.extractfile(member);digest=hashlib.sha256();count=0
            assert stream is not None
            while True:
                block=stream.read(1048576)
                if not block:break
                count+=len(block);digest.update(block)
            assert count==member.size and digest.hexdigest()==row["sha256"]
            seen.add(member.name);total+=count
    assert seen==set(expected) and len(seen)==1504 and total==1122304460+525465
    return dict(archive_bytes=len(raw),archive_sha256=sha(raw),members=len(seen),
        payload_files=1503,payload_bytes=1122304460,embedded_manifest_bytes=525465,
        all_member_bytes_sizes_modes_verified=True)

def capsule():
    manifest_raw,manifest_identity=read_regular(CAPSULE/"manifest.json",
        dict(bytes=525465,sha256=MANIFEST_SHA))
    manifest=parse(manifest_raw)
    assert manifest["schema"]=="heptakernel.native-ext2-dir-fd-owner-guest-raw.v1"
    rows=manifest["files"]
    assert manifest["file_count"]==len(rows)==1503 and manifest["payload_bytes"]==1122304460
    assert sum(row["bytes"] for row in rows.values())==1122304460
    for name,row in rows.items():
        safe(name)
        assert type(row["bytes"]) is int and 0<=row["bytes"]<=1122304460
        assert type(row["mode"]) is int and 0<=row["mode"]<=0o777
        assert re.fullmatch("[0-9a-f]{64}",row["sha256"])
    parts=[];identities=[]
    for index,(size,digest) in enumerate(PARTS):
        raw,row=read_regular(CAPSULE/("raw-evidence.tar.xz.part-"+str(index).zfill(2)),
            dict(bytes=size,sha256=digest))
        parts.append(raw);identities.append(row)
    raw=b"".join(parts)
    assert len(raw)==24656740 and sha(raw)==ARCHIVE_SHA
    expected=dict(rows)
    assert "manifest.json" not in expected
    expected["manifest.json"]=dict(bytes=525465,sha256=MANIFEST_SHA,mode=0o644)
    audit=archive_members(raw,expected)
    selected={name[len(PREFIX):]:dict(bytes=row["bytes"],sha256=row["sha256"],mode=row["mode"])
        for name,row in rows.items() if name.startswith(PREFIX)}
    for name in selected:safe(name)
    assert len(selected)==171 and sum(row["bytes"] for row in selected.values())==86022181
    assert selected["manifest.json"]["sha256"]==RUNTIME_MANIFEST_SHA
    assert selected["run-qemu"]["sha256"]==WRAPPER_SHA
    assert selected["usr/bin/qemu-system-x86_64"]["sha256"]==BINARY_SHA
    return raw,selected,dict(**audit,manifest=manifest_identity,parts=identities,
        selected_prefix=PREFIX,runtime_files=171,runtime_bytes=86022181)

def write_member(root_fd,name,raw,mode):
    current=os.dup(root_fd)
    try:
        parts=safe(name).parts
        for part in parts[:-1]:
            try:os.mkdir(part,0o700,dir_fd=current)
            except FileExistsError:pass
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
            os.close(current);current=child
        fd=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=current)
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fchmod(f.fileno(),mode)
    finally:os.close(current)

def check_tree(runtime,selected):
    assert runtime.is_dir() and runtime==runtime.resolve(strict=True)
    actual=set();dirs=set();wanted_dirs=set()
    for name in selected:
        p=safe(name).parent
        while str(p)!=".":
            wanted_dirs.add(str(p));p=p.parent
    for path in runtime.rglob("*"):
        mode=path.lstat().st_mode;name=path.relative_to(runtime).as_posix()
        if stat.S_ISDIR(mode):dirs.add(name)
        else:
            assert stat.S_ISREG(mode),("special runtime entry",name)
            actual.add(name)
    assert actual==set(selected) and dirs==wanted_dirs,"exact runtime inventory"
    for name,row in selected.items():read_regular(runtime/name,row)

def original_qualification(runtime):
    original=ROOT/"tests/test_x86_ext2_dir_emit.py"
    read_regular(original,dict(bytes=28922,sha256=QUALIFIER_SHA))
    sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
    import test_x86_ext2_dir_emit as retained
    assert Path(retained.__file__).resolve()==original
    result=retained.qemu_qualification(runtime/"run-qemu",runtime/"usr/bin/qemu-system-x86_64")
    read_regular(original,dict(bytes=28922,sha256=QUALIFIER_SHA))
    return result

def source_inputs():
    paths={Path(__file__).resolve()}
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return {str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}

def runtime_snapshot(runtime,selected):
    check_tree(runtime,selected)
    qualification=original_qualification(runtime)
    check_tree(runtime,selected)
    return qualification

def command(output,name,argv):
    began=time.monotonic_ns()
    environment={key:value for key,value in os.environ.items() if not key.startswith("LD_")}
    result=subprocess.run(list(map(str,argv)),cwd=output,env=environment,
        capture_output=True,timeout=45)
    for suffix,raw in (("stdout",result.stdout),("stderr",result.stderr)):
        path=output/(name+"."+suffix)
        with path.open("xb") as f:f.write(raw)
    row=dict(argv=list(map(str,argv)),cwd=str(output),exit=result.returncode,
        started_monotonic_ns=began,finished_monotonic_ns=time.monotonic_ns(),
        stdout=identity(output/(name+".stdout")),stderr=identity(output/(name+".stderr")),
        environment_policy="inherited environment with all LD_* keys removed")
    assert result.returncode==0 and not result.stderr,("qualified runtime command",row)
    return result.stdout,row

def loader_argv(runtime):
    raw=read_regular(runtime/"manifest.json",dict(bytes=69012,sha256=RUNTIME_MANIFEST_SHA))[0]
    data=parse(raw)
    for name in [data["loader"],data["binary"],*data["library_directories"]]:safe(name)
    return [str(runtime/data["loader"]),"--inhibit-cache","--library-path",
        ":".join(str(runtime/name) for name in data["library_directories"]),
        "--list",str(runtime/data["binary"])]

def loaded_paths(raw,runtime,selected):
    results=[]
    for line in raw.decode().splitlines():
        stripped=line.strip()
        if not stripped:continue
        if stripped.startswith("linux-vdso.so.1 "):
            assert re.fullmatch(r"linux-vdso\.so\.1 \(0x[0-9a-f]+\)",stripped)
            continue
        match=re.fullmatch(r".+? => (/.+?) \(0x[0-9a-f]+\)",stripped)
        if match is None:
            match=re.fullmatch(r"(/.+?) \(0x[0-9a-f]+\)",stripped)
        assert match is not None,("loader output",stripped)
        path=Path(match.group(1))
        assert path.is_relative_to(runtime) and path==path.resolve(strict=True)
        name=path.relative_to(runtime).as_posix()
        assert name in selected
        results.append(identity(path))
    assert len(results)==50 and len({r["path"] for r in results})==50
    return results

def check_sources(expected):
    assert source_inputs()==expected
    for name,row in expected.items():assert identity(ROOT/name)==row

def restore(output):
    output=Path(output)
    assert output.is_absolute() and output==output.resolve()
    assert output!=ROOT and ROOT not in output.parents and not os.path.lexists(output)
    restorer_before=identity(Path(__file__).resolve())
    raw,selected,admission=capsule()
    assert identity(Path(__file__).resolve())==restorer_before,"restorer changed during capsule admission"
    output.mkdir(parents=True,exist_ok=False)
    runtime=output/"runtime";runtime.mkdir()
    fd=os.open(runtime,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r|xz") as archive:
            for member in archive:
                if member.name.startswith(PREFIX):
                    name=member.name[len(PREFIX):];safe(name)
                    assert name in selected
                    content=archive.extractfile(member).read()
                    assert len(content)==selected[name]["bytes"] and sha(content)==selected[name]["sha256"]
                    write_member(fd,name,content,selected[name]["mode"])
    finally:os.close(fd)
    before=runtime_snapshot(runtime,selected)
    sources=source_inputs()
    loader_raw,loader=command(output,"captured-loader-list",loader_argv(runtime))
    libraries=loaded_paths(loader_raw,runtime,selected)
    version_raw,version=command(output,"qemu-version",[runtime/"run-qemu","--version"])
    assert version_raw.decode().splitlines()[0]==VERSION
    assert runtime_snapshot(runtime,selected)==before
    check_sources(sources)
    assert identity(Path(__file__).resolve())==restorer_before,"restorer changed during restoration"
    report=dict(schema=SCHEMA,status="RESTORED_QUALIFIED",output=str(output),
        runtime=str(runtime),capsule=admission,restorer=restorer_before,
        source_inputs=sources,runtime_qualification=before,runtime_files=selected,
        loader_list=loader,loaded_libraries=libraries,qemu_version=version,version=version_raw.decode(),
        qemu=identity(runtime/"run-qemu"),qemu_binary=identity(runtime/"usr/bin/qemu-system-x86_64"),
        runtime_manifest=identity(runtime/"manifest.json"),selected_files=171,selected_bytes=86022181,
        original_runtime_bytes_preserved=True,original_launcher_and_manifest_preserved=True,
        runtime_reread_after_version=True,non_runtime_payload_written=False,
        source_capsule_reports_rewritten=False,global_package_installations=0,
        qemu_version_invocations=1,captured_loader_invocations=1,new_guest_executions=0,
        new_machine_initializations=0,new_hia_compiler_invocations=0,full_linux_acceptance="HOLD")
    save(output/"report.json",report)
    return report

def verify(output):
    output=Path(output)
    assert output.is_absolute() and output==output.resolve(strict=True) and output.is_dir()
    assert output!=ROOT and ROOT not in output.parents
    raw,selected,admission=capsule()
    report_raw,report_identity=read_regular(output/"report.json")
    report=parse(report_raw)
    assert report["schema"]==SCHEMA and report["status"]=="RESTORED_QUALIFIED"
    assert report["output"]==str(output) and report["runtime"]==str(output/"runtime")
    assert report["capsule"]==admission and report["runtime_files"]==selected
    assert report["restorer"]==identity(Path(__file__).resolve())
    for name,row in report["source_inputs"].items():
        safe(name);assert identity(ROOT/name)==row
    runtime=output/"runtime"
    observed=runtime_snapshot(runtime,selected)
    assert report["runtime_qualification"]==observed
    check_sources(report["source_inputs"])
    for key,name in (("qemu","run-qemu"),("qemu_binary","usr/bin/qemu-system-x86_64"),
                     ("runtime_manifest","manifest.json")):
        assert report[key]==identity(runtime/name)
    assert report["selected_files"]==171 and report["selected_bytes"]==86022181
    for key in ("original_runtime_bytes_preserved","original_launcher_and_manifest_preserved",
                "runtime_reread_after_version"):
        assert report[key] is True
    for key in ("non_runtime_payload_written","source_capsule_reports_rewritten"):
        assert report[key] is False
    assert report["qemu_version_invocations"]==report["captured_loader_invocations"]==1
    assert all(report[key]==0 for key in ("global_package_installations","new_guest_executions",
        "new_machine_initializations","new_hia_compiler_invocations"))
    allowed={"runtime","report.json","captured-loader-list.stdout","captured-loader-list.stderr",
        "qemu-version.stdout","qemu-version.stderr"}
    assert {p.name for p in output.iterdir()}==allowed
    for key,name,argv in (("loader_list","captured-loader-list",loader_argv(runtime)),
                        ("qemu_version","qemu-version",[str(runtime/"run-qemu"),"--version"])):
        row=report[key]
        assert row["argv"]==argv and row["cwd"]==str(output) and row["exit"]==0
        assert row["started_monotonic_ns"]<row["finished_monotonic_ns"]
        assert row["environment_policy"]=="inherited environment with all LD_* keys removed"
        for suffix in ("stdout","stderr"):
            assert row[suffix]==identity(output/(name+"."+suffix))
        assert read_regular(output/(name+".stderr"))[0]==b""
    loader_raw=read_regular(output/"captured-loader-list.stdout")[0]
    assert report["loaded_libraries"]==loaded_paths(loader_raw,runtime,selected)
    version=read_regular(output/"qemu-version.stdout")[0].decode()
    assert version==report["version"] and version.splitlines()[0]==VERSION
    assert identity(output/"report.json")==report_identity
    check_tree(runtime,selected)
    return dict(schema=SCHEMA,status="QUALIFIED_RUNTIME_READBACK_PASS",output=str(output),
        report=report_identity,qemu=report["qemu"],qemu_binary=report["qemu_binary"],
        runtime_manifest=report["runtime_manifest"],selected_files=171,selected_bytes=86022181,
        source_inputs=report["source_inputs"],archive_members_verified=1504,
        original_runtime_qualification_recomputed=True,new_qemu_invocations=0,
        new_guest_executions=0,new_hia_compiler_invocations=0,
        runtime_builder_argv=["--qemu",report["qemu"]["path"],
                              "--qemu-binary",report["qemu_binary"]["path"]])

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output",type=Path,help="Fresh directory outside the checkout")
    mode.add_argument("--verify-only",type=Path,help="Pure-data full reread of a restored directory")
    mode.add_argument("--check-capsules",action="store_true")
    args=parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"use python3 -I -S -B"
    if args.output:
        result=restore(args.output.resolve())
        summary={key:result[key] for key in ("schema","status","output","qemu","qemu_binary",
            "selected_files","selected_bytes","new_guest_executions","new_hia_compiler_invocations")}
    elif args.verify_only:
        summary=verify(args.verify_only.resolve())
    else:
        raw,selected,admission=capsule()
        summary=dict(schema=SCHEMA,status="PINNED_CAPSULE_INTEGRITY_PASS",**admission,
            new_qemu_invocations=0,new_guest_executions=0,new_hia_compiler_invocations=0)
    print(json.dumps(summary,sort_keys=True))

if __name__=="__main__":
    main()
