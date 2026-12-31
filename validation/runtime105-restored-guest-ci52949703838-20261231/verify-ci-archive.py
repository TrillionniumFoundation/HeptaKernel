#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict data-only readback of the retained CI ZIP and its original XZ archive."""
import hashlib,importlib.util,json,pathlib,re,sys,time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Strict evidence readback requires assertions")
WORK=pathlib.Path("/home/qq/heptakernel-a10c-runtime105-ci52949703838-preservation-v1")
ORIGINAL=pathlib.Path("/home/qq/heptakernel-a10c-runtime105-ci52949703838-archive-v1")
reader=WORK/"source/tools/restore_hia_runtime105_checkpoint_v1.py"
raw=reader.read_bytes()
assert len(raw)==23305 and hashlib.sha256(raw).hexdigest()=="8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a"
spec=importlib.util.spec_from_file_location("original_strict_ci_reader",reader)
strict=importlib.util.module_from_spec(spec);spec.loader.exec_module(strict)
output=WORK/"readback-r1";output.mkdir(mode=0o700)
report=dict(schema="heptakernel.runtime105-ci52949703838-preservation-readback.v1",
            status="FAIL",compiler_invocations=0,native_subject_executions=0,guest_executions=0,
            new_downloads=0,original_reports_rewritten=False,success_checkpoint_selection_cli_called=False)
try:
    pins={
      "artifact.zip":(96962344,"a4c1efabca570808741cfa5cda6029078857287a9171a8930d2483329be32948"),
      "payload/runtime105-guest-resume-52949703838-1.tar.xz":(95785944,"a43860e71d7d68545dbac6b5ffe27cdb739c66a5460d575ff5292b28bf4a1f32"),
      "payload/runtime105-guest-resume-52949703838-1.tar.xz.index.json":(1175996,"9031f0a2eed1338dcd7bbaa45ccdc28074d75c23817d00ab9d9e1da9d91c4103"),
      "transport.json":(1133,"a3012e5dc00ed789926e6dbfa8f9bd45b06c1e65136615c55ac4678d946dc069")}
    identities={}
    for name,pin in pins.items():
        observed=strict.regular(ORIGINAL/name)
        assert (observed["bytes"],observed["sha256"])==pin
        identities[name]=observed
    archive=ORIGINAL/"payload/runtime105-guest-resume-52949703838-1.tar.xz"
    index_path=archive.with_name(archive.name+".index.json")
    index,_=strict.read_json(index_path)
    assert index["schema"]=="heptakernel.runtime105-failed-guest-resume-archive.v1"
    assert index["status"]=="ARCHIVE_READBACK_PASS" and index["root_mode"]==0o700
    assert index["qualification_report"]=="completion.json"
    assert index["original_artifact_id"]==18319201391 and index["original_run_conclusion"]=="failure"
    assert (index["archive"]["bytes"],index["archive"]["sha256"])==pins["payload/"+archive.name]
    rows=index["files"]
    assert type(rows) is dict and 0<len(rows)<=strict.MAX_MEMBERS
    total=0
    for name,row in rows.items():
        path=strict.safe(name)
        assert type(row) is dict and row["kind"] in ("file","directory")
        assert type(row["mode"]) is int and 0<=row["mode"]<=0o777
        if row["kind"]=="directory":assert set(row)=={"kind","mode"}
        else:
            assert set(row)=={"kind","mode","bytes","sha256"}
            assert type(row["bytes"]) is int and 0<=row["bytes"]<=strict.MAX_PAYLOAD_BYTES
            assert re.fullmatch("[0-9a-f]{64}",row["sha256"])
            total+=row["bytes"]
        for parent in path.parents:
            if str(parent)!=".":assert str(parent) in rows and rows[str(parent)]["kind"]=="directory"
    assert 0<total<=strict.MAX_PAYLOAD_BYTES
    assert rows["completion.json"]["kind"]=="file"
    start=time.monotonic_ns()
    verified=strict.visit_archive(archive,rows)
    assert verified==index["payload"] and verified["members"]==len(rows) and verified["bytes"]==total
    for name,identity in identities.items():assert strict.regular(ORIGINAL/name)==identity
    report.update(status="ALL_ORIGINAL_TAR_MEMBERS_VERIFIED",reader=strict.regular(reader),
                  workflow=strict.regular(WORK/"source/workflow-source.yml"),
                  original_inputs=identities,payload=verified,
                  complete_xz_stream_and_tar_end_verified=True,
                  all_member_bytes_sizes_modes_verified=True,
                  original_index_unchanged=True,completion_member=rows["completion.json"],
                  verification_elapsed_ns=time.monotonic_ns()-start,
                  original_strict_interfaces=["parse","regular","read_json","safe","XZReader","visit_archive"])
    piece_bytes=16*65535
    pieces=[];position=0
    with (ORIGINAL/"artifact.zip").open("rb") as source:
        while block:=source.read(piece_bytes):
            number=len(pieces)
            pieces.append(dict(index=number,path="artifact.zip.part-%04d"%number,offset=position,
                bytes=len(block),sha256=hashlib.sha256(block).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(block)).encode()+b"\0"+block).hexdigest()))
            position+=len(block)
    assert position==96962344 and len(pieces)==93
    assert strict.regular(ORIGINAL/"artifact.zip")==identities["artifact.zip"]
    strict.save(WORK/"zip-parts.json",dict(schema="heptakernel.runtime105-ci-zip-parts.v1",
        source_zip=identities["artifact.zip"],part_bytes=piece_bytes,parts=pieces,
        local_parts_materialized=False,duplicate_tar_payload_added=False))
    print(json.dumps({key:value for key,value in report.items() if key!="original_inputs"},sort_keys=True),flush=True)
finally:
    strict.save(output/"report.json",report)
