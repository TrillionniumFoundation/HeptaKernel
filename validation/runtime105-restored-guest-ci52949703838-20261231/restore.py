#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reassemble the original CI ZIP and strictly verify its inert archive."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("CI capsule restoration requires assertions")
BASE=Path(__file__).resolve().parent
MANIFEST_PIN=(30963,"da3e3025a65e55874db719207bd736b6f81ddb605be449ca060e66978860cfe3")
READER_PIN=(23305,"8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a")
ZIP_PIN=(96962344,"a4c1efabca570808741cfa5cda6029078857287a9171a8930d2483329be32948")
INDEX_PIN=(1175996,"9031f0a2eed1338dcd7bbaa45ccdc28074d75c23817d00ab9d9e1da9d91c4103")
TAR_PIN=(95785944,"a43860e71d7d68545dbac6b5ffe27cdb739c66a5460d575ff5292b28bf4a1f32")
CHUNK=1024*1024


def require(condition,message):
    if not condition:
        raise ValueError(message)


def raw_pin(path,pin):
    require(path==path.resolve(strict=True) and path.is_file() and not path.is_symlink(),
            "Canonical regular input required")
    raw=path.read_bytes()
    require((len(raw),hashlib.sha256(raw).hexdigest())==pin,"Pinned input differs: "+str(path))
    return raw


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    output=args.output.absolute()
    require(output==output.resolve() and not os.path.lexists(output) and
            not output.is_relative_to(BASE) and not BASE.is_relative_to(output),
            "Fresh canonical output outside the capsule required")
    reader_path=BASE/"strict-checkpoint-reader.py"
    reader_raw=raw_pin(reader_path,READER_PIN)
    spec=importlib.util.spec_from_file_location("original_checkpoint_data_reader",reader_path)
    strict=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(strict)
    require(reader_path.read_bytes()==reader_raw,"Reader changed during import")
    manifest_raw=raw_pin(BASE/"manifest.json",MANIFEST_PIN)
    manifest=strict.parse(manifest_raw)
    require(manifest["schema"]=="heptakernel.runtime105-restored-guest-ci-capsule.v1"
        and manifest["source_run"]==52949703838 and manifest["source_job"]==163936039057
        and manifest["artifact_id"]==18326623437
        and manifest["source_head"]=="b8dd79cc6c2f91ff1b46644b204bcc1362bc8723"
        and manifest["ci_job_status"]=="completed" and manifest["ci_job_conclusion"]=="success",
        "Fixed CI capsule identity differs")
    require((manifest["zip"]["bytes"],manifest["zip"]["sha256"])==ZIP_PIN
        and manifest["zip"]["part_bytes"]==1048560
        and len(manifest["zip"]["parts"])==93,"ZIP partition differs")
    metadata={}
    for name,row in manifest["files"].items():
        require(str(strict.safe(name))==name and row["path"]==name,"Invalid metadata path")
        actual=strict.regular(BASE/name)
        require((actual["bytes"],actual["sha256"])==(row["bytes"],row["sha256"]),
                "Companion metadata differs: "+name)
        metadata[name]=actual
    index_raw=raw_pin(BASE/"original-index.json",INDEX_PIN)
    index=strict.parse(index_raw)
    require(index["schema"]=="heptakernel.runtime105-failed-guest-resume-archive.v1"
        and index["status"]=="ARCHIVE_READBACK_PASS" and index["root_mode"]==0o700
        and index["qualification_report"]=="completion.json"
        and (index["archive"]["bytes"],index["archive"]["sha256"])==TAR_PIN,
        "Original archive index differs")
    output.mkdir(parents=True,mode=0o700)
    report=dict(schema="heptakernel.runtime105-ci52949703838-zip-reconstruction.v1",
        status="FAIL",source_run=52949703838,source_job=163936039057,
        artifact_id=18326623437,compiler_invocations=0,native_subject_executions=0,
        guest_executions=0,new_downloads=0,original_reports_rewritten=False,
        success_checkpoint_selection_cli_called=False,strict_reader_modified=False,
        new_runtime_qualification_claimed=False,full_linux_acceptance="HOLD")
    zip_path=output/"artifact.zip"
    try:
        combined=hashlib.sha256();position=0
        with zip_path.open("xb") as target:
            os.fchmod(target.fileno(),0o600)
            for number,row in enumerate(manifest["zip"]["parts"]):
                require(row["index"]==number and row["path"]=="artifact.zip.part-%04d"%number
                        and row["offset"]==position,"Part order or offset differs")
                expected_size=1048560 if number<92 else 494824
                require(row["bytes"]==expected_size,"Part size differs")
                part=BASE/row["path"]
                before=strict.regular(part,limit=1048560)
                raw=part.read_bytes()
                digest=hashlib.sha256(raw).hexdigest()
                git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
                require((len(raw),digest,git_blob)==(row["bytes"],row["sha256"],row["git_blob"])
                        and (before["bytes"],before["sha256"])==(len(raw),digest)
                        and strict.regular(part)==before,"Complete part differs")
                target.write(raw);combined.update(raw);position+=len(raw)
        require((position,combined.hexdigest())==ZIP_PIN,"Reassembled ZIP differs")
        zip_identity=strict.regular(zip_path)
        expected={row["name"]:row for row in manifest["zip_members"]}
        require(len(expected)==2,"Original ZIP member inventory differs")
        observed_members=[]
        with tempfile.TemporaryDirectory(prefix=".tar-verification-",dir=output) as temporary:
            tar_path=Path(temporary)/"original.tar.xz"
            with zipfile.ZipFile(zip_path,"r") as archive:
                entries=archive.infolist()
                require(len(entries)==2 and len({entry.filename for entry in entries})==2
                        and {entry.filename for entry in entries}==set(expected),"ZIP entries differ")
                for entry in entries:
                    row=expected[entry.filename]
                    require(not entry.is_dir() and not entry.flag_bits&1
                            and entry.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                            and entry.file_size==row["bytes"] and entry.CRC==row["crc32"],
                            "ZIP member metadata differs")
                    digest=hashlib.sha256();count=0
                    is_tar=entry.filename=="runtime105-guest-resume-52949703838-1.tar.xz"
                    sink=tar_path.open("xb") if is_tar else None
                    index_blocks=[] if not is_tar else None
                    try:
                        with archive.open(entry,"r") as source:
                            while block:=source.read(CHUNK):
                                count+=len(block)
                                require(count<=row["bytes"],"ZIP member exceeds declared size")
                                digest.update(block)
                                if sink is not None:sink.write(block)
                                else:index_blocks.append(block)
                    finally:
                        if sink is not None:sink.close()
                    require((count,digest.hexdigest())==(row["bytes"],row["sha256"]),
                            "Complete ZIP member differs")
                    if not is_tar:require(b"".join(index_blocks)==index_raw,"ZIP/index sidecar differs")
                    observed_members.append(dict(name=entry.filename,bytes=count,
                                                 sha256=digest.hexdigest(),crc32=entry.CRC))
            tar_identity=strict.regular(tar_path)
            require((tar_identity["bytes"],tar_identity["sha256"])==TAR_PIN,"Temporary tar differs")
            payload=strict.visit_archive(tar_path,index["files"])
            require(payload==index["payload"]==dict(members=5697,bytes=633719842),
                    "Complete strict archive readback differs")
            require(strict.regular(tar_path)==tar_identity,"Tar changed during strict readback")
        require(strict.regular(zip_path)==zip_identity,"ZIP changed during verification")
        require(raw_pin(BASE/"manifest.json",MANIFEST_PIN)==manifest_raw
                and raw_pin(reader_path,READER_PIN)==reader_raw,"Verifier inputs changed")
        for name,before in metadata.items():
            require(strict.regular(BASE/name)==before,"Companion metadata changed")
        require(not any(p.name.startswith(".tar-verification-") for p in output.iterdir()),
                "Temporary tar retained unexpectedly")
        report.update(status="ORIGINAL_ZIP_RECONSTRUCTED_AND_ALL_MEMBERS_VERIFIED",
            zip=zip_identity,parts=93,zip_members=observed_members,payload=payload,
            manifest_sha256=MANIFEST_PIN[1],reader_sha256=READER_PIN[1],
            complete_xz_stream_and_tar_end_verified=True,
            all_original_tar_bytes_sizes_modes_verified=True,
            temporary_tar_removed=True,retained_payloads=["artifact.zip"])
    except BaseException as error:
        report["failure"]=dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        strict.save(output/"verification.json",report)
        print(json.dumps(report,sort_keys=True),flush=True)


if __name__=="__main__":
    main()
