#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore exact exec error-frame compiler evidence; never execute archived content."""
from pathlib import Path,PurePosixPath
import argparse,base64,hashlib,io,json,lzma,stat,tarfile
INDEX_SHA="aadec0be988d4dabf99110919226659cb11ed25ec7c300d273382c058083c973"
ARCHIVE_SHA="0e8eda5ce9e1adb203b2e9f7ab5bb3d9260554278dba5e8829faabea5bcae512"
MAX_TAR=16*1024*1024
sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capsule-root",type=Path,default=Path(__file__).resolve().parent)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();assert not a.output.exists()
    index_raw=(a.capsule_root/"index.json").read_bytes()
    assert sha(index_raw)==INDEX_SHA
    index=json.loads(index_raw)
    encoded=(a.capsule_root/(index["archive"]+".b64")).read_bytes()
    compressed=base64.b64decode(b"".join(encoded.split()),validate=True)
    assert len(compressed)==index["archive_bytes"] and sha(compressed)==index["archive_sha256"]==ARCHIVE_SHA
    decoder=lzma.LZMADecompressor()
    raw=decoder.decompress(compressed,max_length=MAX_TAR+1)
    assert decoder.eof and not decoder.unused_data and len(raw)<=MAX_TAR
    assert len(raw)==index["tar_bytes"] and sha(raw)==index["tar_sha256"]
    expected=index["members"];assert len(expected)==index["member_count"]
    assert len({r["path"] for r in expected})==len(expected)
    a.output.mkdir(parents=True,exist_ok=False)
    restored=[];files=0;total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tar:
        members=tar.getmembers();assert len(members)==len(expected)
        for info,row in zip(members,expected,strict=True):
            assert info.name==row["path"] and info.mode==row["mode"]
            relative=PurePosixPath(info.name)
            assert not relative.is_absolute() and all(x not in ("",".","..") for x in relative.parts)
            assert str(relative)==info.name and not info.issym() and not info.islnk()
            destination=a.output.joinpath(*relative.parts)
            if row["kind"]=="directory":
                assert info.isdir() and info.size==0 and row["bytes"]==0
                destination.mkdir(exist_ok=False);destination.chmod(row["mode"])
            else:
                assert row["kind"]=="file" and info.isfile() and info.size==row["bytes"]
                stream=tar.extractfile(info);assert stream is not None
                data=stream.read();assert len(data)==row["bytes"] and sha(data)==row["sha256"]
                with destination.open("xb") as output:output.write(data)
                destination.chmod(row["mode"])
                again=destination.read_bytes();assert again==data and sha(again)==row["sha256"]
                files+=1;total+=len(data)
            assert stat.S_IMODE(destination.stat().st_mode)==row["mode"]
            restored.append(info.name)
    actual=sorted(p.relative_to(a.output).as_posix() for p in a.output.rglob("*"))
    assert actual==sorted(restored)
    assert files==index["file_count"] and total==index["payload_bytes"]
    print(json.dumps(dict(schema="heptakernel.exec-error-frame-compile-capsule-restore.v1",status="RESTORED_FULL_READBACK",
        index_sha256=INDEX_SHA,archive_sha256=ARCHIVE_SHA,member_count=len(restored),file_count=files,payload_bytes=total,
        full_bytes_and_modes_equal=True,exact_member_set=True,single_xz_stream=True,
        archive_contents_executed=False,generated_subject_executions=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
