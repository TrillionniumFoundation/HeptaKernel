#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split or join an exact archive using ordered, size-limited parts and full byte hashes."""
from pathlib import Path, PurePosixPath
import argparse, hashlib, json, re, sys
assert __debug__ and not sys.flags.optimize
SCHEMA="heptakernel.ordered-evidence-archive-parts.v1"
PART_BYTES=8*1024*1024

def identity(path):
    digest,size=hashlib.sha256(),0
    with Path(path).open("rb") as stream:
        while chunk:=stream.read(1<<20):digest.update(chunk);size+=len(chunk)
    return dict(bytes=size,sha256=digest.hexdigest())

def safe(name):
    p=PurePosixPath(name)
    assert p.name==name and name not in ("",".","..") and "/" not in name and "\\" not in name
    return name

def split(archive,output):
    assert archive.is_file() and not output.exists()
    original=identity(archive);output.mkdir(parents=True)
    rows=[];offset=0
    with archive.open("rb") as source:
        while chunk:=source.read(PART_BYTES):
            index=len(rows);name=f"raw-evidence.tar.xz.part{index+1:03d}"
            target=output/name
            with target.open("xb") as destination:destination.write(chunk)
            row=dict(index=index,offset=offset,path=name,bytes=len(chunk),sha256=hashlib.sha256(chunk).hexdigest())
            assert identity(target)=={key:row[key] for key in ("bytes","sha256")}
            rows.append(row);offset+=len(chunk)
    assert offset==original["bytes"] and identity(archive)==original
    report=dict(schema=SCHEMA,archive=original,part_size_limit=PART_BYTES,parts=rows,
        concatenation="Join in ascending index order without separators or headers.")
    with (output/"archive-index.json").open("x") as destination:
        json.dump(report,destination,indent=2,sort_keys=True);destination.write("\n")
    return report

def join(index,output,expected):
    assert re.fullmatch("[0-9a-f]{64}",expected) and not output.exists()
    report=json.loads(index.read_bytes())
    assert report["schema"]==SCHEMA and report["part_size_limit"]==PART_BYTES
    assert report["archive"]["sha256"]==expected and report["parts"]
    total,digest=0,hashlib.sha256()
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("xb") as target:
        for number,row in enumerate(report["parts"]):
            assert row["index"]==number and row["offset"]==total
            assert 0<row["bytes"]<=PART_BYTES
            if number<len(report["parts"])-1:assert row["bytes"]==PART_BYTES
            path=index.parent/safe(row["path"])
            assert identity(path)=={key:row[key] for key in ("bytes","sha256")}
            with path.open("rb") as source:
                while chunk:=source.read(1<<20):
                    target.write(chunk);digest.update(chunk);total+=len(chunk)
    assert dict(bytes=total,sha256=digest.hexdigest())==report["archive"]
    assert identity(output)==report["archive"]
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    first=sub.add_parser("split");first.add_argument("--archive",type=Path,required=True);first.add_argument("--output",type=Path,required=True)
    second=sub.add_parser("join");second.add_argument("--index",type=Path,required=True);second.add_argument("--output",type=Path,required=True);second.add_argument("--sha256",required=True)
    a=p.parse_args()
    report=split(a.archive,a.output) if a.command=="split" else join(a.index,a.output,a.sha256)
    print(json.dumps(dict(status="PASS",command=a.command,output=str(a.output),archive=report["archive"],parts=len(report["parts"])),sort_keys=True))

if __name__=="__main__":main()
