#!/usr/bin/env python3
"""Restore every indexed compiler/ABI evidence file; no executable is run."""
import argparse,hashlib,json,lzma,tarfile
from pathlib import Path,PurePosixPath
def sha_file(path):
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(65536),b""):h.update(block)
    return h.hexdigest()
def single_xz(path):
    decoder=lzma.LZMADecompressor();digest=hashlib.sha256();count=0
    with path.open("rb") as stream:
        while True:
            part=stream.read(65536)
            if not part:break
            assert not decoder.eof,"trailing XZ data"
            while True:
                block=decoder.decompress(part,max_length=65536);part=b""
                digest.update(block);count+=len(block)
                if decoder.eof:
                    assert not decoder.unused_data and not stream.read(1),"multiple/trailing XZ streams"
                    return count,digest.hexdigest()
                if decoder.needs_input:break
    raise AssertionError("incomplete XZ stream")
def restore(archive,index_path,output):
    index=json.loads(index_path.read_text())
    assert archive.stat().st_size==index["archive_bytes"] and sha_file(archive)==index["archive_sha256"]
    tar_bytes,tar_sha=single_xz(archive)
    assert (tar_bytes,tar_sha)==(index["tar_bytes"],index["tar_sha256"])
    expected={row["path"]:row for row in index["members"]}
    assert len(expected)==len(index["members"])
    output.mkdir(parents=True,exist_ok=False)
    seen=set();rows=[]
    with lzma.open(archive,"rb") as decoded,tarfile.open(fileobj=decoded,mode="r|") as tar:
        for member in tar:
            name=PurePosixPath(member.name)
            assert member.isfile() and not name.is_absolute() and ".." not in name.parts
            assert str(name)==member.name and member.name in expected and member.name not in seen
            wanted=expected[member.name]
            assert member.size==wanted["bytes"] and member.mode==int(wanted["mode"],8)
            destination=output.joinpath(*name.parts);destination.parent.mkdir(parents=True,exist_ok=True)
            digest=hashlib.sha256();count=0
            source=tar.extractfile(member);assert source is not None
            with destination.open("xb") as target:
                for block in iter(lambda:source.read(65536),b""):
                    digest.update(block);count+=len(block);target.write(block)
            destination.chmod(member.mode)
            assert count==wanted["bytes"] and digest.hexdigest()==wanted["sha256"]
            assert sha_file(destination)==wanted["sha256"]
            assert destination.stat().st_mode&0o777==int(wanted["mode"],8)
            seen.add(member.name);rows.append({"path":member.name,"bytes":count,"sha256":digest.hexdigest(),"mode":wanted["mode"],"readback_equal":True})
    assert seen==set(expected)
    return {"schema":"heptakernel.exec-old-mm-retire-apply.compiler-abi.restore.v1","status":"COMPLETE_ARCHIVE_READBACK_PASS",
      "archive_sha256":index["archive_sha256"],"members":len(rows),"unpacked_bytes":sum(r["bytes"] for r in rows),
      "single_xz":True,"complete_bytes_and_modes":True,"files":rows,
      "compiler_invocations":0,"generated_subject_executions":0,"guest_executions":0,"hia_interpretations":0}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True);parser.add_argument("--index",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True);parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args();report=restore(args.archive,args.index,args.output)
    args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="files"},sort_keys=True))
if __name__=="__main__":main()
