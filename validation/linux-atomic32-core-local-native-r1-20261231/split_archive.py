#!/usr/bin/python3
"""Freeze exact complete archive and compressed original index as Git-sized data parts."""
import hashlib,json,lzma,os
from pathlib import Path
root=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1")
out=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1-publication")
archive=root.with_name(root.name+".tar.xz")
index_path=archive.with_name(archive.name+".index.json")
index_raw=index_path.read_bytes()
index=json.loads(index_raw)
assert index["status"]=="ARCHIVE_READBACK_PASS" and index["archive"]==archive.name
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
parts=[];digest=hashlib.sha256();offset=0
parts_root=out/"parts";parts_root.mkdir(mode=0o700,exist_ok=False)
with archive.open("rb") as stream:
 while raw:=stream.read(1048560):
  name="parts/archive.part%04d"%len(parts)
  p=out/name
  with p.open("xb") as target:target.write(raw)
  p.chmod(0o644)
  parts.append(dict(path=name,offset=offset,mode=420,**identity(raw)))
  offset+=len(raw);digest.update(raw)
assert offset==index["bytes"]==archive.stat().st_size and digest.hexdigest()==index["sha256"]
compressed=lzma.compress(index_raw,preset=6)
compressed_path=out/"archive-index.json.xz"
with compressed_path.open("xb") as stream:stream.write(compressed)
compressed_path.chmod(0o644)
assert lzma.decompress(compressed)==index_raw
capsule=dict(schema="heptakernel.atomic32-core-native-capsule.v1",
 archive=dict(name=archive.name,bytes=offset,sha256=digest.hexdigest()),
 original_index=identity(index_raw),
 compressed_index=dict(path="archive-index.json.xz",mode=420,**identity(compressed)),
 archive_members=index["members"],root_mode=index["root_mode"],
 file_members=sum(row["kind"]=="file" for row in index["files"].values()),
 directory_members=sum(row["kind"]=="directory" for row in index["files"].values()),
 uncompressed_file_bytes=sum(row.get("bytes",0) for row in index["files"].values()),
 original_execution_root=str(root),parts=parts,
 original_archiver_sha256="15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092",
 strict_data_reader=dict(path="strict_archive_reader.py",bytes=23305,
  sha256="8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a",
  git_blob_sha1="f0cc8c07502289d32d64a9cc907b438e297398e7"),
 scope="Exact original component source, complete provider copies, all build/native inputs and outputs, raw failures, guards and outer records.",
 new_hia_compiler_invocations=0,new_c_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0)
raw=(json.dumps(capsule,sort_keys=True,indent=2)+"\n").encode()
with (out/"capsule.json").open("xb") as stream:stream.write(raw)
print(json.dumps(dict(status="SPLIT_BYTE_IDENTITY_PASS",capsule=identity(raw),parts=len(parts),
 archive_bytes=offset,index_compressed_bytes=len(compressed)),sort_keys=True))
