#!/usr/bin/env python3
"""Read complete published compiler evidence as inert bytes."""
from pathlib import Path
import base64,hashlib,importlib.util,io,json,lzma,sys,tarfile
BASE=Path(__file__).resolve().parent
PUB=BASE/"compile-publication" if (BASE/"compile-publication").exists() else BASE
sha=lambda raw:hashlib.sha256(raw).hexdigest()
reader=BASE/"restore-original-format.py"
assert sha(reader.read_bytes())=="ffc367d75e216ee307088838dd4e5ac3d7aa726950f16c003d174a9aad8fb4d0"
spec=importlib.util.spec_from_file_location("original_evidence_restorer",reader);original=importlib.util.module_from_spec(spec);spec.loader.exec_module(original)
document=json.loads((PUB/"parts.json").read_bytes(),object_pairs_hook=original.no_duplicate_keys)
parts=[]
for i,row in enumerate(document["parts"]):
 assert row["path"]==f"evidence.tar.xz.part-{i:03d}.b64"
 encoded=(PUB/row["path"]).read_bytes();assert len(encoded)==row["encoded_bytes"] and sha(encoded)==row["encoded_sha256"]
 assert encoded.endswith(b"\n") and b"\n" not in encoded[:-1]
 decoded=base64.b64decode(encoded[:-1],validate=True)
 assert len(decoded)==row["decoded_bytes"] and sha(decoded)==row["sha256"];parts.append(decoded)
raw=b"".join(parts);assert len(raw)==document["archive"]["bytes"] and sha(raw)==document["archive"]["sha256"]
archive=PUB/"published-parts-reassembled.tar.xz";archive.write_bytes(raw)
decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ);tar=decoder.decompress(raw)
assert decoder.eof and decoder.unused_data==b""
manifest=json.loads((PUB/"manifest.json").read_bytes(),object_pairs_hook=original.no_duplicate_keys)
assert len(tar)==manifest["tar"]["bytes"] and sha(tar)==manifest["tar"]["sha256"]
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as handle:
 members=handle.getmembers();assert all(m.isfile() for m in members)
 end=max((m.offset_data+((m.size+511)//512)*512 for m in members),default=0)
assert len(tar)%512==0 and len(tar)-end>=1024 and not any(tar[end:])
result=original.restore(archive,PUB/"manifest.json",BASE/"restored-compile-complete")
result["artifact_kind"]=manifest["artifact_kind"];result["single_xz_and_zero_tar_tail"]=True
result["published_parts_only_restore"]=True;result["compiler_or_subject_executed_by_restorer"]=False
(PUB/"full-restore-report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print(json.dumps({k:v for k,v in result.items() if k!="members"},sort_keys=True))
