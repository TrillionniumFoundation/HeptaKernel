#!/usr/bin/env python3
"""Record exact bounded canonical base64 pieces of the already verified official ZIP."""
import base64,hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parent
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
  "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
raw=(ROOT/"original-artifact.zip").read_bytes()
assert len(raw)==21209048 and identity(raw)["git_blob"]=="a95ec807ad506a93be47e82972a137fd55cb7580"
parts=[]
for index,offset in enumerate(range(0,len(raw),786429)):
 piece=raw[offset:offset+786429]
 encoded=base64.b64encode(piece)+b"\n"
 assert base64.b64decode(encoded)==piece
 parts.append({"index":index,"raw_offset":offset,"raw":identity(piece),"encoded":identity(encoded),
  "path":"validation/vm-account-boot101-ci-50274393089/original-artifact.zip.parts/part-"+format(index,"02")+".b64"})
whole=base64.b64encode(raw)+b"\n"
report={"schema":"heptakernel.boot101-official-original-zip-parts.v1",
 "status":"COMPLETE_ORIGINAL_ZIP_BYTES_PRESERVED_AS_BOUNDED_PARTS",
 "run_id":50274393089,"artifact_id":17220293209,"head":"4939a0371fe7395458fe2385d8fee8f73277adbd",
 "raw_zip":identity(raw),"whole_canonical_base64":identity(whole),"parts":parts,
 "reconstruction":"For each ordered part require its full encoded identity and exactly one terminal LF; decode each part independently and verify its raw identity/offset. Concatenate decoded bytes; check full raw_zip triple and official artifact SHA256. No archive member or executable is run.",
 "raw_whole_blob_created":False,"whole_base64_blob_created":False,
 "storage_reason":"The GitHub MCP request rejects a whole 28,278,732-character base64 create because the request exceeds 16 MiB. No original bytes were altered or dropped.",
 "original_official_file_id":"file_00000000eb4c82128ea338bb2d3987be","new_target_processes":0}
(ROOT/"zip-parts-manifest.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True,indent=2))
