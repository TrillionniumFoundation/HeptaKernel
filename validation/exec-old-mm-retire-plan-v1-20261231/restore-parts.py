#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join exact evidence parts and use the unchanged original complete restorer."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,tempfile
SHA="ffc367d75e216ee307088838dd4e5ac3d7aa726950f16c003d174a9aad8fb4d0"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--directory",type=Path,default=Path(__file__).resolve().parent)
 p.add_argument("--output",type=Path,required=True)
 args=p.parse_args();base=args.directory.resolve()
 frozen=(base/"restore.py").read_bytes()
 if hashlib.sha256(frozen).hexdigest()!=SHA:raise ValueError("Original restorer differs")
 spec=importlib.util.spec_from_file_location("original_complete_evidence_restore",base/"restore.py")
 original=importlib.util.module_from_spec(spec);spec.loader.exec_module(original)
 index=json.loads((base/"parts.json").read_text(),object_pairs_hook=original.no_duplicate_keys)
 manifest=json.loads((base/"manifest.json").read_text(),object_pairs_hook=original.no_duplicate_keys)
 if index["schema"]!="heptakernel.complete-xz-parts.v1" or index["archive"]!=manifest["archive"]:raise ValueError("Part identity differs")
 if not index["parts"]:raise ValueError("No parts")
 with tempfile.TemporaryDirectory(prefix="heptakernel-retire-parts-") as tmp:
  archive=Path(tmp)/"evidence.tar.xz";digest=hashlib.sha256();total=0
  with archive.open("xb") as sink:
   for number,row in enumerate(index["parts"]):
    if row["index"]!=number or row["path"]!="evidence.tar.xz.part-"+str(number).zfill(3):raise ValueError("Part order differs")
    raw=(base/row["path"]).read_bytes()
    if len(raw)!=row["bytes"] or hashlib.sha256(raw).hexdigest()!=row["sha256"]:raise ValueError("Part bytes differ")
    sink.write(raw);digest.update(raw);total+=len(raw)
  if total!=index["archive"]["bytes"] or digest.hexdigest()!=index["archive"]["sha256"]:raise ValueError("Whole archive differs")
  report=original.restore(archive,base/"manifest.json",args.output.absolute())
 print(json.dumps({k:v for k,v in report.items() if k!="members"},sort_keys=True))
if __name__=="__main__":main()

