#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-function inverse for the independent 327-page retirement oracle."""
from __future__ import annotations
import argparse,ast,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/"tests/default_task_workspace_retirement_owner_v2_oracle.py"
DESTINATION=ROOT/"tests/directory_workspace327_claim_retirement_reference.py"
ORIGINAL_SHA256="879a3f8be0c0a7639ead656fddc52649ba71e48186fcaa74bd746ca4ac9eec13"
FUNCTIONS=("allowed_current_values","expected_current_tables","phase_input","canonical_header","candidate_tables","canonical_record","predict")
HEADER="#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-2.0-only\n\"\"\"Independent full-byte relation for ordinary 327-page retirement data.\n\nDerived from the pinned independent retirement model, with explicit geometry\nand import-label substitutions. No HIA is interpreted or invoked here.\n\"\"\"\nfrom __future__ import annotations\nimport struct\nimport directory_workspace327_mapping_reference as mapping_model\nMODEL_SCHEMA=\"heptakernel.directory-workspace327-claim-retirement-model.v1\"\nMASK=(1<<64)-1\nPAGE,TABLE_BYTES,TABLE_WORDS=4096,24576,3072\nINPUT_BYTES,RECORD_BYTES,RAMWORK_BYTES=320320,369728,24576\nPHASE_HEADER_BYTES,MAPPING_AT,MAPPING_BYTES=64,64,271104\nORIGINAL_AT,ORIGINAL_BYTES=320,221696\nINITIAL_OFFSETS=(106944,197312)\nMAPPED_OFFSETS=(222016,246592)\nCURRENT_OFFSETS=(271168,295744)\nSNAPSHOT_AT,CANDIDATE_OFFSETS=256,(320576,345152)\nINPUT_MAGIC,RECORD_MAGIC=3551430469906352968,3553963744696748872\nINITIAL,RETIRED_UNMAPPED,RETIRED_MAPPED=0,1,2\nLOADER_WORDS=tuple(range(1552,1557))\nWORKSPACE_FIRST,WORKSPACE_AFTER=1568,1895\nGUARD_WORDS=(1567,1895)\nPHASE_NAMES=(\"INITIAL_LOADING\",\"RETIRED_UNMAPPED\",\"RETIRED_MAPPED\")\nSIZES={\"check\":(INPUT_BYTES,RAMWORK_BYTES),\"prepare\":(INPUT_BYTES,RECORD_BYTES,RAMWORK_BYTES),\"validate\":(INPUT_BYTES,RECORD_BYTES,RAMWORK_BYTES)}\nEXPORTS={entry:\"native_directory_workspace327_retirement_\"+entry for entry in SIZES}\nMUTABLE_INDICES={\"check\":(1,),\"prepare\":(1,2),\"validate\":(2,)}\nERR_INVALID,ERR_IO,ERR_STALE,ERR_SCOPE=-22,-5,-11,-95\nINPUT_REGIONS=((\"phase_header\",0,64),(\"mapping_record\",64,271104),(\"current0\",271168,24576),(\"current1\",295744,24576))\nRECORD_REGIONS=((\"header\",0,256),(\"snapshot\",256,320320),(\"candidate0\",320576,24576),(\"candidate1\",345152,24576))\nu64,put64,words=mapping_model.u64,mapping_model.put64,mapping_model.words\npattern,changed,toggled=mapping_model.pattern,mapping_model.changed,mapping_model.toggled\n\n"
EDITS={
 "canonical_header":(("0x720000, 1048576, WORKSPACE_FIRST, 256,","0x767000, 1339392, WORKSPACE_FIRST, 327,"),),
 "candidate_tables":(("only the 256 workspace words.","only the 327 workspace words."),),
 "predict":(("native_default_task_workspace_mapping_check","native_directory_workspace327_mapping_check"),),
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def definitions(text):
 nodes={n.name:n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)}
 return {name:ast.get_source_segment(text,node) for name,node in nodes.items()}
def render():
 raw=ORIGINAL.read_bytes();assert sha(raw)==ORIGINAL_SHA256
 original=definitions(raw.decode());bodies=[];proof={}
 for name in FUNCTIONS:
  before=original[name];after=before;changes=[]
  for old,new in EDITS.get(name,()):
   count=after.count(old);assert count>=1 and new not in after,(name,old)
   after=after.replace(old,new);changes.append(dict(old=old,new=new,occurrences=count))
  inverse=after
  for change in reversed(changes):
   assert inverse.count(change["new"])==change["occurrences"]
   inverse=inverse.replace(change["new"],change["old"])
  assert inverse==before
  bodies.append(after+"\n\n")
  proof[name]=dict(original_bytes=len(before.encode()),original_sha256=sha(before.encode()),
     derived_bytes=len(after.encode()),derived_sha256=sha(after.encode()),
     complete_inverse_equal=True,edits=changes)
 source=HEADER+"".join(bodies)
 assert set(definitions(source))==set(FUNCTIONS)
 return source,dict(schema="heptakernel.directory-workspace327-claim-retirement-model-derivation.v1",
   original=dict(path=ORIGINAL.relative_to(ROOT).as_posix(),bytes=len(raw),sha256=sha(raw)),
   destination=DESTINATION.relative_to(ROOT).as_posix(),source_bytes=len(source.encode()),
   source_sha256=sha(source.encode()),whole_function_inverses=proof,
   new_hia_compiler_processes=0,new_subject_calls=0,new_guest_executions=0,
   independent_python_relation=True,hia_not_interpreted=True)
def check_bytes(source):
 expected,proof=render();assert source==expected
 return proof
def check():return check_bytes(DESTINATION.read_text())
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
 if args.check:proof=check()
 else:
  source,proof=render();DESTINATION.parent.mkdir(parents=True,exist_ok=True);DESTINATION.write_text(source);check()
 print(json.dumps({"status":"PASS","source":proof["destination"],"bytes":proof["source_bytes"],"sha256":proof["source_sha256"],"complete_inverse_functions":len(FUNCTIONS),"new_native_calls":0,"guest_executions":0},sort_keys=True))
if __name__=="__main__":main()
