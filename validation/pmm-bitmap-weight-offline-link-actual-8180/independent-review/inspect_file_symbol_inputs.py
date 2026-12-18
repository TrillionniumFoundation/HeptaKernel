#!/usr/bin/env python3
"""Read original object symbol tables for precise file-marker admission data."""
from pathlib import Path
import hashlib,json,struct
T=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
R=Path("/tmp/heptakernel-8180-pmm-weight-offline-independent-results-01")
def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
cfgraw=(T/"source/config.json").read_bytes()
assert identity(cfgraw)["git_blob"]=="b2d4fc2a6abcbaa3f200dff373766b518e440e8d"
cfg=json.loads(cfgraw)
rows={}
for path,expected in cfg["objects"].items():
 b=(T/"work"/path).read_bytes()
 assert identity(b)==expected["identity"]
 h=struct.unpack_from("<16sHHIQQQIHHHHHH",b)
 sh=[struct.unpack_from("<IIQQQQIIQQ",b,h[6]+i*64) for i in range(h[12])]
 syms=[r for r in sh if r[1]==2]
 assert len(syms)==1
 s=syms[0]
 names=sh[s[6]]
 strings=b[names[4]:names[4]+names[5]]
 file_symbols=[]
 named_locals=[]
 for at in range(s[4],s[4]+s[5],24):
  n,info,other,section,value,size=struct.unpack_from("<IBBHQQ",b,at)
  name=strings[n:strings.index(0,n)].decode("ascii")
  rec=dict(name=name,info=info,other=other,section=section,value=value,size=size)
  if info&15==4:file_symbols.append(rec)
  if name and info>>4==0:named_locals.append(rec)
 assert not file_symbols
 if expected["class"]=="boot":assert len(named_locals)==465
 else:assert not named_locals
 rows[path]={"class":expected["class"],"identity":identity(b),"file_symbols_including_unnamed":file_symbols,
             "named_local_count":len(named_locals),"whole_named_local_rows_identity":identity((json.dumps(named_locals,sort_keys=True)+"\n").encode())}
proposals=[]
for c in cfg["commands"]:
 boot=c["objects"][0]
 assert rows[boot]["class"]=="boot"
 assert [p for p in c["objects"] if rows[p]["named_local_count"]]==[boot]
 proposals.append({"variant":c["variant"],"boot":boot,"fixed_basename":Path(boot).name,
                   "input_objects":len(c["objects"]),"input_local_symbols":465,
                   "candidate_expected_file_tuple":[Path(boot).name,4,0,65521,0,0],
                   "expected_multiplicity":1,"actual_output_observed_by_this_method":False})
out={"schema":"heptakernel.pmm-input-file-symbol-preconditions.v1",
 "status":"ALL_26_ORIGINAL_OBJECT_FILE_SYMBOL_PRECONDITIONS_MATCH",
 "configuration":identity(cfgraw),"objects":rows,"fixed_commands":proposals,
 "subject_calls":0,"note":"Only original saved input bytes were read. The proposed marker tuple is not a result of executing any remaining link."}
p=R/"file-symbol-input-preconditions.json"
assert not p.exists()
p.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":out["status"],"objects":len(rows),"result":identity(p.read_bytes()),"subject_calls":0},sort_keys=True))
