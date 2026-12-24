#!/usr/bin/env python3
"""Author eight scalar Linux rotate leaves without external imports."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SPECS=tuple((f"native_linux_{direction}{width}_v1",direction,width) for width in (8,16,32,64) for direction in ("rol","ror"))
SOURCE=ROOT/"src/linux_rotate_v1.hepta"
ABI=ROOT/"compatibility/native-linux-rotate-v1-abi.json"
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def emit(name,direction,width):
    a,b=("amount","inverse") if direction=="rol" else ("inverse","amount")
    return "\n".join([f"fn {name}(value:u64,shift:u64) -> (u64) effects(trap) entry(start)",
      "block start(value:u64,shift:u64)",
      f'  width_mask:u64 = const() {{"value":{(1<<width)-1}}}',
      f'  shift_mask:u64 = const() {{"value":{width-1}}}',
      '  zero:u64 = const() {"value":0}',
      "  word:u64 = bit.and(value,width_mask)",
      "  amount:u64 = bit.and(shift,shift_mask)",
      "  inverse_raw:u64 = int.sub.wrap(zero,amount)",
      "  inverse:u64 = bit.and(inverse_raw,shift_mask)",
      f"  left:u64 = int.shl.checked(word,{a})",
      f"  right:u64 = int.shr.checked(word,{b})",
      "  merged:u64 = bit.or(left,right)",
      "  result:u64 = bit.and(merged,width_mask)",
      "  ret(result)","end"])
def source_text():
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+",".join(x[0] for x in SPECS)+")\n"+"\n".join(emit(*x) for x in SPECS)+"\n").encode()
def abi_document(raw):
    rows=[{"name":name,"linux_name":direction+str(width),"selected_bits":width,
           "parameter_codes":[1,1],"parameters":["value:u64","shift:u64"],"result":"u64","result_code":1,
           "effect_mask":8,"effects":["trap"],"scalar_register_words":2,"metadata_contract":1} for name,direction,width in SPECS]
    return {"schema":"heptakernel.native-linux-rotate-v1.abi.v1","profile":"hepta.hia.program.disjoint.v1",
            "source":"src/linux_rotate_v1.hepta","source_identity":identity(raw),"exports":rows,
            "export_count":len(rows),"imports":[],"import_count":0,"metadata_contract":1,
            "record_count_expected":len(rows),"metadata_bytes_expected":32+320*len(rows),
            "relocations_expected":0,"source_counts":{"functions":len(rows),"blocks":len(re.findall(rb"^block ",raw,re.M)),"instructions":len(re.findall(rb"^  ",raw,re.M))},
            "linux_reference":{"commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","lock":"compatibility/native-linux-rotate-v1-linux-source-lock.json"},
            "input_domain":"u64 carrier, word truncates to selected width and shift has the Linux unsigned-int low32 semantics; only low log2(width) bits affect rotation.",
            "full_linux_acceptance":"HOLD","default_runtime_integrated":False}
def main():
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");p.add_argument("--native-entry",action="store_true");args,remaining=p.parse_known_args()
    if args.native_entry:
        import sys
        sys.path.insert(0,str(ROOT/"tests"));import linux_rotate_native
        sys.argv=[sys.argv[0],*remaining];return linux_rotate_native.main()
    assert args.check and not remaining
    raw=source_text();assert SOURCE.read_bytes()==raw;assert json.loads(ABI.read_bytes())==abi_document(raw)
    print(json.dumps(identity(raw),sort_keys=True))
if __name__=="__main__":
    main()
