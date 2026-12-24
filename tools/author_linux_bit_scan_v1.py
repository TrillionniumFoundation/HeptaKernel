#!/usr/bin/env python3
"""Deterministic source author for the bounded Linux bit-scan leaves."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
SPECS = (
    ("native_linux_fls32_v1", 32, "high", 1, 0, "generic_fls"),
    ("native_linux_fls64_v1", 64, "high", 1, 0, "fls64"),
    ("native_linux_ffs32_v1", 32, "low", 1, 0, "generic_ffs"),
    ("native_linux_fls64_nonzero_v1", 64, "high", 0, (1 << 64) - 22, "generic___fls"),
    ("native_linux_ffs64_nonzero_v1", 64, "low", 0, (1 << 64) - 22, "generic___ffs"),
)
SOURCE = ROOT / "src/linux_bit_scan_v1.hepta"
ABI = ROOT / "compatibility/native-linux-bit-scan-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-bit-scan-v1-linux-source-lock.json"

def const(name, value):
    return f'  {name}:u64 = const() {{"value":{value}}}'

def emit(spec):
    name, width, direction, base, zero_result, _ = spec
    mask = (1 << width) - 1
    lines = [
        f"fn {name}(value:u64) -> (u64) effects(trap) entry(start)",
        "block start(value:u64)",
        const("input_mask", mask),
        "  word:u64 = bit.and(value,input_mask)",
        const("zero", 0),
        "  nonzero:bool = compare.gt(word,zero)",
        "  branch nonzero init(word) absent()",
        "block absent()",
        const("absent_result", zero_result),
        "  ret(absent_result)",
        "block init(initial_word:u64)",
        const("initial_index", base),
        const("initial_shift", width // 2),
        "  jump loop(initial_word,initial_index,initial_shift)",
        "block loop(loop_word:u64,loop_index:u64,loop_shift:u64)",
        const("loop_zero", 0),
        "  more:bool = compare.gt(loop_shift,loop_zero)",
        "  branch more step(loop_word,loop_index,loop_shift) done(loop_index)",
        "block step(step_word:u64,step_index:u64,step_shift:u64)",
        const("one", 1),
    ]
    if direction == "high":
        lines += [
            "  upper:u64 = int.shr.checked(step_word,step_shift)",
            const("step_zero", 0),
            "  take:bool = compare.gt(upper,step_zero)",
            "  branch take advance(upper,step_index,step_shift) stay(step_word,step_index,step_shift)",
        ]
    else:
        lines += [
            "  mask_top:u64 = int.shl.checked(one,step_shift)",
            "  low_mask:u64 = int.sub.wrap(mask_top,one)",
            "  lower:u64 = bit.and(step_word,low_mask)",
            const("step_zero", 0),
            "  lower_nonzero:bool = compare.gt(lower,step_zero)",
            "  upper:u64 = int.shr.checked(step_word,step_shift)",
            "  branch lower_nonzero stay(step_word,step_index,step_shift) advance(upper,step_index,step_shift)",
        ]
    lines += [
        "block advance(advance_word:u64,advance_index:u64,advance_shift:u64)",
        "  advanced_index:u64 = int.add.wrap(advance_index,advance_shift)",
        const("advance_one", 1),
        "  advance_next:u64 = int.shr.checked(advance_shift,advance_one)",
        "  jump loop(advance_word,advanced_index,advance_next)",
        "block stay(stay_word:u64,stay_index:u64,stay_shift:u64)",
        const("stay_one", 1),
        "  stay_next:u64 = int.shr.checked(stay_shift,stay_one)",
        "  jump loop(stay_word,stay_index,stay_next)",
        "block done(done_index:u64)",
        "  ret(done_index)",
        "end",
    ]
    return "\n".join(lines)

def source_text():
    return HEADER + "\nexports(" + ",".join(x[0] for x in SPECS) + ")\n" + "\n".join(emit(x) for x in SPECS) + "\n"

def identity(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def abi_document(raw):
    exports = []
    for name,width,direction,base,zero,linux_name in SPECS:
        exports.append({"name":name,"linux_name":linux_name,"selected_bits":width,
                        "direction":direction,"index_base":base,"zero_result":zero,
                        "parameter_codes":[1],"parameters":["value:u64"],"result":"u64","result_code":1,
                        "effect_mask":8,"effects":["trap"],"scalar_register_words":1,
                        "metadata_contract":1,"maximum_rounds":5 if width==32 else 6})
    return {"schema":"heptakernel.native-linux-bit-scan-v1.abi.v1",
            "profile":"hepta.hia.program.disjoint.v1",
            "source":"src/linux_bit_scan_v1.hepta","source_identity":identity(raw),
            "exports":exports,"export_count":len(exports),"imports":[],"import_count":0,
            "metadata_contract":1,"record_count_expected":len(exports),
            "metadata_bytes_expected":32+320*len(exports),"relocations_expected":0,
            "source_counts":{"functions":len(exports),
                             "blocks":len(re.findall(rb"^block ",raw,re.M)),
                             "instructions":len(re.findall(rb"^  ",raw,re.M))},
            "linux_reference":{"commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
                               "lock":"compatibility/native-linux-bit-scan-v1-linux-source-lock.json"},
            "input_domain":"Every u64 carrier; 32-bit operations mask to low32; zero nonzero-only adapters return encoded EINVAL.",
            "full_linux_acceptance":"HOLD","default_runtime_integrated":False,
            "qualification":"Separate original Linux C and native HIA execution required."}

def check():
    raw=source_text().encode()
    assert SOURCE.read_bytes()==raw, "authored HIA bytes changed"
    assert json.loads(ABI.read_bytes())==abi_document(raw), "ABI differs"
    # Native wrapper is imported only when explicitly requested, and the
    # original runner's source capture discovers this dependency.
    return identity(raw)

def main():
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");p.add_argument("--native-entry",action="store_true")
    args,remaining=p.parse_known_args()
    if args.native_entry:
        import sys
        sys.path.insert(0,str(ROOT/"tests"))
        import linux_bit_scan_native
        sys.argv=[sys.argv[0],*remaining]
        return linux_bit_scan_native.main()
    assert args.check and not remaining
    print(json.dumps(check(),sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
