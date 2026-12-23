#!/usr/bin/env python3
"""Author the bounded Linux clocksource_cyc2ns supplied-value component."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_clocksource_cyc2ns_v1.hepta"
ABI = "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
STORAGE_PRECEDENT = "src/linux_time64_values_v1.hepta"
TEXT_PARENT = "tests/linux_clocksource_delta_v1_text.py"
EXPORTS = ("native_linux_clocksource_cyc2ns_v1",)
PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h",
    "bytes": 11900,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97",
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "origin_path": "include/linux/clocksource.h"
  },
  {
    "bytes": 7039,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "origin_path": "include/linux/types.h",
    "path": "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 863,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "origin_path": "include/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 2035,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "origin_path": "include/uapi/linux/types.h",
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1466,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "origin_path": "include/asm-generic/bitsperlong.h",
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 1107,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 321,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "path": "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 86483,
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420,
    "origin_path": "tools/generate_hia_selfhost.py",
    "path": "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
    "repository": "TrillionniumFoundation/Hepta",
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
  },
  {
    "bytes": 3642,
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420,
    "origin_path": "tools/hia_selfhost_signed.py",
    "path": "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
    "repository": "TrillionniumFoundation/Hepta",
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555"
  },
  {
    "bytes": 4436,
    "commit": "b97aeccdd1e2bce83ac6cd4323aac7bf7475bfdb",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "path": "src/linux_time64_values_v1.hepta",
    "bytes": 19589,
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0",
    "mode": 420,
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_path": "src/linux_time64_values_v1.hepta"
  },
  {
    "path": "tests/linux_clocksource_delta_v1_text.py",
    "bytes": 10576,
    "sha256": "f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e",
    "git_blob": "898281b8e0fa1b658c305a270a4d57895ebd4b12",
    "mode": 420,
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_path": "tests/linux_clocksource_delta_v1_text.py"
  }
]''')
EXPECTED_DEFINITION = "static inline s64 clocksource_cyc2ns(u64 cycles, u32 mult, u32 shift)\n{\n\treturn ((u64) cycles * mult) >> shift;\n}"
NEW_INPUTS = (
    SOURCE, ABI, LINUX_LOCK, "tools/author_linux_clocksource_cyc2ns_v1.py",
    "tests/linux_clocksource_cyc2ns_v1_reference.py",
    "tests/linux_clocksource_cyc2ns_v1_cases.py",
    "tests/linux_clocksource_cyc2ns_v1_text.py",
    "tests/test_linux_clocksource_cyc2ns_v1.py",
    "docs/native-linux-clocksource-cyc2ns-v1.md",
)
HIA_TEXT = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_clocksource_cyc2ns_v1)
fn native_linux_clocksource_cyc2ns_v1(cycles:u64,raw_mult:u64,raw_shift:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(cycles:u64,raw_mult:u64,raw_shift:u64,output:mutbuf)
  output_length:usize = buffer.len(output)
  output_extent:usize = const() {"value":8}
  shape_valid:bool = compare.eq(output_length,output_extent)
  branch shape_valid check_shift(cycles,raw_mult,raw_shift,output) invalid()
block check_shift(check_cycles:u64,check_mult:u64,check_shift_value:u64,check_output:mutbuf)
  u32_mask:u64 = const() {"value":4294967295}
  multiplier:u64 = bit.and(check_mult,u32_mask)
  shift:u64 = bit.and(check_shift_value,u32_mask)
  word_bits:u64 = const() {"value":64}
  shift_valid:bool = compare.lt(shift,word_bits)
  branch shift_valid publish(check_cycles,multiplier,shift,check_output) invalid()
block publish(publish_cycles:u64,publish_mult:u64,publish_shift:u64,publish_output:mutbuf)
  product:u64 = int.mul.wrap(publish_cycles,publish_mult)
  result:u64 = int.shr.checked(product,publish_shift)
  address_0:usize = const() {"value":0}
  byte_shift_0:u64 = const() {"value":0}
  shifted_0:u64 = int.shr.checked(result,byte_shift_0)
  octet_0:u8 = int.cast(shifted_0) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_0,octet_0)
  address_1:usize = const() {"value":1}
  byte_shift_1:u64 = const() {"value":8}
  shifted_1:u64 = int.shr.checked(result,byte_shift_1)
  octet_1:u8 = int.cast(shifted_1) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_1,octet_1)
  address_2:usize = const() {"value":2}
  byte_shift_2:u64 = const() {"value":16}
  shifted_2:u64 = int.shr.checked(result,byte_shift_2)
  octet_2:u8 = int.cast(shifted_2) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_2,octet_2)
  address_3:usize = const() {"value":3}
  byte_shift_3:u64 = const() {"value":24}
  shifted_3:u64 = int.shr.checked(result,byte_shift_3)
  octet_3:u8 = int.cast(shifted_3) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_3,octet_3)
  address_4:usize = const() {"value":4}
  byte_shift_4:u64 = const() {"value":32}
  shifted_4:u64 = int.shr.checked(result,byte_shift_4)
  octet_4:u8 = int.cast(shifted_4) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_4,octet_4)
  address_5:usize = const() {"value":5}
  byte_shift_5:u64 = const() {"value":40}
  shifted_5:u64 = int.shr.checked(result,byte_shift_5)
  octet_5:u8 = int.cast(shifted_5) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_5,octet_5)
  address_6:usize = const() {"value":6}
  byte_shift_6:u64 = const() {"value":48}
  shifted_6:u64 = int.shr.checked(result,byte_shift_6)
  octet_6:u8 = int.cast(shifted_6) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_6,octet_6)
  address_7:usize = const() {"value":7}
  byte_shift_7:u64 = const() {"value":56}
  shifted_7:u64 = int.shr.checked(result,byte_shift_7)
  octet_7:u8 = int.cast(shifted_7) {"mode":"wrap"}
  _ = buffer.store(publish_output,address_7,octet_7)
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    if len(paths) != len(set(paths)) or len(paths) != 22:
        raise ValueError("complete explicit source inventory")
    return tuple(sorted(paths))

def read_pins(root=ROOT):
    result = {}
    for row in PINS:
        path = root / row["path"]
        state = path.lstat()
        if not stat.S_ISREG(state.st_mode) or path.is_symlink():
            raise ValueError("regular pinned file required: " + row["path"])
        raw = path.read_bytes()
        if identity(raw) != {key: row[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("pinned input changed: " + row["path"])
        if stat.S_IMODE(state.st_mode) != row["mode"]:
            raise ValueError("pinned mode changed: " + row["path"])
        result[row["path"]] = raw
    return result

def linux_definition(inputs):
    found = re.findall(r"^static inline s64 clocksource_cyc2ns\([^\n]*\)\n\{\n.*?^\}",
                       inputs[HEADER].decode(), re.M | re.S)
    if found != [EXPECTED_DEFINITION]:
        raise ValueError("complete Linux clocksource_cyc2ns definition changed")
    types = inputs["tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h"].decode()
    for raw, name in (("__u64", "u64"), ("__s64", "s64"), ("__u32", "u32")):
        if not re.search(r"typedef\s+" + raw + r"\s+" + name + r"\s*;", types):
            raise ValueError("complete fixed Linux integer typedef: " + name)
    return found[0]

def compiler_contract(inputs):
    compiler = inputs["tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt"].decode()
    for code in ('"u64": 1', '"usize": 2', '"mutbuf": 7'):
        if code not in compiler:
            raise ValueError("fixed compiler type code: " + code)
    for operation in ("buffer.len", "compare.eq", "bit.and", "compare.lt",
                      "int.mul.wrap", "int.shr.checked", "int.cast", "buffer.store"):
        if "@" + operation + "@" not in compiler or "'" + operation + "'" not in compiler:
            raise ValueError("fixed compiler operation: " + operation)
    precedent = inputs[STORAGE_PRECEDENT].decode()
    retained = (
        "output_length:usize = buffer.len(output)",
        "fn ltv_write_word_v1(word_output:mutbuf,word_offset:u64,word_value:u64,word_width:u64) -> (u32) effects(write,trap) entry(start)",
        'shifted:u64 = int.shr.checked(byte_value,shift)',
        'octet:u8 = int.cast(shifted) {"mode":"wrap"}',
        "_ = buffer.store(byte_output,address,octet)",
    )
    if any(part not in precedent for part in retained) or "\n\n" in precedent:
        raise ValueError("complete locked mutable-view syntax precedent")
    profile = json.loads(inputs[PROFILE_LOCK])
    if (profile["profile"] != PROFILE or profile["metadata_contract"] != 1
            or profile["public_exports"] < 1 or profile["capacity_extension"]
            or profile["public_view_runtime_alias_check"]):
        raise ValueError("unchanged Disjoint profile contract")
    return profile

def render():
    source = HIA_TEXT.encode()
    if b"\n\n" in source or not source.endswith(b"end\n"):
        raise ValueError("locked v1 function separator grammar")
    return source

def source_counts(source):
    return {"functions": len(re.findall(rb"(?m)^fn ", source)),
            "blocks": len(re.findall(rb"(?m)^block ", source)),
            "instructions": sum(line.startswith(b"  ") for line in source.splitlines())}

def make_lock(inputs):
    definition = linux_definition(inputs)
    return {
        "schema": "heptakernel.linux-clocksource-cyc2ns-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": {"architecture": "x86_64", "abi": "LP64", "CONFIG_64BIT": True,
                      "BITS_PER_LONG": 64, "unsigned_product": "modulo_2^64",
                      "s64_result": "target two-complement bit pattern"},
        "scope": "Complete semantic, integer-type and word-size files, not a recursive C build closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS
                  if row["repository"] == "torvalds/linux"],
        "definitions": {"clocksource_cyc2ns": {"text": definition, **identity(definition.encode())}},
        "c_undefined_shift_excluded": "Normalized u32 shift >=64 is rejected by this wrapper; no result is attributed to Linux C.",
    }

def make_abi():
    return {
        "schema": "heptakernel.native-linux-clocksource-cyc2ns-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(render()), "profile": PROFILE,
        "metadata_contract": 1, "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "linux_source_lock": LINUX_LOCK, "export_count": 1,
        "exports": [{"name": EXPORTS[0],
                     "parameters": ["cycles:u64", "raw_mult:u64", "raw_shift:u64", "output:mutbuf"],
                     "parameter_codes": [1, 1, 1, 7], "scalar_register_words": 5,
                     "result": "u64", "result_code": 1, "effects": ["write", "trap"],
                     "effect_mask": 12, "metadata_contract": 1}],
        "import_count": 0, "imports": [], "source_counts": source_counts(render()),
        "input_domain": "All raw u64 cycles, raw_mult and raw_shift words, plus one valid resident mutable byte view.",
        "normalization": {"mult": "raw_mult modulo 2^32", "shift": "raw_shift modulo 2^32"},
        "output": {"bytes": 8, "byte_order": "little", "layout": [{"offset": 0, "bytes": 8, "name": "nanoseconds_s64_bits"}],
                   "success_status": 0, "failure_errno": -22,
                   "failure_return_u64": "18446744073709551594"},
        "admission_order": ["exact output length 8", "normalized shift <64", "wrapped multiply", "logical shift", "eight byte stores"],
        "semantics": "Write ((cycles * (raw_mult modulo 2^32)) modulo 2^64) logically shifted by (raw_shift modulo 2^32).",
        "linux_result_encoding": "The complete result bit pattern of the selected Linux s64 return, with no signed errno interpretation.",
        "large_cycle_scope": "The fixed Linux comment recommends relative cycle deltas to avoid overflow; this value helper retains unsigned wrap for every admitted raw input.",
        "failure_preserves_entire_output_root": True,
        "commit": "Admission-before-write under stable resident mappings; eight byte stores are not a hardware-atomic transaction.",
        "preconditions": ["The complete mutable view is resident and exclusively owned for the call.",
                          "No concurrent mutation, physical memory fault, usercopy, or pointer admission is modeled."],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "qualification": {"stage": "source_only", "new_hia_compilations": 0,
                          "new_library_loads": 0, "new_native_calls": 0, "new_guest_boots": 0},
    }

def outputs(root=ROOT):
    inputs = read_pins(root)
    linux_definition(inputs)
    profile = compiler_contract(inputs)
    counts = source_counts(render())
    if counts != {"functions": 1, "blocks": 4, "instructions": 56}:
        raise ValueError("exact authored source counts")
    for key, value in counts.items():
        if value > profile["link_payload_limits"][key]:
            raise ValueError("unchanged source capacity")
    return {SOURCE: render(), ABI: json_bytes(make_abi()), LINUX_LOCK: json_bytes(make_lock(inputs))}

def check(root=ROOT):
    expected = outputs(root)
    for name, raw in expected.items():
        if (root / name).read_bytes() != raw:
            raise ValueError("authored file differs: " + name)
    observed = {}
    for name in source_paths():
        path = root / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.is_symlink() or stat.S_IMODE(info.st_mode) != 0o644:
            raise ValueError("exact source file/mode: " + name)
        observed[name] = {**identity(path.read_bytes()), "mode": stat.S_IMODE(info.st_mode)}
    return {"status": "SOURCE_BOUND", "source": identity(expected[SOURCE]),
            "abi": identity(expected[ABI]), "linux_lock": identity(expected[LINUX_LOCK]),
            "declared_inputs": len(observed), "inputs": observed,
            "source_counts": source_counts(expected[SOURCE]), "exports": list(EXPORTS),
            "new_hia_compilations": 0, "new_library_loads": 0, "new_native_calls": 0,
            "new_guest_boots": 0}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError("fresh isolated Python -I -S -B required")
    root = args.root.resolve(strict=True)
    if args.write:
        for name, raw in outputs(root).items():
            target = root / name
            if target.exists():
                if target.read_bytes() != raw:
                    raise ValueError("refuse overwrite: " + name)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
                target.chmod(0o644)
    print(json.dumps(check(root), sort_keys=True))

if __name__ == "__main__":
    main()
