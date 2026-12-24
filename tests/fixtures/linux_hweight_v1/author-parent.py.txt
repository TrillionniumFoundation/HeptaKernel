"""Author nine pure supplied-word ktime helpers from pinned Linux definitions."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_ktime_scalars_v1.hepta"
ABI_REL = "compatibility/native-linux-ktime-scalars-v1-abi.json"
LOCK_REL = "compatibility/native-linux-ktime-scalars-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/ktime_units_locked/include/linux/ktime.h"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
PINS = json.loads(r'''[
  {
    "bytes": 5542,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420,
    "origin_path": "include/linux/ktime.h",
    "path": "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
    "repository": "torvalds/linux",
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a"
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
    "bytes": 426,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420,
    "origin_path": "include/vdso/time64.h",
    "path": "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
    "repository": "torvalds/linux",
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834"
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
    "path": "src/linux_jiffies64_v1.hepta",
    "origin_path": "src/linux_jiffies64_v1.hepta",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "e8b9bae6da2da182dc77c0df7e5ade21947e3e49",
    "git_blob": "45f81a6886c901ea9670fdbd97473873f5a56794",
    "bytes": 1644,
    "sha256": "3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617",
    "mode": 420
  }
]''')
# Fixed Linux operations in declaration order. Factors are positive u64 words.
OPERATIONS = (
    ("ktime_to_ns", "identity", 1, 1),
    ("ns_to_ktime", "identity", 1, 1),
    ("us_to_ktime", "scale", 1000, 1),
    ("ms_to_ktime", "scale", 1000000, 1),
    ("ktime_add_us", "add", 1000, 2),
    ("ktime_add_ms", "add", 1000000, 2),
    ("ktime_sub_us", "sub", 1000, 2),
    ("ktime_sub_ms", "sub", 1000000, 2),
    ("ktime_add_unsafe", "add_raw", 1, 2),
)
EXPORTS = tuple("native_linux_" + name + "_v1" for name, _, _, _ in OPERATIONS)
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_ktime_scalars_v1.py",
    "tests/linux_ktime_scalars_v1_reference.py", "tests/linux_ktime_scalars_v1_cases.py",
    "tests/linux_ktime_scalars_v1_text.py", "tests/test_linux_ktime_scalars_v1.py",
    "docs/native-linux-ktime-scalars-v1.md",
)
EXPECTED_FUNCTIONS = {
    "ktime_to_ns": "staticinlines64ktime_to_ns(constktime_tkt){returnkt;}",
    "ns_to_ktime": "staticinlinektime_tns_to_ktime(u64ns){returnns;}",
    "us_to_ktime": "staticinlinektime_tus_to_ktime(u64us){returnus*NSEC_PER_USEC;}",
    "ms_to_ktime": "staticinlinektime_tms_to_ktime(u64ms){returnms*NSEC_PER_MSEC;}",
    "ktime_add_us": "staticinlinektime_tktime_add_us(constktime_tkt,constu64usec){returnktime_add_ns(kt,usec*NSEC_PER_USEC);}",
    "ktime_add_ms": "staticinlinektime_tktime_add_ms(constktime_tkt,constu64msec){returnktime_add_ns(kt,msec*NSEC_PER_MSEC);}",
    "ktime_sub_us": "staticinlinektime_tktime_sub_us(constktime_tkt,constu64usec){returnktime_sub_ns(kt,usec*NSEC_PER_USEC);}",
    "ktime_sub_ms": "staticinlinektime_tktime_sub_ms(constktime_tkt,constu64msec){returnktime_sub_ns(kt,msec*NSEC_PER_MSEC);}",
}
EXPECTED_MACROS = {
    "ktime_add_unsafe": "#definektime_add_unsafe(lhs,rhs)((u64)(lhs)+(rhs))",
    "ktime_add_ns": "#definektime_add_ns(kt,nsval)((kt)+(nsval))",
    "ktime_sub_ns": "#definektime_sub_ns(kt,nsval)((kt)-(nsval))",
}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 22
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

def linux_definitions(inputs):
    header = inputs[HEADER].decode()
    result = {}
    for name, expected in EXPECTED_FUNCTIONS.items():
        pattern = r"^static inline (?:s64|ktime_t) " + re.escape(name) + r"\([^\n]*\)\n\{\n.*?^\}"
        rows = re.findall(pattern, header, re.M | re.S)
        if len(rows) != 1 or re.sub(r"\s+", "", rows[0]) != expected:
            raise ValueError("whole Linux definition changed: " + name)
        result[name] = rows[0]
    for name, expected in EXPECTED_MACROS.items():
        rows = re.findall(r"^#define " + re.escape(name) + r"\([^\n]+$", header, re.M)
        if len(rows) != 1 or re.sub(r"\s+", "", rows[0]) != expected:
            raise ValueError("whole Linux macro changed: " + name)
        result[name] = rows[0]
    types = inputs["tests/linux_reference/ktime_units_locked/include/linux/types.h"].decode()
    if not re.search(r"typedef\s+s64\s+ktime_t\s*;", types):
        raise ValueError("ktime_t type")
    constants = re.sub(r"\s+", "", inputs["tests/linux_reference/ktime_units_locked/include/vdso/time64.h"].decode())
    for required in ("#defineNSEC_PER_USEC1000L", "#defineNSEC_PER_MSEC1000000L"):
        if required not in constants:
            raise ValueError("Linux unit factor")
    compiler = inputs["tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt"].decode()
    if '"u64": 1' not in compiler:
        raise ValueError("existing scalar code")
    for op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
        if ("@" + op + "@") not in compiler or ("'" + op + "'") not in compiler:
            raise ValueError("locked compiler total operation: " + op)
    parent = inputs["src/linux_jiffies64_v1.hepta"].decode()
    if "\n\n" in parent or "effects() entry(start)" not in parent:
        raise ValueError("fixed no-effect v1 syntax precedent")
    return result

def render():
    pieces = ["hia-asm.v1 " + PROFILE + " selfhost_elf\n", "exports(" + ",".join(EXPORTS) + ")\n"]
    for (name, operation, factor, arity), exported in zip(OPERATIONS, EXPORTS):
        params = "value:u64" if arity == 1 else "value:u64,delta:u64"
        pieces.append("fn " + exported + "(" + params + ") -> (u64) effects() entry(start)\n")
        pieces.append("block start(" + params + ")\n")
        if operation == "identity":
            pieces.append("  ret(value)\nend\n")
            continue
        if operation == "add_raw":
            pieces.append("  result:u64 = int.add.wrap(value,delta)\n  ret(result)\nend\n")
            continue
        pieces.append('  factor:u64 = const() {"value":' + str(factor) + '}\n')
        operand = "value" if arity == 1 else "delta"
        pieces.append("  scaled:u64 = int.mul.wrap(" + operand + ",factor)\n")
        if operation == "scale":
            pieces.append("  ret(scaled)\nend\n")
        else:
            pieces.append("  result:u64 = int." + operation + ".wrap(value,scaled)\n")
            pieces.append("  ret(result)\nend\n")
    source = "".join(pieces).encode()
    assert b"\n\n" not in source and source.endswith(b"end\n")
    return source

def make_lock(inputs):
    definitions = linux_definitions(inputs)
    return {
        "schema": "heptakernel.linux-ktime-scalars-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": {"architecture": "x86_64", "abi": "LP64", "CONFIG_64BIT": True,
                      "BITS_PER_LONG": 64, "signed_representation": "twos_complement"},
        "scope": "Complete semantic, integer-type and word-size files, not a recursive C build closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
        "definitions": {name: {"text": body, **identity(body.encode())} for name, body in definitions.items()},
    }

def make_abi():
    source = render()
    exports = []
    for (_, operation, factor, arity), name in zip(OPERATIONS, EXPORTS):
        exports.append({"name": name, "parameters": ["value:u64"] + (["delta:u64"] if arity == 2 else []),
                        "parameter_codes": [1] * arity, "scalar_register_words": arity,
                        "result": "u64", "result_code": 1, "effects": [], "effect_mask": 0,
                        "metadata_contract": 1, "operation": operation, "unit_factor": factor})
    return {
        "schema": "heptakernel.native-linux-ktime-scalars-v1-abi.v1", "source": SOURCE_REL,
        "source_identity": identity(source), "profile": PROFILE, "metadata_contract": 1,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 9, "exports": exports,
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "input_domain": "Every raw u64 bit pattern per scalar; original signed ktime values use twos-complement bits.",
        "output_encoding": "Original full raw u64 bit pattern of the Linux result; negative ktime values are data.",
        "arithmetic": "Unsigned modulo 2^64 scaling and addition/subtraction. No signed-overflow assertion is used.",
        "linux_conversion_scope": "For the selected Linux x86-64 ABI, unsigned-to-ktime conversion preserves the word's twos-complement bits.",
        "source_counts": {"functions": len(re.findall(rb"(?m)^fn ", source)),
                          "blocks": len(re.findall(rb"(?m)^block ", source)),
                          "instructions": sum(line.startswith(b"  ") for line in source.splitlines())},
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "qualification": {"stage": "source_only", "new_hia_compilations": 0, "new_library_loads": 0,
                          "new_native_calls": 0, "new_guest_boots": 0},
    }

def check(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    lock = json.loads(inputs[PROFILE_LOCK])
    if lock["profile"] != PROFILE or lock["metadata_contract"] != 1 or lock["public_exports"] < 9:
        raise ValueError("unchanged profile capacity")
    abi = make_abi()
    for key, value in abi["source_counts"].items():
        if value > lock["link_payload_limits"][key]:
            raise ValueError("unchanged source capacity")
    expected = {SOURCE_REL: render(), ABI_REL: json_bytes(abi), LOCK_REL: json_bytes(make_lock(inputs))}
    for name, raw in expected.items():
        if (root / name).read_bytes() != raw:
            raise ValueError("authored file differs: " + name)
    source_inputs = {}
    for name in source_paths():
        path = root / name
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o644:
            raise ValueError("exact source file/mode: " + name)
        source_inputs[name] = identity(path.read_bytes())
    return {"status": "SOURCE_BOUND", "source": identity(expected[SOURCE_REL]), "exports": list(EXPORTS),
            "source_counts": abi["source_counts"], "declared_inputs": len(source_paths()), "inputs": source_inputs,
            "new_hia_compilations": 0, "new_native_calls": 0, "new_library_loads": 0, "new_guest_boots": 0}

def emit(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    for name, raw in ((SOURCE_REL, render()), (ABI_REL, json_bytes(make_abi())),
                      (LOCK_REL, json_bytes(make_lock(inputs)))):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)
    return check(root)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    print(json.dumps(emit(args.root) if args.emit else check(args.root), sort_keys=True))

if __name__ == "__main__":
    main()
