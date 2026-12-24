"""Author the fixed Linux reciprocal_scale leaf without changing any toolchain rule."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_reciprocal_scale_v1.hepta"
ABI_REL = "compatibility/native-linux-reciprocal-scale-v1-abi.json"
LOCK_REL = "compatibility/native-linux-reciprocal-scale-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/int_sqrt_locked/include/linux/math.h"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
FIXTURES = "tests/fixtures/linux_reciprocal_scale_v1/"
COMPILER_FIXTURES = "tests/fixtures/linux_hweight_v1/"
LITERALS = FIXTURES + "literals.py.txt"
VM_PARENT = FIXTURES + "typed-parent.py.txt"
VM_LINEAGE = FIXTURES + "typed-whole-inverse.json"
PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/math.h",
    "origin_path": "include/linux/math.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/types.h",
    "origin_path": "include/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
    "origin_path": "include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
    "origin_path": "include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
    "origin_path": "include/uapi/asm-generic/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
    "origin_path": "include/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
    "origin_path": "tools/generate_hia_selfhost.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
    "origin_path": "tools/hia_selfhost_effects.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
    "origin_path": "tools/hia_selfhost_exports.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "reuse_existing_published_data": true
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/typed-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete published GCD typed source retained as data; reciprocal_scale has not been executed.",
    "bytes": 15075,
    "sha256": "cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43",
    "git_blob": "c8204f198621ed2c92356ee8cec2d2de204edd76",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete four-edit typed lineage, statically reconstructed in both directions; no new interpreter execution.",
    "bytes": 2392,
    "sha256": "1a3dd067f38b7c97b6eb996269bb49123f26cc2084b46d2810e352ce7d0e43e2",
    "git_blob": "c98cf7037710ab0ed85b37449e2cad0bd4ebfece",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Independent fixed integer facts; proposed tests have not executed.",
    "bytes": 5402,
    "sha256": "48c7496c0212df0a711524caec064ce3f51139b7309a31013727d2acefceb63f",
    "git_blob": "f02d52242dc166d9b4da4ce010a4966be2df58c7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete published int_sqrt author retained as data; no author emit or old suite rerun.",
    "bytes": 31136,
    "sha256": "a5ba8bd34bcf181b5846019b24411451038603ac967780a33172d9c1fa40a1ff",
    "git_blob": "45198467b094644a3555f303190bca3fa33a78a3",
    "mode": 420
  }
]''')
EXPORTS = ("native_linux_reciprocal_scale_v1",)
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_reciprocal_scale_v1.py",
    "tests/linux_reciprocal_scale_v1_reference.py", "tests/linux_reciprocal_scale_v1_cases.py",
    "tests/linux_reciprocal_scale_v1_text.py", "tests/test_linux_reciprocal_scale_v1.py",
    "docs/native-linux-reciprocal-scale-v1.md",
)
EXPECTED_DEFINITIONS = json.loads(r'''{
  "reciprocal_scale": {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/math.h",
    "signature": "static inline u32 reciprocal_scale(u32 val, u32 ep_ro)",
    "text": "static inline u32 reciprocal_scale(u32 val, u32 ep_ro)\n{\n\treturn (u32)(((u64) val * ep_ro) >> 32);\n}"
  }
}''')
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_reciprocal_scale_v1)
fn native_linux_reciprocal_scale_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":4294967295}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  product:u64 = int.mul.wrap(normalized_left,normalized_right)
  shift:u64 = const() {"value":32}
  result:u64 = int.shr.checked(product,shift)
  ret(result)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 26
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
    result = {}
    for name, expected in EXPECTED_DEFINITIONS.items():
        text = inputs[expected["path"]].decode("ascii")
        pattern = r"^" + re.escape(expected["signature"]) + r"\n\{\n.*?^\}"
        rows = re.findall(pattern, text, re.M | re.S)
        if rows != [expected["text"]]:
            raise ValueError("complete Linux definition changed: " + name)
        result[name] = rows[0]
    types = inputs["tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h"].decode("ascii")
    for declaration in ("typedef unsigned int __u32;", "typedef unsigned long long __u64;"):
        if declaration not in types:
            raise ValueError("fixed unsigned32/64 types")
    aliases = inputs["tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h"].decode("ascii")
    for declaration in ("typedef __u32 u32;", "typedef __u64 u64;"):
        if declaration not in aliases:
            raise ValueError("fixed kernel unsigned aliases")
    generic_types = inputs["tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h"].decode("ascii")
    if "#include <asm-generic/int-ll64.h>" not in generic_types:
        raise ValueError("fixed generic integer type source")
    compiler = inputs[COMPILER_FIXTURES + "generate_hia_selfhost.py.txt"].decode("ascii")
    if '"u64": 1' not in compiler:
        raise ValueError("existing scalar code")
    for op in ("int.mul.wrap", "bit.and", "int.shr.checked"):
        if ("@" + op + "@") not in compiler or ("'" + op + "'") not in compiler:
            raise ValueError("locked compiler scalar operation: " + op)
    effects = inputs[COMPILER_FIXTURES + "hia_selfhost_effects.py.txt"].decode("ascii")
    if '"int.shr.checked": 8' not in effects or "def require_effects(" not in effects:
        raise ValueError("unchanged checked-shift effect obligation")
    return result

def render():
    source = HIA_SOURCE.encode("ascii")
    assert b"\n\n" not in source and source.endswith(b"end\n")
    return source

def make_lock(inputs):
    definitions = linux_definitions(inputs)
    return {
        "schema": "heptakernel.linux-reciprocal-scale-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": {
            "function": "reciprocal_scale", "definition_path": "include/linux/math.h",
            "parameters": ["u32 val", "u32 ep_ro"], "result": "u32", "numeric_word_width": 32,
            "raw_carriers": "Two exact u64 words normalized independently to low32.",
            "endpoint_zero": "The original expression returns zero; no division or nonzero precondition.",
            "excluded": ["reciprocal_divide", "reciprocal_value", "reciprocal_value_adv"],
        },
        "scope": "Complete original scalar definition plus nine selected whole Linux header/type evidence files. This is not a recursive C include, assembly or Kconfig closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
        "definitions": {name: {"text": body, **identity(body.encode("ascii"))}
                        for name, body in definitions.items()},
        "equivalence": "For normalized a,b in [0,2^32-1], their product is below2^64. Existing u64 int.mul.wrap is therefore exact; fixed right shift32 and zero-extended return reproduce the C u32 result. The raw upper halves are discarded before multiplication.",
        "range": "Endpoint0 returns0. For endpoint>0, 0<=result<endpoint. The global maximum is4294967294.",
    }

def make_abi():
    source = render()
    return {
        "schema": "heptakernel.native-linux-reciprocal-scale-v1-abi.v1", "source": SOURCE_REL,
        "source_identity": identity(source), "profile": PROFILE, "metadata_contract": 1,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 1,
        "exports": [{"name": EXPORTS[0], "linux_name": "reciprocal_scale",
                     "parameters": ["left:u64", "right:u64"], "parameter_codes": [1, 1],
                     "scalar_register_words": 2, "result": "u64", "result_code": 1,
                     "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
                     "selected_bits": 32, "result_range": [0, 4294967294],
                     "linux_parameter_order": ["val", "ep_ro"]}],
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "record_count_expected": 1, "metadata_bytes_expected": 32 + 320,
        "relocations_expected": 0,
        "input_domain": "Every pair of exact raw u64 words. Both are normalized to low32 before any multiplication.",
        "output_encoding": "Zero-extended unsigned32 data in a u64 carrier, never errno or bool.",
        "arithmetic": "The exact normalized product is at most18446744065119617025, strictly below2^64; the high32 result is floor(product/2^32).",
        "endpoint_zero": "Return zero; the half-open nonempty range promise applies only when normalized endpoint is positive.",
        "effect_contract": "A single checked right shift by constant32 retains trap effect8. Every canonical input returns without reading or writing memory.",
        "instruction_bound": {"canonical_instructions": 7, "canonical_blocks": 1,
                              "checked_shifts": 1, "interpreter_fuel_limit": 64},
        "source_counts": {"functions": len(re.findall(rb"(?m)^fn ", source)),
                          "blocks": len(re.findall(rb"(?m)^block ", source)),
                          "instructions": sum(line.startswith(b"  ") for line in source.splitlines())},
        "source_only_profiles": "Linux's u32 conversion is modeled numerically; no32-bit native ABI execution is claimed.",
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "qualification": {"stage": "source_only_candidate", "new_hia_compilations": 0,
                          "new_library_loads": 0, "new_native_calls": 0, "new_guest_boots": 0},
    }

def check(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    lock = json.loads(inputs[PROFILE_LOCK])
    if lock["profile"] != PROFILE or lock["metadata_contract"] != 1 or lock["public_exports"] < 1:
        raise ValueError("unchanged profile capacity")
    abi = make_abi()
    if abi["source_counts"] != {"functions": 1, "blocks": 1, "instructions": 7}:
        raise ValueError("complete reciprocal-scale source count")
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
