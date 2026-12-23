"""Author the full-word Linux ktime_set helper from fixed Linux source and flags."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_ktime_set_v1.hepta"
ABI_REL = "compatibility/native-linux-ktime-set-v1-abi.json"
LOCK_REL = "compatibility/native-linux-ktime-set-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/ktime_units_locked/include/linux/ktime.h"
TIME_HEADER = "tests/linux_reference/time64_locked/include/linux/time64.h"
LINUX_MAKE = "tests/linux_reference/ktime_delta_locked/Makefile"
LINUX_INTEGER_DOC = "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt"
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
    "bytes": 1589,
    "commit": "6bf9898445ee86ccd4979baada7e9d3fad3034e5",
    "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707",
    "mode": 420,
    "origin_path": "src/linux_ktime_order_v1.hepta",
    "path": "src/linux_ktime_order_v1.hepta",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce"
  },
  {
    "bytes": 4793,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
    "mode": 420,
    "origin_path": "include/linux/time64.h",
    "path": "tests/linux_reference/time64_locked/include/linux/time64.h",
    "repository": "torvalds/linux",
    "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1"
  },
  {
    "bytes": 81061,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "mode": 420,
    "origin_path": "Makefile",
    "path": "tests/linux_reference/ktime_delta_locked/Makefile",
    "repository": "torvalds/linux",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  {
    "bytes": 10220,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "bee3b1bca9a7b46bcf9911f036c3280e77b4405a",
    "mode": 420,
    "origin_path": "Documentation/atomic_t.txt",
    "path": "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
    "repository": "torvalds/linux",
    "sha256": "717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0"
  }
]''')
EXPECTED_DEFINITIONS = json.loads(r'''{
  "ktime_set": "static inline ktime_t ktime_set(const s64 secs, const unsigned long nsecs)\n{\n\tif (unlikely(secs >= KTIME_SEC_MAX))\n\t\treturn KTIME_MAX;\n\n\treturn secs * NSEC_PER_SEC + (s64)nsecs;\n}",
  "KTIME_MAX": "#define KTIME_MAX\t\t\t((s64)~((u64)1 << 63))",
  "KTIME_SEC_MAX": "#define KTIME_SEC_MAX\t\t\t(KTIME_MAX / NSEC_PER_SEC)",
  "NSEC_PER_SEC": "#define NSEC_PER_SEC\t1000000000L",
  "KBUILD_OVERFLOW": "KBUILD_CFLAGS\t+= -fno-strict-overflow",
  "SIGNED_OVERFLOW": "While atomic_t, atomic_long_t and atomic64_t use int, long and s64\nrespectively (for hysterical raisins), the kernel uses -fno-strict-overflow\n(which implies -fwrapv) and defines signed overflow to behave like\n2s-complement."
}''')
EXPORTS = ("native_linux_ktime_set_v1",)
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_ktime_set_v1.py",
    "tests/linux_ktime_set_v1_reference.py", "tests/linux_ktime_set_v1_cases.py",
    "tests/linux_ktime_set_v1_text.py", "tests/test_linux_ktime_set_v1.py",
    "docs/native-linux-ktime-set-v1.md",
)
HIA_TEXT = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_ktime_set_v1)
fn native_linux_ktime_set_v1(secs:u64,nsecs:u64) -> (u64) effects() entry(start)
block start(secs:u64,nsecs:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  ranked_secs:u64 = int.add.wrap(secs,sign_bit)
  ranked_limit:u64 = const() {"value":9223372046078147844}
  below_limit:bool = compare.lt(ranked_secs,ranked_limit)
  branch below_limit combine(secs,nsecs) saturated()
block combine(combine_secs:u64,combine_nsecs:u64)
  per_second:u64 = const() {"value":1000000000}
  product:u64 = int.mul.wrap(combine_secs,per_second)
  answer:u64 = int.add.wrap(product,combine_nsecs)
  ret(answer)
block saturated()
  maximum:u64 = const() {"value":9223372036854775807}
  ret(maximum)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 25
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
    locations = {
        "ktime_set": HEADER, "KTIME_MAX": TIME_HEADER, "KTIME_SEC_MAX": TIME_HEADER,
        "NSEC_PER_SEC": "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
        "KBUILD_OVERFLOW": LINUX_MAKE, "SIGNED_OVERFLOW": LINUX_INTEGER_DOC,
    }
    result = {}
    for name, expected in EXPECTED_DEFINITIONS.items():
        content = inputs[locations[name]].decode()
        if name == "ktime_set":
            found = re.findall(r"^static inline ktime_t ktime_set\([^\n]*\)\n\{\n.*?^\}", content, re.M | re.S)
        elif name in ("KBUILD_OVERFLOW", "SIGNED_OVERFLOW"):
            found = [expected] if content.count(expected) == 1 else []
        else:
            found = re.findall(r"^#define " + re.escape(name) + r"\s[^\n]*$", content, re.M)
        if len(found) != 1 or found[0] != expected:
            raise ValueError("whole Linux definition changed: " + name)
        result[name] = found[0]
    types = inputs["tests/linux_reference/ktime_units_locked/include/linux/types.h"].decode()
    if not re.search(r"typedef\s+s64\s+ktime_t\s*;", types):
        raise ValueError("ktime_t type")
    compiler = inputs["tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt"].decode()
    if '"u64": 1' not in compiler or '"bool": 5' not in compiler:
        raise ValueError("existing scalar codes")
    for op in ("int.add.wrap", "int.mul.wrap", "compare.lt", "branch", "ret"):
        if ("@" + op + "@") not in compiler or ("'" + op + "'") not in compiler:
            raise ValueError("locked compiler scalar operation: " + op)
    parent = inputs["src/linux_ktime_order_v1.hepta"].decode()
    if "\n\n" in parent or "effects() entry(start)" not in parent or "int.add.wrap" not in parent:
        raise ValueError("fixed no-effect v1 syntax precedent")
    return result

def render():
    source = HIA_TEXT.encode()
    assert b"\n\n" not in source and source.endswith(b"end\n")
    return source

def make_lock(inputs):
    definitions = linux_definitions(inputs)
    return {
        "schema": "heptakernel.linux-ktime-set-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": {"architecture": "x86_64", "abi": "LP64", "CONFIG_64BIT": True,
                      "BITS_PER_LONG": 64, "signed_representation": "twos_complement",
                      "KBUILD_CFLAGS": "-fno-strict-overflow", "later_flag_overrides": False},
        "scope": "Complete semantic, integer-type and word-size files, not a recursive C build closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
        "definitions": {name: {"text": body, **identity(body.encode())} for name, body in definitions.items()},
    }

def make_abi():
    source = render()
    return {
        "schema": "heptakernel.native-linux-ktime-set-v1-abi.v1",
        "source": SOURCE_REL, "source_identity": identity(source), "profile": PROFILE,
        "metadata_contract": 1, "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 1,
        "exports": [{"name": EXPORTS[0], "parameters": ["secs:u64", "nsecs:u64"],
                     "parameter_codes": [1, 1], "scalar_register_words": 2,
                     "result": "u64", "result_code": 1, "effects": [], "effect_mask": 0,
                     "metadata_contract": 1}],
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "input_domain": "All raw u64 pairs: secs is signed s64 bits; nsecs is the complete unsigned-long word under the selected LP64 ABI.",
        "output_encoding": "The complete raw word of the Linux signed result.",
        "arithmetic": "If signed secs >= floor(KTIME_MAX / 1000000000), return KTIME_MAX before multiplication; otherwise return secs * 1000000000 + nsecs modulo 2^64.",
        "linux_conversion_scope": "Fixed x86-64 LP64 Linux flags define two-complement signed overflow; nsecs casts preserve the full word. No normalized-nanoseconds precondition or post-addition saturation is introduced.",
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
    profile = json.loads(inputs[PROFILE_LOCK])
    if profile["profile"] != PROFILE or profile["metadata_contract"] != 1 or profile["public_exports"] < 1:
        raise ValueError("unchanged profile capacity")
    abi = make_abi()
    for key, value in abi["source_counts"].items():
        if value > profile["link_payload_limits"][key]:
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
    return {"status": "SOURCE_BOUND", "source": identity(expected[SOURCE_REL]),
            "exports": list(EXPORTS), "source_counts": abi["source_counts"],
            "declared_inputs": len(source_paths()), "inputs": source_inputs,
            "new_hia_compilations": 0, "new_native_calls": 0,
            "new_library_loads": 0, "new_guest_boots": 0}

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
