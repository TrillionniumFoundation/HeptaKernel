#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author only ordinary HIA source for fixed Linux jiffies64 value comparisons."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "hepta.hia.program.disjoint.v1"
SOURCE_REL = "src/linux_jiffies64_v1.hepta"
ABI_REL = "compatibility/native-linux-jiffies64-v1-abi.json"
LINUX_LOCK_REL = "compatibility/native-linux-jiffies64-v1-linux-source-lock.json"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
UPSTREAM = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_PREFIX = "tests/linux_reference/jiffies64_locked/"
PINS = tuple(json.loads(r'''[
  {
    "bytes": 21834,
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90",
    "path": "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650"
  },
  {
    "bytes": 782,
    "git_blob": "46b15e2aaefb4e7a4d21c8797ec4d1578998981c",
    "path": "tests/linux_reference/jiffies64_locked/include/linux/typecheck.h",
    "sha256": "a456610ba55e62234f7c830d6017d3bd17b3c97397b9e5eb009b758da13aa878"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "path": "tests/linux_reference/jiffies64_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  }
]'''))
OPERATIONS = ("time_after64", "time_before64", "time_after_eq64",
              "time_before_eq64", "time_in_range64")
EXPORTS = tuple("native_linux_" + name + "_v1" for name in OPERATIONS)
MACROS = {
    "time_after64": ("a,b", "(typecheck(__u64,a)&&typecheck(__u64,b)&&((__s64)((b)-(a))<0))"),
    "time_before64": ("a,b", "time_after64(b,a)"),
    "time_after_eq64": ("a,b", "(typecheck(__u64,a)&&typecheck(__u64,b)&&((__s64)((a)-(b))>=0))"),
    "time_before_eq64": ("a,b", "time_after_eq64(b,a)"),
    "time_in_range64": ("a,b,c", "(time_after_eq64(a,b)&&time_before_eq64(a,c))"),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def identity(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_inputs(root: Path = ROOT) -> dict[str, bytes]:
    result = {}
    for row in PINS:
        path = root / row["path"]
        require(path.is_file() and not path.is_symlink(), "missing or symlinked pinned input")
        result[row["path"]] = path.read_bytes()
    verify_pins(result)
    return result


def verify_pins(inputs: dict[str, bytes]) -> None:
    require(set(inputs) == {row["path"] for row in PINS}, "pinned input set")
    for row in PINS:
        require(identity(inputs[row["path"]]) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "pinned input bytes: " + row["path"])


def macro(text: str, name: str) -> tuple[str, str, str]:
    lines = text.splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines)
              if re.match(r"^#define[ \t]+" + re.escape(name) + r"\(", line)]
    require(len(starts) == 1, "unique Linux macro: " + name)
    index = starts[0]
    raw = lines[index]
    while raw.rstrip().endswith("\\"):
        index += 1
        require(index < len(lines), "unterminated Linux macro")
        raw += lines[index]
    logical = re.sub(r"\\\r?\n", "", raw)
    found = re.fullmatch(r"#define[ \t]+" + re.escape(name) + r"\(([^)]*)\)[ \t]*(.*?)\s*", logical, re.S)
    require(found is not None, "Linux macro form")
    args = re.sub(r"\s+", "", found.group(1))
    body = re.sub(r"\s+", "", found.group(2))
    return args, body, raw


def macro_proof(inputs: dict[str, bytes]) -> dict:
    header = inputs[LINUX_PREFIX + "include/linux/jiffies.h"].decode("utf-8")
    result = {}
    for name, expected in MACROS.items():
        args, body, raw = macro(header, name)
        require((args, body) == expected, "fixed upstream macro body: " + name)
        result[name] = {"parameters": args.split(","), "normalized_body": body,
                        "original_definition": identity(raw.encode())}
    typecheck = inputs[LINUX_PREFIX + "include/linux/typecheck.h"].decode("utf-8")
    require("Always evaluates to 1" in typecheck and "#define typecheck(type,x)" in typecheck,
            "fixed typecheck contract")
    width = inputs[LINUX_PREFIX + "include/uapi/asm-generic/int-ll64.h"].decode("utf-8")
    require("typedef __signed__ long long __s64;" in width and
            "typedef unsigned long long __u64;" in width, "fixed scalar width definitions")
    return result


def profile_proof(inputs: dict[str, bytes]) -> dict:
    lock = json.loads(inputs[COMPILER_LOCK])
    require(lock["profile"] == PROFILE and lock["metadata_contract"] == 1, "compiler profile")
    require(lock["public_parameters"] ==
            "0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six",
            "public scalar parameters")
    require(lock["public_results"] == "zero or one scalar/unit result; no borrowed or owned result",
            "public scalar result")
    require(lock["alloc_allowed_in_link_profile"] is False, "allocation contract")
    return {
        "profile": PROFILE, "lock": COMPILER_LOCK,
        "lock_identity": identity(inputs[COMPILER_LOCK]),
        "public_scalar_parameters_admitted_by_lock": True,
        "public_scalar_results_admitted_by_lock": True,
        "maximum_register_words_used": 3, "effects": [],
        "scalar_codes": {"u64": 1, "bool": 5},
        "scalar_code_origin": {
            "repository": "TrillionniumFoundation/Hepta",
            "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
            "path": "tools/generate_hia_selfhost.py",
            "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
            "facts": "TYPES assigns u64=1/bool=5; normalize(type5) masks result with 1",
        },
        "new_compiler_execution_claimed": False,
        "source_contract_is_not_compiler_qualification": True,
    }


def derive_source(inputs: dict[str, bytes]) -> tuple[bytes, dict]:
    verify_pins(inputs)
    macros = macro_proof(inputs)
    profile = profile_proof(inputs)
    pieces = ["hia-asm.v1 " + PROFILE + " selfhost_elf\n",
              "exports(" + ",".join(EXPORTS) + ")\n"]
    specifications = (
        ("time_after64", "b", "a", "ge"),
        ("time_before64", "a", "b", "ge"),
        ("time_after_eq64", "a", "b", "lt"),
        ("time_before_eq64", "b", "a", "lt"),
    )
    for name, left, right, comparison in specifications:
        pieces.append(
            f"fn native_linux_{name}_v1(a:u64,b:u64) -> (bool) effects() entry(start)\n"
            "block start(a:u64,b:u64)\n"
            f"  distance:u64 = int.sub.wrap({left},{right})\n"
            '  half:u64 = const() {"value":9223372036854775808}\n'
            f"  answer:bool = compare.{comparison}(distance,half)\n"
            "  ret(answer)\nend\n"
        )
    pieces.append(
        "fn native_linux_time_in_range64_v1(a:u64,b:u64,c:u64) -> (bool) effects() entry(start)\n"
        "block start(a:u64,b:u64,c:u64)\n"
        "  left_distance:u64 = int.sub.wrap(a,b)\n"
        "  right_distance:u64 = int.sub.wrap(c,a)\n"
        '  half:u64 = const() {"value":9223372036854775808}\n'
        "  after_start:bool = compare.lt(left_distance,half)\n"
        "  before_end:bool = compare.lt(right_distance,half)\n"
        "  answer:bool = bool.and(after_start,before_end)\n"
        "  ret(answer)\nend\n"
    )
    source = "".join(pieces).encode("ascii")
    proof = {
        "schema": "heptakernel.linux-jiffies64-authorship.v1",
        "functions": 5, "blocks": 5, "instructions": 23,
        "macro_definitions": macros, "profile": profile,
        "unchanged_existing_sources": True, "import_count": 0,
        "source_identity": identity(source),
        "equivalence": {
            "modulus": "18446744073709551616", "half": "9223372036854775808",
            "signed_negative": "wrapped u64 >= 2^63",
            "signed_nonnegative": "wrapped u64 < 2^63",
            "antipodal": "Both strict predicates true; both inclusive predicates false.",
            "range": "The exact conjunction of the two inclusive predicates on every u64 triple.",
            "typecheck": "Typed u64 parameters supply the fixed Linux __u64 input domain.",
        },
        "compiler_executions": 0, "native_executions": 0, "guest_executions": 0,
    }
    return source, proof


def linux_lock_document() -> dict:
    return {
        "schema": "heptakernel.linux-jiffies64-source-lock.v1",
        "repository": "torvalds/linux", "commit": UPSTREAM,
        "selected_macros": list(OPERATIONS),
        "files": [
            {"path": row["path"][len(LINUX_PREFIX):],
             "local_path": row["path"],
             **{key: row[key] for key in ("bytes", "sha256", "git_blob")}}
            for row in PINS if row["path"].startswith(LINUX_PREFIX)
        ],
        "read_global_jiffies": False, "read_get_jiffies_64": False,
        "partial_header_semantic_scope": "Only the five supplied-value macros and their scalar typecheck/width definitions.",
    }


def abi_document(source: bytes, proof: dict) -> dict:
    exports = []
    for operation, name in zip(OPERATIONS, EXPORTS):
        parameters = ["a:u64", "b:u64"] + (["c:u64"] if operation == "time_in_range64" else [])
        exports.append({"name": name, "linux_macro": operation, "parameters": parameters,
                        "parameter_codes": [1] * len(parameters), "result": "bool",
                        "result_code": 5, "effect_mask": 0, "effects": [],
                        "metadata_contract": 1, "scalar_register_words": len(parameters),
                        "canonical_result_values": [0, 1]})
    return {
        "schema": "heptakernel.native-linux-jiffies64-v1-abi.v1",
        "source": SOURCE_REL, "author": "tools/author_linux_jiffies64_v1.py",
        "profile": PROFILE, "compiler_lock": COMPILER_LOCK,
        "source_identity": identity(source), "authorship": proof,
        "metadata_contract": 1, "export_count": 5, "exports": exports,
        "import_count": 0, "imports": [], "buffer_roots": 0,
        "input_domain": "All full-width u64 supplied values, with no pointer interpretation.",
        "result_semantics": "Linux logical truth returned as the existing HIA bool scalar.",
        "linux_reference": {"repository": "torvalds/linux", "commit": UPSTREAM, "lock": LINUX_LOCK_REL},
        "wrap_semantics": {
            "modulus": "18446744073709551616", "half_period": "9223372036854775808",
            "signed_cast": "Two's-complement signed64 interpretation of an unsigned64 wrapped subtraction.",
            "saturation": "None; these comparison macros intentionally wrap.",
            "ordinary_chronology_precondition": "Separations strictly less than 2^63; all other inputs still have the exact defined macro result.",
            "antipodal_strict_predicates": [True, True],
            "antipodal_inclusive_predicates": [False, False],
            "range_forward_distance_equivalence_precondition": "(end-start) mod 2^64 < 2^63",
        },
        "purity": {"effects": [], "reads_memory": False, "writes_memory": False,
                   "reads_clock": False, "uses_HZ": False, "allocates": False},
        "excluded": ["jiffies global acquisition", "hardware clock", "HZ conversions",
                     "timer registration", "sleep/scheduling", "time setting",
                     "syscall routing", "default runtime", "privileged execution"],
        "required_future_qualification": ["original locked compiler admission",
                    "actual scalar metadata and linked text", "all-export stack",
                    "independent ordinary native observations"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def json_bytes(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def source_paths(root: Path = ROOT) -> tuple[Path, ...]:
    names = {
        SOURCE_REL, ABI_REL, LINUX_LOCK_REL,
        "tools/author_linux_jiffies64_v1.py",
        "tests/linux_jiffies64_v1_reference.py",
        "tests/linux_jiffies64_v1_cases.py",
        "tests/test_linux_jiffies64_v1_models.py",
        "tests/test_author_linux_jiffies64_v1.py",
        "docs/native-linux-jiffies64-v1.md",
        *(row["path"] for row in PINS),
    }
    return tuple(root / name for name in sorted(names))


def check(*, root: Path = ROOT, source: bytes | None = None,
          abi: bytes | None = None, linux_lock: bytes | None = None) -> dict:
    inputs = read_inputs(root)
    expected, proof = derive_source(inputs)
    actual = (root / SOURCE_REL).read_bytes() if source is None else source
    metadata = (root / ABI_REL).read_bytes() if abi is None else abi
    locked = (root / LINUX_LOCK_REL).read_bytes() if linux_lock is None else linux_lock
    require(actual == expected, "authored source bytes")
    require(metadata == json_bytes(abi_document(expected, proof)), "authored ABI bytes")
    require(locked == json_bytes(linux_lock_document()), "authored Linux lock bytes")
    require(len(re.findall(rb"^fn ", actual, re.M)) == 5, "function count")
    require(len(re.findall(rb"^block ", actual, re.M)) == 5, "block count")
    require(len(re.findall(rb"^  \S", actual, re.M)) == 23, "instruction count")
    return {"schema":"heptakernel.linux-jiffies64-source-check.v1", "status":"PASS",
            "functions":5, "blocks":5, "instructions":23, "authorship":proof,
            "source":identity(actual), "abi":identity(metadata), "linux_lock":identity(locked),
            "declared_inputs":len(source_paths(root)), "compiler_executions":0,
            "native_executions":0, "guest_executions":0}


def main() -> None:
    if not __debug__:
        raise SystemExit("optimized source checks are not permitted")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    require(not (args.write and args.check), "--write and --check are exclusive")
    if args.write:
        source, proof = derive_source(read_inputs())
        for relative, raw in ((SOURCE_REL, source),
                              (ABI_REL, json_bytes(abi_document(source, proof))),
                              (LINUX_LOCK_REL, json_bytes(linux_lock_document()))):
            path = ROOT / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            require(not path.exists() or path.read_bytes() == raw,
                    "preserve earlier differing source; use a fresh candidate root")
            if not path.exists():
                path.write_bytes(raw)
                path.chmod(0o644)
    result = check()
    if args.manifest is not None:
        target = args.manifest.resolve()
        require(not target.is_relative_to(ROOT.resolve()), "manifest must be outside source root")
        require(not target.exists(), "manifest already exists")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(json_bytes(result))
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
