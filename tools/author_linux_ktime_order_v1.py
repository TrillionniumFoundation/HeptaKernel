#!/usr/bin/env python3
"""Author and byte-bind a supplied-value ktime ordering leaf; never compile/load."""
import argparse
import hashlib
import json
import re
from pathlib import Path

SOURCE = "src/linux_ktime_order_v1.hepta"
ABI = "compatibility/native-linux-ktime-order-v1-abi.json"
LOCK = "compatibility/native-linux-ktime-order-v1-linux-source-lock.json"
AUTHOR = "tools/author_linux_ktime_order_v1.py"
DOC = "docs/native-linux-ktime-order-v1.md"
REFERENCE = "tests/linux_ktime_order_v1_reference.py"
CASES = "tests/linux_ktime_order_v1_cases.py"
TEXT = "tests/linux_ktime_order_v1_text.py"
TEST = "tests/test_linux_ktime_order_v1_models.py"
ANCESTOR = "src/linux_time64_values_v1.hepta"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
BOOL_ABI = "compatibility/native-linux-jiffies64-v1-abi.json"
LINUX_REPOSITORY = "torvalds/linux"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/ktime_units_locked/include/linux/ktime.h"
EXPORTS = (
    "native_linux_ktime_compare_v1",
    "native_linux_ktime_after_v1",
    "native_linux_ktime_before_v1",
)
IMPORTS = ()
PINS = json.loads(r"""{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-jiffies64-v1-abi.json": {
    "bytes": 8537,
    "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68",
    "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c"
  },
  "src/linux_time64_values_v1.hepta": {
    "bytes": 19589,
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0",
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1"
  }
}""")
LINUX_PINS = json.loads(r"""{
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "origin_path": "include/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420,
    "origin_path": "include/linux/ktime.h",
    "path": "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
    "repository": "torvalds/linux",
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "origin_path": "include/linux/types.h",
    "path": "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "origin_path": "include/uapi/linux/types.h",
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  }
}""")
OWN_INPUTS = (SOURCE, ABI, LOCK, AUTHOR, DOC, REFERENCE, CASES, TEXT, TEST)
EXPECTED_C = {
    "ktime_compare": "staticinlineintktime_compare(constktime_tcmp1,constktime_tcmp2){if(cmp1<cmp2)return-1;if(cmp1>cmp2)return1;return0;}",
    "ktime_after": "staticinlineboolktime_after(constktime_tcmp1,constktime_tcmp2){returnktime_compare(cmp1,cmp2)>0;}",
    "ktime_before": "staticinlineboolktime_before(constktime_tcmp1,constktime_tcmp2){returnktime_compare(cmp1,cmp2)<0;}",
}


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def source_paths():
    return tuple(sorted(set(OWN_INPUTS) | set(PINS) | set(LINUX_PINS)))


def function_text(source, name):
    matches = re.findall(r"^fn " + re.escape(name) + r"\([^\n]*\n.*?^end\n",
                         source, flags=re.M | re.S)
    if len(matches) != 1:
        raise ValueError("exactly one whole HIA function required: " + name)
    return matches[0]


def linux_functions(header):
    found = {}
    for name, expected in EXPECTED_C.items():
        pattern = (r"^static inline (?:int|bool) " + re.escape(name)
                   + r"\(const ktime_t cmp1, const ktime_t cmp2\)\n\{\n.*?^\}")
        rows = re.findall(pattern, header, flags=re.M | re.S)
        if len(rows) != 1 or re.sub(r"\s+", "", rows[0]) != expected:
            raise ValueError("pinned original definition differs: " + name)
        found[name] = rows[0]
    return found


def render(ancestor):
    original = function_text(ancestor, "ltv_signed_compare_v1")
    renamed = original.replace("fn ltv_signed_compare_v1(",
                               "fn native_linux_ktime_compare_v1(", 1)
    if renamed.replace("fn native_linux_ktime_compare_v1(",
                       "fn ltv_signed_compare_v1(", 1) != original:
        raise AssertionError("whole-function inverse")
    parts = ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n",
             "exports(" + ",".join(EXPORTS) + ")\n", renamed]
    for name, comparison in ((EXPORTS[1], "gt"), (EXPORTS[2], "lt")):
        parts.append(
            "fn " + name + "(lhs:u64,rhs:u64) -> (bool) effects() entry(start)\n"
            "block start(lhs:u64,rhs:u64)\n"
            '  sign_bit:u64 = const() {"value":9223372036854775808}\n'
            "  ordered_lhs:u64 = int.add.wrap(lhs,sign_bit)\n"
            "  ordered_rhs:u64 = int.add.wrap(rhs,sign_bit)\n"
            "  answer:bool = compare." + comparison + "(ordered_lhs,ordered_rhs)\n"
            "  ret(answer)\nend\n"
        )
    return "".join(parts)


def make_lock(bundle):
    definitions = linux_functions(bundle[HEADER].decode())
    return {
        "schema": "heptakernel.linux-ktime-order-v1-source-lock.v1",
        "repository": LINUX_REPOSITORY,
        "commit": LINUX_COMMIT,
        "scope": "Whole selected semantic and type files, reused at their existing ktime_units_locked paths; not a recursive C build closure.",
        "files": {name: {**row, "local_path": name} for name, row in LINUX_PINS.items()},
        "source_functions": {
            name: {"original_text": text, **identity(text.encode())}
            for name, text in definitions.items()
        },
        "type_chain": ["ktime_t is s64", "s64 is __s64", "__s64 is signed long long"],
        "clock_access": False,
        "word_domain": "Full signed 64-bit values transported as the original u64 bit patterns.",
    }


def make_abi(source):
    source_raw = source.encode()
    exports = []
    for index, name in enumerate(EXPORTS):
        exports.append({
            "name": name,
            "linux_function": ("ktime_compare", "ktime_after", "ktime_before")[index],
            "parameters": ["lhs:u64", "rhs:u64"],
            "parameter_codes": [1, 1],
            "scalar_register_words": 2,
            "result": "u64" if index == 0 else "bool",
            "result_code": 1 if index == 0 else 5,
            "metadata_contract": 1,
            "effect_mask": 0,
            "effects": [],
            "canonical_raw_returns": [0, 1, 18446744073709551615]
                if index == 0 else [0, 1],
        })
        if index != 0:
            exports[-1]["canonical_result_values"] = [0, 1]
    return {
        "schema": "heptakernel.native-linux-ktime-order-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(source_raw),
        "author": AUTHOR, "linux_source_lock": LOCK,
        "linux_repository": LINUX_REPOSITORY, "linux_commit": LINUX_COMMIT,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK},
        "profile": "hepta.hia.program.disjoint.v1",
        "compiler_lock": PROFILE_LOCK,
        "compiler_lock_identity": PINS[PROFILE_LOCK],
        "metadata_contract": 1, "export_count": 3, "exports": exports,
        "import_count": 0, "imports": [], "buffer_roots": 0,
        "input_domain": "All 2^64 raw u64 patterns for each of two supplied values.",
        "input_interpretation": "s(x)=x for x<2^63; otherwise x-2^64.",
        "compare_return": {
            "linux_type": "int",
            "logical_values": [-1, 0, 1],
            "transport": "Explicit sign extension to s64, then preserve its raw u64 bits.",
            "negative_one_raw": 18446744073709551615,
            "negative_one_is_errno": False,
            "upper_bits_unspecified": False,
        },
        "predicate_return": "Existing HIA bool scalar, metadata result code 5; canonical full-word 0 or 1 required by any future observer.",
        "arithmetic": {
            "rank": "(raw + 2^63) modulo 2^64",
            "all_domain_identity": "rank(raw) = s(raw) + 2^63",
            "proof": "For raw<2^63 the sum is raw+2^63 without wrap. For raw>=2^63 it is raw-2^63 after one intentional wrap. Both equal s(raw)+2^63.",
            "subtraction_used": False,
            "half_period_precondition": False,
            "negative_and_S64_MIN_admitted": True,
        },
        "compare_provenance": {
            "source": ANCESTOR, "identity": PINS[ANCESTOR],
            "ancestor_function": "ltv_signed_compare_v1",
            "change": "Only the function name becomes the public compare export; the whole original function is byte-invertible.",
        },
        "source_counts": {
            "functions": len(re.findall(r"^fn ", source, flags=re.M)),
            "blocks": len(re.findall(r"^block ", source, flags=re.M)),
            "instructions": sum(line.startswith("  ") for line in source.splitlines()),
        },
        "purity": {"reads_memory": False, "writes_memory": False, "reads_clock": False,
                   "allocates": False, "effects": []},
        "current_qualification": "Source candidate only; source/model interpretation does not qualify a native object.",
        "required_future_qualification": [
            "Original locked compiler admission and exact metadata",
            "Exact-source mixed u64/bool admission; current fixed-jiffies-only helper is not widened",
            "Linked full text and all-export stack",
            "Independent raw-u64 observations including strict bool 0/1",
        ],
        "new_compiler_executions": 0, "new_native_executions": 0,
        "new_guest_executions": 0, "default_runtime_integrated": False,
        "full_linux_acceptance": "HOLD",
        "excluded": ["clock acquisition", "ktime_set", "units conversion", "timers",
                     "jiffies wrap ordering", "syscalls", "hardware", "default runtime",
                     "privileged execution"],
    }


def validate_bundle(bundle):
    if set(bundle) != set(source_paths()):
        raise ValueError("exact complete declared source set required")
    for path, pin in {**PINS, **LINUX_PINS}.items():
        actual = identity(bundle[path])
        if any(actual[key] != pin[key] for key in ("bytes", "sha256", "git_blob")):
            raise ValueError("pinned input changed: " + path)
    types = bundle["tests/linux_reference/ktime_units_locked/include/linux/types.h"].decode()
    generic = bundle["tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h"].decode()
    uapi = bundle["tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h"].decode()
    if not re.search(r"typedef\s+s64\s+ktime_t\s*;", types):
        raise ValueError("ktime_t type binding")
    if not re.search(r"typedef\s+__s64\s+s64\s*;", generic):
        raise ValueError("s64 type binding")
    if "typedef __signed__ long long __s64;" not in uapi:
        raise ValueError("signed64 source binding")
    profile = json.loads(bundle[PROFILE_LOCK])
    if profile["profile"] != "hepta.hia.program.disjoint.v1" or profile["metadata_contract"] != 1:
        raise ValueError("profile source lock")
    old_bool = json.loads(bundle[BOOL_ABI])
    if len(old_bool["exports"]) != 5 or any(x["result_code"] != 5 or x["result"] != "bool"
                                          for x in old_bool["exports"]):
        raise ValueError("existing bool metadata source contract")
    expected_source = render(bundle[ANCESTOR].decode())
    if bundle[SOURCE] != expected_source.encode():
        raise ValueError("whole authored source differs")
    if bundle[LOCK] != json_bytes(make_lock(bundle)):
        raise ValueError("whole Linux lock differs")
    if bundle[ABI] != json_bytes(make_abi(expected_source)):
        raise ValueError("whole ABI differs")
    original = function_text(bundle[ANCESTOR].decode(), "ltv_signed_compare_v1")
    restored = function_text(expected_source, EXPORTS[0]).replace(
        "fn native_linux_ktime_compare_v1(", "fn ltv_signed_compare_v1(", 1)
    if restored != original:
        raise ValueError("complete compare inverse differs")
    counts = make_abi(expected_source)["source_counts"]
    limits = profile["link_payload_limits"]
    if any(counts[key] > limits[key] for key in ("functions", "blocks", "instructions")):
        raise ValueError("unchanged source capacity exceeded")
    return {
        "schema": "heptakernel.linux-ktime-order-v1-source-binding.v1",
        "status": "SOURCE_BOUND", "source": identity(bundle[SOURCE]),
        "abi": identity(bundle[ABI]), "linux_lock": identity(bundle[LOCK]),
        "whole_compare_inverse": True, "ancestor_function": identity(original.encode()),
        "functions": counts["functions"], "blocks": counts["blocks"],
        "instructions": counts["instructions"],
        "exports": list(EXPORTS), "imports": [],
        "full_u64_argument_domain": True,
        "proof": make_abi(expected_source)["arithmetic"],
        "inputs": {name: identity(raw) for name, raw in sorted(bundle.items())},
        "compiler_executions": 0, "decoder_executions": 0, "gate_calls": 0,
        "subject_loads": 0, "native_calls": 0, "guest_executions": 0,
    }


def check(root):
    root = Path(root).resolve(strict=True)
    return validate_bundle({name: (root / name).read_bytes() for name in source_paths()})


def emit(root):
    root = Path(root).resolve(strict=True)
    inputs = {name: (root / name).read_bytes() for name in (*PINS, *LINUX_PINS)}
    for name, pin in {**PINS, **LINUX_PINS}.items():
        if identity(inputs[name]) != {key: pin[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("pinned authoring input changed: " + name)
    source = render(inputs[ANCESTOR].decode())
    for path, raw in ((SOURCE, source.encode()), (LOCK, json_bytes(make_lock(inputs))),
                      (ABI, json_bytes(make_abi(source)))):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(raw)
    return check(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--emit", action="store_true", help="Write only the three authored files.")
    args = parser.parse_args()
    print(json.dumps(emit(args.root) if args.emit else check(args.root), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
