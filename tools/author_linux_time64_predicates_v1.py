#!/usr/bin/env python3
"""Deterministically author exact Linux timespec64 predicates as ordinary HIA."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_time64_predicates_v1.hepta"
ABI = "compatibility/native-linux-time64-predicates-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-time64-predicates-v1-linux-source-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
COMPILER_PIN = "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
STORAGE_SOURCE = "src/linux_dirent64_batch.hepta"
STORAGE_PIN = "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c"
STORAGE_RENAMES = {"dirent64_snapshot_word": "ltp_read_word_v1"}
EXPORTS = (
    "native_linux_timespec64_equal_v1",
    "native_linux_timespec64_is_epoch_v1",
)
LINUX_PINS = {
    "tests/linux_reference/time64_locked/include/linux/time64.h": {
        "bytes": 4793,
        "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
        "upstream_path": "include/linux/time64.h",
    },
}

EQUAL_EXPORT = '''fn native_linux_timespec64_equal_v1(lhs:readbuf,rhs:readbuf) -> (u64) effects(read,trap) entry(start)
block start(lhs:readbuf,rhs:readbuf)
  lhs_length:usize = buffer.len(lhs)
  rhs_length:usize = buffer.len(rhs)
  extent:usize = const() {"value":16}
  lhs_shape:bool = compare.eq(lhs_length,extent)
  rhs_shape:bool = compare.eq(rhs_length,extent)
  shape_valid:bool = bool.and(lhs_shape,rhs_shape)
  branch shape_valid decode(lhs,rhs) invalid()
block decode(decode_lhs:readbuf,decode_rhs:readbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  width:u64 = const() {"value":8}
  lhs_seconds:u64 = call(decode_lhs,sec_offset,width) {"function":"ltp_read_word_v1"}
  lhs_nanoseconds:u64 = call(decode_lhs,nsec_offset,width) {"function":"ltp_read_word_v1"}
  rhs_seconds:u64 = call(decode_rhs,sec_offset,width) {"function":"ltp_read_word_v1"}
  rhs_nanoseconds:u64 = call(decode_rhs,nsec_offset,width) {"function":"ltp_read_word_v1"}
  seconds_equal:bool = compare.eq(lhs_seconds,rhs_seconds)
  nanoseconds_equal:bool = compare.eq(lhs_nanoseconds,rhs_nanoseconds)
  fields_equal:bool = bool.and(seconds_equal,nanoseconds_equal)
  branch fields_equal equal() unequal()
block equal()
  equal_result:u64 = const() {"value":1}
  ret(equal_result)
block unequal()
  unequal_result:u64 = const() {"value":0}
  ret(unequal_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''

EPOCH_EXPORT = '''fn native_linux_timespec64_is_epoch_v1(value:readbuf) -> (u64) effects(read,trap) entry(start)
block start(value:readbuf)
  value_length:usize = buffer.len(value)
  extent:usize = const() {"value":16}
  shape_valid:bool = compare.eq(value_length,extent)
  branch shape_valid decode(value) invalid()
block decode(decode_value:readbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  width:u64 = const() {"value":8}
  seconds:u64 = call(decode_value,sec_offset,width) {"function":"ltp_read_word_v1"}
  nanoseconds:u64 = call(decode_value,nsec_offset,width) {"function":"ltp_read_word_v1"}
  zero:u64 = const() {"value":0}
  seconds_zero:bool = compare.eq(seconds,zero)
  nanoseconds_zero:bool = compare.eq(nanoseconds,zero)
  fields_zero:bool = bool.and(seconds_zero,nanoseconds_zero)
  branch fields_zero epoch() other()
block epoch()
  epoch_result:u64 = const() {"value":1}
  ret(epoch_result)
block other()
  other_result:u64 = const() {"value":0}
  ret(other_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''


def identity(raw: bytes) -> dict:
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }


def canonical_json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def pinned(root: Path, relative: str, expected_sha: str) -> bytes:
    raw = (root / relative).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("pinned input changed: " + relative)
    return raw


def functions(source: str) -> dict[str, str]:
    names = re.findall(r"^fn ([A-Za-z_][A-Za-z0-9_]*)\b[\s\S]*?^end\n", source, re.M)
    bodies = re.findall(r"^fn [A-Za-z_][A-Za-z0-9_]*\b[\s\S]*?^end\n", source, re.M)
    if len(names) != len(set(names)) or len(names) != len(bodies):
        raise ValueError("duplicate or incomplete HIA functions")
    return dict(zip(names, bodies))


def derive_source(root: Path) -> tuple[bytes, dict]:
    for relative, pin in LINUX_PINS.items():
        raw = pinned(root, relative, pin["sha256"])
        if identity(raw) != {key: pin[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("Linux source identity mismatch: " + relative)
    compiler = json.loads(pinned(root, COMPILER_LOCK, COMPILER_PIN))
    if compiler["profile"] != PROFILE or compiler["capacity_extension"]:
        raise ValueError("ordinary Disjoint profile required")
    storage = pinned(root, STORAGE_SOURCE, STORAGE_PIN)
    original = functions(storage.decode("utf-8"))
    helpers, inverse = [], {}
    for previous, renamed in STORAGE_RENAMES.items():
        body = original[previous]
        derived = body.replace(previous, renamed)
        if derived.replace(renamed, previous) != body:
            raise ValueError("storage helper is not a name-only adaptation")
        helpers.append(derived)
        inverse[previous] = {
            "renamed_to": renamed, "original": identity(body.encode("utf-8")),
            "derived": identity(derived.encode("utf-8")), "full_inverse_equal": True,
        }
    source = ("hia-asm.v1 " + PROFILE + " selfhost_elf\n"
              + "exports(" + ",".join(EXPORTS) + ")\n"
              + EQUAL_EXPORT + EPOCH_EXPORT + "".join(helpers)).encode("utf-8")
    actual = functions(source.decode("utf-8"))
    counts = {
        "functions": len(actual),
        "blocks": len(re.findall(rb"^block ", source, re.M)),
        "instructions": len(re.findall(rb"^  ", source, re.M)),
    }
    if set(actual) != set(EXPORTS) | set(STORAGE_RENAMES.values()):
        raise ValueError("unexpected predicate function set")
    for kind, limit in compiler["link_payload_limits"].items():
        if counts[kind] > limit:
            raise ValueError("ordinary compiler capacity exceeded: " + kind)
    return source, {"counts": counts, "storage_input": identity(storage),
                    "helper_inverse": inverse, "new_function_count": 2,
                    "unchanged_helpers_after_name_inverse": 1}


def export_record(name: str, parameters: list[str]) -> dict:
    return {"name": name, "parameters": parameters, "parameter_codes": [6] * len(parameters),
            "result": "u64", "result_code": 1, "effects": ["read", "trap"],
            "effect_mask": 10, "scalar_register_words": 2 * len(parameters),
            "metadata_contract": 1}


def make_abi(source: bytes, proof: dict) -> dict:
    return {
        "schema": "heptakernel.native-linux-time64-predicates-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(source),
        "author": "tools/author_linux_time64_predicates_v1.py",
        "profile": PROFILE, "compiler_lock": COMPILER_LOCK, "compiler_lock_sha256": COMPILER_PIN,
        "exports": [export_record(EXPORTS[0], ["lhs:readbuf", "rhs:readbuf"]),
                    export_record(EXPORTS[1], ["value:readbuf"])],
        "imports": [], "import_count": 0, "export_count": 2, "metadata_contract": 1,
        "authorship": proof,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "timespec64": {
            "exact_bytes": 16, "byte_order": "little",
            "fields": {"tv_sec": [0, 8], "tv_nsec": [8, 8]},
            "integer_encoding": "signed 64-bit two's-complement carried by u64 words",
            "input_seconds_domain": "full signed64",
            "input_nsec_domain": "full signed64, including negative and noncanonical values",
            "no_native_alignment_requirement": True,
        },
        "returns": {
            "true": 1, "false": 0, "shape_error": -22,
            "error_encoding": "u64 two's-complement", "errno_u64": {"EINVAL": "18446744073709551594"},
            "content_errors": [],
        },
        "operations": {
            EXPORTS[0]: {"linux_function": "timespec64_equal", "input_bytes_each": 16,
                         "output_index": None, "semantics": "1 iff both corresponding full raw fields are equal, otherwise 0"},
            EXPORTS[1]: {"linux_function": "timespec64_is_epoch", "input_bytes_each": 16,
                         "output_index": None, "semantics": "1 iff both full raw fields are zero, otherwise 0"},
        },
        "shape_and_failure_order": [
            "Check every public view length for exact equality to 16 before any input load or helper call.",
            "Reject every wrong shape with encoded EINVAL, zero reads and zero writes.",
            "Read both full fields of every admitted view; apply no content restrictions or normalization.",
            "Return exactly 0 or 1 for admitted shapes, with all roots unchanged.",
        ],
        "preconditions": [
            "Every input is a valid resident read-only mapping for the complete call, with stable contents.",
            "Read-only views may overlap completely or partially under the existing Disjoint contract.",
            "There are no mutable outputs, retained views or added runtime public pointer-alias checks.",
        ],
        "commit": {"all_errno_paths_all_roots_unchanged": True, "all_read_only_roots_unchanged": True,
                   "mutable_outputs": 0, "input_writes": 0},
        "excluded": ["clock reads", "clock setting", "timekeeping", "timers", "usercopy",
                     "syscall routing", "compat layouts", "default runtime"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def make_linux_lock() -> dict:
    files = {path: {**pin, "url": "https://github.com/torvalds/linux/blob/" + LINUX_COMMIT
                   + "/" + pin["upstream_path"]} for path, pin in LINUX_PINS.items()}
    return {
        "schema": "heptakernel.native-linux-time64-predicates-v1-linux-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT, "files": files,
        "source_functions": ["timespec64_equal", "timespec64_is_epoch"],
        "scope": "exact full signed64 raw-field predicates with an exact-16 borrowed-view shape adapter",
        "clock_syscall_statuses_changed": False,
    }


def outputs(root: Path) -> dict[str, bytes]:
    source, proof = derive_source(root)
    return {SOURCE: source, ABI: canonical_json(make_abi(source, proof)),
            LINUX_LOCK: canonical_json(make_linux_lock())}


def write_outputs(root: Path) -> None:
    generated = outputs(root)
    for relative, raw in generated.items():
        target = root / relative
        if target.exists() and target.read_bytes() != raw:
            raise ValueError("refuse overwrite: " + relative)
    for relative, raw in generated.items():
        target = root / relative
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)


def check(root: Path) -> dict:
    generated = outputs(root)
    for relative, raw in generated.items():
        if (root / relative).read_bytes() != raw:
            raise ValueError("deterministic output mismatch: " + relative)
    return {"status": "SOURCE_BOUND", "source": identity(generated[SOURCE]),
            "abi": identity(generated[ABI]), "linux_lock": identity(generated[LINUX_LOCK]),
            "counts": json.loads(generated[ABI])["authorship"]["counts"],
            "hia_compilers": 0, "native_subject_calls": 0, "guests": 0}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        parser.error("run with python3 -I -S -B")
    root = args.root.resolve()
    if args.write:
        write_outputs(root)
    print(json.dumps(check(root), sort_keys=True))


if __name__ == "__main__":
    main()
