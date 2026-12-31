#!/usr/bin/env python3
"""Author one exact Linux itimerspec64 normal-validity borrowed-view primitive."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_itimerspec64_valid_v1.hepta"
ABI = "compatibility/native-linux-itimerspec64-valid-v1-abi.json"
LICENSE = SOURCE + ".LICENSE"
LINUX_LOCK = "compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
COMPILER_PIN = "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
PROVIDER = "src/linux_time64_predicates_v1.hepta"
PROVIDER_PIN = "86a724243a7fd19a5dc62b12d3efb8c91f609ec0c008ed6303d15db398100ca8"
EXPORTS = ("native_linux_itimerspec64_valid_v1",)
READER_OLD = "ltp_read_word_v1"
READER_NEW = "itv_read_word_v1"
LINUX_PINS = {
    "tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time.h":
        "1632adf829e28c143aa9bd4cfd4a100d57c2b22b7f13e069f6dae545a2dc1c98",
    "tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time64.h":
        "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
}

PUBLIC_SOURCE = '''fn native_linux_itimerspec64_valid_v1(value:readbuf) -> (u64) effects(read,trap) entry(start)
block start(value:readbuf)
  value_length:usize = buffer.len(value)
  extent:usize = const() {"value":32}
  shape_valid:bool = compare.eq(value_length,extent)
  branch shape_valid interval_seconds(value) invalid()
block interval_seconds(interval_value:readbuf)
  interval_seconds_offset:u64 = const() {"value":0}
  interval_seconds_width:u64 = const() {"value":8}
  interval_seconds_word:u64 = call(interval_value,interval_seconds_offset,interval_seconds_width) {"function":"itv_read_word_v1"}
  interval_seconds_sign:u64 = const() {"value":9223372036854775808}
  interval_seconds_valid:bool = compare.lt(interval_seconds_word,interval_seconds_sign)
  branch interval_seconds_valid interval_nanoseconds(interval_value) false_result()
block interval_nanoseconds(interval_nsec_value:readbuf)
  interval_nsec_offset:u64 = const() {"value":8}
  interval_nsec_width:u64 = const() {"value":8}
  interval_nsec_word:u64 = call(interval_nsec_value,interval_nsec_offset,interval_nsec_width) {"function":"itv_read_word_v1"}
  interval_nsec_limit:u64 = const() {"value":1000000000}
  interval_nsec_valid:bool = compare.lt(interval_nsec_word,interval_nsec_limit)
  branch interval_nsec_valid value_seconds(interval_nsec_value) false_result()
block value_seconds(value_seconds_capture:readbuf)
  value_seconds_offset:u64 = const() {"value":16}
  value_seconds_width:u64 = const() {"value":8}
  value_seconds_word:u64 = call(value_seconds_capture,value_seconds_offset,value_seconds_width) {"function":"itv_read_word_v1"}
  value_seconds_sign:u64 = const() {"value":9223372036854775808}
  value_seconds_valid:bool = compare.lt(value_seconds_word,value_seconds_sign)
  branch value_seconds_valid value_nanoseconds(value_seconds_capture) false_result()
block value_nanoseconds(value_nsec_capture:readbuf)
  value_nsec_offset:u64 = const() {"value":24}
  value_nsec_width:u64 = const() {"value":8}
  value_nsec_word:u64 = call(value_nsec_capture,value_nsec_offset,value_nsec_width) {"function":"itv_read_word_v1"}
  value_nsec_limit:u64 = const() {"value":1000000000}
  value_nsec_valid:bool = compare.lt(value_nsec_word,value_nsec_limit)
  branch value_nsec_valid true_result() false_result()
block true_result()
  true_word:u64 = const() {"value":1}
  ret(true_word)
block false_result()
  false_word:u64 = const() {"value":0}
  ret(false_word)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
'''

ABI_BASIS = json.loads(r'''{
  "access_claim": "The field order describes source control flow. It is not an instrumented claim about compiled C or HIA memory-access timing/order.",
  "author": "tools/author_linux_itimerspec64_valid_v1.py",
  "c_abi": {
    "ctypes_parameters": [
      "c_void_p"
    ],
    "ctypes_result": "c_bool",
    "entry": "oracle_itimerspec64_valid",
    "genuine_bool_kept_separate_from_hia_u64": true,
    "parameters": [
      "const struct itimerspec64 *"
    ],
    "pointer_alignment": 8,
    "result": "bool"
  },
  "compiler_lock": "compatibility/hia-link-disjoint-toolchain-lock.json",
  "compiler_lock_sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
  "default_runtime_integrated": false,
  "excluded": [
    "clock acquisition",
    "timer arming",
    "usercopy",
    "syscall dispatch",
    "scheduler/SMP effects",
    "default runtime integration",
    "ILP32/compat layout"
  ],
  "export_count": 1,
  "exports": [
    {
      "effect_mask": 10,
      "effects": [
        "read",
        "trap"
      ],
      "metadata_contract": 1,
      "name": "native_linux_itimerspec64_valid_v1",
      "parameter_codes": [
        6
      ],
      "parameters": [
        "value:readbuf"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 2
    }
  ],
  "full_linux_acceptance": "HOLD",
  "import_count": 0,
  "imports": [],
  "itimerspec64": {
    "byte_order": "little",
    "c_alignment": 8,
    "exact_bytes": 32,
    "fields": {
      "it_interval.tv_nsec": [
        8,
        8
      ],
      "it_interval.tv_sec": [
        0,
        8
      ],
      "it_value.tv_nsec": [
        24,
        8
      ],
      "it_value.tv_sec": [
        16,
        8
      ]
    },
    "hia_alignment_required": 1,
    "nanoseconds": "complete signed64 C long words tested after unsigned-long64 conversion",
    "seconds": "complete signed64 two's-complement words"
  },
  "linux_reference": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "function": "itimerspec64_valid",
    "helper": "timespec64_valid",
    "lock": "compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json",
    "original_c_checker": "tests/linux_itimerspec64_valid_v1_reference.py",
    "original_c_source": "tests/linux_itimerspec64_valid_v1_reference.c",
    "release": "Linux 7.3.4",
    "repository": "gregkh/linux"
  },
  "metadata_contract": 1,
  "preconditions": [
    "The exact32-byte admitted view is a stable resident readonly mapping for the complete synchronous call.",
    "A NULL pointer with length32 is outside the valid captured-view contract. Only refused lengths are eligible for raw-NULL no-read tests.",
    "There is no mutable output, no returned or retained borrow, and no runtime pointer-ownership validation.",
    "Ordinary allocation byte invariance is distinct from protected child mappings made physically readonly."
  ],
  "profile": "hepta.hia.program.disjoint.v1",
  "returns": {
    "content_invalid_is_false": true,
    "content_invalid_is_not_errno": true,
    "errno_u64": {
      "EINVAL": "18446744073709551594"
    },
    "error_encoding": "u64 two's-complement",
    "false": 0,
    "hia_observed_result_must_not_be_masked": true,
    "shape_error": -22,
    "true": 1
  },
  "schema": "heptakernel.native-linux-itimerspec64-valid-v1-abi.v1",
  "semantics": {
    "max_signed_seconds_with_canonical_nsec_is_valid": true,
    "nanoseconds": "each raw word < 1000000000",
    "seconds": "each raw word < 9223372036854775808",
    "strict_or_settod_limit_applied": false,
    "validity": "normal timespec64_valid for each of interval and value, in that order",
    "zero_pair_is_valid": true
  },
  "shape_and_failure_order": [
    "Compare the complete public capture length for exact equality to 32 before every helper call and byte load.",
    "Reject all other lengths, including greater-than-32 and sign-bit/full-u64 metadata, with encoded EINVAL and zero reads/writes.",
    "Check interval seconds, interval nanoseconds, value seconds and value nanoseconds in source short-circuit order.",
    "Return complete u64 0 or 1 for admitted shapes; all owner and guard bytes remain unchanged."
  ],
  "source": "src/linux_itimerspec64_valid_v1.hepta",
  "source_only": true
}
''')

LICENSE_TEXT = '''SPDX-License-Identifier: GPL-2.0

The Linux validity predicates and LP64 structure declarations are retained from
Linux 7.3.4, gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The complete upstream files and their original notices are preserved in the
component source lock. This ordinary HIA translation and its new adapter keep
the same GPL-2.0 identifier. Its byte reader is a name-only reuse of the existing
HeptaKernel timespec64 predicate reader; the author records its complete inverse.
'''


def identity(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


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
    for path, pin in LINUX_PINS.items():
        pinned(root, path, pin)
    compiler = json.loads(pinned(root, COMPILER_LOCK, COMPILER_PIN))
    if compiler["profile"] != PROFILE or compiler["capacity_extension"]:
        raise ValueError("unchanged ordinary Disjoint profile required")
    provider = pinned(root, PROVIDER, PROVIDER_PIN)
    original = functions(provider.decode("utf-8"))[READER_OLD]
    helper = original.replace(READER_OLD, READER_NEW)
    if helper.replace(READER_NEW, READER_OLD) != original:
        raise ValueError("reader must remain a complete name-only adaptation")
    source = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports("
              + ",".join(EXPORTS) + ")\n" + PUBLIC_SOURCE + helper).encode("utf-8")
    bodies = functions(source.decode("utf-8"))
    if set(bodies) != set(EXPORTS) | {READER_NEW}:
        raise ValueError("unexpected HIA function set")
    counts = {"functions": len(bodies),
              "blocks": len(re.findall(rb"^block ", source, re.M)),
              "instructions": len(re.findall(rb"^  ", source, re.M))}
    for kind, limit in compiler["link_payload_limits"].items():
        if counts[kind] > limit:
            raise ValueError("ordinary compiler capacity exceeded: " + kind)
    proof = {"counts": counts, "new_function_count": 1,
             "unchanged_helpers_after_name_inverse": 1,
             "provider_path": PROVIDER, "provider_identity": identity(provider),
             "helper_inverse": {READER_OLD: {"renamed_to": READER_NEW,
                 "original": identity(original.encode("utf-8")),
                 "derived": identity(helper.encode("utf-8")),
                 "full_inverse_equal": True}}}
    return source, proof


def outputs(root: Path) -> tuple[dict[str, bytes], dict]:
    pinned(root, LINUX_LOCK, "32e54b5db3bf8ba3938120b0c6a1a9c6d274f9ed49c51a96d278f13ecaa716d8")
    source, proof = derive_source(root)
    abi = json.loads(canonical_json(ABI_BASIS))
    abi["source_identity"] = identity(source)
    abi["authorship"] = proof
    return {SOURCE: source, ABI: canonical_json(abi), LICENSE: LICENSE_TEXT.encode("utf-8")}, proof


def source_paths(root: Path | None = None) -> list[str]:
    return sorted({
        "tools/author_linux_itimerspec64_valid_v1.py", SOURCE, ABI, LICENSE,
        LINUX_LOCK, COMPILER_LOCK, PROVIDER, *LINUX_PINS,
    })


def write_outputs(root: Path) -> dict:
    expected, proof = outputs(root)
    for relative, raw in expected.items():
        path = root / relative
        if path.exists() and path.read_bytes() != raw:
            raise ValueError("refuse to overwrite different existing candidate: " + relative)
    for relative, raw in expected.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            with path.open("xb") as handle:
                handle.write(raw)
            path.chmod(0o644)
    return check(root)


def check(root: Path | None = None) -> dict:
    root = Path(root or Path(__file__).resolve().parents[1]).resolve()
    expected, proof = outputs(root)
    for relative, raw in expected.items():
        if (root / relative).read_bytes() != raw:
            raise ValueError("generated candidate differs: " + relative)
    return {
        "schema": "heptakernel.linux-itimerspec64-valid-v1.author-check.v1",
        "status": "SOURCE_BOUND", "source_only": True, "exports": list(EXPORTS),
        "physical_parameter_words": 2, "effect_mask": 10, "authorship": proof,
        "files": {path: identity(raw) for path, raw in sorted(expected.items())},
        "source_inputs": {path: identity((root / path).read_bytes()) for path in source_paths()},
        "execution_scope": {"author_source_check": 1, "C_compilations": 0,
            "HIA_compilations": 0, "C_targets": 0, "HIA_targets": 0,
            "text_VM_calls": 0, "native_library_loads": 0, "guests": 0},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--check", action="store_true")
    actions.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    result = write_outputs(root) if args.write else check(root)
    sys.stdout.write(canonical_json(result).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
