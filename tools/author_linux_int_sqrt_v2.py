#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind direct original-C qualification to the preserved integer-square-root HIA."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_int_sqrt_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-int-sqrt-v2-abi.json"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-int-sqrt-v2-linux-source-lock.json"
EXPORTS = {
    "native_linux_int_sqrt32_v1": dict(parameters=[1], effects=8),
    "native_linux_int_sqrt64_v1": dict(parameters=[1], effects=8),
}
PINS = {
    "src/linux_int_sqrt_v1.hepta": (2668, "1dbe4c548de3912efe000a15180dc6544de6aac41891359d63d4250764ef2549"),
    "tools/author_linux_int_sqrt_v1.py": (31136, "a5ba8bd34bcf181b5846019b24411451038603ac967780a33172d9c1fa40a1ff"),
    "tests/linux_int_sqrt_v1_cases.py": (3338, "4e67214f41f4a96d64444815d23494cc9841b62384e30a59f7cf113160c1630e"),
    "tests/linux_int_sqrt_native_cases.py": (19549, "15b24968cce5d7ab3757738a1e1a7f82b731e4d0305061882854e6477b198ab5"),
    "tests/linux_int_sqrt_v1_reference.py": (1329, "633976afa43e6231629ac8ecee29857782bbcf3d00ecf37c1202539cee29f88c"),
}
ABI = dict(
    schema="heptakernel.native-linux-int-sqrt.v2",
    source="src/linux_int_sqrt_v1.hepta",
    exports=EXPORTS,
    preserved_hia_source=dict(bytes=2668, sha256=PINS["src/linux_int_sqrt_v1.hepta"][1]),
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    linux_source="tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c",
    linux_source_lock="compatibility/native-linux-int-sqrt-v2-linux-source-lock.json",
    profile="One exact raw u64 HIA scalar carrier per export; original C compiled under LP64",
    public_physical_words={name: 1 for name in EXPORTS},
    hia_return_type="u64",
    c_profiles={
        "native_linux_int_sqrt32_v1": dict(
            symbol="oracle_int_sqrt32", parameter_type="unsigned int", result_type="unsigned long",
            conversion="low32(raw u64) -> unsigned int -> unsigned long -> original int_sqrt",
            selected_value_bits=32, actual_unsigned_long_bits=64, result_range=[0, 65535],
        ),
        "native_linux_int_sqrt64_v1": dict(
            symbol="oracle_int_sqrt64", parameter_type="u64", result_type="u32",
            conversion="full raw u64 -> original LP64 inline int_sqrt64 -> original int_sqrt",
            selected_value_bits=64, actual_unsigned_long_bits=64, result_range=[0, 4294967295],
        ),
    },
    scalar_normalization="Both HIA calls retain the full raw u64; only the sqrt32 original-C boundary converts to low32",
    value="The largest nonnegative integer r satisfying r*r <= the selected input value",
    oracle="Preserved independent binary search with unbounded integer square comparisons",
    original_c_bit_scan="Original generic ___fls body under BITS_PER_LONG=64",
    native_ilp32_abi_executed=False,
    result_is_errno=False,
    result_is_bool=False,
    zero_endpoint_returns=0,
    memory_inputs=0,
    memory_outputs=0,
    retained_mutable_state=0,
    original_corpus="tests/linux_int_sqrt_native_cases.py",
    original_case_rows=15362,
    original_case_rows_per_export={name: 7681 for name in EXPORTS},
    original_case_labels_and_repeated_stimuli_preserved=True,
    existing_hia_source_modified=False,
    existing_author_and_oracle_modified=False,
    default_runtime_integrated=False,
    full_linux_acceptance="HOLD",
)


def legacy():
    for name, expected in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected, name
    spec = importlib.util.spec_from_file_location(
        "preserved_int_sqrt_author", ROOT / "tools/author_linux_int_sqrt_v1.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def render():
    return legacy().render().decode()


def source_paths():
    module = legacy()
    paths = {ROOT / name for name in module.source_paths()} | {ROOT / name for name in PINS}
    paths.update((Path(__file__).resolve(), CONTRACT, REFERENCE_LOCK,
                  ROOT / "tests/linux_int_sqrt_v2_cases.py"))
    return sorted(paths)


def check():
    original = legacy()
    result = original.check(ROOT)
    assert result["status"] == "SOURCE_BOUND"
    assert SOURCE.read_text() == original.render().decode()
    assert json.loads(CONTRACT.read_text()) == ABI
    return dict(status="SOURCE_PASS", hia_functions=2, exports=2,
                public_physical_words={name: 1 for name in EXPORTS},
                preserved_legacy_input_count=result["declared_inputs"],
                preserved_legacy_hia_source=True, native_ilp32_abi_executed=False,
                native_calls=0, compiler_calls=0, default_runtime_integrated=False,
                full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2) + "\n")
    print(json.dumps(check(), sort_keys=True))
