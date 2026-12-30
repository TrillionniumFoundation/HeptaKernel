#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original-C qualification to the preserved four software hweight exports."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_hweight_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-hweight-v2-abi.json"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-hweight-v2-linux-source-lock.json"
WIDTHS = (8, 16, 32, 64)
EXPORTS = {"native_linux_hweight" + str(width) + "_v1": dict(parameters=[1], effects=8)
           for width in WIDTHS}
PINS = {
    "src/linux_hweight_v1.hepta": (5304, "4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14"),
    "tools/author_linux_hweight_v1.py": (26472, "f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8"),
    "tests/linux_hweight_v1_cases.py": (2808, "d303cbd2dc51395ae37441f79ecdf3e40910e2ecbf43e8c0dd3cb0ffba1b7182"),
    "tests/linux_hweight_native_cases.py": (14405, "cb0b3688b97dd1b21a2d77b825b7afb6bab00547a1ebcdf232fbf92473b74a77"),
    "tests/linux_hweight_v1_reference.py": (1307, "464b20092b5de23ba6bd0047d8a67a704ced23d491b28a7f73b4156aec57a966"),
    "tests/test_linux_hweight_v1.py": (35253, "97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16"),
}
ABI = dict(
    schema="heptakernel.native-linux-hweight.v2",
    source="src/linux_hweight_v1.hepta", exports=EXPORTS,
    preserved_hia_source=dict(bytes=5304, sha256=PINS["src/linux_hweight_v1.hepta"][1]),
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    linux_source="tests/linux_reference/hweight_locked/lib/hweight.c",
    linux_source_lock="compatibility/native-linux-hweight-v2-linux-source-lock.json",
    profile="Original software functions under LP64, BITS_PER_LONG=64, non-fast-multiplier configuration",
    public_physical_words={name: 1 for name in EXPORTS},
    hia_return_type="u64",
    c_profiles={
        "native_linux_hweight" + str(width) + "_v1": dict(
            symbol="oracle_hweight" + str(width), linux_symbol="__sw_hweight" + str(width),
            parameter_type="__u64" if width == 64 else "unsigned int",
            result_type="unsigned long" if width == 64 else "unsigned int",
            actual_parameter_bits=64 if width == 64 else 32,
            actual_result_bits=64 if width == 64 else 32,
            counted_input_bits=width, result_range=[0, width],
        ) for width in WIDTHS
    },
    scalar_normalization="All HIA inputs remain raw u64. Only the first three original-C call boundaries convert to low32; their unused input bits are not stripped further.",
    value="Number of one bits in the selected low8, low16, low32 or full64 domain",
    oracle="Preserved independent per-bit counting loop, separate from the HIA/Linux parallel-mask algorithm",
    native_ilp32_abi_executed=False, fast_multiplier_branch_executed=False,
    result_is_errno=False, result_is_bool=False,
    memory_inputs=0, memory_outputs=0, retained_mutable_state=0,
    original_corpus="tests/linux_hweight_native_cases.py", original_case_rows=79700,
    original_case_rows_per_export=dict(zip(EXPORTS, (3733, 69013, 3477, 3477))),
    original_case_labels_and_repeated_stimuli_preserved=True,
    exhaustive_selected_domains=[8, 16],
    original_scoped_incorrect_variants=24, additional_full_u64_return_variant=1,
    existing_hia_source_modified=False, existing_author_and_oracle_modified=False,
    default_runtime_integrated=False, full_linux_acceptance="HOLD",
)

def legacy():
    for name, expected in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected, name
    spec = importlib.util.spec_from_file_location("preserved_hweight_author", ROOT / "tools/author_linux_hweight_v1.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def render():
    return legacy().render().decode("ascii")

def source_paths():
    module = legacy()
    paths = {ROOT / name for name in module.source_paths()} | {ROOT / name for name in PINS}
    paths.update((Path(__file__).resolve(), CONTRACT, REFERENCE_LOCK, ROOT / "tests/linux_hweight_v2_cases.py"))
    return sorted(paths)

def check():
    original = legacy()
    result = original.check(ROOT)
    assert result["status"] == "SOURCE_BOUND"
    assert SOURCE.read_bytes() == original.render()
    assert json.loads(CONTRACT.read_text()) == ABI
    return dict(status="SOURCE_PASS", hia_functions=4, exports=4,
                public_physical_words={name: 1 for name in EXPORTS},
                preserved_legacy_input_count=result["declared_inputs"],
                preserved_legacy_hia_source=True, native_ilp32_abi_executed=False,
                fast_multiplier_branch_executed=False, native_calls=0, compiler_calls=0,
                default_runtime_integrated=False, full_linux_acceptance="HOLD")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2) + "\n")
    print(json.dumps(check(), sort_keys=True))
