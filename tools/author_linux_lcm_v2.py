#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original Linux C fallback qualification to the preserved LCM value profiles."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_lcm_v1.hepta"
CONTRACT=ROOT/"compatibility/native-linux-lcm-v2-abi.json"
REFERENCE_LOCK=ROOT/"compatibility/native-linux-lcm-v2-linux-source-lock.json"
ENTRIES=('native_linux_lcm32_v1', 'native_linux_lcm64_v1', 'native_linux_lcm_not_zero32_v1', 'native_linux_lcm_not_zero64_v1')
WIDTHS={'native_linux_lcm32_v1': 32, 'native_linux_lcm64_v1': 64, 'native_linux_lcm_not_zero32_v1': 32, 'native_linux_lcm_not_zero64_v1': 64}
EXPORTS={entry:dict(parameters=[1,1],effects=8) for entry in ENTRIES}
PINS={'src/linux_lcm_v1.hepta': (12355, '46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995'), 'tools/author_linux_lcm_v1.py': (49502, '9fa2598cb6c98652a1050a41c6704fe0b728d757837ea387a255b37b78eddd67'), 'tests/linux_lcm_v1_cases.py': (4145, 'd35315c1d8be72a084a7b4bad70b60540f1da48489afe421142614ee566a78d3'), 'tests/linux_lcm_native_cases.py': (25020, 'c91cf8cf10eecf46b1ba3b6f9e52be821e5a5cf6fb289dbe508cdda8dd8a239d'), 'tests/linux_lcm_v1_reference.py': (1150, 'f665bcc33892b822925102f7450c0a583a3222810436c2acb25925b00f034615'), 'tests/test_linux_lcm_v1.py': (54705, '6d70ce73160562fb6513578f5d05ecc8000f68c8c6867b0f3058b77da8633d2f'), 'tests/linux_lcm_v1_text.py': (18559, 'a5bc42f3555f8c826e93d3b0ff10cc460be0c7d526c794477b0a62570d0365aa')}
ABI=json.loads(r'''{
  "actual_C_return_is_never_narrowed": true,
  "additional_full_u64_return_variant": 1,
  "c_profiles": {
    "native_linux_lcm32_v1": {
      "actual_parameter_bits": [
        64,
        64
      ],
      "actual_result_bits": 64,
      "actual_result_range": [
        0,
        18446744073709551615
      ],
      "comparison_projection": "low32 of separately retained full C return",
      "hia_result_range": [
        0,
        4294967295
      ],
      "linux_symbol": "lcm",
      "parameter_types": [
        "unsigned long",
        "unsigned long"
      ],
      "result_type": "unsigned long",
      "selected_value_bits": 32,
      "symbol": "oracle_lcm32"
    },
    "native_linux_lcm64_v1": {
      "actual_parameter_bits": [
        64,
        64
      ],
      "actual_result_bits": 64,
      "actual_result_range": [
        0,
        18446744073709551615
      ],
      "comparison_projection": "identity",
      "hia_result_range": [
        0,
        18446744073709551615
      ],
      "linux_symbol": "lcm",
      "parameter_types": [
        "unsigned long",
        "unsigned long"
      ],
      "result_type": "unsigned long",
      "selected_value_bits": 64,
      "symbol": "oracle_lcm64"
    },
    "native_linux_lcm_not_zero32_v1": {
      "actual_parameter_bits": [
        64,
        64
      ],
      "actual_result_bits": 64,
      "actual_result_range": [
        0,
        18446744073709551615
      ],
      "comparison_projection": "low32 of separately retained full C return",
      "hia_result_range": [
        0,
        4294967295
      ],
      "linux_symbol": "lcm_not_zero",
      "parameter_types": [
        "unsigned long",
        "unsigned long"
      ],
      "result_type": "unsigned long",
      "selected_value_bits": 32,
      "symbol": "oracle_lcm_not_zero32"
    },
    "native_linux_lcm_not_zero64_v1": {
      "actual_parameter_bits": [
        64,
        64
      ],
      "actual_result_bits": 64,
      "actual_result_range": [
        0,
        18446744073709551615
      ],
      "comparison_projection": "identity",
      "hia_result_range": [
        0,
        18446744073709551615
      ],
      "linux_symbol": "lcm_not_zero",
      "parameter_types": [
        "unsigned long",
        "unsigned long"
      ],
      "result_type": "unsigned long",
      "selected_value_bits": 64,
      "symbol": "oracle_lcm_not_zero64"
    }
  },
  "default_runtime_integrated": false,
  "efficient_ffs_branch_executed": false,
  "existing_author_and_oracle_modified": false,
  "existing_hia_source_modified": false,
  "exports": {
    "native_linux_lcm32_v1": {
      "effects": 8,
      "parameters": [
        1,
        1
      ]
    },
    "native_linux_lcm64_v1": {
      "effects": 8,
      "parameters": [
        1,
        1
      ]
    },
    "native_linux_lcm_not_zero32_v1": {
      "effects": 8,
      "parameters": [
        1,
        1
      ]
    },
    "native_linux_lcm_not_zero64_v1": {
      "effects": 8,
      "parameters": [
        1,
        1
      ]
    }
  },
  "full_linux_acceptance": "HOLD",
  "hia_parameter_types": [
    "u64",
    "u64"
  ],
  "hia_return_type": "u64",
  "historical_source_and_native_suites_reexecuted": false,
  "linux_commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "linux_source": "tests/linux_reference/lcm_locked/lib/math/lcm.c",
  "linux_source_lock": "compatibility/native-linux-lcm-v2-linux-source-lock.json",
  "memory_inputs": 0,
  "memory_outputs": 0,
  "native_ilp32_abi_executed": false,
  "numeric32_return_projection_is_machine_abi": false,
  "oracle": "Preserved independent unbounded-product divided by Euclidean gcd, followed by selected-width modulo",
  "original_case_labels_and_repeated_stimuli_preserved": true,
  "original_case_rows": 29760,
  "original_case_rows_per_export": {
    "native_linux_lcm32_v1": 7216,
    "native_linux_lcm64_v1": 7664,
    "native_linux_lcm_not_zero32_v1": 7216,
    "native_linux_lcm_not_zero64_v1": 7664
  },
  "original_corpus": "tests/linux_lcm_native_cases.py",
  "original_scoped_returning_variants": 42,
  "preserved_hia_source": {
    "bytes": 12355,
    "sha256": "46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995"
  },
  "profile": "Original complete lcm, lcm_not_zero and gcd fallback under LP64 and CONFIG_CPU_NO_EFFICIENT_FFS=1",
  "public_physical_words": {
    "native_linux_lcm32_v1": 2,
    "native_linux_lcm64_v1": 2,
    "native_linux_lcm_not_zero32_v1": 2,
    "native_linux_lcm_not_zero64_v1": 2
  },
  "result_is_bool": false,
  "result_is_errno": false,
  "retained_mutable_state": 0,
  "scalar_normalization": "Preserve both raw u64 HIA inputs. Select low32 C arguments for numeric32 profiles and full64 C arguments for numeric64. Every actual C argument and result is unsigned long64. Compare numeric32 HIA with low32 of the separately retained full C return; never mask an observed HIA result.",
  "schema": "heptakernel.native-linux-lcm.v2",
  "source": "src/linux_lcm_v1.hepta",
  "static_key_state_executed": false,
  "value": "Divide-before-multiply selected-width wrap; lcm_not_zero retains the original zero-result fallback"
}''')

def legacy():
 for name,expected in PINS.items():
  raw=(ROOT/name).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==expected,name
 spec=importlib.util.spec_from_file_location("preserved_lcm_author",ROOT/"tools/author_linux_lcm_v1.py")
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def render():
 return legacy().render().decode("ascii")

def source_paths():
 module=legacy();paths={ROOT/name for name in module.source_paths()}|{ROOT/name for name in PINS}
 paths.update((Path(__file__).resolve(),CONTRACT,REFERENCE_LOCK,ROOT/"tests/linux_lcm_v2_cases.py"));return sorted(paths)

def check():
 original=legacy();result=original.check(ROOT)
 assert result["status"]=="SOURCE_BOUND" and SOURCE.read_bytes()==original.render()
 assert json.loads(CONTRACT.read_text())==ABI
 return dict(status="SOURCE_PASS",hia_functions=7,exports=4,public_physical_words={name:2 for name in EXPORTS},
   preserved_legacy_input_count=result["declared_inputs"],preserved_legacy_hia_source=True,native_ilp32_abi_executed=False,
   efficient_ffs_branch_executed=False,native_calls=0,compiler_calls=0,default_runtime_integrated=False,full_linux_acceptance="HOLD")

if __name__=="__main__":
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--write",action="store_true");args=parser.parse_args()
 if args.write:CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+"\n")
 print(json.dumps(check(),sort_keys=True))
