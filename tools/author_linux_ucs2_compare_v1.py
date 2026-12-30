#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed complete-template author for fixed Linux ucs2_strncmp.

Preparation of this source artifact does not execute the author, model or HIA.
The public operation compares unsigned16 values and returns exactly -1/0/+1.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_ucs2_compare_v1.hepta"
ABI=ROOT/"compatibility/native-linux-ucs2-compare-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-ucs2-compare-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/ucs2_compare_v1_locked"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
EXPORTS=("native_linux_ucs2_strncmp_v1",)
SIGNATURES={"native_linux_ucs2_strncmp_v1":["readbuf","readbuf","u64"],
 "ucs2_compare_v1_compare":["readbuf","readbuf","u64","u64","u64"],
 "ucs2_compare_v1_unit":["readbuf","u64"]}
EFFECTS={name:["read","trap"] for name in SIGNATURES}
PINS=json.loads(r'''[
  {
    "bytes": 3807,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "1f7dd4eb640a873e32fac47494cacc3a0823f579",
    "local_path": "tests/linux_reference/ucs2_compare_v1_locked/lib/ucs2_string.c",
    "repository": "gregkh/linux",
    "sha256": "c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "bytes": 740,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "c499ae809c7d991cca9e9ed652167f4d89e8e700",
    "local_path": "tests/linux_reference/ucs2_compare_v1_locked/include/linux/ucs2_string.h",
    "repository": "gregkh/linux",
    "sha256": "c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537",
    "upstream_path": "include/linux/ucs2_string.h"
  }
]''')
PARENTS=json.loads(r'''[
  {
    "bytes": 60672,
    "git_blob": "a92ec5aeba567ac64dc78a62f458292ef0d45790",
    "local_path": "tests/fixtures/linux_ucs2_compare_v1/typed-author-parent.py.txt",
    "origin": "Separately frozen and root-reviewed UCS2 source framework; publication is not relied upon",
    "original_source_path": "/home/qq/heptakernel-b6dee9659703/ucs2-v1/repo/tools/author_linux_ucs2_v1.py",
    "qualification_inherited": false,
    "sha256": "b02e663f1e905e6ad902d22c75ecd33841071b0c87582d1ab981d3be4730635d"
  },
  {
    "bytes": 29783,
    "git_blob": "03629f26d63e00a61d6dfd5a4f37e9956f40e136",
    "local_path": "tests/fixtures/linux_ucs2_compare_v1/source-evaluator-parent.py.txt",
    "origin": "Separately frozen and root-reviewed UCS2 source framework; publication is not relied upon",
    "original_source_path": "/home/qq/heptakernel-b6dee9659703/ucs2-v1/repo/tests/linux_ucs2_v1_source_eval.py",
    "qualification_inherited": false,
    "sha256": "5acd04638a03f3b87e6dc433da0df85d9212da5eb0b44cbac5d9d2d181ba7876"
  }
]''')
REGIONS=json.loads(r'''[
  {
    "byte_offset": 2256,
    "bytes": 251,
    "function": "ucs2_strncmp",
    "git_blob": "35c5e62be08bc7861ebd827ae7e4fa1af25c7bff",
    "sha256": "b15b909ca544e8e0b3cae8745cd2c9f9a9a4602c79154685b16e4c9099f39f35",
    "upstream_path": "lib/ucs2_string.c"
  }
]''')
FRAMEWORK_REGIONS=json.loads(r'''[
  {
    "byte_offset": 43690,
    "bytes": 10044,
    "donor_local_path": "tests/fixtures/linux_ucs2_compare_v1/typed-author-parent.py.txt",
    "qualification_inherited": false,
    "role": "four complete typed parser definitions",
    "sha256": "26f8574da727456c87f2f0b43344be1264dfb19eef7d553520ec61fe64fac34d",
    "target_begin": "\ndef operands(",
    "target_end": "\ndef validate(",
    "target_local_path": "tools/author_linux_ucs2_compare_v1.py"
  },
  {
    "byte_offset": 5628,
    "bytes": 3019,
    "donor_local_path": "tests/fixtures/linux_ucs2_compare_v1/source-evaluator-parent.py.txt",
    "qualification_inherited": false,
    "role": "complete nested instruction-dispatch function",
    "sha256": "1a39884798045acc5eaaeac890db901392431644cdce3122773d4b0111aab9b6",
    "target_begin": "\n  def call(name,arguments,depth):",
    "target_end": "\n  status=call(export,arguments,1)",
    "target_local_path": "tests/linux_ucs2_compare_v1_source_eval.py"
  }
]''')
SOURCE_LOCK_BASE=json.loads(r'''{
  "base_commit": "ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19",
  "base_repository": "TrillionniumFoundation/HeptaKernel",
  "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "comparison_does_not_return_code_unit_difference": true,
  "declared_header": "include/linux/ucs2_string.h",
  "excluded_original_functions": [
    "ucs2_strnlen",
    "ucs2_strlen",
    "ucs2_strsize",
    "ucs2_strscpy",
    "ucs2_utf8size",
    "ucs2_as_utf8"
  ],
  "files": [
    {
      "bytes": 3807,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "1f7dd4eb640a873e32fac47494cacc3a0823f579",
      "local_path": "tests/linux_reference/ucs2_compare_v1_locked/lib/ucs2_string.c",
      "repository": "gregkh/linux",
      "sha256": "c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "bytes": 740,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "c499ae809c7d991cca9e9ed652167f4d89e8e700",
      "local_path": "tests/linux_reference/ucs2_compare_v1_locked/include/linux/ucs2_string.h",
      "repository": "gregkh/linux",
      "sha256": "c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537",
      "upstream_path": "include/linux/ucs2_string.h"
    }
  ],
  "framework_definition_reuse": [
    {
      "byte_offset": 43690,
      "bytes": 10044,
      "donor_local_path": "tests/fixtures/linux_ucs2_compare_v1/typed-author-parent.py.txt",
      "qualification_inherited": false,
      "role": "four complete typed parser definitions",
      "sha256": "26f8574da727456c87f2f0b43344be1264dfb19eef7d553520ec61fe64fac34d",
      "target_begin": "\ndef operands(",
      "target_end": "\ndef validate(",
      "target_local_path": "tools/author_linux_ucs2_compare_v1.py"
    },
    {
      "byte_offset": 5628,
      "bytes": 3019,
      "donor_local_path": "tests/fixtures/linux_ucs2_compare_v1/source-evaluator-parent.py.txt",
      "qualification_inherited": false,
      "role": "complete nested instruction-dispatch function",
      "sha256": "1a39884798045acc5eaaeac890db901392431644cdce3122773d4b0111aab9b6",
      "target_begin": "\n  def call(name,arguments,depth):",
      "target_end": "\n  status=call(export,arguments,1)",
      "target_local_path": "tests/linux_ucs2_compare_v1_source_eval.py"
    }
  ],
  "framework_donors": [
    {
      "bytes": 60672,
      "git_blob": "a92ec5aeba567ac64dc78a62f458292ef0d45790",
      "local_path": "tests/fixtures/linux_ucs2_compare_v1/typed-author-parent.py.txt",
      "origin": "Separately frozen and root-reviewed UCS2 source framework; publication is not relied upon",
      "original_source_path": "/home/qq/heptakernel-b6dee9659703/ucs2-v1/repo/tools/author_linux_ucs2_v1.py",
      "qualification_inherited": false,
      "sha256": "b02e663f1e905e6ad902d22c75ecd33841071b0c87582d1ab981d3be4730635d"
    },
    {
      "bytes": 29783,
      "git_blob": "03629f26d63e00a61d6dfd5a4f37e9956f40e136",
      "local_path": "tests/fixtures/linux_ucs2_compare_v1/source-evaluator-parent.py.txt",
      "origin": "Separately frozen and root-reviewed UCS2 source framework; publication is not relied upon",
      "original_source_path": "/home/qq/heptakernel-b6dee9659703/ucs2-v1/repo/tests/linux_ucs2_v1_source_eval.py",
      "qualification_inherited": false,
      "sha256": "5acd04638a03f3b87e6dc433da0df85d9212da5eb0b44cbac5d9d2d181ba7876"
    }
  ],
  "function_regions": [
    {
      "byte_offset": 2256,
      "bytes": 251,
      "function": "ucs2_strncmp",
      "git_blob": "35c5e62be08bc7861ebd827ae7e4fa1af25c7bff",
      "sha256": "b15b909ca544e8e0b3cae8745cd2c9f9a9a4602c79154685b16e4c9099f39f35",
      "upstream_path": "lib/ucs2_string.c"
    }
  ],
  "implementation_publication_commit": null,
  "original_C_qualification": "PENDING",
  "original_bytes_modified": false,
  "original_code_unit_type": "typedef u16 ucs2_char_t",
  "original_comparison_returns": [
    -1,
    0,
    1
  ],
  "original_integer_profile": {
    "int": 32,
    "interpretation": "little-endian LP64",
    "size_t": 64,
    "u16": 16
  },
  "repository": "gregkh/linux",
  "schema": "heptakernel.linux-ucs2-compare-source-lock.v1",
  "semantic_requirements": {
    "all_complete_roots_unchanged": true,
    "full_u64_count": true,
    "joint_required_unit_residency_before_pair_loads": true,
    "mismatch_and_equal_NUL_and_count_exhaustion_stop_before_tail": true,
    "no_count_times_two_capacity_requirement": true,
    "no_whole_input_prescan": true,
    "original_C_read_order_or_count_equality_claimed": false,
    "shape_before_zero_count": true
  },
  "source_generation_state": "Source text and AST/byte checks only; no author/model/interpreter/compiler/native execution"
}''')
CONTRACT_BASE=json.loads(r'''{
  "admission_order": [
    "Check both complete byte-view lengths against INT64_MAX and evenness before any data load, including raw_count0.",
    "When another pair is required, confirm both complete code units are resident before reading either unit at that index.",
    "Read one left and one right LE16 unit; return-1 or+1 on the first unequal pair, return0 on equal zero, otherwise advance.",
    "If count is exhausted, return0 before any next-pair check. If a required pair is incomplete, return u64(-256)."
  ],
  "arguments": {
    "native_linux_ucs2_strncmp_v1": [
      "left:readbuf",
      "right:readbuf",
      "raw_count:u64"
    ]
  },
  "compiler_calls": 0,
  "default_runtime_adopted": false,
  "exports": {
    "native_linux_ucs2_strncmp_v1": {
      "effects": 10,
      "parameters": [
        6,
        6,
        1
      ]
    }
  },
  "external_imports": 0,
  "full_linux_acceptance": "HOLD",
  "guest_calls": 0,
  "ignored_suffixes_not_loaded_by_HIA": true,
  "integer_profile": {
    "cursor": "u64 index bounded by the finite complete-unit count; it does not use the converter's unrelated u32 index.",
    "int_bits": 32,
    "integer_promotions": "Both unsigned16 operands fit in int32, so their promoted comparisons preserve the unsigned16 value order.",
    "original_return_values": [
      -1,
      0,
      1
    ],
    "original_target": "LP64 little-endian u16 arrays",
    "size_t_bits": 64,
    "ucs2_char_t_bits": 16
  },
  "machine_stack_measured": false,
  "native_calls": 0,
  "no_complete_count_times_two_requirement": true,
  "no_source_prescan": true,
  "original_C_calls": 0,
  "original_read_observation_boundary": "The original C operand evaluation order is not fixed and its expressions may reread units. This ABI defines bounded pair admission and functional results over stable roots, not identical C/native read counts or order.",
  "preconditions": [
    "Both complete metadata-admitted views are genuinely resident, stable and readonly throughout the call.",
    "The two readonly views may be identical or overlap within one caller-owned allocation; each retains its own byte length and enclosing storage remains allocated and stable.",
    "Unaligned source byte views are admitted by HIA's explicit LE16 loads. A future original-C reference must provide a reviewed aligned bridge; no direct unaligned u16-pointer claim is made.",
    "No allocation, ownership transfer, normalization, surrogate combination, concurrency or fault recovery is included."
  ],
  "profile": "hepta.hia.program.disjoint.v1",
  "qualification_stage": "SOURCE_ONLY_AWAITING_ROOT_REVIEW",
  "qualification_variants": [
    "count-low32-only",
    "unit-high-shift-zero",
    "zero-test-inverted"
  ],
  "raw_count": {
    "bits": 64,
    "projection": "Identity; all u64 bits retained.",
    "units": "Code-unit comparisons",
    "zero_count": "After metadata shape checks, returns0 without data access."
  },
  "readonly_aliasing": {
    "admitted": true,
    "logical_view_boundaries_are_independent": true,
    "profile_contract": "synchronous borrowed inputs; shared reads may alias; every mutable view is disjoint from all other live arguments; no returned or retained view",
    "profile_document_git_blob": "2848703d2a02dd25efbdc20f676b396ce29385ce",
    "profile_lock_git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "profile_reference_commit": "ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19",
    "same_backend_and_overlapping_views": true,
    "writes": 0
  },
  "reference": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "lock": "compatibility/native-linux-ucs2-compare-v1-linux-source-lock.json",
    "repository": "gregkh/linux"
  },
  "register_words": {
    "native_linux_ucs2_strncmp_v1": 5
  },
  "result": "u64",
  "return_encoding": {
    "adapter_refusal": "u64(-256); distinct from all three original results",
    "comparison_result_is_signum_not_code_unit_difference": true,
    "equal_or_exhausted": "0",
    "negative_original_int": "Original -1 maps to u64 18446744073709551615, with no intervening u32 narrowing.",
    "positive_original_int": "1"
  },
  "schema": "heptakernel.native-linux-ucs2-compare-abi.v1",
  "shape_refusal": 18446744073709551360,
  "shape_refusal_decimal": "18446744073709551360",
  "source": "src/linux_ucs2_compare_v1.hepta",
  "source_binding": {
    "all_instructions_and_CFG_edges_bound": true,
    "complete_correct_template": true,
    "complete_three_declared_variants": true,
    "general_unrestricted_HIA_verifier": false,
    "typed_CFG_calls_and_view_origins": true
  },
  "source_bounds": {
    "byte_index_proof": "i<L and i<R imply2*i+1 is below each admitted even byte length, and all indexing fits u64.",
    "byte_load_upper_bound": "4*P",
    "byte_store_upper_bound": 0,
    "instruction_upper_bound": "64*(P+1)+128",
    "maximum_access_offsets_separate_from_total_access_counts": true,
    "maximum_call_depth": 3,
    "metadata_refusal_instructions": 128,
    "metadata_refusal_loads": 0,
    "metadata_refusal_stores": 0,
    "other_component_budgets_unchanged": true,
    "per_block_instruction_limit": 16,
    "per_block_parameter_word_limit": 16,
    "per_logical_view_byte_load_upper_bound": "2*P",
    "physical_backend_byte_load_upper_bound": "4*P when both views share storage; otherwise 2*P per backend",
    "recursive_calls": 0,
    "termination": "Each continuing pair is equal and nonzero; index increases by1 until count is exhausted, a first event occurs, or a required pair is missing. At mostP pairs are loaded and one further loop decision can reject.",
    "variables": {
      "L": "left_byte_length/2",
      "P": "min(raw_count,L,R) after valid metadata",
      "R": "right_byte_length/2"
    }
  },
  "source_counts": {
    "assignment_operations": 51,
    "blocks": 15,
    "functions": 3,
    "instructions": 66,
    "loads": 2,
    "stores": 0,
    "terminators": 15
  },
  "source_sha256": "072da33689161864801676b1165d415c7a425f690a847fb8bd2e93c7981ddbff",
  "source_views": {
    "alignment_requirement_bytes": 1,
    "complete_enclosing_roots_preserved": true,
    "count": 2,
    "encoding": "Little-endian unsigned16, exactly two bytes per unit.",
    "even_byte_lengths_required": true,
    "largest_even_byte_length_decimal": "9223372036854775806",
    "maximum_bytes_decimal": "9223372036854775807",
    "minimum_bytes": 0,
    "mutability": "readonly"
  },
  "subject_library_loads": 0,
  "unchanged_native_stack_budget": 65536
}''')
VARIANT_SPECS=json.loads(r'''[
  {
    "after": "  v3:u64 = const() {\"value\":4294967295}",
    "before": "  v3:u64 = const() {\"value\":18446744073709551615}",
    "function": "ucs2_compare_v1_compare",
    "name": "count-low32-only"
  },
  {
    "after": "  v9:u64 = const() {\"value\":0}",
    "before": "  v9:u64 = const() {\"value\":8}",
    "function": "ucs2_compare_v1_unit",
    "name": "unit-high-shift-zero"
  },
  {
    "after": "  v15:bool = compare.ne(zero_test_a,v14)",
    "before": "  v15:bool = compare.eq(zero_test_a,v14)",
    "function": "ucs2_compare_v1_compare",
    "name": "zero-test-inverted"
  }
]''')
VARIANTS=("correct",)+tuple(row["name"] for row in VARIANT_SPECS)
CONTROL_SPECS=json.loads(r'''[
  {
    "after": "  v0:usize = buffer.len(right)",
    "before": "  v1:usize = buffer.len(right)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "duplicate-function-wide-SSA",
    "typed": true
  },
  {
    "after": "call(admitted_left,admitted_right,raw_count,admitted_left_bytes,admitted_right_bytes)",
    "before": "call(admitted_left,admitted_right,admitted_count,admitted_left_bytes,admitted_right_bytes)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "undefined-block-local-call-operand",
    "typed": true
  },
  {
    "after": "  v0:u64 = buffer.len(left)",
    "before": "  v0:usize = buffer.len(left)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-buffer-length-result-type",
    "typed": true
  },
  {
    "after": "  v2:u64 = int.cast(v0) {\"mode\":\"checked\"}",
    "before": "  v2:u64 = int.cast(v0) {\"mode\":\"wrap\"}",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-cast-mode",
    "typed": true
  },
  {
    "after": "  v4:u64 = const() {\"value\":18446744073709551616}",
    "before": "  v4:u64 = const() {\"value\":9223372036854775807}",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "out-of-range-constant",
    "typed": true
  },
  {
    "after": "  v3:u64 = buffer.load(source,v2)",
    "before": "  v3:u8 = buffer.load(source,v2)",
    "function": "ucs2_compare_v1_unit",
    "label": "wrong-byte-load-result-type",
    "typed": true
  },
  {
    "after": "buffer.load(source,index)",
    "before": "buffer.load(source,v2)",
    "function": "ucs2_compare_v1_unit",
    "label": "wrong-load-index-type",
    "typed": true
  },
  {
    "after": "compare.gt(v0,v4)",
    "before": "compare.gt(v2,v4)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "mixed-width-comparison",
    "typed": true
  },
  {
    "after": "  branch v4 bad_shape()",
    "before": "  branch v14 bad_shape()",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "non-bool-branch",
    "typed": true
  },
  {
    "after": "  ret(admitted_left)",
    "before": "  ret(v15)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "non-u64-return",
    "typed": true
  },
  {
    "after": "admitted(v2,right,raw_count,v2,v3)",
    "before": "admitted(left,right,raw_count,v2,v3)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-edge-operand-type",
    "typed": true
  },
  {
    "after": "admitted(left,right,raw_count,v2)",
    "before": "admitted(left,right,raw_count,v2,v3)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-edge-arity",
    "typed": true
  },
  {
    "after": "  branch v14 absent_block()",
    "before": "  branch v14 bad_shape()",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "unknown-block-target",
    "typed": true
  },
  {
    "after": "call(admitted_left,admitted_right,admitted_count,admitted_left_bytes)",
    "before": "call(admitted_left,admitted_right,admitted_count,admitted_left_bytes,admitted_right_bytes)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-internal-call-arity",
    "typed": true
  },
  {
    "after": "{\"function\":\"external_unknown\"}",
    "before": "{\"function\":\"ucs2_compare_v1_compare\"}",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "unknown-internal-callee",
    "typed": true
  },
  {
    "after": "fn native_linux_ucs2_strncmp_v1(left:mutbuf,right:readbuf,raw_count:u64)",
    "before": "fn native_linux_ucs2_strncmp_v1(left:readbuf,right:readbuf,raw_count:u64)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-public-signature",
    "typed": true
  },
  {
    "after": "effects(read,write,trap) entry(start)",
    "before": "effects(read,trap) entry(start)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-public-effect",
    "typed": true
  },
  {
    "after": "  branch v14 admitted(left,right,raw_count,v2,v3) admitted(left,right,raw_count,v2,v3)",
    "before": "  branch v14 bad_shape() admitted(left,right,raw_count,v2,v3)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "metadata-admission-bypass",
    "typed": false
  },
  {
    "after": "  v9:bool = bool.or(v7,v8)",
    "before": "  v9:bool = bool.and(v7,v8)",
    "function": "ucs2_compare_v1_compare",
    "label": "one-sided-residency-guard",
    "typed": false
  },
  {
    "after": "  v12:bool = compare.lt(v11,v10)",
    "before": "  v12:bool = compare.lt(v10,v11)",
    "function": "ucs2_compare_v1_compare",
    "label": "comparison-order-swapped",
    "typed": false
  },
  {
    "after": "  v3:u64 = const() {\"value\":65535}",
    "before": "  v3:u64 = const() {\"value\":18446744073709551615}",
    "function": "ucs2_compare_v1_compare",
    "label": "undeclared-count-mask",
    "typed": false
  },
  {
    "after": "  branch v15 advance(zero_test_left,zero_test_right,zero_test_count,zero_test_left_units,zero_test_right_units,zero_test_index) advance(zero_test_left,zero_test_right,zero_test_count,zero_test_left_units,zero_test_right_units,zero_test_index)",
    "before": "  branch v15 equal() advance(zero_test_left,zero_test_right,zero_test_count,zero_test_left_units,zero_test_right_units,zero_test_index)",
    "function": "ucs2_compare_v1_compare",
    "label": "equal-NUL-guard-bypass",
    "typed": false
  },
  {
    "after": "  v9:u64 = const() {\"value\":63}",
    "before": "  v9:u64 = const() {\"value\":8}",
    "function": "ucs2_compare_v1_unit",
    "label": "undeclared-high-shift",
    "typed": false
  },
  {
    "after": "call(admitted_right,admitted_left,admitted_count,admitted_left_bytes,admitted_right_bytes)",
    "before": "call(admitted_left,admitted_right,admitted_count,admitted_left_bytes,admitted_right_bytes)",
    "function": "native_linux_ucs2_strncmp_v1",
    "label": "wrong-root-call-binding",
    "typed": false
  }
]''')
CORRECT=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_ucs2_strncmp_v1)
fn native_linux_ucs2_strncmp_v1(left:readbuf,right:readbuf,raw_count:u64) -> (u64) effects(read,trap) entry(start)
block start(left:readbuf,right:readbuf,raw_count:u64)
  v0:usize = buffer.len(left)
  v1:usize = buffer.len(right)
  v2:u64 = int.cast(v0) {"mode":"wrap"}
  v3:u64 = int.cast(v1) {"mode":"wrap"}
  v4:u64 = const() {"value":9223372036854775807}
  v5:bool = compare.gt(v2,v4)
  v6:bool = compare.gt(v3,v4)
  v7:bool = bool.or(v5,v6)
  v8:u64 = const() {"value":1}
  v9:u64 = bit.and(v2,v8)
  v10:u64 = bit.and(v3,v8)
  v11:u64 = bit.or(v9,v10)
  v12:u64 = const() {"value":0}
  v13:bool = compare.ne(v11,v12)
  v14:bool = bool.or(v7,v13)
  branch v14 bad_shape() admitted(left,right,raw_count,v2,v3)
block admitted(admitted_left:readbuf,admitted_right:readbuf,admitted_count:u64,admitted_left_bytes:u64,admitted_right_bytes:u64)
  v15:u64 = call(admitted_left,admitted_right,admitted_count,admitted_left_bytes,admitted_right_bytes) {"function":"ucs2_compare_v1_compare"}
  ret(v15)
block bad_shape()
  v16:u64 = const() {"value":18446744073709551360}
  ret(v16)
end
fn ucs2_compare_v1_compare(left:readbuf,right:readbuf,count:u64,left_bytes:u64,right_bytes:u64) -> (u64) effects(read,trap) entry(start)
block start(left:readbuf,right:readbuf,count:u64,left_bytes:u64,right_bytes:u64)
  v0:u64 = const() {"value":1}
  v1:u64 = int.shr.checked(left_bytes,v0)
  v2:u64 = int.shr.checked(right_bytes,v0)
  v3:u64 = const() {"value":18446744073709551615}
  v4:u64 = bit.and(count,v3)
  v5:u64 = const() {"value":0}
  jump check(left,right,v4,v1,v2,v5)
block check(check_left:readbuf,check_right:readbuf,check_count:u64,check_left_units:u64,check_right_units:u64,check_index:u64)
  v6:bool = compare.lt(check_index,check_count)
  branch v6 resident(check_left,check_right,check_count,check_left_units,check_right_units,check_index) equal()
block resident(resident_left:readbuf,resident_right:readbuf,resident_count:u64,resident_left_units:u64,resident_right_units:u64,resident_index:u64)
  v7:bool = compare.lt(resident_index,resident_left_units)
  v8:bool = compare.lt(resident_index,resident_right_units)
  v9:bool = bool.and(v7,v8)
  branch v9 load(resident_left,resident_right,resident_count,resident_left_units,resident_right_units,resident_index) bad_shape()
block load(load_left:readbuf,load_right:readbuf,load_count:u64,load_left_units:u64,load_right_units:u64,load_index:u64)
  v10:u64 = call(load_left,load_index) {"function":"ucs2_compare_v1_unit"}
  v11:u64 = call(load_right,load_index) {"function":"ucs2_compare_v1_unit"}
  v12:bool = compare.lt(v10,v11)
  branch v12 less() greater_test(load_left,load_right,load_count,load_left_units,load_right_units,load_index,v10,v11)
block greater_test(greater_test_left:readbuf,greater_test_right:readbuf,greater_test_count:u64,greater_test_left_units:u64,greater_test_right_units:u64,greater_test_index:u64,greater_test_a:u64,greater_test_b:u64)
  v13:bool = compare.gt(greater_test_a,greater_test_b)
  branch v13 greater() zero_test(greater_test_left,greater_test_right,greater_test_count,greater_test_left_units,greater_test_right_units,greater_test_index,greater_test_a)
block zero_test(zero_test_left:readbuf,zero_test_right:readbuf,zero_test_count:u64,zero_test_left_units:u64,zero_test_right_units:u64,zero_test_index:u64,zero_test_a:u64)
  v14:u64 = const() {"value":0}
  v15:bool = compare.eq(zero_test_a,v14)
  branch v15 equal() advance(zero_test_left,zero_test_right,zero_test_count,zero_test_left_units,zero_test_right_units,zero_test_index)
block advance(advance_left:readbuf,advance_right:readbuf,advance_count:u64,advance_left_units:u64,advance_right_units:u64,advance_index:u64)
  v16:u64 = const() {"value":1}
  v17:u64 = int.add.wrap(advance_index,v16)
  jump check(advance_left,advance_right,advance_count,advance_left_units,advance_right_units,v17)
block less()
  v18:u64 = const() {"value":18446744073709551615}
  ret(v18)
block greater()
  v19:u64 = const() {"value":1}
  ret(v19)
block equal()
  v20:u64 = const() {"value":0}
  ret(v20)
block bad_shape()
  v21:u64 = const() {"value":18446744073709551360}
  ret(v21)
end
fn ucs2_compare_v1_unit(source:readbuf,index:u64) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf,index:u64)
  v0:u64 = const() {"value":1}
  v1:u64 = int.shl.checked(index,v0)
  v2:usize = int.cast(v1) {"mode":"wrap"}
  v3:u8 = buffer.load(source,v2)
  v4:u64 = int.add.wrap(v1,v0)
  v5:usize = int.cast(v4) {"mode":"wrap"}
  v6:u8 = buffer.load(source,v5)
  v7:u64 = int.cast(v3) {"mode":"wrap"}
  v8:u64 = int.cast(v6) {"mode":"wrap"}
  v9:u64 = const() {"value":8}
  v10:u64 = int.shl.checked(v8,v9)
  v11:u64 = bit.or(v7,v10)
  ret(v11)
end
'''

def require(condition,message):
 if not condition:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))

def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result

def fixed_inputs():
 result=[]
 for row in PINS:
  path=ROOT/row["local_path"];raw=path.read_bytes()
  require((len(raw),sha(raw),git_blob(raw))==(row["bytes"],row["sha256"],row["git_blob"]),"Complete fixed Linux source changed")
  result.append(dict(upstream_path=row["upstream_path"],**identity(path)))
 for row in PARENTS:
  raw=(ROOT/row["local_path"]).read_bytes()
  require((len(raw),sha(raw),git_blob(raw))==(row["bytes"],row["sha256"],row["git_blob"]),"Reviewed donor changed")
 for row in REGIONS:
  full=(ROOT/LOCKED/row["upstream_path"]).read_bytes()
  raw=full[row["byte_offset"]:row["byte_offset"]+row["bytes"]]
  require((len(raw),sha(raw),git_blob(raw))==(row["bytes"],row["sha256"],row["git_blob"]),"Original function region changed")
 return result

def replace_function(text,name,before,after):
 start=text.index("fn "+name+"(");end=text.index("\nend\n",start)+5
 body=text[start:end]
 require(body.count(before)==1,"Single exact replacement required: "+name)
 return text[:start]+body.replace(before,after,1)+text[end:]

def template(variant="correct"):
 require(variant in VARIANTS,"Unknown exact source variant")
 text=CORRECT
 if variant!="correct":
  spec=next(row for row in VARIANT_SPECS if row["name"]==variant)
  text=replace_function(text,spec["function"],spec["before"],spec["after"])
 return text.encode("ascii")

def operands(text):
 if not text:return []
 values=text.split(",")
 require(all(re.fullmatch(IDENTIFIER,value) for value in values),"Invalid operand list")
 return values
def parameters(text):
 if not text:return []
 values=[]
 for item in text.split(","):
  match=re.fullmatch("("+IDENTIFIER+r"):(u64|usize|u8|bool|readbuf|mutbuf)",item)
  require(match is not None,"Invalid parameter")
  values.append(match.groups())
 require(len({name for name,_ in values})==len(values),"Duplicate parameter")
 return values
def verify_view_origins(fn):
 """Require one fixed entry-view origin at each block view parameter."""
 views={"readbuf","mutbuf"}
 origins={"start":{name:name for name,kind in fn["parameters"] if kind in views}}
 pending=["start"]
 while pending:
  source=pending.pop();block=fn["blocks"][source];available=origins[source]
  for statement in block["statements"]:
   require(statement["kind"] not in views,"View-valued expressions need an explicit origin rule")
  term=block["terminator"]
  if term[0]=="ret":targets=[]
  elif term[0]=="jump":targets=[(term[1],term[2])]
  else:
   require(term[0]=="branch","Unknown origin-transfer terminator")
   targets=[(term[2],term[3]),(term[4],term[5])]
  for target,args in targets:
   mapped={}
   for (formal,kind),actual in zip(fn["blocks"][target]["parameters"],args,strict=True):
    if kind in views:
     require(actual in available,"Undefined view origin: "+fn["name"]+"/"+source+"/"+actual)
     mapped[formal]=available[actual]
   if target in origins:
    require(set(mapped)==set(origins[target]),"Incomplete block view-origin binding")
    for formal,origin in mapped.items():
     require(origins[target][formal]==origin,
             "View origin conflict: "+fn["name"]+"/"+target+"/"+formal)
   else:
    origins[target]=mapped;pending.append(target)
 require(set(origins)==set(fn["blocks"]),"Unreachable origin-transfer block")
 return origins

def parse_structure(raw):
 text=raw.decode("ascii");lines=text.splitlines()
 require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
 require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                    "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
 functions=[];names=set();current=None;block=None
 numeric={"u64","usize","u8"}
 binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked"}
 compares={"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
 for line in lines[2:]:
  match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if match:
   require(current is None,"Nested function")
   name,params,effects=match.groups();require(name not in names,"Duplicate function")
   effect_list=effects.split(",") if effects else []
   require(effect_list==[x for x in ("read","write","trap") if x in effect_list],"Invalid or repeated effects")
   names.add(name);current=dict(name=name,parameters=parameters(params),effects=effect_list,
    blocks={},definitions=set(),assignments=0,stores=0,terminators=0,edges=[],calls=[],loads=0)
   block=None;continue
  require(current is not None,"Line outside function")
  if line=="end":
   require(block is not None and block["terminator"] is not None,"Incomplete final block")
   require("start" in current["blocks"],"Missing entry")
   require(current["blocks"]["start"]["parameters"]==current["parameters"],"Entry parameters differ")
   functions.append(current);current=None;block=None;continue
  match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   require(block is None or block["terminator"] is not None,"Missing block terminator")
   name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
   pairs=parameters(params)
   for value,kind in pairs:
    require(value not in current["definitions"],"Duplicate function-wide definition")
    current["definitions"].add(value)
   block=dict(name=name,parameters=pairs,locals=dict(pairs),statements=[],terminator=None)
   current["blocks"][name]=block;continue
  require(block is not None and block["terminator"] is None,"Statement outside open block")
  match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
  if match:
   name,kind,op,args,attrs=match.groups();args=operands(args)
   require(name not in current["definitions"],"Duplicate function-wide definition")
   require(all(value in block["locals"] for value in args),"Undefined block-local operand")
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs,object_pairs_hook=unique_object) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in ("bool.and","bool.or"):
    require(kind=="bool" and types==["bool","bool"] and not attributes,"Invalid boolean operation")
   elif op=="select":
    require(kind in numeric|{"bool"} and types==["bool",kind,kind] and not attributes,"Invalid typed select")
   elif op in compares:
    require(kind=="bool" and len(types)==2 and types[0] in numeric and types[0]==types[1] and not attributes,"Invalid comparison")
   elif op=="int.cast":
    require(kind in numeric and len(types)==1 and types[0] in numeric and attributes=={"mode":"wrap"},"Invalid numeric cast")
   elif op=="buffer.len":
    require(kind=="usize" and len(types)==1 and types[0] in ("readbuf","mutbuf") and not attributes,"Invalid view length")
   elif op=="buffer.load":
    require(kind=="u8" and types in (["readbuf","usize"],["mutbuf","usize"]) and not attributes and "read" in current["effects"] and "trap" in current["effects"],"Invalid resident-view load")
    current["loads"]+=1
   elif op=="call":
    require(kind=="u64" and set(attributes)=={"function"} and type(attributes["function"]) is str,"Invalid internal call")
    current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
   else:raise ValueError("Unsupported operation: "+op)
   block["statements"].append(dict(name=name,kind=kind,op=op,args=args,attrs=attributes))
   block["locals"][name]=kind;current["definitions"].add(name);current["assignments"]+=1
   continue
  match=re.fullmatch(r"  _ = buffer.store\(([^()]*)\)",line)
  if match:
   args=operands(match.group(1));require(all(value in block["locals"] for value in args),"Undefined store operand")
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"] and "trap" in current["effects"],"Invalid mutable byte store")
   block["statements"].append(dict(name=None,kind=None,op="buffer.store",args=args,attrs={}))
   current["stores"]+=1;continue
  match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
  if match:
   require(block["locals"].get(match.group(1))=="u64","Invalid return")
   block["terminator"]=("ret",match.group(1));current["terminators"]+=1;continue
  match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   target,args=match.groups();targets=[(target,operands(args))]
   terminator=("jump",target,operands(args))
  else:
   match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
   require(match is not None,"Malformed terminator")
   condition,left,la,right,ra=match.groups()
   require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
   targets=[(left,operands(la)),(right,operands(ra))]
   terminator=("branch",condition,left,operands(la),right,operands(ra))
  for target,args in targets:
   require(all(value in block["locals"] for value in args),"Undefined edge operand")
   current["edges"].append(dict(source=block["name"],target=target,types=[block["locals"][value] for value in args]))
  block["terminator"]=terminator;current["terminators"]+=1
 require(current is None and functions,"Unclosed or missing function")
 by_name={fn["name"]:fn for fn in functions}
 require(set(by_name)==set(SIGNATURES),"Wrong complete function set")
 expected=SIGNATURES
 expected_effects=EFFECTS
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==expected_effects[fn["name"]],"Wrong function effects")
  for b in fn["blocks"].values():
   require(len(b["statements"])+1<=16,"More than16 operations including terminator")
   require(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"])<=16,"Block parameter word bound")
  for edge in fn["edges"]:
   require(edge["target"] in fn["blocks"],"Unknown block target")
   require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],"Wrong edge arity or type")
  for call in fn["calls"]:
   require(call["callee"] in by_name,"External or unknown call")
   callee=by_name[call["callee"]]
   require(call["types"]==[kind for _,kind in callee["parameters"]],"Wrong call arity or type")
   require(set(callee["effects"])<=set(fn["effects"]),"Undeclared call effect")
  reached={"start"};pending=["start"]
  while pending:
   here=pending.pop()
   for edge in fn["edges"]:
    if edge["source"]==here and edge["target"] not in reached:
     reached.add(edge["target"]);pending.append(edge["target"])
  require(reached==set(fn["blocks"]),"Unreachable block")
  verify_view_origins(fn)
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==3,"Changed maximum call depth")
 return by_name

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(name):name for name in VARIANTS}
 require(len(choices)==4,"Declared complete templates must be distinct")
 require(raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),typed_internal_calls=len(fn["calls"]),
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1
               for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            callees=sorted({call["callee"] for call in fn["calls"]}),
            function_wide_definitions_unique=True,block_local_operands_typed=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,general_unrestricted_HIA_verifier=False,
             external_imports=0,maximum_call_depth=3)

def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw

def source_budget(export,left_length,right_length,raw_count):
 require(export in EXPORTS,"Known export required")
 for value in (left_length,right_length,raw_count):
  require(type(value) is int and 0<=value<=MASK64,"Full u64 metadata required")
 if left_length>MAX_VIEW or right_length>MAX_VIEW or left_length&1 or right_length&1:
  return dict(instructions=128,loads=0,stores=0)
 pairs=min(raw_count,left_length//2,right_length//2)
 return dict(instructions=64*(pairs+1)+128,loads=4*pairs,stores=0)

def source_lock():
 return json.loads(json.dumps(SOURCE_LOCK_BASE))

def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","The public contract accepts only the complete correct source")
 counts={name:sum(row[name] for row in checked["functions"]) for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 result=json.loads(json.dumps(CONTRACT_BASE))
 require(sha(raw)==result["source_sha256"] and counts==result["source_counts"],"Frozen source identity or structural count differs")
 return result

def framework_binding():
 for row in FRAMEWORK_REGIONS:
  donor=(ROOT/row["donor_local_path"]).read_bytes()
  original=donor[row["byte_offset"]:row["byte_offset"]+row["bytes"]]
  target=(ROOT/row["target_local_path"]).read_bytes()
  begin=target.index(row["target_begin"].encode())
  end=target.index(row["target_end"].encode(),begin)
  actual=target[begin:end]
  require(original==actual and sha(original)==row["sha256"],"Reviewed parser/interpreter definition bytes differ")
 return FRAMEWORK_REGIONS

def structural_controls():
 raw=template();bad=[]
 for spec in CONTROL_SPECS:
  changed=replace_function(CORRECT,spec["function"],spec["before"],spec["after"]).encode("ascii")
  bad.append((spec["label"],changed,spec["typed"]))
 both=template(VARIANTS[1]).decode("ascii")
 spec=VARIANT_SPECS[1]
 both=replace_function(both,spec["function"],spec["before"],spec["after"]).encode("ascii")
 bad.extend([("combined-declared-errors",both,False),("missing-final-LF",raw[:-1],True),
             ("extra-blank-line",raw+b"\n",True),("empty-source",b"",True)])
 results=[]
 for label,changed,typed in bad:
  require(changed!=raw and changed not in {template(name) for name in VARIANTS},"Malformed control must be a real undeclared edit")
  try:validate(changed)
  except (ValueError,UnicodeError) as error:binding_error=str(error)
  else:raise ValueError("Changed complete source admitted: "+label)
  typed_error=None
  if typed:
   try:parse_structure(changed)
   except (ValueError,UnicodeError) as error:typed_error=str(error)
   else:raise ValueError("Typed malformed source admitted: "+label)
  results.append(dict(label=label,rejected=True,complete_binding_error=binding_error,
   independent_typed_parser_rejection_required=typed,typed_parser_error=typed_error,
   changed_bytes=len(changed),changed_sha256=sha(changed)))
 return results

def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")

def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Correct HIA bytes changed")
 require(ABI.read_bytes()==canonical(contract(raw)),"Public ABI changed")
 require(LOCK.read_bytes()==canonical(source_lock()),"Fixed source lock changed")
 bindings=framework_binding();controls=structural_controls()
 variants={name:dict(bytes=len(template(name)),sha256=sha(template(name)),
                    structural=validate(template(name))) for name in VARIANTS}
 return dict(schema="heptakernel.ucs2-compare-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__)),abi=identity(ABI),source_lock=identity(LOCK),
  originals=fixed_inputs(),framework_bindings=bindings,variants=variants,controls=controls,
  malformed_source_rejections=len(controls),typed_parser_rejections=sum(row["independent_typed_parser_rejection_required"] for row in controls),
  source_author_calls=1,model_calls=0,HIA_interpretation_calls=0,compiler_calls=0,native_calls=0,
  original_C_calls=0,subject_library_loads=0,guest_calls=0,machine_stack_measured=False)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path);args=parser.parse_args()
 if args.write:
  raw=generate()
  for path,value in ((SOURCE,raw),(ABI,canonical(contract(raw))),(LOCK,canonical(source_lock()))):
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(value)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],abi=report["abi"],
  source_lock=report["source_lock"],source_counts=contract(SOURCE.read_bytes())["source_counts"],
  malformed_source_rejections=report["malformed_source_rejections"],typed_parser_rejections=report["typed_parser_rejections"],
  compiler_calls=0,native_calls=0,HIA_interpretation_calls=0),sort_keys=True))
if __name__=="__main__":main()
