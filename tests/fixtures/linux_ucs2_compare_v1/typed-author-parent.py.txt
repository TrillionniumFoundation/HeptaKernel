#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed fixed-template author for the fixed Linux UCS-2 length/conversion slice.

This file is a source artifact. No author, model or interpreter is run while
preparing the initial snapshot. Public bounds follow the LP64 byte-view ABI.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_ucs2_v1.hepta"
ABI=ROOT/"compatibility/native-linux-ucs2-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-ucs2-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/ucs2_v1_locked"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="f9b893bd30a3fd8b12de5375d927e36ead7a8d60"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=json.loads(r'''[
  {
    "bytes": 3807,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "1f7dd4eb640a873e32fac47494cacc3a0823f579",
    "local_path": "tests/linux_reference/ucs2_v1_locked/lib/ucs2_string.c",
    "repository": "gregkh/linux",
    "sha256": "c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "bytes": 740,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "c499ae809c7d991cca9e9ed652167f4d89e8e700",
    "local_path": "tests/linux_reference/ucs2_v1_locked/include/linux/ucs2_string.h",
    "repository": "gregkh/linux",
    "sha256": "c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537",
    "upstream_path": "include/linux/ucs2_string.h"
  },
  {
    "bytes": 16183,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "6833c3d24b541a360e813f3e31b0640a6a49c1f9",
    "local_path": "tests/linux_reference/ucs2_v1_locked/fs/efivarfs/vars.c",
    "repository": "gregkh/linux",
    "sha256": "24445086a2cbc1b66a7f0cea0339b5c66b56456ca655a3490209125592fbf7c4",
    "upstream_path": "fs/efivarfs/vars.c"
  },
  {
    "bytes": 6211,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "f401a04edf4c71d2d310e748af7492682b491897",
    "local_path": "tests/linux_reference/ucs2_v1_locked/drivers/firmware/efi/apple-properties.c",
    "repository": "gregkh/linux",
    "sha256": "240ad0705dd2ab0fce98223f93be655a2fc69aa56d50db087c77c297c641b091",
    "upstream_path": "drivers/firmware/efi/apple-properties.c"
  }
]''')
PARENTS=json.loads(r'''[
  {
    "bytes": 53433,
    "commit": "f9b893bd30a3fd8b12de5375d927e36ead7a8d60",
    "git_blob": "81049b7fb536c4aea9ac92e04a0164f4f7f23e0d",
    "local_path": "tests/fixtures/linux_ucs2_v1/typed-author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "9f748333057ab6df3d0786aea0736f9f73bffa5f400486cea90ccbe9ade61e74",
    "upstream_path": "tools/author_linux_string_util_v1.py"
  },
  {
    "bytes": 31001,
    "commit": "f9b893bd30a3fd8b12de5375d927e36ead7a8d60",
    "git_blob": "e85a552255e85993f2a5035999732570046bb589",
    "local_path": "tests/fixtures/linux_ucs2_v1/source-evaluator-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "e65a31a357419a8778fd2af507fc921f638757d8ece8b98f6b7e5b45be2b7a29",
    "upstream_path": "tests/linux_string_util_v1_source_eval.py"
  }
]''')
REGIONS=json.loads(r'''[
  {
    "byte_offset": 148,
    "bytes": 168,
    "function": "ucs2_strnlen",
    "git_blob": "aad114646d775a4b22da9f0795458997f5b0426e",
    "sha256": "219c11e3a7e925ccb52b2bf55c5624bef881d794c068459939ed438a5e909a05",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "byte_offset": 346,
    "bytes": 83,
    "function": "ucs2_strlen",
    "git_blob": "590103df553358d82bdae6492931d34808d8818a",
    "sha256": "4f6b6725c22d6bbfd8c797273fa23d5bed7d3851689766c2d7d9be33fcd13ada",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "byte_offset": 590,
    "bytes": 162,
    "function": "ucs2_strsize",
    "git_blob": "2396d066c0b59210f636248a0b5849c810a6e2ad",
    "sha256": "f83a6635fdc53057277a5da3017210d8d8785ab3d2e93b7eb58411d6123edc5c",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "byte_offset": 2538,
    "bytes": 239,
    "function": "ucs2_utf8size",
    "git_blob": "263e55874361fff6987673e5ca64b07fd3819bd9",
    "sha256": "d818bc01535529db80afed9f2e99e61e7a84a374f4285cbef503c3a04588344f",
    "upstream_path": "lib/ucs2_string.c"
  },
  {
    "byte_offset": 3010,
    "bytes": 697,
    "function": "ucs2_as_utf8",
    "git_blob": "8bd06dbf75b0c64943b07c3799bc531b8999a918",
    "sha256": "a98e5e28521be41e54c3ccd421cb592337b5107e5d2ae5f9e2888603d4c1a719",
    "upstream_path": "lib/ucs2_string.c"
  }
]''')
FRAMEWORK_REGIONS=json.loads(r'''[
  {
    "byte_offset": 34365,
    "bytes": 10044,
    "donor_local_path": "tests/fixtures/linux_ucs2_v1/typed-author-parent.py.txt",
    "qualification_inherited": false,
    "role": "four complete typed parser definitions",
    "sha256": "26f8574da727456c87f2f0b43344be1264dfb19eef7d553520ec61fe64fac34d",
    "target_begin": "\ndef operands(",
    "target_end": "\ndef validate(",
    "target_local_path": "tools/author_linux_ucs2_v1.py"
  },
  {
    "byte_offset": 5055,
    "bytes": 3019,
    "donor_local_path": "tests/fixtures/linux_ucs2_v1/source-evaluator-parent.py.txt",
    "qualification_inherited": false,
    "role": "complete nested instruction-dispatch function",
    "sha256": "1a39884798045acc5eaaeac890db901392431644cdce3122773d4b0111aab9b6",
    "target_begin": "\n  def call(name,arguments,depth):",
    "target_end": "\n  status=call(export,arguments,1)",
    "target_local_path": "tests/linux_ucs2_v1_source_eval.py"
  }
]''')
EXPORTS=json.loads(r'''["native_linux_ucs2_strnlen_v1", "native_linux_ucs2_strlen_v1", "native_linux_ucs2_strsize_v1", "native_linux_ucs2_utf8size_v1", "native_linux_ucs2_as_utf8_v1"]''')
SIGNATURES=json.loads(r'''{"native_linux_ucs2_as_utf8_v1": ["readbuf", "u64", "mutbuf"], "native_linux_ucs2_strlen_v1": ["readbuf"], "native_linux_ucs2_strnlen_v1": ["readbuf", "u64"], "native_linux_ucs2_strsize_v1": ["readbuf", "u64"], "native_linux_ucs2_utf8size_v1": ["readbuf"], "ucs2_v1_scan": ["readbuf", "u64"], "ucs2_v1_unit": ["readbuf", "u64"]}''')
EFFECTS=json.loads(r'''{"native_linux_ucs2_as_utf8_v1": ["read", "write", "trap"], "native_linux_ucs2_strlen_v1": ["read", "trap"], "native_linux_ucs2_strnlen_v1": ["read", "trap"], "native_linux_ucs2_strsize_v1": ["read", "trap"], "native_linux_ucs2_utf8size_v1": ["read", "trap"], "ucs2_v1_scan": ["read", "trap"], "ucs2_v1_unit": ["read", "trap"]}''')
VARIANT_SPECS=json.loads(r'''[{"after": "  v14:u64 = const() {\"value\":1}", "before": "  v14:u64 = const() {\"value\":2}", "function": "native_linux_ucs2_strsize_v1", "name": "strsize-unit-result"}, {"after": "  v24:u64 = const() {\"value\":4096}", "before": "  v24:u64 = const() {\"value\":2048}", "function": "native_linux_ucs2_as_utf8_v1", "name": "three-byte-boundary"}, {"after": "  v89:u8 = const() {\"value\":1}", "before": "  v89:u8 = const() {\"value\":0}", "function": "native_linux_ucs2_as_utf8_v1", "name": "final-NUL-one"}]''')
VARIANTS=("correct",)+tuple(row["name"] for row in VARIANT_SPECS)
CONTROL_SPECS=json.loads(r'''[{"after": "  jump prescan(source,raw_maxlength,destination)", "before": "  branch v14 bad_shape() prescan(source,raw_maxlength,destination)", "function": "native_linux_ucs2_as_utf8_v1", "label": "shape-bypass", "typed": false}, {"after": "  jump initialize(prescan_source,prescan_destination,prescan_maxlength,v15)", "before": "  branch v17 bad_shape() initialize(prescan_source,prescan_destination,prescan_maxlength,v15)", "function": "native_linux_ucs2_as_utf8_v1", "label": "pre-scan-refusal-bypass", "typed": false}, {"after": "  jump load(resident_source,resident_maximum,resident_units,resident_index)", "before": "  branch v6 load(resident_source,resident_maximum,resident_units,resident_index) absent()", "function": "ucs2_v1_scan", "label": "required-read-guard-bypass", "typed": false}, {"after": "  v85:u64 = const() {\"value\":18446744073709551615}", "before": "  v85:u64 = const() {\"value\":4294967295}", "function": "native_linux_ucs2_as_utf8_v1", "label": "remove-u32-index-wrap", "typed": false}, {"after": "  v9:u64 = const() {\"value\":0}", "before": "  v9:u64 = call(admitted_source,admitted_maxlength) {\"function\":\"ucs2_v1_scan\"}", "function": "native_linux_ucs2_strnlen_v1", "label": "replace-bounded-result", "typed": false}, {"after": "  v10:u64 = int.shl.checked(v7,v9)", "before": "  v10:u64 = int.shl.checked(v8,v9)", "function": "ucs2_v1_unit", "label": "reverse-LE16-byte-order", "typed": false}, {"after": "  jump three_first(room_three_source,room_three_destination,room_three_remaining,room_three_limit,room_three_index,room_three_written,room_three_character)", "before": "  branch v29 three_first(room_three_source,room_three_destination,room_three_remaining,room_three_limit,room_three_index,room_three_written,room_three_character) finish(room_three_destination,room_three_remaining,room_three_written)", "function": "native_linux_ucs2_as_utf8_v1", "label": "omit-complete-unit-room", "typed": false}, {"after": "  source:usize = buffer.len(source)", "before": "  v0:usize = buffer.len(source)", "function": "native_linux_ucs2_strnlen_v1", "label": "SSA-collision", "typed": true}, {"after": "block done(done_index:u64,done_index:u64)", "before": "block done(done_index:u64)", "function": "ucs2_v1_scan", "label": "duplicate-block-parameter", "typed": true}, {"after": "  v3:u64 = compare.gt(v1,v2)", "before": "  v3:bool = compare.gt(v1,v2)", "function": "native_linux_ucs2_strnlen_v1", "label": "wrong-comparison-type", "typed": true}, {"after": "  jump check(source,maximum,v3)", "before": "  jump check(source,maximum,v3,v4)", "function": "ucs2_v1_scan", "label": "wrong-edge-arity", "typed": true}, {"after": "  jump check(unknown,maximum,v3,v4)", "before": "  jump check(source,maximum,v3,v4)", "function": "ucs2_v1_scan", "label": "undefined-edge-operand", "typed": true}, {"after": "  jump nowhere(source,maximum,v3,v4)", "before": "  jump check(source,maximum,v3,v4)", "function": "ucs2_v1_scan", "label": "unknown-edge", "typed": true}, {"after": "\"function\":\"unknown_provider\"", "before": "\"function\":\"ucs2_v1_scan\"", "function": "native_linux_ucs2_strnlen_v1", "label": "unknown-callee", "typed": true}, {"after": "effects(trap)", "before": "effects(read,trap)", "function": "ucs2_v1_unit", "label": "readonly-effect-removed", "typed": true}, {"after": "effects(read,trap)", "before": "effects(read,write,trap)", "function": "native_linux_ucs2_as_utf8_v1", "label": "write-effect-removed", "typed": true}, {"after": "  v89:u64 = const() {\"value\":0}", "before": "  v89:u8 = const() {\"value\":0}", "function": "native_linux_ucs2_as_utf8_v1", "label": "store-value-width", "typed": true}, {"after": "  ret(unknown)", "before": "  ret(v11)", "function": "ucs2_v1_unit", "label": "undefined-return", "typed": true}, {"after": "  v0:u64 = const() {\"value\":1,\"value\":1}", "before": "  v0:u64 = const() {\"value\":1}", "function": "ucs2_v1_unit", "label": "duplicate-attribute", "typed": true}, {"after": "  v0:u64 = const() {\"value\":18446744073709551616}", "before": "  v0:u64 = const() {\"value\":1}", "function": "ucs2_v1_unit", "label": "out-of-range-constant", "typed": true}, {"after": "  v2:usize = int.cast(v1) {\"mode\":\"checked\"}", "before": "  v2:usize = int.cast(v1) {\"mode\":\"wrap\"}", "function": "ucs2_v1_unit", "label": "invalid-cast-mode", "typed": true}, {"after": "  v1:u64 = int.divide(index,v0)", "before": "  v1:u64 = int.shl.checked(index,v0)", "function": "ucs2_v1_unit", "label": "unsupported-operation", "typed": true}, {"after": "  v11:u64 = int.add.wrap(load_index,v10)", "before": "  v11:u64 = int.add.wrap(advance_index,v10)", "function": "ucs2_v1_scan", "label": "foreign-block-local-use", "typed": true}, {"after": "  v22:u64 = select(v18,v18,v21)", "before": "  v22:u64 = select(v16,v18,v21)", "function": "native_linux_ucs2_utf8size_v1", "label": "select-condition-type", "typed": true}]''')
CONTRACT_BASE=json.loads(r'''{
  "admission_order": [
    "Check complete source byte-view length<=INT64_MAX and evenness before any data access.",
    "For as_utf8 also check destination length<=INT64_MAX and full raw_maxlength<=destination length before any data access.",
    "Read only code units required by the original bounded scan or zero-terminated size operation; a missing required complete unit returns u64(-256).",
    "For as_utf8 finish the complete original ucs2_strnlen(source,maxlength) pre-scan before the first destination store.",
    "Only after successful pre-scan perform original whole-unit conversion, original u32 index wrap and conditional trailing NUL."
  ],
  "arguments": {
    "native_linux_ucs2_as_utf8_v1": [
      "source:readbuf",
      "raw_maxlength:u64",
      "destination:mutbuf"
    ],
    "native_linux_ucs2_strlen_v1": [
      "source:readbuf"
    ],
    "native_linux_ucs2_strnlen_v1": [
      "source:readbuf",
      "raw_maxlength:u64"
    ],
    "native_linux_ucs2_strsize_v1": [
      "source:readbuf",
      "raw_maxlength:u64"
    ],
    "native_linux_ucs2_utf8size_v1": [
      "source:readbuf"
    ]
  },
  "compiler_calls": 0,
  "default_runtime_adopted": false,
  "destination_view": {
    "complete_root_suffix_preserved": true,
    "maximum_bytes_decimal": "9223372036854775807",
    "maxlength_must_not_exceed_destination_length": true,
    "minimum_bytes": 0,
    "present_only_for": "native_linux_ucs2_as_utf8_v1"
  },
  "exports": {
    "native_linux_ucs2_as_utf8_v1": {
      "effects": 14,
      "parameters": [
        6,
        1,
        7
      ]
    },
    "native_linux_ucs2_strlen_v1": {
      "effects": 10,
      "parameters": [
        6
      ]
    },
    "native_linux_ucs2_strnlen_v1": {
      "effects": 10,
      "parameters": [
        6,
        1
      ]
    },
    "native_linux_ucs2_strsize_v1": {
      "effects": 10,
      "parameters": [
        6,
        1
      ]
    },
    "native_linux_ucs2_utf8size_v1": {
      "effects": 10,
      "parameters": [
        6
      ]
    }
  },
  "external_imports": 0,
  "full_linux_acceptance": "HOLD",
  "guest_calls": 0,
  "integer_profile": {
    "conversion_index": "Original unsigned int i wraps modulo2**32; explicitly masked after every successful unit emission.",
    "original_target": "LP64 little-endian interpretation of unsigned16 source arrays.",
    "other_cursors": "Unsigned64 with algebraic nonoverflow bounds derived from admitted views.",
    "size_t_bits": 64,
    "ucs2_char_t_bits": 16,
    "unsigned_int_bits": 32,
    "unsigned_long_bits": 64
  },
  "machine_stack_measured": false,
  "maximum_refusal_is_distinct_from_valid_returns": true,
  "native_calls": 0,
  "operations": {
    "as_utf8": "Return bytes emitted, despite the original comment saying characters. Emit only complete1/2/3-byte unit encodings. Write one trailing zero iff unspent output capacity remains; exact-fill writes no terminator. Isolated or paired surrogates are encoded independently, never combined/replaced/rejected.",
    "strlen": "Equivalent to original ucs2_strnlen(source,ULONG_MAX), with bounded-view refusal if the required zero cannot be read.",
    "strnlen": "Number of nonzero code units before the first zero, or raw_maxlength if that many units were read without zero.",
    "strsize": "Twice ucs2_strnlen(source,floor(raw_maxlength/2)); excludes terminator.",
    "utf8size": "Sum of weights1 for1..127,2 for128..2047,3 for2048..65535, stopping at first zero. Surrogates and noncharacters are ordinary unsigned16 values."
  },
  "original_C_calls": 0,
  "preconditions": [
    "Every metadata-admitted view is resident for its complete declared byte length.",
    "The source root is stable and readonly. The destination is exclusive and physically disjoint from the source.",
    "Whole enclosing roots remain allocated and stable for the call; byte offsets, including unaligned source views, refer to the declared owned roots.",
    "No allocation, ownership transfer, concurrency, fault recovery, privileged operation, or UTF-16 surrogate-pair interpretation is included."
  ],
  "profile": "hepta.hia.program.disjoint.v1",
  "qualification_stage": "SOURCE_ONLY_AWAITING_ROOT_REVIEW",
  "qualification_variants": [
    "strsize-unit-result",
    "three-byte-boundary",
    "final-NUL-one"
  ],
  "raw_maxlength": {
    "as_utf8_units": "Output bytes, and independently the initial bounded scan's maximum code-unit count.",
    "bits": 64,
    "projection": "Identity; all u64 bits retained.",
    "strnlen_units": "16-bit code units",
    "strsize_units": "Bytes; floor(raw_maxlength/2) limits the code-unit scan."
  },
  "reference": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "lock": "compatibility/native-linux-ucs2-v1-linux-source-lock.json",
    "repository": "gregkh/linux"
  },
  "refusal_preserves_destination": true,
  "register_words": {
    "native_linux_ucs2_as_utf8_v1": 5,
    "native_linux_ucs2_strlen_v1": 2,
    "native_linux_ucs2_strnlen_v1": 3,
    "native_linux_ucs2_strsize_v1": 3,
    "native_linux_ucs2_utf8size_v1": 2
  },
  "result": "u64",
  "schema": "heptakernel.native-linux-ucs2-abi.v1",
  "shape_refusal": 18446744073709551360,
  "shape_refusal_decimal": "18446744073709551360",
  "source": "src/linux_ucs2_v1.hepta",
  "source_binding": {
    "all_instructions_and_CFG_edges_bound": true,
    "complete_correct_template": true,
    "complete_three_declared_variants": true,
    "general_unrestricted_HIA_verifier": false,
    "typed_CFG_calls_and_view_origins": true
  },
  "source_bounds": {
    "byte_index_proof": "0<=i<source_byte_length/2 implies2*i+1<source_byte_length<=INT64_MAX.",
    "conversion_byte_load_upper_bound": "2*(U+M)",
    "conversion_byte_store_upper_bound": "M",
    "conversion_instruction_upper_bound": "128*(U+M+1)+512",
    "conversion_nonoverflow_proof": "written+remaining=M<=INT64_MAX; each emitted width1..3 is checked before decrement/store; byte offsets remain below M.",
    "maximum_access_offsets_separate_from_total_access_counts": true,
    "maximum_call_depth": 3,
    "metadata_refusal_instructions": 512,
    "metadata_refusal_loads": 0,
    "metadata_refusal_stores": 0,
    "other_component_budgets_unchanged": true,
    "per_block_instruction_limit": 16,
    "per_block_parameter_word_limit": 16,
    "read_only_byte_load_upper_bound": "2*U",
    "read_only_instruction_upper_bound": "64*U+128",
    "recursive_calls": 0,
    "required_read_refusal_stores": 0,
    "termination": "All scan cursors increase until the finite resident unit count, requested bound, or zero. Conversion remaining decreases by at least1 on each emitted unit; u32 cursor wrap does not remove this ranking function.",
    "utf8size_nonoverflow_proof": "3*(source_byte_length/2)<3*2**62<2**64.",
    "variables": {
      "M": "raw_maxlength for admitted as_utf8; M<=destination_byte_length",
      "U": "source_byte_length/2"
    }
  },
  "source_counts": {
    "assignment_operations": 183,
    "blocks": 43,
    "functions": 7,
    "instructions": 233,
    "loads": 2,
    "stores": 7,
    "terminators": 43
  },
  "source_sha256": "4f6b4cbaa26d48dcd82c91b82d68b6d478d47c50db97313ff5f4c6d97cbf6f51",
  "source_view": {
    "alignment_requirement_bytes": 1,
    "encoding": "Little-endian unsigned16 code units, exactly two bytes per unit.",
    "even_byte_length_required": true,
    "ignored_suffix_preserved": true,
    "largest_even_byte_length_decimal": "9223372036854775806",
    "maximum_bytes_decimal": "9223372036854775807",
    "minimum_bytes": 0
  },
  "subject_library_loads": 0,
  "unchanged_native_stack_budget": 65536,
  "view_length_bits": 64,
  "zero_maxlength_no_data_access_after_shapes": true
}''')
SOURCE_LOCK_BASE=json.loads(r'''{
  "base_commit": "f9b893bd30a3fd8b12de5375d927e36ead7a8d60",
  "base_repository": "TrillionniumFoundation/HeptaKernel",
  "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "consumer_files": [
    "fs/efivarfs/vars.c",
    "drivers/firmware/efi/apple-properties.c"
  ],
  "declared_header": "include/linux/ucs2_string.h",
  "excluded_original_functions": [
    "ucs2_strscpy",
    "ucs2_strncmp"
  ],
  "files": [
    {
      "bytes": 3807,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "1f7dd4eb640a873e32fac47494cacc3a0823f579",
      "local_path": "tests/linux_reference/ucs2_v1_locked/lib/ucs2_string.c",
      "repository": "gregkh/linux",
      "sha256": "c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "bytes": 740,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "c499ae809c7d991cca9e9ed652167f4d89e8e700",
      "local_path": "tests/linux_reference/ucs2_v1_locked/include/linux/ucs2_string.h",
      "repository": "gregkh/linux",
      "sha256": "c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537",
      "upstream_path": "include/linux/ucs2_string.h"
    },
    {
      "bytes": 16183,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "6833c3d24b541a360e813f3e31b0640a6a49c1f9",
      "local_path": "tests/linux_reference/ucs2_v1_locked/fs/efivarfs/vars.c",
      "repository": "gregkh/linux",
      "sha256": "24445086a2cbc1b66a7f0cea0339b5c66b56456ca655a3490209125592fbf7c4",
      "upstream_path": "fs/efivarfs/vars.c"
    },
    {
      "bytes": 6211,
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "git_blob": "f401a04edf4c71d2d310e748af7492682b491897",
      "local_path": "tests/linux_reference/ucs2_v1_locked/drivers/firmware/efi/apple-properties.c",
      "repository": "gregkh/linux",
      "sha256": "240ad0705dd2ab0fce98223f93be655a2fc69aa56d50db087c77c297c641b091",
      "upstream_path": "drivers/firmware/efi/apple-properties.c"
    }
  ],
  "framework_definition_reuse": [
    {
      "byte_offset": 34365,
      "bytes": 10044,
      "donor_local_path": "tests/fixtures/linux_ucs2_v1/typed-author-parent.py.txt",
      "qualification_inherited": false,
      "role": "four complete typed parser definitions",
      "sha256": "26f8574da727456c87f2f0b43344be1264dfb19eef7d553520ec61fe64fac34d",
      "target_begin": "\ndef operands(",
      "target_end": "\ndef validate(",
      "target_local_path": "tools/author_linux_ucs2_v1.py"
    },
    {
      "byte_offset": 5055,
      "bytes": 3019,
      "donor_local_path": "tests/fixtures/linux_ucs2_v1/source-evaluator-parent.py.txt",
      "qualification_inherited": false,
      "role": "complete nested instruction-dispatch function",
      "sha256": "1a39884798045acc5eaaeac890db901392431644cdce3122773d4b0111aab9b6",
      "target_begin": "\n  def call(name,arguments,depth):",
      "target_end": "\n  status=call(export,arguments,1)",
      "target_local_path": "tests/linux_ucs2_v1_source_eval.py"
    }
  ],
  "framework_donors": [
    {
      "bytes": 53433,
      "commit": "f9b893bd30a3fd8b12de5375d927e36ead7a8d60",
      "git_blob": "81049b7fb536c4aea9ac92e04a0164f4f7f23e0d",
      "local_path": "tests/fixtures/linux_ucs2_v1/typed-author-parent.py.txt",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "9f748333057ab6df3d0786aea0736f9f73bffa5f400486cea90ccbe9ade61e74",
      "upstream_path": "tools/author_linux_string_util_v1.py"
    },
    {
      "bytes": 31001,
      "commit": "f9b893bd30a3fd8b12de5375d927e36ead7a8d60",
      "git_blob": "e85a552255e85993f2a5035999732570046bb589",
      "local_path": "tests/fixtures/linux_ucs2_v1/source-evaluator-parent.py.txt",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "e65a31a357419a8778fd2af507fc921f638757d8ece8b98f6b7e5b45be2b7a29",
      "upstream_path": "tests/linux_string_util_v1_source_eval.py"
    }
  ],
  "function_regions": [
    {
      "byte_offset": 148,
      "bytes": 168,
      "function": "ucs2_strnlen",
      "git_blob": "aad114646d775a4b22da9f0795458997f5b0426e",
      "sha256": "219c11e3a7e925ccb52b2bf55c5624bef881d794c068459939ed438a5e909a05",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "byte_offset": 346,
      "bytes": 83,
      "function": "ucs2_strlen",
      "git_blob": "590103df553358d82bdae6492931d34808d8818a",
      "sha256": "4f6b6725c22d6bbfd8c797273fa23d5bed7d3851689766c2d7d9be33fcd13ada",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "byte_offset": 590,
      "bytes": 162,
      "function": "ucs2_strsize",
      "git_blob": "2396d066c0b59210f636248a0b5849c810a6e2ad",
      "sha256": "f83a6635fdc53057277a5da3017210d8d8785ab3d2e93b7eb58411d6123edc5c",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "byte_offset": 2538,
      "bytes": 239,
      "function": "ucs2_utf8size",
      "git_blob": "263e55874361fff6987673e5ca64b07fd3819bd9",
      "sha256": "d818bc01535529db80afed9f2e99e61e7a84a374f4285cbef503c3a04588344f",
      "upstream_path": "lib/ucs2_string.c"
    },
    {
      "byte_offset": 3010,
      "bytes": 697,
      "function": "ucs2_as_utf8",
      "git_blob": "8bd06dbf75b0c64943b07c3799bc531b8999a918",
      "sha256": "a98e5e28521be41e54c3ccd421cb592337b5107e5d2ae5f9e2888603d4c1a719",
      "upstream_path": "lib/ucs2_string.c"
    }
  ],
  "implementation_publication_commit": null,
  "native_original_C_qualification": "PENDING",
  "original_bytes_modified": false,
  "original_code_unit_type": "typedef u16 ucs2_char_t",
  "original_integer_profile": {
    "interpretation": "little-endian LP64",
    "size_t": 64,
    "u16": 16,
    "unsigned_int": 32,
    "unsigned_long": 64
  },
  "repository": "gregkh/linux",
  "schema": "heptakernel.linux-ucs2-source-lock.v1",
  "semantic_requirements": {
    "NUL_store_iff_remaining_capacity_positive": true,
    "conversion_index_wrap_bits": 32,
    "conversion_prescan": "ucs2_strnlen(src,maxlength) completes before every destination store",
    "return_counts_bytes": true,
    "separate_surrogate_units": true,
    "whole_unit_output": true
  },
  "source_generation_state": "prepared without author/model/interpreter/compiler/native execution",
  "upstream_test_probe": {
    "fixed_commit_result": "actual404 retained; later default-branch source not substituted",
    "path": "lib/tests/ucs2_string_kunit.c"
  }
}''')
CORRECT=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_ucs2_strnlen_v1,native_linux_ucs2_strlen_v1,native_linux_ucs2_strsize_v1,native_linux_ucs2_utf8size_v1,native_linux_ucs2_as_utf8_v1)
fn native_linux_ucs2_strnlen_v1(source:readbuf,raw_maxlength:u64) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf,raw_maxlength:u64)
  v0:usize = buffer.len(source)
  v1:u64 = int.cast(v0) {"mode":"wrap"}
  v2:u64 = const() {"value":9223372036854775807}
  v3:bool = compare.gt(v1,v2)
  v4:u64 = const() {"value":1}
  v5:u64 = bit.and(v1,v4)
  v6:u64 = const() {"value":0}
  v7:bool = compare.ne(v5,v6)
  v8:bool = bool.or(v3,v7)
  branch v8 bad_shape() admitted(source,raw_maxlength)
block admitted(admitted_source:readbuf,admitted_maxlength:u64)
  v9:u64 = call(admitted_source,admitted_maxlength) {"function":"ucs2_v1_scan"}
  ret(v9)
block bad_shape()
  v16:u64 = const() {"value":18446744073709551360}
  ret(v16)
end
fn native_linux_ucs2_strlen_v1(source:readbuf) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf)
  v0:usize = buffer.len(source)
  v1:u64 = int.cast(v0) {"mode":"wrap"}
  v2:u64 = const() {"value":9223372036854775807}
  v3:bool = compare.gt(v1,v2)
  v4:u64 = const() {"value":1}
  v5:u64 = bit.and(v1,v4)
  v6:u64 = const() {"value":0}
  v7:bool = compare.ne(v5,v6)
  v8:bool = bool.or(v3,v7)
  branch v8 bad_shape() admitted(source)
block admitted(admitted_source:readbuf)
  v9:u64 = const() {"value":18446744073709551615}
  v10:u64 = call(admitted_source,v9) {"function":"ucs2_v1_scan"}
  ret(v10)
block bad_shape()
  v16:u64 = const() {"value":18446744073709551360}
  ret(v16)
end
fn native_linux_ucs2_strsize_v1(source:readbuf,raw_maxlength:u64) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf,raw_maxlength:u64)
  v0:usize = buffer.len(source)
  v1:u64 = int.cast(v0) {"mode":"wrap"}
  v2:u64 = const() {"value":9223372036854775807}
  v3:bool = compare.gt(v1,v2)
  v4:u64 = const() {"value":1}
  v5:u64 = bit.and(v1,v4)
  v6:u64 = const() {"value":0}
  v7:bool = compare.ne(v5,v6)
  v8:bool = bool.or(v3,v7)
  branch v8 bad_shape() admitted(source,raw_maxlength)
block admitted(admitted_source:readbuf,admitted_maxlength:u64)
  v9:u64 = const() {"value":1}
  v10:u64 = int.shr.checked(admitted_maxlength,v9)
  v11:u64 = call(admitted_source,v10) {"function":"ucs2_v1_scan"}
  v12:u64 = const() {"value":18446744073709551360}
  v13:bool = compare.eq(v11,v12)
  branch v13 bad_shape() bytes(v11)
block bytes(bytes_count:u64)
  v14:u64 = const() {"value":2}
  v15:u64 = int.mul.wrap(bytes_count,v14)
  ret(v15)
block bad_shape()
  v16:u64 = const() {"value":18446744073709551360}
  ret(v16)
end
fn native_linux_ucs2_utf8size_v1(source:readbuf) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf)
  v0:usize = buffer.len(source)
  v1:u64 = int.cast(v0) {"mode":"wrap"}
  v2:u64 = const() {"value":9223372036854775807}
  v3:bool = compare.gt(v1,v2)
  v4:u64 = const() {"value":1}
  v5:u64 = bit.and(v1,v4)
  v6:u64 = const() {"value":0}
  v7:bool = compare.ne(v5,v6)
  v8:bool = bool.or(v3,v7)
  v9:u64 = int.shr.checked(v1,v4)
  branch v8 bad_shape() check(source,v9,v6,v6)
block check(check_source:readbuf,check_units:u64,check_index:u64,check_total:u64)
  v10:bool = compare.lt(check_index,check_units)
  branch v10 load(check_source,check_units,check_index,check_total) bad_shape()
block load(load_source:readbuf,load_units:u64,load_index:u64,load_total:u64)
  v11:u64 = call(load_source,load_index) {"function":"ucs2_v1_unit"}
  v12:u64 = const() {"value":0}
  v13:bool = compare.eq(v11,v12)
  branch v13 done(load_total) width(load_source,load_units,load_index,load_total,v11)
block width(width_source:readbuf,width_units:u64,width_index:u64,width_total:u64,width_character:u64)
  v14:u64 = const() {"value":2048}
  v15:u64 = const() {"value":128}
  v16:bool = compare.ge(width_character,v14)
  v17:bool = compare.ge(width_character,v15)
  v18:u64 = const() {"value":3}
  v19:u64 = const() {"value":2}
  v20:u64 = const() {"value":1}
  v21:u64 = select(v17,v19,v20)
  v22:u64 = select(v16,v18,v21)
  v23:u64 = int.add.wrap(width_total,v22)
  v24:u64 = int.add.wrap(width_index,v20)
  jump check(width_source,width_units,v24,v23)
block done(done_total:u64)
  ret(done_total)
block bad_shape()
  v25:u64 = const() {"value":18446744073709551360}
  ret(v25)
end
fn native_linux_ucs2_as_utf8_v1(source:readbuf,raw_maxlength:u64,destination:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,raw_maxlength:u64,destination:mutbuf)
  v0:usize = buffer.len(source)
  v1:usize = buffer.len(destination)
  v2:u64 = int.cast(v0) {"mode":"wrap"}
  v3:u64 = int.cast(v1) {"mode":"wrap"}
  v4:u64 = const() {"value":9223372036854775807}
  v5:bool = compare.gt(v2,v4)
  v6:bool = compare.gt(v3,v4)
  v7:u64 = const() {"value":1}
  v8:u64 = bit.and(v2,v7)
  v9:u64 = const() {"value":0}
  v10:bool = compare.ne(v8,v9)
  v11:bool = bool.or(v5,v6)
  v12:bool = bool.or(v11,v10)
  v13:bool = compare.gt(raw_maxlength,v3)
  v14:bool = bool.or(v12,v13)
  branch v14 bad_shape() prescan(source,raw_maxlength,destination)
block prescan(prescan_source:readbuf,prescan_maxlength:u64,prescan_destination:mutbuf)
  v15:u64 = call(prescan_source,prescan_maxlength) {"function":"ucs2_v1_scan"}
  v16:u64 = const() {"value":18446744073709551360}
  v17:bool = compare.eq(v15,v16)
  branch v17 bad_shape() initialize(prescan_source,prescan_destination,prescan_maxlength,v15)
block initialize(initialize_source:readbuf,initialize_destination:mutbuf,initialize_remaining:u64,initialize_limit:u64)
  v18:u64 = const() {"value":0}
  jump check(initialize_source,initialize_destination,initialize_remaining,initialize_limit,v18,v18)
block check(check_source:readbuf,check_destination:mutbuf,check_remaining:u64,check_limit:u64,check_index:u64,check_written:u64)
  v19:u64 = const() {"value":0}
  v20:bool = compare.gt(check_remaining,v19)
  v21:bool = compare.lt(check_index,check_limit)
  v22:bool = bool.and(v20,v21)
  branch v22 load(check_source,check_destination,check_remaining,check_limit,check_index,check_written) finish(check_destination,check_remaining,check_written)
block load(load_source:readbuf,load_destination:mutbuf,load_remaining:u64,load_limit:u64,load_index:u64,load_written:u64)
  v23:u64 = call(load_source,load_index) {"function":"ucs2_v1_unit"}
  v24:u64 = const() {"value":2048}
  v25:bool = compare.ge(v23,v24)
  branch v25 room_three(load_source,load_destination,load_remaining,load_limit,load_index,load_written,v23) small(load_source,load_destination,load_remaining,load_limit,load_index,load_written,v23)
block small(small_source:readbuf,small_destination:mutbuf,small_remaining:u64,small_limit:u64,small_index:u64,small_written:u64,small_character:u64)
  v26:u64 = const() {"value":128}
  v27:bool = compare.ge(small_character,v26)
  branch v27 room_two(small_source,small_destination,small_remaining,small_limit,small_index,small_written,small_character) one(small_source,small_destination,small_remaining,small_limit,small_index,small_written,small_character)
block room_three(room_three_source:readbuf,room_three_destination:mutbuf,room_three_remaining:u64,room_three_limit:u64,room_three_index:u64,room_three_written:u64,room_three_character:u64)
  v28:u64 = const() {"value":3}
  v29:bool = compare.ge(room_three_remaining,v28)
  branch v29 three_first(room_three_source,room_three_destination,room_three_remaining,room_three_limit,room_three_index,room_three_written,room_three_character) finish(room_three_destination,room_three_remaining,room_three_written)
block three_first(three_first_source:readbuf,three_first_destination:mutbuf,three_first_remaining:u64,three_first_limit:u64,three_first_index:u64,three_first_written:u64,three_first_character:u64)
  v30:u64 = const() {"value":61440}
  v31:u64 = bit.and(three_first_character,v30)
  v32:u64 = const() {"value":12}
  v33:u64 = int.shr.checked(v31,v32)
  v34:u64 = const() {"value":224}
  v35:u64 = bit.or(v33,v34)
  v36:u8 = int.cast(v35) {"mode":"wrap"}
  v37:usize = int.cast(three_first_written) {"mode":"wrap"}
  _ = buffer.store(three_first_destination,v37,v36)
  jump three_second(three_first_source,three_first_destination,three_first_remaining,three_first_limit,three_first_index,three_first_written,three_first_character)
block three_second(three_second_source:readbuf,three_second_destination:mutbuf,three_second_remaining:u64,three_second_limit:u64,three_second_index:u64,three_second_written:u64,three_second_character:u64)
  v38:u64 = const() {"value":4032}
  v39:u64 = bit.and(three_second_character,v38)
  v40:u64 = const() {"value":6}
  v41:u64 = int.shr.checked(v39,v40)
  v42:u64 = const() {"value":128}
  v43:u64 = bit.or(v41,v42)
  v44:u8 = int.cast(v43) {"mode":"wrap"}
  v45:u64 = const() {"value":1}
  v46:u64 = int.add.wrap(three_second_written,v45)
  v47:usize = int.cast(v46) {"mode":"wrap"}
  _ = buffer.store(three_second_destination,v47,v44)
  jump three_third(three_second_source,three_second_destination,three_second_remaining,three_second_limit,three_second_index,three_second_written,three_second_character)
block three_third(three_third_source:readbuf,three_third_destination:mutbuf,three_third_remaining:u64,three_third_limit:u64,three_third_index:u64,three_third_written:u64,three_third_character:u64)
  v48:u64 = const() {"value":63}
  v49:u64 = bit.and(three_third_character,v48)
  v50:u64 = const() {"value":128}
  v51:u64 = bit.or(v49,v50)
  v52:u8 = int.cast(v51) {"mode":"wrap"}
  v53:u64 = const() {"value":2}
  v54:u64 = int.add.wrap(three_third_written,v53)
  v55:usize = int.cast(v54) {"mode":"wrap"}
  _ = buffer.store(three_third_destination,v55,v52)
  v56:u64 = const() {"value":3}
  jump advance(three_third_source,three_third_destination,three_third_remaining,three_third_limit,three_third_index,three_third_written,v56)
block room_two(room_two_source:readbuf,room_two_destination:mutbuf,room_two_remaining:u64,room_two_limit:u64,room_two_index:u64,room_two_written:u64,room_two_character:u64)
  v57:u64 = const() {"value":2}
  v58:bool = compare.ge(room_two_remaining,v57)
  branch v58 two_first(room_two_source,room_two_destination,room_two_remaining,room_two_limit,room_two_index,room_two_written,room_two_character) finish(room_two_destination,room_two_remaining,room_two_written)
block two_first(two_first_source:readbuf,two_first_destination:mutbuf,two_first_remaining:u64,two_first_limit:u64,two_first_index:u64,two_first_written:u64,two_first_character:u64)
  v59:u64 = const() {"value":1984}
  v60:u64 = bit.and(two_first_character,v59)
  v61:u64 = const() {"value":6}
  v62:u64 = int.shr.checked(v60,v61)
  v63:u64 = const() {"value":192}
  v64:u64 = bit.or(v62,v63)
  v65:u8 = int.cast(v64) {"mode":"wrap"}
  v66:usize = int.cast(two_first_written) {"mode":"wrap"}
  _ = buffer.store(two_first_destination,v66,v65)
  jump two_second(two_first_source,two_first_destination,two_first_remaining,two_first_limit,two_first_index,two_first_written,two_first_character)
block two_second(two_second_source:readbuf,two_second_destination:mutbuf,two_second_remaining:u64,two_second_limit:u64,two_second_index:u64,two_second_written:u64,two_second_character:u64)
  v67:u64 = const() {"value":63}
  v68:u64 = bit.and(two_second_character,v67)
  v69:u64 = const() {"value":128}
  v70:u64 = bit.or(v68,v69)
  v71:u8 = int.cast(v70) {"mode":"wrap"}
  v72:u64 = const() {"value":1}
  v73:u64 = int.add.wrap(two_second_written,v72)
  v74:usize = int.cast(v73) {"mode":"wrap"}
  _ = buffer.store(two_second_destination,v74,v71)
  v75:u64 = const() {"value":2}
  jump advance(two_second_source,two_second_destination,two_second_remaining,two_second_limit,two_second_index,two_second_written,v75)
block one(one_source:readbuf,one_destination:mutbuf,one_remaining:u64,one_limit:u64,one_index:u64,one_written:u64,one_character:u64)
  v76:u64 = const() {"value":127}
  v77:u64 = bit.and(one_character,v76)
  v78:u8 = int.cast(v77) {"mode":"wrap"}
  v79:usize = int.cast(one_written) {"mode":"wrap"}
  _ = buffer.store(one_destination,v79,v78)
  v80:u64 = const() {"value":1}
  jump advance(one_source,one_destination,one_remaining,one_limit,one_index,one_written,v80)
block advance(advance_source:readbuf,advance_destination:mutbuf,advance_remaining:u64,advance_limit:u64,advance_index:u64,advance_written:u64,advance_width:u64)
  v81:u64 = int.sub.wrap(advance_remaining,advance_width)
  v82:u64 = int.add.wrap(advance_written,advance_width)
  v83:u64 = const() {"value":1}
  v84:u64 = int.add.wrap(advance_index,v83)
  v85:u64 = const() {"value":4294967295}
  v86:u64 = bit.and(v84,v85)
  jump check(advance_source,advance_destination,v81,advance_limit,v86,v82)
block finish(finish_destination:mutbuf,finish_remaining:u64,finish_written:u64)
  v87:u64 = const() {"value":0}
  v88:bool = compare.gt(finish_remaining,v87)
  branch v88 terminate(finish_destination,finish_written) done(finish_written)
block terminate(terminate_destination:mutbuf,terminate_written:u64)
  v89:u8 = const() {"value":0}
  v90:usize = int.cast(terminate_written) {"mode":"wrap"}
  _ = buffer.store(terminate_destination,v90,v89)
  ret(terminate_written)
block done(done_written:u64)
  ret(done_written)
block bad_shape()
  v91:u64 = const() {"value":18446744073709551360}
  ret(v91)
end
fn ucs2_v1_scan(source:readbuf,maximum:u64) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf,maximum:u64)
  v0:usize = buffer.len(source)
  v1:u64 = int.cast(v0) {"mode":"wrap"}
  v2:u64 = const() {"value":1}
  v3:u64 = int.shr.checked(v1,v2)
  v4:u64 = const() {"value":0}
  jump check(source,maximum,v3,v4)
block check(check_source:readbuf,check_maximum:u64,check_units:u64,check_index:u64)
  v5:bool = compare.lt(check_index,check_maximum)
  branch v5 resident(check_source,check_maximum,check_units,check_index) done(check_index)
block resident(resident_source:readbuf,resident_maximum:u64,resident_units:u64,resident_index:u64)
  v6:bool = compare.lt(resident_index,resident_units)
  branch v6 load(resident_source,resident_maximum,resident_units,resident_index) absent()
block load(load_source:readbuf,load_maximum:u64,load_units:u64,load_index:u64)
  v7:u64 = call(load_source,load_index) {"function":"ucs2_v1_unit"}
  v8:u64 = const() {"value":0}
  v9:bool = compare.eq(v7,v8)
  branch v9 done(load_index) advance(load_source,load_maximum,load_units,load_index)
block advance(advance_source:readbuf,advance_maximum:u64,advance_units:u64,advance_index:u64)
  v10:u64 = const() {"value":1}
  v11:u64 = int.add.wrap(advance_index,v10)
  jump check(advance_source,advance_maximum,advance_units,v11)
block done(done_index:u64)
  ret(done_index)
block absent()
  v12:u64 = const() {"value":18446744073709551360}
  ret(v12)
end
fn ucs2_v1_unit(source:readbuf,index:u64) -> (u64) effects(read,trap) entry(start)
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
def source_budget(export,source_length,raw_maxlength=0,destination_length=0):
 require(export in EXPORTS,"Known export required")
 for value in (source_length,raw_maxlength,destination_length):
  require(type(value) is int and 0<=value<=MASK64,"Full u64 metadata required")
 conversion=export==EXPORTS[-1]
 if source_length>MAX_VIEW or source_length&1 or (conversion and (destination_length>MAX_VIEW or raw_maxlength>destination_length)):
  return dict(instructions=512,loads=0,stores=0)
 units=source_length//2
 if conversion:
  return dict(instructions=128*(units+raw_maxlength+1)+512,
              loads=2*(units+raw_maxlength),stores=raw_maxlength)
 return dict(instructions=64*units+128,loads=2*units,stores=0)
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
 return dict(schema="heptakernel.ucs2-author-source-check.v1",status="PASS_SOURCE_ONLY",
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
