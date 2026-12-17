#!/usr/bin/env python3
"""Reproduce two fixed ordinary-buffer Linux vm_stat_account snapshot sources.

No HIA interpreter, compiler, linker, library, provider or guest is invoked.
Original word helpers and source-only classifiers are read as inert pinned text.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

PROFILE = "hepta.hia.program.link-views.v1"
DOC_PATH = "docs/linux-vm-stat-account-snapshots.md"
INPUT_MANIFEST_PATH = "validation/linux-vm-stat-account-source-8180/input-manifest.json"

SPECS = json.loads(r'''
[
  {
    "abi": "compatibility/linux-vm-stat-account-shadow-disabled-abi.json",
    "key": "shadow-disabled",
    "proof": "compatibility/linux-vm-stat-account-shadow-disabled-source-proof.json",
    "shadow_enabled": false,
    "shadow_mask": "0",
    "source": "src/linux_vm_stat_account_shadow_disabled.hepta",
    "source_git_blob_sha": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
    "source_sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
    "suffix": "shadow_disabled",
    "symbol": "native_linux_vm_stat_account_shadow_disabled"
  },
  {
    "abi": "compatibility/linux-vm-stat-account-shadow-enabled-abi.json",
    "key": "shadow-enabled",
    "proof": "compatibility/linux-vm-stat-account-shadow-enabled-source-proof.json",
    "shadow_enabled": true,
    "shadow_mask": "137438953472",
    "source": "src/linux_vm_stat_account_shadow_enabled.hepta",
    "source_git_blob_sha": "f22a6887e224d9533dc6829eac1f2ec20e4dfbae",
    "source_sha256": "04b701c1706e4d9c6d1f4dd13aa827ae747a81446b18d6af0465bcdc94cb826f",
    "suffix": "shadow_enabled",
    "symbol": "native_linux_vm_stat_account_shadow_enabled"
  }
]
''')

COMMON_ABI = json.loads(r'''
{
  "architecture": {
    "CONFIG_ARM64_GCS": false,
    "CONFIG_RISCV_USER_CFI": false,
    "CONFIG_STACK_GROWSUP": false,
    "VM_STACK": "VM_GROWSDOWN, bit 8",
    "actual_runtime_dot_config_authenticated": false,
    "architecture": "x86_64",
    "byte_order": "little-endian",
    "data_model": "LP64",
    "long_bits": 64,
    "page_size_used": false,
    "signed_long_representation": "two's complement",
    "unsigned_long_bits": 64,
    "x32_ILP32_or_upward_stack_profile_included": false
  },
  "calling_convention": {
    "machine_words": [
      "rdi: observation pointer",
      "rsi: observation length",
      "rdx: output pointer",
      "rcx: output length"
    ],
    "native_wrapper_observed": false,
    "original_C_void_function_ABI_equivalence_claimed": false,
    "result": "u32 component status",
    "target": "ELF64 x86-64 SysV borrowed-view wrapper"
  },
  "compiler_contract": {
    "actual_public_machine_words": 4,
    "compiler_bytes": 810457,
    "compiler_sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "contract": "Synchronous borrowed inputs; every mutable view is disjoint from every other live argument and active stack; no returned or retained view.",
    "git_blob_sha": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "native_compiler_or_lock_modified": false,
    "path": "compatibility/hia-link-views-toolchain-lock.json",
    "public_machine_word_limit": 6,
    "public_runtime_alias_check": false,
    "valid_disjoint_external_buffer_transport_required": true
  },
  "effects": [
    "read",
    "write",
    "trap"
  ],
  "encoding": "Every record word is little-endian. Records are private serialization layouts, not mm_struct offsets.",
  "imports": [],
  "linux_basis": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "config_git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
    "config_path": "arch/x86/Kconfig",
    "flags_git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
    "flags_path": "include/linux/mm.h",
    "function": "vm_stat_account",
    "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
    "lines": [
      1374,
      1384
    ],
    "path": "mm/mmap.c",
    "predicate_git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b",
    "predicate_path": "mm/vma.h",
    "repository": "gregkh/linux",
    "type_git_blob_sha": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf",
    "type_path": "include/linux/mm_types.h"
  },
  "machine_argument_words": 4,
  "metadata": {
    "contract": 1,
    "effects_mask": 14,
    "expected_export_kind": 2,
    "expected_imported_call_sites": 0,
    "expected_section_bytes": 352,
    "imports": [],
    "magic": "HIALVW01",
    "observed_object_exists": false,
    "parameter_type_codes": [
      6,
      7
    ],
    "record_count": 1,
    "record_stride": 320,
    "result_type_code": 3,
    "section": ".hia.abi",
    "version": 1
  },
  "numeric_relation": {
    "all_six_u64_words_admitted_after_shape": true,
    "arbitrary_flag_bits_refused": false,
    "data_predicate": "(flags & 266) == 2",
    "delta_conversion": "C unsigned long plus signed long of equal 64-bit rank converts the signed operand to unsigned long; the supplied bit pattern already represents that modulo 2^64 value.",
    "exec_predicate": "(flags & 262) == 4",
    "modulus_u64_decimal": "18446744073709551616",
    "negative_delta_refused": false,
    "order": [
      "exec",
      "stack",
      "data",
      "none"
    ],
    "other_counters": "Copied exactly from the observation.",
    "overflow_refused": false,
    "saturation": false,
    "selected_counter": "Only the first matching category adds the same delta modulo 2^64.",
    "source_does_not_validate_counter_consistency": true,
    "stack_predicate": "((flags & 256) == 256) || ((flags & SHADOW_MASK) != 0)",
    "total": "(old_total_vm + npages_i64_bits) mod 2^64",
    "underflow_refused": false
  },
  "order_and_write_contract": {
    "all_valid_shape_paths_write_full_output_even_for_zero_delta": true,
    "caller_keeps_input_stable_and_output_exclusive": true,
    "complete_six_word_read_before_first_store": true,
    "explicit_HIA_stores_outside_output": false,
    "native_stack_writes_are_outside_this_source_write_set_claim": true,
    "observation_content_offsets": [
      0,
      8,
      16,
      24,
      32,
      40
    ],
    "observed_model_or_native_store_count": null,
    "output_bytes_written_on_success_source_derived": 32,
    "output_stores_on_shape_refusal_source_derived": 0,
    "output_word_offsets": [
      0,
      8,
      16,
      24
    ],
    "shape_refusal_preserves_output": true,
    "validate_both_exact_root_lengths_before_content_load": true
  },
  "parameter_details": [
    {
      "bytes": 48,
      "fields": [
        {
          "bytes": 8,
          "name": "old_total_vm",
          "offset": 0,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "old_exec_vm",
          "offset": 8,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "old_stack_vm",
          "offset": 16,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "old_data_vm",
          "offset": 24,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "linux_type": "vm_flags_t (unsigned long)",
          "name": "flags",
          "offset": 32,
          "type": "u64"
        },
        {
          "bytes": 8,
          "linux_type": "long npages",
          "meaning": "Two's-complement 64-bit representation of the signed long; arithmetic uses its unsigned conversion modulo 2^64.",
          "name": "npages_i64_bits",
          "offset": 40,
          "type": "u64",
          "unit": "pages"
        }
      ],
      "kind": "readbuf",
      "name": "observation"
    },
    {
      "bytes": 32,
      "fields": [
        {
          "bytes": 8,
          "name": "new_total_vm",
          "offset": 0,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "new_exec_vm",
          "offset": 8,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "new_stack_vm",
          "offset": 16,
          "type": "u64",
          "unit": "pages"
        },
        {
          "bytes": 8,
          "name": "new_data_vm",
          "offset": 24,
          "type": "u64",
          "unit": "pages"
        }
      ],
      "kind": "mutbuf",
      "name": "output"
    }
  ],
  "parameters": [
    "readbuf",
    "mutbuf"
  ],
  "profile": "hepta.hia.program.link-views.v1",
  "qualification": {
    "current_payload_or_runtime_contract_modified": false,
    "full_linux_compatibility": false,
    "guest_executions": 0,
    "linker_invocations": 0,
    "live_WRITE_ONCE_or_READ_ONCE_implemented": false,
    "live_mm_mutated": false,
    "native_compiler_invocations": 0,
    "native_library_loads": 0,
    "native_subject_entries": 0,
    "provider_entries": 0,
    "python_AST_parser_executed": false,
    "python_author_executed": false,
    "runtime_activation": false,
    "source_interpreter_calls": 0,
    "source_scope": "Serialized ordinary-buffer numeric transition, conditional on fixed configuration and valid disjoint stable roots.",
    "status": "AUTHORED_SOURCE_ONLY",
    "task_mm_vma_or_counter_authority_authenticated": false
  },
  "result": "u32",
  "root_bytes": [
    48,
    32
  ],
  "source_inventory": {
    "blocks": 23,
    "effect_statements": 1,
    "functions": 5,
    "imported_call_sites": 0,
    "local_call_sites": 12,
    "maximum_function_machine_argument_words": 4,
    "maximum_local_call_depth": 2,
    "maximum_source_calls_on_success": 12,
    "native_or_runtime_stack_bound_provided": false,
    "new_function_bodies": 1,
    "private_word_loop_iterations_source_derived": 8,
    "range_borrows": 0,
    "retained_function_bodies": 4,
    "terminators": 23,
    "total_instructions": 109,
    "typed_value_instructions": 85
  },
  "source_lineage": [
    {
      "body": {
        "bytes": 1216,
        "git_blob_sha": "bf5d12d43c083a6a129f72c2999132648e08a285",
        "sha256": "bf21e610053fc2e391b5dfb4d803571c94058ce6904edbcb3cdabb3f731dd617"
      },
      "name": "data_rlimit_read_word",
      "role": "Original fixed eight-byte little-endian reader, copied without renaming or body changes.",
      "source": "src/disk_init_data_rlimit_snapshot.hepta",
      "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
    },
    {
      "body": {
        "bytes": 1187,
        "git_blob_sha": "108e77ec37fc4c5443cbfd5dc6a5faf6b0435d77",
        "sha256": "fd3412c7192bc795e088dd609933d70f546ffab022f2fcff98c35fc709c1fb89"
      },
      "name": "data_rlimit_write_word",
      "role": "Original fixed eight-byte little-endian writer, copied without renaming or body changes.",
      "source": "src/disk_init_data_rlimit_snapshot.hepta",
      "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
    },
    {
      "body": {
        "bytes": 461,
        "git_blob_sha": "fa81fc0ca83cf199d9c339747abf83ac20ae8d32",
        "sha256": "c537a889ac6dce9097ea40656ecff80a29ad946f6b004eda37579962a67e30d6"
      },
      "name": "native_linux_is_exec_mapping",
      "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
      "source": "src/linux_is_exec_mapping.hepta",
      "source_blob": "021beac506326b19fb8aad18e655533b4a21ac70"
    },
    {
      "body": {
        "bytes": 461,
        "git_blob_sha": "88d38d1e9d1a99689b803e3213a7b46a0457f2a2",
        "sha256": "52dced78863a0117c4b9a6352ee36ac41982017b81b0f1485a44a439927bc99e"
      },
      "name": "native_linux_is_data_mapping",
      "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
      "source": "src/linux_is_data_mapping.hepta",
      "source_blob": "56e752e1c854af541b8b8b32c72fe4201ca36f2b"
    }
  ],
  "status_codes": {
    "0": "Success: all 32 output bytes encode the four next counters.",
    "1": "Wrong observation or output length: no input content load and zero output stores."
  }
}
''')

COMMON_PROOF = json.loads(r'''
{
  "actual_execution": {
    "guest": 0,
    "library_load": 0,
    "linker": 0,
    "native_compiler": 0,
    "native_subject": 0,
    "provider": 0,
    "source_model": 0
  },
  "arithmetic_reasoning": [
    "Each Linux counter is unsigned long and npages is signed long. In LP64 they have equal rank and width; the signed operand is converted to unsigned long before addition.",
    "A negative long's two's-complement bit pattern therefore denotes the exact unsigned addend modulo 2^64; no separate sign branch or conversion is needed.",
    "HIA int.add.wrap performs precisely that modulo-2^64 addition for total and for the selected category.",
    "The input domains are all six u64 words. There is no hidden nonnegative delta, no total>=category assumption and no sum-of-categories check.",
    "The exact original word helpers process offsets base+i for i=0..7. The largest read offset is 47 and the largest store offset is 31; all shifts are 0,8,...,56.",
    "The two frozen scalar classifier bodies are reused byte for byte as private functions. Only the new snapshot export is public.",
    "The exec branch is selected before the stack check. The data classifier is called only after both earlier checks failed.",
    "Only shape failure is a component refusal. Valid shapes always produce a full 32-byte output, even if no category matched or the delta is zero."
  ],
  "byte_ranges": {
    "every_input_word_is_read_before_every_output_store": true,
    "first_output_write_block": "publish",
    "input_words": [
      [
        0,
        8
      ],
      [
        8,
        16
      ],
      [
        16,
        24
      ],
      [
        24,
        32
      ],
      [
        32,
        40
      ],
      [
        40,
        48
      ]
    ],
    "length_guard_dominates_every_content_load_and_store": true,
    "output_words": [
      [
        0,
        8
      ],
      [
        8,
        16
      ],
      [
        16,
        24
      ],
      [
        24,
        32
      ]
    ],
    "output_write_order": [
      "total",
      "exec",
      "stack",
      "data"
    ],
    "shape_refusal_claim_excludes_implementation_stack_writes": true,
    "shape_refusal_explicit_buffer_stores": 0
  },
  "cases": [
    {
      "condition": "observation length != 48 or output length != 32",
      "content_loads": 0,
      "output": "Unchanged",
      "path": [
        "shape",
        "refused"
      ],
      "status": 1,
      "stores": 0
    },
    {
      "condition": "exact shapes and X",
      "output": [
        "(T+N) mod M",
        "(E+N) mod M",
        "S",
        "D"
      ],
      "path": [
        "shape",
        "read_values",
        "exec_update",
        "publish"
      ],
      "status": 0
    },
    {
      "condition": "exact shapes and !X and K",
      "output": [
        "(T+N) mod M",
        "E",
        "(S+N) mod M",
        "D"
      ],
      "path": [
        "shape",
        "read_values",
        "stack_kind",
        "stack_update",
        "publish"
      ],
      "status": 0
    },
    {
      "condition": "exact shapes and !X and !K and Y",
      "output": [
        "(T+N) mod M",
        "E",
        "S",
        "(D+N) mod M"
      ],
      "path": [
        "shape",
        "read_values",
        "stack_kind",
        "data_kind",
        "data_update",
        "publish"
      ],
      "status": 0
    },
    {
      "condition": "exact shapes and !X and !K and !Y",
      "output": [
        "(T+N) mod M",
        "E",
        "S",
        "D"
      ],
      "path": [
        "shape",
        "read_values",
        "stack_kind",
        "data_kind",
        "publish"
      ],
      "status": 0
    }
  ],
  "definitions": {
    "D": "old_data_vm",
    "E": "old_exec_vm",
    "F": "flags",
    "K": "((F & 256) == 256) || ((F & SHADOW_MASK) != 0)",
    "M": "2^64",
    "N": "unsigned value of npages_i64_bits",
    "S": "old_stack_vm",
    "T": "old_total_vm",
    "X": "(F & 262) == 4",
    "Y": "(F & 266) == 2"
  },
  "limitations": [
    "This is a serialized value transformation, not Linux mm_struct layout or live MM mutation.",
    "It does not implement READ_ONCE/WRITE_ONCE atomicity, barriers, locks or any concurrent observation order.",
    "A complete output record has four writes even though the original live C code updates total and at most one category; the relation concerns resulting values under a stable snapshot premise.",
    "It does not obtain or authenticate old counters, delta events, VMA flags, task/MM identity, lifetime, credentials or policy facts.",
    "It does not implement mapping/unmapping/mprotect/brk commit and rollback or attach to any active provider.",
    "Original compiler, linker, machine-code, stack and native transport qualification remain absent for the new source.",
    "Python author, Python AST parsing and source models have not run in this delivery."
  ],
  "method": "Conditional source relation by exact retained-function bytes, shape domination, four mutually exclusive priority cases, and modulo-2^64 unsigned arithmetic. No HIA or native entry was executed.",
  "premises": [
    "Valid fully allocated roots with accurate pointer/length descriptors.",
    "The output is disjoint from the input and all active stack frames, as required by the unchanged borrowed-view profile.",
    "The input remains stable and the output exclusively writable throughout the synchronous call.",
    "Pinned HIA u64, byte load/store, branch, loop and wrap semantics, including the retained fixed word helpers.",
    "The explicitly selected x86_64 LP64 downward-stack and shadow configuration profile.",
    "The delta transport is the signed long's unsigned conversion modulo 2^64, encoded as a little-endian u64 bit pattern in the scoped x86 ABI."
  ],
  "profile_inverse": {
    "native_object_bytes_inferred": false,
    "normalized_sha256": "b6ee51c7dd8036c6b4168da2910881b37e1160d92b4e2477fa881144563a8ad2",
    "transformation": "Replace the public export/function name and the single shadow_stack_mask constant; all other source bytes match."
  },
  "retained_functions": [
    {
      "body": {
        "bytes": 1216,
        "git_blob_sha": "bf5d12d43c083a6a129f72c2999132648e08a285",
        "sha256": "bf21e610053fc2e391b5dfb4d803571c94058ce6904edbcb3cdabb3f731dd617"
      },
      "name": "data_rlimit_read_word",
      "role": "Original fixed eight-byte little-endian reader, copied without renaming or body changes.",
      "source": "src/disk_init_data_rlimit_snapshot.hepta",
      "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
    },
    {
      "body": {
        "bytes": 1187,
        "git_blob_sha": "108e77ec37fc4c5443cbfd5dc6a5faf6b0435d77",
        "sha256": "fd3412c7192bc795e088dd609933d70f546ffab022f2fcff98c35fc709c1fb89"
      },
      "name": "data_rlimit_write_word",
      "role": "Original fixed eight-byte little-endian writer, copied without renaming or body changes.",
      "source": "src/disk_init_data_rlimit_snapshot.hepta",
      "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
    },
    {
      "body": {
        "bytes": 461,
        "git_blob_sha": "fa81fc0ca83cf199d9c339747abf83ac20ae8d32",
        "sha256": "c537a889ac6dce9097ea40656ecff80a29ad946f6b004eda37579962a67e30d6"
      },
      "name": "native_linux_is_exec_mapping",
      "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
      "source": "src/linux_is_exec_mapping.hepta",
      "source_blob": "021beac506326b19fb8aad18e655533b4a21ac70"
    },
    {
      "body": {
        "bytes": 461,
        "git_blob_sha": "88d38d1e9d1a99689b803e3213a7b46a0457f2a2",
        "sha256": "52dced78863a0117c4b9a6352ee36ac41982017b81b0f1485a44a439927bc99e"
      },
      "name": "native_linux_is_data_mapping",
      "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
      "source": "src/linux_is_data_mapping.hepta",
      "source_blob": "56e752e1c854af541b8b8b32c72fe4201ca36f2b"
    }
  ],
  "scope": "Snapshot projection of the pinned LP64 vm_stat_account numeric updates; no live mm_struct, concurrency primitive or current-task authority.",
  "source_structure": {
    "blocks": 23,
    "effect_statements": 1,
    "functions": 5,
    "imported_call_sites": 0,
    "local_call_sites": 12,
    "maximum_function_machine_argument_words": 4,
    "maximum_local_call_depth": 2,
    "maximum_source_calls_on_success": 12,
    "native_or_runtime_stack_bound_provided": false,
    "new_function_bodies": 1,
    "private_word_loop_iterations_source_derived": 8,
    "range_borrows": 0,
    "retained_function_bodies": 4,
    "terminators": 23,
    "total_instructions": 109,
    "typed_value_instructions": 85
  }
}
''')

INPUT_MANIFEST = json.loads(r'''
{
  "actual_runtime_dot_config_included": false,
  "all_original_JSON_bytes_preserved": true,
  "files": [
    {
      "bytes": 27806,
      "git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b",
      "path": "mm/vma.h",
      "purpose": "Exact is_exec_mapping, is_data_mapping, and adjacent is_stack_mapping predicates.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/vma.h",
      "sha256": "3ec00c6d083d7968d23a5e7801953e161feb3d679c78f74598a7ce3b5c1bac8b",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/vma.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 172434,
      "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
      "path": "include/linux/mm.h",
      "purpose": "VM flag bit numbers, CONFIG_STACK_GROWSUP branch, INIT_VM_FLAG, and shadow-stack alternatives.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm.h",
      "sha256": "c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 65335,
      "git_blob_sha": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf",
      "path": "include/linux/mm_types.h",
      "purpose": "vm_flags_t is unsigned long; live MM counter types.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm_types.h",
      "sha256": "3f3687985aff94dfa0301edc45158905d13944bed310f3697e65ed61848f0e99",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm_types.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 321,
      "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "path": "arch/x86/include/uapi/asm/bitsperlong.h",
      "purpose": "LP64 unsigned-long width, explicitly excluding __ILP32__.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h",
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 105882,
      "git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
      "path": "arch/x86/Kconfig",
      "purpose": "x86 architecture context and configurable X86_USER_SHADOW_STACK; not an actual build .config.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/Kconfig",
      "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/Kconfig",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 9949,
      "git_blob_sha": "d3afac2f0d9be9ed99407373dd8281067465d890",
      "path": "arch/parisc/Kconfig",
      "purpose": "Explicit alternative architecture with STACK_GROWSUP=y; excluded profile.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/parisc/Kconfig",
      "sha256": "734e2323f351c60d72ee2d23cc63c046296123019d1399c41b917d8728d1cc22",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/parisc/Kconfig",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 51299,
      "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
      "path": "mm/mmap.c",
      "purpose": "vm_stat_account uses exec, then stack, then data; may_expand_vm separately consumes the data predicate.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/mmap.c",
      "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/mmap.c",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 2901,
      "git_blob_sha": "b7509f15718e620d5508040e84c456c9ce96618f",
      "path": "include/linux/bits.h",
      "purpose": "Includes vdso/bits.h for BIT definition.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/bits.h",
      "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/bits.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 209,
      "git_blob_sha": "388b212088ea6a38383918d9d46b82321b11c3d3",
      "path": "include/vdso/bits.h",
      "purpose": "BIT(nr) is UL(1) shifted by nr.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/bits.h",
      "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/bits.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 196,
      "git_blob_sha": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
      "path": "include/vdso/const.h",
      "purpose": "UL aliases _UL for typed unsigned-long constants.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/const.h",
      "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/const.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 2185,
      "git_blob_sha": "565f309b9df8b158b8c5f91ccec25b55e957480d",
      "path": "include/uapi/linux/const.h",
      "purpose": "C unsigned-long literal suffix construction.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/uapi/linux/const.h",
      "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/uapi/linux/const.h",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 86483,
      "git_blob_sha": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "path": "tools/generate_hia_selfhost.py",
      "purpose": "Pinned original source for const, u64 bit.and, compare.eq, branch and return lowering; not executed.",
      "ref": "f33d8da316de8fdf27b504371f1a5310997ff548",
      "repository": "TrillionniumFoundation/Hepta",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py",
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 6932,
      "git_blob_sha": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
      "path": "tools/hia_selfhost_exports.py",
      "purpose": "Pinned original scalar export-wrapper source; not executed.",
      "ref": "f33d8da316de8fdf27b504371f1a5310997ff548",
      "repository": "TrillionniumFoundation/Hepta",
      "retained_input_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/hia_selfhost_exports.py",
      "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/hia_selfhost_exports.py",
      "storage": "reuse exact already-retained classification input"
    },
    {
      "bytes": 11830,
      "git_blob_sha": "5f0de1dd78f4189aa21054321212dd1a2181a488",
      "path": "src/disk_init_data_rlimit_snapshot.hepta",
      "pin_kind": "exact commit",
      "purpose": "Exact original read/write word helper bodies; all other original functions remain unchanged and are not copied.",
      "ref": "ffddc971549a7406ed16d7bdcf4b7b43ee735653",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/disk_init_data_rlimit_snapshot.hepta",
      "sha256": "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7"
    },
    {
      "bytes": 11904,
      "git_blob_sha": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898",
      "path": "compatibility/disk-init-data-rlimit-snapshot-abi.json",
      "pin_kind": "exact commit",
      "purpose": "Original borrowed-view transport and helper qualification boundary.",
      "ref": "ffddc971549a7406ed16d7bdcf4b7b43ee735653",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/disk-init-data-rlimit-snapshot-abi.json",
      "sha256": "71420ae434d27ca3e7520e59eacf85d8e44041b6a810bafd33f309110724fd48"
    },
    {
      "bytes": 2823,
      "git_blob_sha": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "path": "compatibility/hia-link-views-toolchain-lock.json",
      "pin_kind": "exact commit",
      "purpose": "Unchanged original link-views compiler and synchronous disjoint-view contract.",
      "ref": "ffddc971549a7406ed16d7bdcf4b7b43ee735653",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json",
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    {
      "bytes": 556,
      "git_blob_sha": "56e752e1c854af541b8b8b32c72fe4201ca36f2b",
      "path": "src/linux_is_data_mapping.hepta",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_data_mapping.hepta",
      "sha256": "0035958517dbc1456240abb30e64b2ef2fd1fbfc4d19223605539300308ce9bd"
    },
    {
      "bytes": 7959,
      "git_blob_sha": "483fcf245c474b732e6cf3868c88d92e51351df8",
      "path": "compatibility/linux-is-data-mapping-abi.json",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-data-mapping-abi.json",
      "sha256": "c66a2175104b0aa4b080c2a67b7ca30a8b4af71417c6bf9b802b7d1a7a0d3280"
    },
    {
      "bytes": 6768,
      "git_blob_sha": "a66ea7ad62dc7d7e8c82b79b83c18237871a2570",
      "path": "compatibility/linux-is-data-mapping-static-proof.json",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-data-mapping-static-proof.json",
      "sha256": "4ed623dd98451480f20ed3c2fd3dd18ef097e66a69de4730d443b1b4f6ddddf7"
    },
    {
      "bytes": 556,
      "git_blob_sha": "021beac506326b19fb8aad18e655533b4a21ac70",
      "path": "src/linux_is_exec_mapping.hepta",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_exec_mapping.hepta",
      "sha256": "84a6244487c4e2f8be5f535cae4102093779e8fa568128abbd462607c08e401f"
    },
    {
      "bytes": 7952,
      "git_blob_sha": "16cd7edee65ce313240bdccae214443130993ef6",
      "path": "compatibility/linux-is-exec-mapping-abi.json",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-exec-mapping-abi.json",
      "sha256": "5eb3192a1142353b1abff3a36f191cb0b32773487dd45e67f3eb736102a504bf"
    },
    {
      "bytes": 6764,
      "git_blob_sha": "4eab540deba6dd40c722f7e8eb03fd636ea4c223",
      "path": "compatibility/linux-is-exec-mapping-static-proof.json",
      "pin_kind": "exact commit",
      "purpose": "Frozen source-only classifier; complete function body reused unchanged as a private local function where applicable.",
      "ref": "13309f5cacad23e056c9b68da114ee6a3fe3d9ec",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-exec-mapping-static-proof.json",
      "sha256": "d9d416d295a502c2d1e9e93b77b65f13d9f1547193eab7bb54909191a178ef22"
    }
  ],
  "input_bytes": 589044,
  "input_count": 22,
  "input_sources_executed": false,
  "newly_retained_paths": 9,
  "reused_exact_classification_snapshot_paths": 13,
  "schema": "heptakernel.linux-vm-stat-account-source-inputs.v1",
  "scope": "Read-only source definitions, fixed retained helper bodies and explicit configuration premises; no live-MM or execution evidence.",
  "status": "PINNED_SOURCE_BYTES_RETRIEVED_AND_HASHED"
}
''')

BODY_PINS = json.loads(r'''
[
  {
    "body": {
      "bytes": 1216,
      "git_blob_sha": "bf5d12d43c083a6a129f72c2999132648e08a285",
      "sha256": "bf21e610053fc2e391b5dfb4d803571c94058ce6904edbcb3cdabb3f731dd617"
    },
    "name": "data_rlimit_read_word",
    "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/disk_init_data_rlimit_snapshot.hepta",
    "role": "Original fixed eight-byte little-endian reader, copied without renaming or body changes.",
    "source": "src/disk_init_data_rlimit_snapshot.hepta",
    "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
  },
  {
    "body": {
      "bytes": 1187,
      "git_blob_sha": "108e77ec37fc4c5443cbfd5dc6a5faf6b0435d77",
      "sha256": "fd3412c7192bc795e088dd609933d70f546ffab022f2fcff98c35fc709c1fb89"
    },
    "name": "data_rlimit_write_word",
    "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/disk_init_data_rlimit_snapshot.hepta",
    "role": "Original fixed eight-byte little-endian writer, copied without renaming or body changes.",
    "source": "src/disk_init_data_rlimit_snapshot.hepta",
    "source_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
  },
  {
    "body": {
      "bytes": 461,
      "git_blob_sha": "fa81fc0ca83cf199d9c339747abf83ac20ae8d32",
      "sha256": "c537a889ac6dce9097ea40656ecff80a29ad946f6b004eda37579962a67e30d6"
    },
    "name": "native_linux_is_exec_mapping",
    "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_exec_mapping.hepta",
    "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
    "source": "src/linux_is_exec_mapping.hepta",
    "source_blob": "021beac506326b19fb8aad18e655533b4a21ac70"
  },
  {
    "body": {
      "bytes": 461,
      "git_blob_sha": "88d38d1e9d1a99689b803e3213a7b46a0457f2a2",
      "sha256": "52dced78863a0117c4b9a6352ee36ac41982017b81b0f1485a44a439927bc99e"
    },
    "name": "native_linux_is_data_mapping",
    "retained_input_path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_data_mapping.hepta",
    "role": "Frozen source-only classifier retained as a private local function; no native qualification inherited.",
    "source": "src/linux_is_data_mapping.hepta",
    "source_blob": "56e752e1c854af541b8b8b32c72fe4201ca36f2b"
  }
]
''')

EXPECTED_OUTPUTS = json.loads(r'''
[
  {
    "bytes": 8233,
    "git_blob_sha": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
    "path": "src/linux_vm_stat_account_shadow_disabled.hepta",
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"
  },
  {
    "bytes": 8242,
    "git_blob_sha": "f22a6887e224d9533dc6829eac1f2ec20e4dfbae",
    "path": "src/linux_vm_stat_account_shadow_enabled.hepta",
    "sha256": "04b701c1706e4d9c6d1f4dd13aa827ae747a81446b18d6af0465bcdc94cb826f"
  },
  {
    "bytes": 11108,
    "git_blob_sha": "17fd98a13d3d8f032fc805628865ce0e6bf64daf",
    "path": "compatibility/linux-vm-stat-account-shadow-disabled-abi.json",
    "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e"
  },
  {
    "bytes": 9331,
    "git_blob_sha": "44d409526721dbba86b761758732675919c45040",
    "path": "compatibility/linux-vm-stat-account-shadow-disabled-source-proof.json",
    "sha256": "b6b69a1ac5dd5adece4fb485c0eeb5f0e870e5078719c514887efac2d3b6ab6a"
  },
  {
    "bytes": 11125,
    "git_blob_sha": "79bcad075a754cc63177126fe401d8d1b78c10cc",
    "path": "compatibility/linux-vm-stat-account-shadow-enabled-abi.json",
    "sha256": "48be44fe1ceaf845ae6b9f244dffbe2b193371ed7fcfd76c1715308bb4a5d46e"
  },
  {
    "bytes": 9338,
    "git_blob_sha": "376609c97cc0ece0e70222e983948e6fdf8e1970",
    "path": "compatibility/linux-vm-stat-account-shadow-enabled-source-proof.json",
    "sha256": "313507f31472f359c2077472e7a389d404d033c69c5f77d5c1db2e573e145cff"
  },
  {
    "bytes": 7833,
    "git_blob_sha": "bcc3fdfb4cc6ad084fafc5db6fcd8847de004006",
    "path": "docs/linux-vm-stat-account-snapshots.md",
    "sha256": "bf162cbad6aa83ebb09cfd43bf21f7850dc9c258495b34733732a5ba06c56ff5"
  },
  {
    "bytes": 15560,
    "git_blob_sha": "ac469bb6cb3b97e151b85aaff2ae5d59f9a35114",
    "path": "validation/linux-vm-stat-account-source-8180/input-manifest.json",
    "sha256": "6f846d1c73ade0c26f7288a213febaa8c2e2e8d23288c09cb5d783f8bdaf0794"
  }
]
''')

PUBLIC_TEMPLATE = r'''fn @EXPORT@(observation:readbuf,output:mutbuf) -> (u32) effects(read,write,trap) entry(shape)
block shape(observation:readbuf,output:mutbuf)
  observation_length:usize = buffer.len(observation)
  required_observation:usize = const() {"value":48}
  observation_exact:bool = compare.eq(observation_length,required_observation)
  output_length:usize = buffer.len(output)
  required_output:usize = const() {"value":32}
  output_exact:bool = compare.eq(output_length,required_output)
  shape_valid:bool = bool.and(observation_exact,output_exact)
  branch shape_valid read_values(observation,output) refused()
block read_values(input_record:readbuf,next_record:mutbuf)
  total_at:usize = const() {"value":0}
  exec_at:usize = const() {"value":8}
  stack_at:usize = const() {"value":16}
  data_at:usize = const() {"value":24}
  flags_at:usize = const() {"value":32}
  delta_at:usize = const() {"value":40}
  old_total:u64 = call(input_record,total_at) {"function":"data_rlimit_read_word"}
  old_exec:u64 = call(input_record,exec_at) {"function":"data_rlimit_read_word"}
  old_stack:u64 = call(input_record,stack_at) {"function":"data_rlimit_read_word"}
  old_data:u64 = call(input_record,data_at) {"function":"data_rlimit_read_word"}
  mapping_flags:u64 = call(input_record,flags_at) {"function":"data_rlimit_read_word"}
  delta_bits:u64 = call(input_record,delta_at) {"function":"data_rlimit_read_word"}
  next_total:u64 = int.add.wrap(old_total,delta_bits)
  exec_numeric:u64 = call(mapping_flags) {"function":"native_linux_is_exec_mapping"}
  true_value:u64 = const() {"value":1}
  exec_selected:bool = compare.eq(exec_numeric,true_value)
  branch exec_selected exec_update(next_record,next_total,old_exec,old_stack,old_data,delta_bits) stack_kind(next_record,next_total,old_exec,old_stack,old_data,mapping_flags,delta_bits)
block exec_update(exec_output:mutbuf,exec_total:u64,exec_count:u64,exec_stack:u64,exec_data:u64,exec_delta:u64)
  next_exec:u64 = int.add.wrap(exec_count,exec_delta)
  jump publish(exec_output,exec_total,next_exec,exec_stack,exec_data)
block stack_kind(stack_output:mutbuf,stack_total:u64,stack_exec:u64,stack_count:u64,stack_data:u64,stack_flags:u64,stack_delta:u64)
  grow_stack_mask:u64 = const() {"value":256}
  shadow_stack_mask:u64 = const() {"value":@SHADOW@}
  stack_zero:u64 = const() {"value":0}
  grow_bits:u64 = bit.and(stack_flags,grow_stack_mask)
  grow_selected:bool = compare.eq(grow_bits,grow_stack_mask)
  shadow_bits:u64 = bit.and(stack_flags,shadow_stack_mask)
  shadow_selected:bool = compare.ne(shadow_bits,stack_zero)
  stack_selected:bool = bool.or(grow_selected,shadow_selected)
  branch stack_selected stack_update(stack_output,stack_total,stack_exec,stack_count,stack_data,stack_delta) data_kind(stack_output,stack_total,stack_exec,stack_count,stack_data,stack_flags,stack_delta)
block stack_update(update_output:mutbuf,update_total:u64,update_exec:u64,update_stack:u64,update_data:u64,update_delta:u64)
  next_stack:u64 = int.add.wrap(update_stack,update_delta)
  jump publish(update_output,update_total,update_exec,next_stack,update_data)
block data_kind(data_output:mutbuf,data_total:u64,data_exec:u64,data_stack:u64,data_count:u64,data_flags:u64,data_delta:u64)
  data_numeric:u64 = call(data_flags) {"function":"native_linux_is_data_mapping"}
  data_true:u64 = const() {"value":1}
  data_selected:bool = compare.eq(data_numeric,data_true)
  branch data_selected data_update(data_output,data_total,data_exec,data_stack,data_count,data_delta) publish(data_output,data_total,data_exec,data_stack,data_count)
block data_update(update_data_output:mutbuf,update_data_total:u64,update_data_exec:u64,update_data_stack:u64,update_data_count:u64,update_data_delta:u64)
  next_data:u64 = int.add.wrap(update_data_count,update_data_delta)
  jump publish(update_data_output,update_data_total,update_data_exec,update_data_stack,next_data)
block publish(publish_output:mutbuf,publish_total:u64,publish_exec:u64,publish_stack:u64,publish_data:u64)
  publish_total_at:usize = const() {"value":0}
  publish_exec_at:usize = const() {"value":8}
  publish_stack_at:usize = const() {"value":16}
  publish_data_at:usize = const() {"value":24}
  write_total_status:u32 = call(publish_output,publish_total_at,publish_total) {"function":"data_rlimit_write_word"}
  write_exec_status:u32 = call(publish_output,publish_exec_at,publish_exec) {"function":"data_rlimit_write_word"}
  write_stack_status:u32 = call(publish_output,publish_stack_at,publish_stack) {"function":"data_rlimit_write_word"}
  write_data_status:u32 = call(publish_output,publish_data_at,publish_data) {"function":"data_rlimit_write_word"}
  success:u32 = const() {"value":0}
  ret(success)
block refused()
  shape_refused:u32 = const() {"value":1}
  ret(shape_refused)
end
'''

DOCUMENT = r'''# Linux vm_stat_account: explicit x86 snapshot profiles

The two inactive HIA components in this delivery compute the numeric counter
transition of pinned Linux `vm_stat_account` for a caller-supplied, stable
ordinary-buffer snapshot. They select different explicit x86 shadow-stack
configurations. They do not choose a runtime configuration, mutate a live MM,
or connect to a mapping provider.

The source-only delivery includes complete input identities and conditional
source relations. No Python author, Python AST parser, source interpreter,
original compiler, linker, provider, native entry, library or guest has run
for these new components. Any later qualification must retain its own exact
source and tool evidence.

## Separate configurations

Both profiles require x86-64 LP64, little-endian words, and
`CONFIG_STACK_GROWSUP=n`. Thus VM_STACK is VM_GROWSDOWN, bit 8. The ARM64 and
RISC-V shadow-stack alternatives are outside these x86 profiles.

| Source / export suffix | CONFIG_X86_USER_SHADOW_STACK | VM_SHADOW_STACK |
| --- | --- | ---: |
| `shadow_disabled` | disabled | 0 |
| `shadow_enabled` | enabled | 137438953472 (bit 37) |

The exports are `native_linux_vm_stat_account_shadow_disabled` and
`native_linux_vm_stat_account_shadow_enabled`. The two HIA files differ only
in their public symbol and the single shadow-mask constant. Their ABIs remain
separate. Neither is an unspecified default.

The pinned [x86 configuration](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/Kconfig)
ties the enabled option to X86_64 and high VMA flags.
[mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h)
defines HIGH_ARCH_5 as bit 37, uses it for the enabled x86 shadow flag, and
uses zero for the disabled shadow flag. These are conditional source
profiles, not an authenticated runtime `.config`.

## Private snapshot ABI

Each public entry accepts `observation:readbuf[48]` and
`output:mutbuf[32]` and returns a private `u32` status. These two borrowed
roots consume four public machine words under the unchanged link-views
profile. The output must be disjoint from the input and active stack.
The caller must keep the input stable and the output exclusively writable
for the entire synchronous operation; the original profile does not add a
runtime alias check.

| Input offset | Meaning |
| ---: | --- |
| 0 | old total_vm, unsigned page count |
| 8 | old exec_vm, unsigned page count |
| 16 | old stack_vm, unsigned page count |
| 24 | old data_vm, unsigned page count |
| 32 | vm_flags_t bits |
| 40 | signed-long npages converted to its modulo-2^64 bit pattern |

All six words are little-endian u64 values. Output offsets 0, 8, 16 and 24
contain the new total, exec, stack and data counts in that order. This
serialization is not the layout of Linux `mm_struct`.

Status 0 means the complete output record was written. Status 1 means one of
the two lengths was wrong. The refusal path performs no input-content load
and no explicit buffer store, preserving every output byte. This
source-level buffer statement does not claim that an eventual native
wrapper or function performs no implementation-stack writes.

There are no counter-consistency checks, nonnegative-delta checks, unknown
flag refusals, saturation, or overflow/underflow errors. Every combination
of the six u64 words has a numeric result after the exact shape check.

## Ordered numeric relation

The original
[vm_stat_account](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c)
updates total_vm unconditionally, then chooses exec, otherwise stack,
otherwise data. Its predicates are fixed in
[mm/vma.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/vma.h).

For M = 2^64 and the transported delta N:

1. New total is `(old_total + N) mod M`.
2. If `(flags & 262) == 4`, only exec adds N.
3. Otherwise, if `(flags & 256) == 256` or
   `(flags & SHADOW_MASK) != 0`, only stack adds N.
4. Otherwise, if `(flags & 266) == 2`, only data adds N.
5. Otherwise, all three category counters remain unchanged.

Each selected addition is modulo M. The Linux fields are unsigned long,
while npages is signed long. The usual C arithmetic conversions in the
scoped LP64 ABI convert the signed operand to unsigned long before addition.
The supplied u64 bit pattern is exactly that converted value. A delta of
minus one is therefore transported as 18446744073709551615; adding it to zero
produces that value, with no new refusal. The INT64_MIN bit pattern is also
admitted.

Priority is observable in the enabled profile: EXEC|SHADOW updates exec,
while WRITE|SHADOW updates stack. In the disabled profile, bit 37 is ignored:
EXEC|SHADOW still updates exec, and WRITE|SHADOW updates data. These ordinary
numeric cases do not certify that every such flag combination describes a
valid live Linux VMA.

## Exact source composition and write boundary

Each source contains five functions and 23 blocks. The new public function
has nine blocks. It first checks both lengths, reads all six input words,
computes total and the ordered category decision, then enters the sole
publication block.

Four private function bodies are retained without renaming or byte changes:

- `data_rlimit_read_word` and `data_rlimit_write_word` from the original
  `disk_init_data_rlimit_snapshot.hepta`.
- `native_linux_is_exec_mapping` and `native_linux_is_data_mapping` from the
  separately frozen source-only classifiers.

The classifiers are local private functions in these files; only the
snapshot entry appears in the export list. There are no imports. Retaining
the classifier source does not inherit any unperformed classifier native
qualification.

The source inventory is 85 typed value instructions, one explicit store
statement inside the retained writer, and 23 terminators: 109 instructions
in total. There are 12 local call sites. A successful path performs six
word reads, then four word writes; its source-derived byte ranges are input
0..47 and output 0..31. Each retained word helper uses eight bounded
iterations and shifts no larger than 56. All input-content reads finish
before the first output store. Success writes all four output words even
when the delta is zero or no category matched.

The expected original object profile is `hepta.hia.program.link-views.v1`:
one HIALVW01 export record, 352-byte metadata section, parameters 6/7
(readbuf/mutbuf), result 3 (u32), effects mask 14 (read/write/trap), contract
1, and no imported call sites. The unchanged compiler lock names SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
These are expectations; no new object or stack bound is reported.

## Remaining live-MM obligations

This transformation produces a separate complete output record. The
original C code writes total and at most one category field in a live MM.
The resulting values agree under the stated snapshot premise; the output
does not emulate READ_ONCE/WRITE_ONCE atomicity, barriers, or intermediate
concurrent observations.

The components do not obtain authentic old counters, VMA flags, page-count
events, task/MM identity, lifetime, locks or credentials. They do not
establish initialization or commit/rollback around mmap, munmap, mprotect
or brk. Existing payload records, active routes, compiler locks, allowlists,
and validators remain unchanged.

The input manifest retains 22 fixed inputs, including 13 exact files
already preserved by the mapping-classification batch and nine additional
snapshots. The shared source author only describes deterministic
reproduction; it has not run in this delivery. Conditional proof JSON
files and a separate static receipt distinguish mathematical/source checks
from future source-model or native evidence.
'''
def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)

def identity(data: bytes) -> dict[str, object]:
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob_sha": hashlib.sha1(
            b"blob " + str(len(data)).encode("ascii") + b"\0" + data
        ).hexdigest(),
    }

def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def checked_path(root: Path, relative: str, *, create_parents: bool = False) -> Path:
    rel = Path(relative)
    require(not rel.is_absolute() and ".." not in rel.parts and rel.parts,
            "non-relative artifact path")
    cursor = root
    for part in rel.parts[:-1]:
        cursor = cursor / part
        if not cursor.exists():
            require(create_parents, "missing parent: " + str(cursor))
            cursor.mkdir()
        mode = cursor.lstat().st_mode
        require(stat.S_ISDIR(mode) and not stat.S_ISLNK(mode),
                "artifact parent is not a real directory")
    path = root / rel
    if path.exists() or path.is_symlink():
        mode = path.lstat().st_mode
        require(stat.S_ISREG(mode) and not stat.S_ISLNK(mode),
                "artifact is not a regular file")
    return path

def read_regular(root: Path, relative: str) -> bytes:
    path = checked_path(root, relative)
    require(path.exists(), "missing file: " + relative)
    data = path.read_bytes()
    require(stat.S_ISREG(path.lstat().st_mode), "file changed type: " + relative)
    return data

def write_fresh_verified(path: Path, data: bytes) -> None:
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            count = stream.write(data)
            require(count == len(data), "short file write")
        os.chmod(path, 0o644)
        actual = path.read_bytes()
        require(actual == data, "written file bytes differ")
        require(identity(actual) == identity(data), "written file digest differs")
        require(stat.S_ISREG(path.lstat().st_mode), "written output changed type")
    except BaseException:
        if created:
            try:
                path.unlink()
            except OSError:
                pass
        raise

def input_binding(root: Path) -> tuple[list[dict[str, object]], dict[str, bytes]]:
    observed = []
    raw = {}
    for item in INPUT_MANIFEST["files"]:
        relative = item["retained_input_path"]
        data = read_regular(root, relative)
        got = identity(data)
        require(all(got[key] == item[key] for key in got),
                "input identity mismatch: " + relative)
        raw[relative] = data
        observed.append({"path": relative, **got})
    require(len(observed) == INPUT_MANIFEST["input_count"], "input count mismatch")
    require(sum(item["bytes"] for item in observed) == INPUT_MANIFEST["input_bytes"],
            "input byte count mismatch")
    return observed, raw



def function_bytes(source: bytes, name: str) -> bytes:
    marker = ("fn " + name + "(").encode("ascii")
    require(source.count(marker) == 1, "function occurrence: " + name)
    start = source.index(marker)
    end = source.find(b"\nend\n", start)
    require(end >= 0, "function terminator: " + name)
    return source[start:end + 5]


def retained_bodies(raw_inputs: dict[str, bytes]) -> dict[str, bytes]:
    bodies = {}
    for item in BODY_PINS:
        original = raw_inputs[item["retained_input_path"]]
        body = function_bytes(original, item["name"])
        require(identity(body) == item["body"], "retained function body differs")
        bodies[item["name"]] = body
    require(len(bodies) == 4, "retained body count")
    return bodies


def make_source(spec: dict[str, object], bodies: dict[str, bytes]) -> bytes:
    require(PUBLIC_TEMPLATE.count("@EXPORT@") == 1 and
            PUBLIC_TEMPLATE.count("@SHADOW@") == 1, "public template markers")
    public = PUBLIC_TEMPLATE.replace("@EXPORT@", spec["symbol"]).replace(
        "@SHADOW@", spec["shadow_mask"]).encode("ascii")
    header = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" +
              spec["symbol"] + ")\n").encode("ascii")
    source = (header + public + bodies["native_linux_is_exec_mapping"] +
              bodies["native_linux_is_data_mapping"] + bodies["data_rlimit_read_word"] +
              bodies["data_rlimit_write_word"])
    got = identity(source)
    require(got["sha256"] == spec["source_sha256"] and
            got["git_blob_sha"] == spec["source_git_blob_sha"], "fixed source changed")
    require(source.endswith(b"\n") and b"\r" not in source, "source newlines")
    require(all(line.strip() and line.rstrip() == line for line in source.splitlines()),
            "blank or trailing source line")
    for name, body in bodies.items():
        require(function_bytes(source, name) == body, "retained body composition")
    return source


def source_structure(source: bytes, spec: dict[str, object]) -> dict[str, object]:
    # Exact-source inventory only, not the native HIA frontend or an evaluator.
    require(identity(source)["sha256"] == spec["source_sha256"], "source inventory pin")
    text = source.decode("ascii")
    names = re.findall(r"^fn ([A-Za-z_][A-Za-z0-9_]*)\(", text, re.M)
    require(names == [spec["symbol"], "native_linux_is_exec_mapping",
                      "native_linux_is_data_mapping", "data_rlimit_read_word",
                      "data_rlimit_write_word"], "function order")
    require(len(re.findall(r"^block ", text, re.M)) == 23, "block count")
    require(len(re.findall(r"^  [A-Za-z_][A-Za-z0-9_]*:[A-Za-z0-9_]+ = ", text, re.M)) == 85,
            "typed value count")
    require(len(re.findall(r"^  _ = ", text, re.M)) == 1, "effect statement count")
    require(len(re.findall(r"^  (?:ret\(|branch |jump )", text, re.M)) == 23,
            "terminator count")
    calls = re.findall(r'= call\([^)]*\) \{"function":"([^"]+)"\}', text)
    require(calls == ["data_rlimit_read_word"] * 6 +
            ["native_linux_is_exec_mapping", "native_linux_is_data_mapping"] +
            ["data_rlimit_write_word"] * 4, "complete local call order")
    require("imports(" not in text and "borrow" not in text, "unexpected external/loan syntax")
    weights = {"readbuf": 2, "mutbuf": 2, "u64": 1, "u32": 1, "usize": 1, "bool": 1}
    words = []
    for parameters in re.findall(r"^fn [^(]+\(([^)]*)\)", text, re.M):
        total = sum(weights[parameter.split(":")[1]] for parameter in parameters.split(",")
                    if parameter)
        words.append(total)
    require(max(words) == 4, "function word count")
    return copy.deepcopy(COMMON_ABI["source_inventory"])


def make_abi(spec: dict[str, object], source: bytes) -> bytes:
    abi = copy.deepcopy(COMMON_ABI)
    abi.update({
        "schema": "heptakernel.linux-vm-stat-account-" + spec["key"] + "-abi.v1",
        "source": spec["source"],
        "source_sha256": identity(source)["sha256"],
        "exports": [spec["symbol"]],
    })
    abi["architecture"]["CONFIG_X86_USER_SHADOW_STACK"] = spec["shadow_enabled"]
    abi["architecture"]["shadow_stack_mask_u64_decimal"] = spec["shadow_mask"]
    abi["architecture"]["profile_selection_is_explicit_and_not_a_runtime_input"] = True
    abi["numeric_relation"]["SHADOW_MASK"] = spec["shadow_mask"]
    abi["metadata"]["exports"] = [{
        "name": spec["symbol"], "kind": 2,
        "parameters": ["readbuf", "mutbuf"], "result": "u32",
        "effects": 14, "call_sites": 0, "contract": 1,
    }]
    return canonical_json(abi)


def make_proof(spec: dict[str, object], source: bytes, abi: bytes) -> bytes:
    proof = copy.deepcopy(COMMON_PROOF)
    proof.update({
        "schema": "heptakernel.linux-vm-stat-account-" + spec["key"] + "-source-proof.v1",
        "source": spec["source"],
        "source_sha256": identity(source)["sha256"],
        "abi": spec["abi"],
        "abi_sha256": identity(abi)["sha256"],
        "shadow_profile": {
            "CONFIG_X86_USER_SHADOW_STACK": spec["shadow_enabled"],
            "SHADOW_MASK": spec["shadow_mask"],
            "automatically_selected": False,
        },
    })
    return canonical_json(proof)


def compose(raw_inputs: dict[str, bytes]) -> dict[str, bytes]:
    bodies = retained_bodies(raw_inputs)
    outputs = {}
    normalized = []
    for spec in SPECS:
        source = make_source(spec, bodies)
        source_structure(source, spec)
        abi = make_abi(spec, source)
        proof = make_proof(spec, source, abi)
        outputs[spec["source"]] = source
        outputs[spec["abi"]] = abi
        outputs[spec["proof"]] = proof
        normal = source.decode("ascii").replace(spec["symbol"], "VMSTAT_PROFILE")
        needle = 'shadow_stack_mask:u64 = const() {"value":' + spec["shadow_mask"] + '}'
        require(normal.count(needle) == 1, "unique shadow constant")
        normal = normal.replace(needle, 'shadow_stack_mask:u64 = const() {"value":SHADOW}')
        require(identity(normal.encode("ascii"))["sha256"] ==
                COMMON_PROOF["profile_inverse"]["normalized_sha256"],
                "profile normalization differs")
        normalized.append(normal)
    require(normalized[0] == normalized[1], "profile bytes differ beyond symbol and mask")
    outputs[DOC_PATH] = DOCUMENT.encode("ascii")
    outputs[INPUT_MANIFEST_PATH] = canonical_json(INPUT_MANIFEST)
    expected = {item["path"]: item for item in EXPECTED_OUTPUTS}
    require(set(outputs) == set(expected), "generated file inventory")
    for path, data in outputs.items():
        got = identity(data)
        require(all(got[key] == expected[path][key] for key in got),
                "generated identity mismatch: " + path)
    return outputs

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="repository containing the fixed retained input snapshot")
    parser.add_argument("--output-root", type=Path,
                        help="new destination; in --check mode, the existing destination to compare")
    parser.add_argument("--check", action="store_true",
                        help="compare existing generated files instead of writing them")
    parser.add_argument("--report", type=Path,
                        help="optional fresh source-author receipt, written and reread last")
    args = parser.parse_args()
    report = None
    try:
        root = args.root.resolve(strict=True)
        require(root.is_dir(), "input root is not a directory")
        own_path = Path(__file__).resolve(strict=True)
        require(stat.S_ISREG(own_path.lstat().st_mode), "author is not a regular file")
        own = own_path.read_bytes()
        observed, original_inputs = input_binding(root)
        outputs = compose(original_inputs)
        if args.check:
            output_root = (args.output_root or root).resolve(strict=True)
            require(output_root.is_dir(), "check root is not a directory")
        else:
            require(args.output_root is not None, "--output-root is required without --check")
            output_root = args.output_root.absolute()
            require(not output_root.exists() and not output_root.is_symlink(),
                    "write output root must be new")
            output_root.mkdir(parents=True)
            output_root = output_root.resolve(strict=True)
        generated = []
        for relative, data in outputs.items():
            if args.check:
                require(read_regular(output_root, relative) == data,
                        "generated file differs: " + relative)
            else:
                path = checked_path(output_root, relative, create_parents=True)
                require(not path.exists(), "output file already exists")
                write_fresh_verified(path, data)
            actual = read_regular(output_root, relative)
            require(actual == data, "output whole-byte readback differs: " + relative)
            generated.append({"path": relative, **identity(actual)})
        for relative, expected in original_inputs.items():
            require(read_regular(root, relative) == expected,
                    "input changed during source authoring: " + relative)
        for relative, expected in outputs.items():
            require(read_regular(output_root, relative) == expected,
                    "output changed during source authoring: " + relative)
        require(own_path.read_bytes() == own, "author source changed")
        report = {
            "schema": "heptakernel.linux-vm-stat-account-author.v1",
            "status": "PASS",
            "mode": "CHECK" if args.check else "WRITE",
            "scope": "Deterministic source bytes only; no HIA or native execution.",
            "author": identity(own),
            "input_files": observed,
            "input_count": len(observed),
            "input_bytes": sum(item["bytes"] for item in observed),
            "generated_files": generated,
            "generated_file_count": len(generated),
            "source_structures": [
                {"path": spec["source"], **source_structure(outputs[spec["source"]], spec)}
                for spec in SPECS
            ],
            "all_inputs_and_outputs_final_byte_readback": True,
            "source_interpreter_calls": 0,
            "compiler_invocations": 0,
            "linker_invocations": 0,
            "native_library_loads": 0,
            "subject_entries": 0,
            "provider_entries": 0,
            "guest_executions": 0,
            "runtime_activation": False,
        }
        raw_report = canonical_json(report)
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            write_fresh_verified(args.report, raw_report)
        sys.stdout.write(raw_report.decode("ascii"))
        return 0
    except Exception as exc:
        failure = {
            "schema": "heptakernel.linux-vm-stat-account-author.v1",
            "status": "FAIL",
            "error_type": type(exc).__name__,
            "error": str(exc),
            "scope": "Source-author attempt only; no HIA or native execution.",
            "source_interpreter_calls": 0,
            "compiler_invocations": 0,
            "linker_invocations": 0,
            "native_library_loads": 0,
            "subject_entries": 0,
            "provider_entries": 0,
            "guest_executions": 0,
            "runtime_activation": False,
        }
        raw_failure = canonical_json(failure)
        if args.report is not None and not args.report.exists() and not args.report.is_symlink():
            try:
                args.report.parent.mkdir(parents=True, exist_ok=True)
                write_fresh_verified(args.report, raw_failure)
            except Exception as report_error:
                sys.stderr.write("failure receipt could not be saved: " +
                                 type(report_error).__name__ + "\n")
        sys.stderr.write(raw_failure.decode("ascii"))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
