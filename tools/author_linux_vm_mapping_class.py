#!/usr/bin/env python3
"""Reproduce two fixed Linux mapping-classification HIA source components.

This program only constructs and checks source bytes and source evidence. It
does not import external author code, interpret HIA, compile or link native
objects, load libraries, invoke providers, or run guests. The initial offline
delivery does not claim that this Python program has been executed.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

PROFILE = "hepta.hia.program.link-scalar.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
DOC_PATH = "docs/linux-vm-mapping-class.md"
INPUT_MANIFEST_PATH = "validation/linux-vm-mapping-class-source-8180/input-manifest.json"

SPECS = json.loads(r'''
[
  {
    "abi": "compatibility/linux-is-data-mapping-abi.json",
    "bit_condition": "WRITE is set; SHARED and GROWSDOWN are clear.",
    "bits": [
      1,
      3,
      8
    ],
    "expected": 2,
    "export": "native_linux_is_data_mapping",
    "key": "data",
    "linux_expression": "(flags & (VM_WRITE | VM_SHARED | VM_STACK)) == VM_WRITE",
    "linux_function": "is_data_mapping",
    "linux_lines": [
      618,
      621
    ],
    "mask": 266,
    "mask_names": [
      "VM_WRITE",
      "VM_SHARED",
      "VM_STACK"
    ],
    "proof": "compatibility/linux-is-data-mapping-static-proof.json",
    "source": "src/linux_is_data_mapping.hepta",
    "source_sha256": "0035958517dbc1456240abb30e64b2ef2fd1fbfc4d19223605539300308ce9bd"
  },
  {
    "abi": "compatibility/linux-is-exec-mapping-abi.json",
    "bit_condition": "EXEC is set; WRITE and GROWSDOWN are clear.",
    "bits": [
      1,
      2,
      8
    ],
    "expected": 4,
    "export": "native_linux_is_exec_mapping",
    "key": "exec",
    "linux_expression": "(flags & (VM_EXEC | VM_WRITE | VM_STACK)) == VM_EXEC",
    "linux_function": "is_exec_mapping",
    "linux_lines": [
      599,
      602
    ],
    "mask": 262,
    "mask_names": [
      "VM_EXEC",
      "VM_WRITE",
      "VM_STACK"
    ],
    "proof": "compatibility/linux-is-exec-mapping-static-proof.json",
    "source": "src/linux_is_exec_mapping.hepta",
    "source_sha256": "84a6244487c4e2f8be5f535cae4102093779e8fa568128abbd462607c08e401f"
  }
]
''')

COMMON_ABI = json.loads(r'''
{
  "architecture": {
    "CONFIG_STACK_GROWSUP": false,
    "VM_STACK_alias": "VM_GROWSDOWN",
    "actual_runtime_dot_config_authenticated": false,
    "data_model": "LP64",
    "flag_values": {
      "VM_EXEC": 4,
      "VM_GROWSDOWN": 256,
      "VM_SHARED": 8,
      "VM_STACK": 256,
      "VM_WRITE": 2
    },
    "machine": "x86_64",
    "page_size_used": false,
    "shadow_stack_configuration_required_for_these_predicates": false,
    "stack_direction_is_explicit_profile_premise": true,
    "unsigned_long_bits": 64,
    "upward_stack_profile_included": false,
    "x32_or_ILP32_included": false
  },
  "calling_convention": {
    "arguments": [
      "rdi"
    ],
    "c_bool_register_abi_equivalence_claimed": false,
    "native_wrapper_observed": false,
    "result": "rax",
    "result_meaning": "Numeric zero-extension of the C boolean result to u64: false is 0, true is 1.",
    "target": "ELF64 x86-64 SysV scalar"
  },
  "compiler_contract": {
    "compiler_bytes": 762835,
    "compiler_or_lock_modified": false,
    "compiler_sha256": "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936",
    "core_authoring_commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "lock": "compatibility/hia-link-scalar-toolchain-lock.json",
    "lock_git_blob_sha": "2dc048e20e4c208c0eccb1bf280792bbc342ef08",
    "maximum_scalar_parameters": 6,
    "metadata_is_expected_until_original_compilation": true,
    "profile": "hepta.hia.program.link-scalar.v1"
  },
  "effects": [],
  "future_call_contract": {
    "accounting_category_is_not_this_boolean": true,
    "acquires_mm_or_vma_lock": false,
    "current_vma_flags_must_be_supplied_by_authoritative_caller": true,
    "existing_may_expand_vm_source_or_abi_modified": false,
    "new_runtime_route_enabled": false,
    "reads_current_task_mm_or_credentials": false,
    "updates_existing_may_expand_vm_record": false,
    "updates_mm_counters": false
  },
  "imports": [],
  "linux_basis": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "files": [
      {
        "git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b",
        "path": "mm/vma.h",
        "purpose": "Exact is_exec_mapping, is_data_mapping, and adjacent is_stack_mapping predicates.",
        "sha256": "3ec00c6d083d7968d23a5e7801953e161feb3d679c78f74598a7ce3b5c1bac8b"
      },
      {
        "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
        "path": "include/linux/mm.h",
        "purpose": "VM flag bit numbers, CONFIG_STACK_GROWSUP branch, INIT_VM_FLAG, and shadow-stack alternatives.",
        "sha256": "c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80"
      },
      {
        "git_blob_sha": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf",
        "path": "include/linux/mm_types.h",
        "purpose": "vm_flags_t is unsigned long; live MM counter types.",
        "sha256": "3f3687985aff94dfa0301edc45158905d13944bed310f3697e65ed61848f0e99"
      },
      {
        "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6",
        "path": "arch/x86/include/uapi/asm/bitsperlong.h",
        "purpose": "LP64 unsigned-long width, explicitly excluding __ILP32__.",
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
      },
      {
        "git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
        "path": "arch/x86/Kconfig",
        "purpose": "x86 architecture context and configurable X86_USER_SHADOW_STACK; not an actual build .config.",
        "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d"
      },
      {
        "git_blob_sha": "d3afac2f0d9be9ed99407373dd8281067465d890",
        "path": "arch/parisc/Kconfig",
        "purpose": "Explicit alternative architecture with STACK_GROWSUP=y; excluded profile.",
        "sha256": "734e2323f351c60d72ee2d23cc63c046296123019d1399c41b917d8728d1cc22"
      },
      {
        "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
        "path": "mm/mmap.c",
        "purpose": "vm_stat_account uses exec, then stack, then data; may_expand_vm separately consumes the data predicate.",
        "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb"
      },
      {
        "git_blob_sha": "b7509f15718e620d5508040e84c456c9ce96618f",
        "path": "include/linux/bits.h",
        "purpose": "Includes vdso/bits.h for BIT definition.",
        "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
      },
      {
        "git_blob_sha": "388b212088ea6a38383918d9d46b82321b11c3d3",
        "path": "include/vdso/bits.h",
        "purpose": "BIT(nr) is UL(1) shifted by nr.",
        "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
      },
      {
        "git_blob_sha": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
        "path": "include/vdso/const.h",
        "purpose": "UL aliases _UL for typed unsigned-long constants.",
        "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
      },
      {
        "git_blob_sha": "565f309b9df8b158b8c5f91ccec25b55e957480d",
        "path": "include/uapi/linux/const.h",
        "purpose": "C unsigned-long literal suffix construction.",
        "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
      }
    ],
    "repository": "gregkh/linux"
  },
  "machine_argument_words": 1,
  "memory_roots": [],
  "metadata": {
    "expected_contract_word": 0,
    "expected_section_bytes": 352,
    "imports": [],
    "magic": "HIALNK01",
    "qualification": "Expected descriptor only; no object has been compiled in this delivery.",
    "record_count": 1,
    "record_stride": 320,
    "reserved_fields_must_be_zero": true,
    "section": ".hia.abi",
    "version": 1
  },
  "numeric_contract": {
    "all_u64_inputs_have_a_numeric_result": true,
    "arithmetic_overflow_checks": false,
    "comparisons": "equality of u64 bit patterns",
    "flag_authentication": false,
    "flags_dereferenced": false,
    "integer_addition_or_shifts_in_source": false,
    "irrelevant_bit_count": 61,
    "irrelevant_bits_policy": "Ignored exactly as in the pinned mask; no known-flag, address, or encoding admission is added.",
    "relevant_bit_count": 3,
    "result_values": [
      0,
      1
    ],
    "unknown_bits_refused": false,
    "word_bits": 64
  },
  "parameters": [
    {
      "linux_value": "vm_flags_t flags (unsigned long in the scoped LP64 profile)",
      "name": "flags",
      "type": "u64"
    }
  ],
  "profile": "hepta.hia.program.link-scalar.v1",
  "qualification": {
    "full_linux_compatibility": false,
    "guest_executions": 0,
    "linker_invocations": 0,
    "native_compiler_invocations": 0,
    "native_libraries_loaded": 0,
    "python_ast_parser_executed": false,
    "python_author_executed": false,
    "runtime_activation": false,
    "source_interpreter_calls": 0,
    "status": "AUTHORED_SOURCE_ONLY_OFFLINE",
    "subject_entries_executed": 0
  },
  "result": "u64"
}
''')

COMMON_PROOF = json.loads(r'''
{
  "compiler_semantics_basis": {
    "bitwise_and_lines": [
      678,
      681
    ],
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "compiler_correctness_proved": false,
    "original_sources_executed": false,
    "repository": "TrillionniumFoundation/Hepta",
    "source": "tools/generate_hia_selfhost.py",
    "source_git_blob_sha": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "source_sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "typed_compare_lines": [
      621,
      653
    ],
    "wrapper_git_blob_sha": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "wrapper_source": "tools/hia_selfhost_exports.py"
  },
  "limitations": [
    "Python author --check and Python AST parsing have not run in the offline authoring session.",
    "No source interpreter, original compiler, linker, object, library mapping, native entry, guest or runtime path was executed.",
    "No native instruction, stack, full-call-chain or compiler-correctness proof is supplied.",
    "No authentication, ownership, lifetime, locking or snapshot coherence of current task/MM/VMA flags is supplied.",
    "No live total_vm/data_vm/exec_vm/stack_vm producer or VMA-event accounting is implemented.",
    "The exec/stack/data priority in vm_stat_account remains a separate transition; this component is not the final accounting category.",
    "The existing may_expand_vm record and all active brk/mmap paths remain unchanged."
  ],
  "method": "Direct substitution into the exact fixed HIA source and exhaustive mathematical projection onto three relevant flag bits. This is conditional source reasoning, not HIA execution, machine-code proof, or a native compiler qualification.",
  "native_compilations": 0,
  "native_libraries_loaded": 0,
  "premises": [
    "HIA u64 values denote 64-bit bit vectors; bit.and performs bitwise AND.",
    "HIA compare.eq on two u64 operands produces their boolean equality.",
    "HIA branch selects exactly one named zero-argument successor, const denotes its typed literal, and ret returns that literal.",
    "The pinned Linux vm_flags_t is unsigned long; the chosen ABI is x86_64 LP64, not x32/ILP32.",
    "CONFIG_STACK_GROWSUP is disabled in this explicit profile, so VM_STACK equals VM_GROWSDOWN, bit 8.",
    "This source-level claim does not establish that a caller's flags came from a live, stable or authorized VMA."
  ],
  "quantification": {
    "false_words": "16140901064495857664",
    "ignored_bits": 61,
    "input_words": "18446744073709551616",
    "relevant_projections": 8,
    "true_words": "2305843009213693952"
  },
  "reasoning": [
    "The mask contains exactly three bits. Every flags word has one and only one projection listed in the eight-row table.",
    "All 61 other bits disappear under bit.and; their values are unrestricted and are not validated.",
    "The expected pattern is one of the eight projections. Equality selects matched only for that pattern and other for the remaining seven.",
    "The matched block returns the u64 constant 1; the other block returns the u64 constant 0. Both paths terminate after seven source instructions.",
    "The Linux expression uses the same typed flags, the same OR-composed mask and the same expected flag. Its C boolean value is exactly the HIA numeric result.",
    "The native C bool register ABI is not inferred from the numeric relation; the proposed HIA entry returns a full u64.",
    "Neither predicate examines VM_SHADOW_STACK. Their values therefore do not depend on enabling that separate flag, although vm_stat_account's stack branch does."
  ],
  "runtime_activation": false,
  "scope": "For every u64 input, the source returns the numeric boolean of the pinned Linux predicate under the explicit x86_64 LP64 downward-stack profile.",
  "source_interpreter_calls": 0,
  "source_structure": {
    "blocks": 3,
    "borrowed_views": 0,
    "calls": 0,
    "effects": [],
    "functions": 1,
    "imports": 0,
    "loops": 0,
    "maximum_source_path_instructions": 7,
    "memory_operations": 0,
    "terminators": 3,
    "total_instructions": 9,
    "value_instructions": 6
  },
  "subject_entries_executed": 0
}
''')

INPUT_MANIFEST = json.loads(r'''
{
  "actual_runtime_dot_config_included": false,
  "files": [
    {
      "bytes": 27806,
      "git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b",
      "path": "mm/vma.h",
      "purpose": "Exact is_exec_mapping, is_data_mapping, and adjacent is_stack_mapping predicates.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "3ec00c6d083d7968d23a5e7801953e161feb3d679c78f74598a7ce3b5c1bac8b",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/vma.h"
    },
    {
      "bytes": 172434,
      "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
      "path": "include/linux/mm.h",
      "purpose": "VM flag bit numbers, CONFIG_STACK_GROWSUP branch, INIT_VM_FLAG, and shadow-stack alternatives.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm.h"
    },
    {
      "bytes": 65335,
      "git_blob_sha": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf",
      "path": "include/linux/mm_types.h",
      "purpose": "vm_flags_t is unsigned long; live MM counter types.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "3f3687985aff94dfa0301edc45158905d13944bed310f3697e65ed61848f0e99",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm_types.h"
    },
    {
      "bytes": 321,
      "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "path": "arch/x86/include/uapi/asm/bitsperlong.h",
      "purpose": "LP64 unsigned-long width, explicitly excluding __ILP32__.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h"
    },
    {
      "bytes": 105882,
      "git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
      "path": "arch/x86/Kconfig",
      "purpose": "x86 architecture context and configurable X86_USER_SHADOW_STACK; not an actual build .config.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/Kconfig"
    },
    {
      "bytes": 9949,
      "git_blob_sha": "d3afac2f0d9be9ed99407373dd8281067465d890",
      "path": "arch/parisc/Kconfig",
      "purpose": "Explicit alternative architecture with STACK_GROWSUP=y; excluded profile.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "734e2323f351c60d72ee2d23cc63c046296123019d1399c41b917d8728d1cc22",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/parisc/Kconfig"
    },
    {
      "bytes": 51299,
      "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
      "path": "mm/mmap.c",
      "purpose": "vm_stat_account uses exec, then stack, then data; may_expand_vm separately consumes the data predicate.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/mmap.c"
    },
    {
      "bytes": 2901,
      "git_blob_sha": "b7509f15718e620d5508040e84c456c9ce96618f",
      "path": "include/linux/bits.h",
      "purpose": "Includes vdso/bits.h for BIT definition.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/bits.h"
    },
    {
      "bytes": 209,
      "git_blob_sha": "388b212088ea6a38383918d9d46b82321b11c3d3",
      "path": "include/vdso/bits.h",
      "purpose": "BIT(nr) is UL(1) shifted by nr.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/bits.h"
    },
    {
      "bytes": 196,
      "git_blob_sha": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
      "path": "include/vdso/const.h",
      "purpose": "UL aliases _UL for typed unsigned-long constants.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/const.h"
    },
    {
      "bytes": 2185,
      "git_blob_sha": "565f309b9df8b158b8c5f91ccec25b55e957480d",
      "path": "include/uapi/linux/const.h",
      "purpose": "C unsigned-long literal suffix construction.",
      "ref": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "repository": "gregkh/linux",
      "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/uapi/linux/const.h"
    },
    {
      "bytes": 86483,
      "git_blob_sha": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "path": "tools/generate_hia_selfhost.py",
      "purpose": "Pinned original source for const, u64 bit.and, compare.eq, branch and return lowering; not executed.",
      "ref": "f33d8da316de8fdf27b504371f1a5310997ff548",
      "repository": "TrillionniumFoundation/Hepta",
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py"
    },
    {
      "bytes": 6932,
      "git_blob_sha": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
      "path": "tools/hia_selfhost_exports.py",
      "purpose": "Pinned original scalar export-wrapper source; not executed.",
      "ref": "f33d8da316de8fdf27b504371f1a5310997ff548",
      "repository": "TrillionniumFoundation/Hepta",
      "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/hia_selfhost_exports.py"
    },
    {
      "bytes": 2379,
      "git_blob_sha": "2dc048e20e4c208c0eccb1bf280792bbc342ef08",
      "path": "compatibility/hia-link-scalar-toolchain-lock.json",
      "purpose": "Unchanged original scalar compiler profile, native image digest, and metadata limits.",
      "ref": "265ae5385cd872f32cedff0ce03febc9c52c0b28",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/heptakernel/compatibility/hia-link-scalar-toolchain-lock.json"
    },
    {
      "bytes": 939,
      "git_blob_sha": "4c1644ffc0dea50761d194ef644d7aef083ef14c",
      "path": "src/linux_mmap_hint.hepta",
      "purpose": "Existing scalar HIA bit.and, const, branch, and u64 return spelling.",
      "ref": "265ae5385cd872f32cedff0ce03febc9c52c0b28",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/heptakernel/src/linux_mmap_hint.hepta"
    },
    {
      "bytes": 1020,
      "git_blob_sha": "cf52520d9009ef40ffa6ebae8b4021a3a642f270",
      "path": "src/linux_data_rlimit.hepta",
      "purpose": "Existing scalar HIA effects() and branch/constant-return form.",
      "ref": "265ae5385cd872f32cedff0ce03febc9c52c0b28",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/heptakernel/src/linux_data_rlimit.hepta"
    },
    {
      "bytes": 1860,
      "git_blob_sha": "9f4291f389b4ef43ab6adf2f95141641c8c5fd92",
      "path": "src/linux_mlock_future.hepta",
      "purpose": "Existing typed u64 compare.eq and branch spelling; no model or compiler invocation.",
      "ref": "265ae5385cd872f32cedff0ce03febc9c52c0b28",
      "repository": "TrillionniumFoundation/HeptaKernel",
      "sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809",
      "snapshot_path": "validation/linux-vm-mapping-class-source-8180/inputs/heptakernel/src/linux_mlock_future.hepta"
    }
  ],
  "input_bytes": 538130,
  "input_count": 17,
  "input_sources_executed": false,
  "schema": "heptakernel.linux-vm-mapping-class-inputs.v1",
  "scope": "Source definitions and explicit architecture/profile premises only; no execution or compiler result.",
  "source_fetch_method": "GitHub fetch_file at exact immutable repository commits; full returned UTF-8 bytes retained without rewriting.",
  "status": "PINNED_SOURCE_BYTES_RETRIEVED_AND_HASHED"
}
''')

EXPECTED_OUTPUTS = json.loads(r'''
[
  {
    "bytes": 556,
    "git_blob_sha": "56e752e1c854af541b8b8b32c72fe4201ca36f2b",
    "path": "src/linux_is_data_mapping.hepta",
    "sha256": "0035958517dbc1456240abb30e64b2ef2fd1fbfc4d19223605539300308ce9bd"
  },
  {
    "bytes": 7959,
    "git_blob_sha": "483fcf245c474b732e6cf3868c88d92e51351df8",
    "path": "compatibility/linux-is-data-mapping-abi.json",
    "sha256": "c66a2175104b0aa4b080c2a67b7ca30a8b4af71417c6bf9b802b7d1a7a0d3280"
  },
  {
    "bytes": 6768,
    "git_blob_sha": "a66ea7ad62dc7d7e8c82b79b83c18237871a2570",
    "path": "compatibility/linux-is-data-mapping-static-proof.json",
    "sha256": "4ed623dd98451480f20ed3c2fd3dd18ef097e66a69de4730d443b1b4f6ddddf7"
  },
  {
    "bytes": 556,
    "git_blob_sha": "021beac506326b19fb8aad18e655533b4a21ac70",
    "path": "src/linux_is_exec_mapping.hepta",
    "sha256": "84a6244487c4e2f8be5f535cae4102093779e8fa568128abbd462607c08e401f"
  },
  {
    "bytes": 7952,
    "git_blob_sha": "16cd7edee65ce313240bdccae214443130993ef6",
    "path": "compatibility/linux-is-exec-mapping-abi.json",
    "sha256": "5eb3192a1142353b1abff3a36f191cb0b32773487dd45e67f3eb736102a504bf"
  },
  {
    "bytes": 6764,
    "git_blob_sha": "4eab540deba6dd40c722f7e8eb03fd636ea4c223",
    "path": "compatibility/linux-is-exec-mapping-static-proof.json",
    "sha256": "d9d416d295a502c2d1e9e93b77b65f13d9f1547193eab7bb54909191a178ef22"
  },
  {
    "bytes": 7728,
    "git_blob_sha": "c7ce54a6b61c286b2666abff2dc21d992560ad13",
    "path": "docs/linux-vm-mapping-class.md",
    "sha256": "edd4c67b90b4ebc111b979a89416a81f28caa1516491f3b796ce203bedd4d278"
  },
  {
    "bytes": 9468,
    "git_blob_sha": "0044d3f4d4faf5ca0c8ff71d3e9f8017bf2f325e",
    "path": "validation/linux-vm-mapping-class-source-8180/input-manifest.json",
    "sha256": "803dfa788350c24df067271d86621ec14b345b1b7bc727cf4c4133949ae0fb93"
  }
]
''')

DOCUMENT = r'''# Linux VM mapping classification: two scalar source components

These two inactive HIA sources implement the exact numeric predicates
`is_data_mapping` and `is_exec_mapping` from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Each accepts one `u64` flag word and returns a `u64` value of zero or one.
Neither source reads a VMA, touches an MM record, updates a counter, or changes a
runtime route.

This delivery was authored while the executor was offline. The actual work was
pinned-source retrieval, complete-byte hashing, canonical text checks, and
integer reasoning about the masks. The Python author, Python AST parser, HIA
source interpreter, original compiler, linker, native entries, libraries, and
guests were not run. Expected object metadata is a future check, not observed
object evidence.

## Exact profile and relation

The explicit profile is x86-64 LP64 with `CONFIG_STACK_GROWSUP=n`. It excludes
x32/ILP32 and upward-growing stacks. It does not infer a running kernel's build
configuration. The predicates use no page-size value.

| Linux flag | Bit | Numeric value |
| --- | ---: | ---: |
| `VM_WRITE` | 1 | 2 |
| `VM_EXEC` | 2 | 4 |
| `VM_SHARED` | 3 | 8 |
| `VM_GROWSDOWN`, also `VM_STACK` in this profile | 8 | 256 |

The pinned definitions are in
[mm/vma.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/vma.h).
The bit numbers, typed flag construction, and stack-direction branch are in
[include/linux/mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h).
`vm_flags_t` is an unsigned long in
[include/linux/mm_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h);
the width premise is fixed by
[x86 bitsperlong.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h).

| Export | Exact numeric relation | True condition |
| --- | --- | --- |
| `native_linux_is_data_mapping(flags)` | `u64((flags & 266) == 2)` | WRITE set; SHARED and GROWSDOWN clear |
| `native_linux_is_exec_mapping(flags)` | `u64((flags & 262) == 4)` | EXEC set; WRITE and GROWSDOWN clear |

Every other bit is ignored, including bits unknown to the scoped Linux flag
definitions. No known-flag whitelist, address check, capability check, alignment
check, or extra refusal is introduced. For example, WRITE|EXEC is a data
mapping according to the first predicate; EXEC|SHARED is an executable mapping
according to the second predicate. Adding bit 63 preserves either result.
The return relation is numeric conversion of C's boolean to zero or one in
a full `u64`; it does not assert that a native C `_Bool` return register ABI is
identical to the proposed HIA scalar ABI.

## Source and ABI

The source files are
`src/linux_is_data_mapping.hepta` and
`src/linux_is_exec_mapping.hepta`.
They deliberately remain separate single-export components. Each uses the
unchanged `hepta.hia.program.link-scalar.v1` profile and only `const`,
`bit.and`, `compare.eq`, `branch`, and `ret`.

Each component has one function, three blocks, six value instructions, and
three terminators. Both terminating paths contain seven instructions. There
are no loops, calls, imports, memory roots, loads, stores, borrowed views, or
declared effects. The one `u64` argument consumes one public machine word,
within the original six-word limit.

The future native descriptor is one 320-byte export record in a 352-byte
`.hia.abi` section: `HIALNK01`, version 1, kind 2, arity 1, `u64` parameter
and result, zero effects, and zero imported call sites. This remains an
expectation until the exact original scalar compiler is run and its complete
object is verified. No compiler, profile, allowlist, prelink gate, or lock was
changed by this delivery.

The pinned compiler lock remains
`compatibility/hia-link-scalar-toolchain-lock.json`, Git blob
`2dc048e20e4c208c0eccb1bf280792bbc342ef08`, with compiler SHA256
`399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936`.
The saved original lowering and wrapper sources are explanatory inputs and
were not executed.

## Conditional source relation

Each mask contains exactly three bits. Its eight possible projections
exhaust the relevant values for every one of the 2^64 input words. Exactly
one projection equals the expected pattern. The other 61 bits do not reach
the comparison.

The matched branch returns the typed constant one, and the other branch
returns zero. The two branches are disjoint, exhaustive, and terminating.
This gives the pinned Linux numeric relation conditional on the stated HIA
bitwise, equality, branch, constant, and return semantics. The two proof JSON
files retain the complete eight-row projections, instruction counts, exact
source and ABI hashes, premises, and limits. They are not a proof of an
unobserved compiler or emitted machine bytes.

The source author is `tools/author_linux_vm_mapping_class.py`. It describes a
deterministic reproduction of both sources, both ABIs, both conditional
proofs, this document, and the input manifest. Its future check mode compares
complete bytes and rereads all input identities. The author has not run in
this offline delivery, so neither reproduction success nor Python syntax
admission is claimed here.

## Relationship to MM accounting

The existing `linux_may_expand_vm` component accepts a supplied
`is_data_mapping` boolean. The new data predicate implements the missing
flag-to-boolean numeric relation for a future caller. The existing 64-byte
record, its ABI, all default routes, and current brk/mmap providers are
unchanged. A caller still must obtain the correct current VMA flags under the
proper lifetime and locking rules.

The pinned
[vm_stat_account implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c)
updates total_vm and then chooses exec, otherwise stack, otherwise data.
Its stack predicate also considers `VM_SHADOW_STACK`. In x86 builds that
enable `CONFIG_X86_USER_SHADOW_STACK`, that flag uses bit 37; when disabled,
`VM_SHADOW_STACK` is zero. These two classifiers do not inspect that bit,
but a complete accounting transition must preserve it and the branch
priority. A true data predicate by itself therefore does not certify that
the accounting code reaches the data branch.

No `vm_stat_account` transition is implemented in this batch. Its future
numeric snapshot must first fix the actual shadow-stack configuration.
For LP64 unsigned counters and a signed-long page delta, Linux's usual
arithmetic conversions imply addition modulo 2^64, including negative
deltas represented by their two's-complement bits; adding saturation or
underflow refusals would change the relation. Such a serialized numeric
transition would still not supply Linux's live WRITE_ONCE operation,
authoritative VMA events, initialization, commit/rollback behavior, MM guard,
or authentic task/MM identity.

## Retained evidence

`validation/linux-vm-mapping-class-source-8180/input-manifest.json`
binds 17 complete original files by repository, commit, original path,
retained path, byte count, SHA256, and Git blob identity. Original notices
remain in the retained input bytes. The input snapshot contains the exact
Linux definitions, configuration alternatives, scalar lock, existing HIA
examples, and original lowering/wrapper source.

The separate static source receipt records the actual text and integer
checks and explicitly records zero author, model, compiler, linker, native,
library, and guest execution. Later execution or compiler evidence, if
authorized and produced, must be separately attributed to its exact source
and tool bytes.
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


def input_binding(root: Path) -> tuple[list[dict[str, object]], dict[str, bytes]]:
    observed = []
    raw = {}
    for item in INPUT_MANIFEST["files"]:
        relative = item["snapshot_path"]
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


def make_source(spec: dict[str, object]) -> bytes:
    symbol = spec["export"]
    mask = spec["mask"]
    expected = spec["expected"]
    source = f"""hia-asm.v1 {PROFILE} selfhost_elf
exports({symbol})
fn {symbol}(flags:u64) -> (u64) effects() entry(begin)
block begin(flags:u64)
  classification_mask:u64 = const() {{"value":{mask}}}
  expected_bits:u64 = const() {{"value":{expected}}}
  relevant_bits:u64 = bit.and(flags,classification_mask)
  matches:bool = compare.eq(relevant_bits,expected_bits)
  branch matches matched() other()
block matched()
  one:u64 = const() {{"value":1}}
  ret(one)
block other()
  zero:u64 = const() {{"value":0}}
  ret(zero)
end
"""
    data = source.encode("ascii")
    require(identity(data)["sha256"] == spec["source_sha256"],
            "fixed source template changed: " + str(symbol))
    require(data.endswith(b"\n") and b"\r" not in data, "noncanonical source newline")
    require(all(line.strip() for line in data.splitlines()), "blank source line")
    require(all(line.rstrip() == line for line in data.splitlines()),
            "trailing source whitespace")
    return data


def source_structure(data: bytes, spec: dict[str, object]) -> dict[str, object]:
    # This is an exact-template source inventory, not an HIA interpreter/parser.
    require(data == make_source(spec), "source is not the fixed template")
    lines = data.decode("ascii").splitlines()
    statements = [line.strip() for line in lines if line.startswith("  ")]
    values = [line for line in statements if " = " in line]
    terminators = [line for line in statements if line.startswith(("branch ", "ret("))]
    require(len(values) == 6 and len(terminators) == 3, "instruction count")
    require(lines.count("  branch matches matched() other()") == 1, "branch shape")
    require(lines.count("  ret(one)") == 1 and lines.count("  ret(zero)") == 1,
            "return shape")
    require(sum(line.startswith("fn ") for line in lines) == 1, "function count")
    require(sum(line.startswith("block ") for line in lines) == 3, "block count")
    require(lines[-1] == "end", "function terminator")
    require(not any(word in data for word in
                    (b"imports(", b"call(", b"buffer.", b"load.", b"store.", b"borrow")),
            "unexpected call or memory form")
    return copy.deepcopy(COMMON_PROOF["source_structure"])


def make_abi(spec: dict[str, object], source: bytes) -> bytes:
    abi = copy.deepcopy(COMMON_ABI)
    abi.update({
        "schema": "heptakernel.linux-is-" + spec["key"] + "-mapping-abi.v1",
        "source": spec["source"],
        "source_sha256": identity(source)["sha256"],
        "exports": [spec["export"]],
    })
    abi["linux_basis"].update({
        "function": spec["linux_function"],
        "function_lines": spec["linux_lines"],
        "expression": spec["linux_expression"],
    })
    abi["numeric_contract"].update({
        "mask_u64_decimal": str(spec["mask"]),
        "mask_u64_hex": hex(spec["mask"]),
        "expected_u64_decimal": str(spec["expected"]),
        "mask_flags": spec["mask_names"],
        "relevant_bit_positions": spec["bits"],
        "result_is_one_iff": spec["bit_condition"],
    })
    abi["metadata"]["exports"] = [{
        "kind": 2,
        "name": spec["export"],
        "parameters": ["u64"],
        "result": "u64",
        "effects": 0,
        "call_sites": 0,
    }]
    return canonical_json(abi)


def make_proof(spec: dict[str, object], source: bytes, abi: bytes) -> bytes:
    table = []
    for choice in range(8):
        projected = sum(((choice >> index) & 1) << bit
                        for index, bit in enumerate(spec["bits"]))
        table.append({
            "projection_u64_decimal": str(projected),
            "source_branch": "matched" if projected == spec["expected"] else "other",
            "numeric_result": 1 if projected == spec["expected"] else 0,
        })
    table.sort(key=lambda row: int(row["projection_u64_decimal"]))
    proof = copy.deepcopy(COMMON_PROOF)
    proof.update({
        "schema": "heptakernel.linux-is-" + spec["key"] + "-mapping-static-proof.v1",
        "source": spec["source"],
        "source_sha256": identity(source)["sha256"],
        "abi": spec["abi"],
        "abi_sha256": identity(abi)["sha256"],
        "linux_basis": {
            "repository": "gregkh/linux",
            "commit": LINUX_COMMIT,
            "path": "mm/vma.h",
            "git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b",
            "lines": spec["linux_lines"],
            "expression": spec["linux_expression"],
        },
        "definitions": {
            "MASK": str(spec["mask"]),
            "EXPECTED": str(spec["expected"]),
            "P": "flags & MASK",
        },
        "cases": [
            {
                "condition": "P == EXPECTED",
                "source_path": ["begin", "matched"],
                "source_result": 1,
                "linux_numeric_result": 1,
                "source_path_instructions": 7,
            },
            {
                "condition": "P != EXPECTED",
                "source_path": ["begin", "other"],
                "source_result": 0,
                "linux_numeric_result": 0,
                "source_path_instructions": 7,
            },
        ],
        "projection_table": table,
        "source_substitutions": [
            {"source_value": "classification_mask", "formula": "MASK"},
            {"source_value": "expected_bits", "formula": "EXPECTED"},
            {"source_value": "relevant_bits", "formula": "P = flags & MASK"},
            {"source_value": "matches", "formula": "P == EXPECTED"},
            {"source_value": "one", "formula": "u64(1)"},
            {"source_value": "zero", "formula": "u64(0)"},
        ],
    })
    require(sum(row["numeric_result"] for row in table) == 1, "projection true count")
    return canonical_json(proof)


def compose() -> dict[str, bytes]:
    outputs = {}
    for spec in SPECS:
        source = make_source(spec)
        source_structure(source, spec)
        abi = make_abi(spec, source)
        proof = make_proof(spec, source, abi)
        outputs[spec["source"]] = source
        outputs[spec["abi"]] = abi
        outputs[spec["proof"]] = proof
    outputs[DOC_PATH] = DOCUMENT.encode("ascii")
    outputs[INPUT_MANIFEST_PATH] = canonical_json(INPUT_MANIFEST)
    expected = {item["path"]: item for item in EXPECTED_OUTPUTS}
    require(set(outputs) == set(expected), "generated file set mismatch")
    for path, data in outputs.items():
        got = identity(data)
        require(all(got[key] == expected[path][key] for key in got),
                "generated identity mismatch: " + path)
    return outputs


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
        outputs = compose()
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
            "schema": "heptakernel.linux-vm-mapping-class-author.v1",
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
            "schema": "heptakernel.linux-vm-mapping-class-author.v1",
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
