#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded Linux future-mlock scalar relation; never execute HIA."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = "src/linux_mlock_future.hepta"
ABI_PATH = "compatibility/linux-mlock-future-abi.json"
PROOF_PATH = "compatibility/linux-mlock-future-static-proof.json"
DOCUMENT_PATH = "docs/linux-mlock-future.md"
SOURCE_SHA256 = "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809"
SOURCE = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_linux_mlock_future_ok)
fn native_linux_mlock_future_ok(is_vma_locked:u64,cap_ipc_lock:u64,bytes:u64,locked_vm_pages:u64,memlock_soft_bytes:u64) -> (u64) effects(trap) entry(begin)
block begin(is_vma_locked:u64,cap_ipc_lock:u64,bytes:u64,locked_vm_pages:u64,memlock_soft_bytes:u64)
  encoding_one:u64 = const() {"value":1}
  locked_is_boolean:bool = compare.le(is_vma_locked,encoding_one)
  cap_is_boolean:bool = compare.le(cap_ipc_lock,encoding_one)
  encoding_valid:bool = bool.and(locked_is_boolean,cap_is_boolean)
  branch encoding_valid locked_state(is_vma_locked,cap_ipc_lock,bytes,locked_vm_pages,memlock_soft_bytes) denied()
block locked_state(checked_locked:u64,checked_cap:u64,checked_bytes:u64,checked_pages:u64,checked_limit:u64)
  locked_zero:u64 = const() {"value":0}
  is_unlocked:bool = compare.eq(checked_locked,locked_zero)
  branch is_unlocked allowed() capability(checked_cap,checked_bytes,checked_pages,checked_limit)
block capability(locked_cap:u64,locked_bytes:u64,locked_pages:u64,locked_limit:u64)
  cap_one:u64 = const() {"value":1}
  cap_permitted:bool = compare.eq(locked_cap,cap_one)
  branch cap_permitted allowed() budget(locked_bytes,locked_pages,locked_limit)
block budget(budget_bytes:u64,budget_locked_pages:u64,budget_limit_bytes:u64)
  page_shift:u64 = const() {"value":12}
  requested_pages:u64 = int.shr.checked(budget_bytes,page_shift)
  total_locked_pages:u64 = int.add.wrap(requested_pages,budget_locked_pages)
  limit_pages:u64 = int.shr.checked(budget_limit_bytes,page_shift)
  within_limit:bool = compare.le(total_locked_pages,limit_pages)
  branch within_limit allowed() denied()
block allowed()
  allowed_result:u64 = const() {"value":1}
  ret(allowed_result)
block denied()
  denied_result:u64 = const() {"value":0}
  ret(denied_result)
end
'''
PINNED = json.loads(r'''[
  {
    "path": "compatibility/hia-link-scalar-toolchain-lock.json",
    "bytes": 2379,
    "sha256": "ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb",
    "git_blob": "2dc048e20e4c208c0eccb1bf280792bbc342ef08"
  },
  {
    "path": "compatibility/linux-source-lock.json",
    "bytes": 2595,
    "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27",
    "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89"
  },
  {
    "path": "tools/hia_link_scalar_overlay.py",
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  {
    "path": "docs/native-hia-scalar-link.md",
    "bytes": 15932,
    "sha256": "c214cab74b7c76e5d182879f92f5c60a8f998e53f200baae86eb4e8f1db1ed1f",
    "git_blob": "740b1343364c1261042d190feb98a0c408fc9d3f"
  }
]''')
ABI_TEMPLATE = r'''{
  "schema": "heptakernel.linux-mlock-future-abi.v1",
  "profile": "hepta.hia.program.link-scalar.v1",
  "source": "src/linux_mlock_future.hepta",
  "source_sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809",
  "exports": [
    "native_linux_mlock_future_ok"
  ],
  "parameters": [
    {
      "name": "is_vma_locked",
      "type": "u64",
      "linux_value": "caller-authenticated bool is_vma_locked, encoded as 0 or 1",
      "units": "boolean_fact"
    },
    {
      "name": "cap_ipc_lock",
      "type": "u64",
      "linux_value": "caller-authenticated result of capable(CAP_IPC_LOCK), encoded as 0 or 1",
      "units": "boolean_fact"
    },
    {
      "name": "bytes",
      "type": "u64",
      "linux_value": "unsigned long bytes",
      "units": "bytes"
    },
    {
      "name": "locked_vm_pages",
      "type": "u64",
      "linux_value": "mm->locked_vm (unsigned long)",
      "units": "pages"
    },
    {
      "name": "memlock_soft_bytes",
      "type": "u64",
      "linux_value": "rlimit(RLIMIT_MEMLOCK), the current process soft limit",
      "units": "bytes"
    }
  ],
  "result": "u64",
  "effects": [
    "trap"
  ],
  "machine_argument_words": 5,
  "memory_roots": [],
  "imports": [],
  "calling_convention": {
    "target": "ELF64 x86-64 SysV scalar",
    "arguments": [
      "rdi",
      "rsi",
      "rdx",
      "rcx",
      "r8"
    ],
    "result": "rax",
    "architecture_scope": "x86_64 LP64, PAGE_SHIFT=12; not x32/ILP32 or a different base page size",
    "result_meaning": "Full-width numeric Boolean decision: 0 refuses, 1 permits this isolated check only.",
    "c_bool_abi_identity_claimed": false,
    "linux_errno_result": false
  },
  "boolean_fact_contract": {
    "canonical_values": [
      0,
      1
    ],
    "noncanonical_result": 0,
    "encoding_validation_authenticates_permission": false,
    "encoding_validation_authenticates_vma_state": false,
    "authority_required_before_use": true,
    "no_capability_call_or_flag_load": true,
    "unlocked_shortcut_does_not_use_capability_result": true,
    "canonical_capability_encoding_required_even_if_unlocked": true
  },
  "numeric_contract": {
    "word_bits": 64,
    "page_shift": 12,
    "page_bytes": 4096,
    "arithmetic": "unsigned addition modulo 2^64",
    "comparisons": "unsigned",
    "requested_pages": "bytes >> 12",
    "locked_total": "((bytes >> 12) + locked_vm_pages) mod 2^64",
    "limit_pages": "memlock_soft_bytes >> 12",
    "budget_test": "locked_total <= limit_pages",
    "equality_allowed": true,
    "shift_before_add": true,
    "round_up": false,
    "overflow_refusal": false,
    "saturation": false,
    "infinity_shortcut": false,
    "infinity_u64_decimal": "18446744073709551615",
    "infinity_after_shift_u64_decimal": "4503599627370495",
    "invalid_fact_encoding_is_additional_transport_refusal": true
  },
  "checked_shift_contract": {
    "operation": "int.shr.checked",
    "declared_effect": "trap",
    "effect_bit": 8,
    "count": 2,
    "operand_type": "u64",
    "direction": "logical right",
    "fixed_count": 12,
    "width": 64,
    "fixed_count_is_below_width": true,
    "trap_unreachable_under_declared_source_semantics": true,
    "native_trap_behavior_qualified": false
  },
  "decision_order": [
    "reject noncanonical Boolean encodings with 0",
    "if is_vma_locked == 0 return 1",
    "if cap_ipc_lock == 1 return 1",
    "shift bytes right by 12",
    "add locked_vm_pages modulo 2^64",
    "shift memlock_soft_bytes right by 12",
    "return 1 exactly when the unsigned total is <= the unsigned limit"
  ],
  "source_inputs": [
    {
      "path": "compatibility/hia-link-scalar-toolchain-lock.json",
      "bytes": 2379,
      "sha256": "ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb",
      "git_blob": "2dc048e20e4c208c0eccb1bf280792bbc342ef08"
    },
    {
      "path": "compatibility/linux-source-lock.json",
      "bytes": 2595,
      "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27",
      "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89"
    },
    {
      "path": "tools/hia_link_scalar_overlay.py",
      "bytes": 17992,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
    },
    {
      "path": "docs/native-hia-scalar-link.md",
      "bytes": 15932,
      "sha256": "c214cab74b7c76e5d182879f92f5c60a8f998e53f200baae86eb4e8f1db1ed1f",
      "git_blob": "740b1343364c1261042d190feb98a0c408fc9d3f"
    }
  ],
  "qualification": {
    "status": "AUTHORED_SOURCE_ONLY",
    "native_compilation": false,
    "native_entries_executed": 0,
    "native_prelink_entries_executed": 0,
    "native_libraries_loaded": 0,
    "guest_executions": 0,
    "linux_reference_executions": 0,
    "runtime_activation": false,
    "capability_authentication_performed": false,
    "vm_locked_authentication_performed": false,
    "process_identity_authenticated": false,
    "resource_limit_owner_implemented": false,
    "mm_owner_implemented": false,
    "concurrent_snapshot_qualified": false,
    "check_brk_limits_implemented": false,
    "get_unmapped_area_implemented": false,
    "locked_vm_accounting_updated": false,
    "page_population_performed": false,
    "physical_effects_qualified": false,
    "full_runtime_stack_qualified": false,
    "syscall_12_qualified": false,
    "full_hia_rewrite_complete": false,
    "full_linux_acceptance": "HOLD"
  },
  "future_call_contract": {
    "linux_source": "mm/mmap.c",
    "check_brk_limits_lines": [
      103,
      115
    ],
    "growth_call_lines": [
      182,
      183
    ],
    "helper_lines": [
      231,
      246
    ],
    "actual_linux_signature": "bool mlock_future_ok(const struct mm_struct *mm, bool is_vma_locked, unsigned long bytes)",
    "call_sequence": [
      "capture mm and is_def_locked from def_vma_flags",
      "perform get_unmapped_area(NULL, addr, len, 0, MAP_FIXED)",
      "return any mapped-area error before the mlock check",
      "invoke mlock_future_ok(mm, is_def_locked, len)",
      "convert the Boolean result to 0 or -EAGAIN in check_brk_limits"
    ],
    "enclosing_brk_behavior": "The raw brk syscall routes a nonzero check_brk_limits result to its existing failure path; this component does not return a break address or install a mapping.",
    "facts_custody": "The caller supplies authenticated capability and VMA state facts plus a stable, same-operation mm locked-page count and current-process RLIMIT_MEMLOCK soft byte limit. A 0/1 value alone is not authority.",
    "no_runtime_route": true
  },
  "metadata": {
    "section": ".hia.abi",
    "magic": "HIALNK01",
    "version": 1,
    "record_count": 1,
    "record_stride": 320,
    "expected_section_bytes": 352,
    "imports": [],
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_mlock_future_ok",
        "parameters": [
          "u64",
          "u64",
          "u64",
          "u64",
          "u64"
        ],
        "result": "u64",
        "effects": 8,
        "call_sites": 0
      }
    ],
    "status": "EXPECTED_FROM_RELEASED_CONTRACT_NOT_OBSERVED"
  },
  "linux_basis": {
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "function": "mlock_future_ok",
    "files": [
      {
        "path": "mm/mmap.c",
        "bytes": 51299,
        "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb",
        "git_blob": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77"
      },
      {
        "path": "include/linux/mm_types.h",
        "bytes": 65335,
        "sha256": "3f3687985aff94dfa0301edc45158905d13944bed310f3697e65ed61848f0e99",
        "git_blob": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf"
      },
      {
        "path": "include/linux/sched/signal.h",
        "bytes": 22597,
        "sha256": "c578b619167db857516b69950debfa0191ad34a8c55638c5cab7a6423c0724ef",
        "git_blob": "bfb84f025b67719bac12a8dda018f557f313b3aa"
      },
      {
        "path": "include/uapi/asm-generic/resource.h",
        "bytes": 1887,
        "sha256": "ff487485f1e1b56fa1f4199272288f9984956b9f6b33e56a88544bf87093284d",
        "git_blob": "f12db7a0da643b6488391c955644b8321a707358"
      },
      {
        "path": "include/uapi/linux/capability.h",
        "bytes": 13673,
        "sha256": "f1fd0b53a4c6236fd172fcc8544d98ecaa73f5a6d6ba808892c14077bed125b4",
        "git_blob": "06f206faee0415bdc3c575d39f6d6da915b52f13"
      },
      {
        "path": "arch/x86/include/uapi/asm/bitsperlong.h",
        "bytes": 321,
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
        "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
      },
      {
        "path": "arch/x86/include/asm/page_types.h",
        "bytes": 2007,
        "sha256": "7bec65914fd4050a4d8b76bab92026ef1bd8d7debdb200d486ef6ea601229c89",
        "git_blob": "3e0801a0f7823b971a535efe56663d4bfef99f20"
      },
      {
        "path": "include/vdso/page.h",
        "bytes": 814,
        "sha256": "fa583d2a3e6097cc91c569552d971e5320f775feeeda99fb11bb9a664a014596",
        "git_blob": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f"
      },
      {
        "path": "arch/x86/Kconfig",
        "bytes": 105882,
        "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
        "git_blob": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63"
      },
      {
        "path": "arch/Kconfig",
        "bytes": 57217,
        "sha256": "5c944f4b65d67890941c1b1c61fcc65fb0d8f3c97a0978bca979ee7fde0eadd6",
        "git_blob": "45c65777236231a11cb1f6f306281d40f4d9c36b"
      }
    ],
    "rlimit_memlock_index": 8,
    "cap_ipc_lock_number": 14
  },
  "compiler_contract": {
    "lock": "compatibility/hia-link-scalar-toolchain-lock.json",
    "lock_git_blob_sha": "2dc048e20e4c208c0eccb1bf280792bbc342ef08",
    "compiler_sha256": "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936",
    "compiler_source_sha256": "5f0ad3e98b3587ee8ffd95886f0c8daea1e84081025aa086e96f159c04d52bf7",
    "maximum_scalar_parameters": 6,
    "core_authoring_commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "compiler_or_lock_modified": false,
    "source_semantics_files": [
      {
        "path": "tools/generate_hia_selfhost.py",
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      },
      {
        "path": "tools/hia_selfhost_effects.py",
        "bytes": 13948,
        "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
        "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      },
      {
        "path": "tools/hia_selfhost_exports.py",
        "bytes": 6932,
        "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
        "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      }
    ],
    "instruction_effect_basis": "int.shr.checked requires effect 8 in the pinned original effects table.",
    "scalar_overlay_effect_admission": "The frozen overlay refuses allocation bit 1; it does not refuse trap bit 8.",
    "source_expressibility_only": true
  }
}'''
PROOF_TEMPLATE = r'''{
  "schema": "heptakernel.linux-mlock-future-static-proof.v1",
  "source": "src/linux_mlock_future.hepta",
  "source_sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809",
  "abi": "compatibility/linux-mlock-future-abi.json",
  "scope": "Source-level numeric equivalence to the pinned helper for authenticated canonical Boolean facts, LP64 unsigned-long values, and PAGE_SHIFT=12.",
  "method": "Exact canonical source identity, a nonexecuting syntax/type/CFG walk, symbolic substitution, and exhaustive branch partition. No HIA evaluator, compiler, subject, machine-byte construction, or native execution.",
  "quantification": "For every pair of authenticated facts in {0,1} and every three u64 byte/page inputs. Other fact encodings receive the separately specified transport refusal 0.",
  "definitions": {
    "M": "2^64",
    "V": "is_vma_locked <= 1 and cap_ipc_lock <= 1 (unsigned)",
    "L": "is_vma_locked == 1",
    "C": "cap_ipc_lock == 1",
    "N": "floor(bytes / 4096)",
    "T": "(N + locked_vm_pages) mod M",
    "Q": "floor(memlock_soft_bytes / 4096)"
  },
  "source_substitutions": [
    {
      "source_value": "encoding_valid",
      "formula": "V"
    },
    {
      "source_value": "is_unlocked",
      "formula": "not L, under V"
    },
    {
      "source_value": "cap_permitted",
      "formula": "C, under V and L"
    },
    {
      "source_value": "requested_pages",
      "formula": "N"
    },
    {
      "source_value": "total_locked_pages",
      "formula": "T"
    },
    {
      "source_value": "limit_pages",
      "formula": "Q"
    },
    {
      "source_value": "within_limit",
      "formula": "T <= Q (unsigned)"
    }
  ],
  "cases": [
    {
      "condition": "not V",
      "source_path": [
        "begin",
        "denied"
      ],
      "source_result": "0",
      "linux_correspondence": "outside the authenticated Boolean transport domain; no Linux equivalence asserted",
      "source_path_instructions": 7
    },
    {
      "condition": "V and not L",
      "source_path": [
        "begin",
        "locked_state",
        "allowed"
      ],
      "source_result": "1",
      "linux_numeric_result": "true, without consulting the capability result or page budget",
      "source_path_instructions": 10
    },
    {
      "condition": "V and L and C",
      "source_path": [
        "begin",
        "locked_state",
        "capability",
        "allowed"
      ],
      "source_result": "1",
      "linux_numeric_result": "true, without consulting the page budget",
      "source_path_instructions": 13
    },
    {
      "condition": "V and L and not C and T <= Q",
      "source_path": [
        "begin",
        "locked_state",
        "capability",
        "budget",
        "allowed"
      ],
      "source_result": "1",
      "linux_numeric_result": "true",
      "source_path_instructions": 19
    },
    {
      "condition": "V and L and not C and T > Q",
      "source_path": [
        "begin",
        "locked_state",
        "capability",
        "budget",
        "denied"
      ],
      "source_result": "0",
      "linux_numeric_result": "false",
      "source_path_instructions": 19
    }
  ],
  "source_structure": {
    "functions": 1,
    "blocks": 6,
    "value_instructions": 15,
    "terminators": 6,
    "total_instructions": 21,
    "imports": 0,
    "calls": 0,
    "memory_operations": 0,
    "effects": [
      "trap"
    ],
    "maximum_source_path_instructions": 19
  },
  "compiler_semantics_basis": {
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "files": [
      {
        "path": "tools/generate_hia_selfhost.py",
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      },
      {
        "path": "tools/hia_selfhost_effects.py",
        "bytes": 13948,
        "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
        "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      },
      {
        "path": "tools/hia_selfhost_exports.py",
        "bytes": 6932,
        "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
        "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
        "repository": "TrillionniumFoundation/Hepta",
        "commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
      }
    ],
    "unsigned_compare_lines": [
      621,
      653
    ],
    "wrapping_add_lines": [
      654,
      670
    ],
    "checked_shift_lines": [
      693,
      712
    ],
    "effect_table": "tools/hia_selfhost_effects.py:10-14",
    "effect_coverage": "tools/hia_selfhost_effects.py:49-53",
    "scalar_overlay": "tools/hia_link_scalar_overlay.py:364-366"
  },
  "limitations": [
    "No proof of native compiler correctness, emitted object semantics, or native stack bounds.",
    "No authentication of capability, VMA lock state, process identity, or resource/MM ownership.",
    "No live read, permission check, synchronization, or update of locked_vm or RLIMIT_MEMLOCK.",
    "No get_unmapped_area, address-range search, VMA expansion, faulting, page population, or physical lock accounting.",
    "No check_brk_limits replacement, shared-VM route, syscall-12 qualification, or broader Linux qualification."
  ],
  "source_inputs": [
    {
      "path": "compatibility/hia-link-scalar-toolchain-lock.json",
      "bytes": 2379,
      "sha256": "ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb",
      "git_blob": "2dc048e20e4c208c0eccb1bf280792bbc342ef08"
    },
    {
      "path": "compatibility/linux-source-lock.json",
      "bytes": 2595,
      "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27",
      "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89"
    },
    {
      "path": "tools/hia_link_scalar_overlay.py",
      "bytes": 17992,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
    },
    {
      "path": "docs/native-hia-scalar-link.md",
      "bytes": 15932,
      "sha256": "c214cab74b7c76e5d182879f92f5c60a8f998e53f200baae86eb4e8f1db1ed1f",
      "git_blob": "740b1343364c1261042d190feb98a0c408fc9d3f"
    }
  ],
  "qualification": {
    "status": "AUTHORED_SOURCE_ONLY",
    "native_compilation": false,
    "native_entries_executed": 0,
    "native_prelink_entries_executed": 0,
    "native_libraries_loaded": 0,
    "guest_executions": 0,
    "linux_reference_executions": 0,
    "runtime_activation": false,
    "capability_authentication_performed": false,
    "vm_locked_authentication_performed": false,
    "process_identity_authenticated": false,
    "resource_limit_owner_implemented": false,
    "mm_owner_implemented": false,
    "concurrent_snapshot_qualified": false,
    "check_brk_limits_implemented": false,
    "get_unmapped_area_implemented": false,
    "locked_vm_accounting_updated": false,
    "page_population_performed": false,
    "physical_effects_qualified": false,
    "full_runtime_stack_qualified": false,
    "syscall_12_qualified": false,
    "full_hia_rewrite_complete": false,
    "full_linux_acceptance": "HOLD"
  },
  "native_compilations": 0,
  "subject_entries_executed": 0,
  "native_libraries_loaded": 0,
  "runtime_activation": false,
  "reasoning": [
    "Because both fact words are u64, comparing each with 1 accepts exactly the encodings 0 and 1. This proves shape only, not capability, process, or VMA provenance.",
    "The source branch partition is disjoint and exhaustive: noncanonical facts, unlocked, locked with capability, and locked without capability split by T<=Q versus T>Q.",
    "On canonical facts, the first two shortcuts match the original !is_vma_locked || capable(CAP_IPC_LOCK) relation. This component consumes a supplied result and does not perform the capability operation.",
    "The fixed original Linux types are unsigned long for bytes, locked_pages, limit_pages, and mm->locked_vm; unsigned long is 64 bits only under the stated LP64 architecture scope.",
    "For unsigned u64, a logical right shift by 12 equals floor division by 4096. The source applies that shift before adding the existing page count.",
    "The subsequent unsigned addition wraps modulo 2^64 in both the pinned C expression and int.add.wrap. No nonoverflow premise, saturation, or overflow refusal is introduced.",
    "The soft byte limit is shifted down independently. Equality is admitted and fractional pages are truncated, not rounded upward.",
    "UINT64_MAX is shifted to 2^52-1 and compared normally. There is no separate infinity shortcut.",
    "Both checked shift operands are the same literal u64 12, and 0<=12<64. Thus the shift-count trap condition is unreachable in the declared source semantics, while the required trap effect remains declared.",
    "Every structural path reaches a return and there are no loops, calls, imports, memory roots, loads, stores, ownership operations, or privileged operations."
  ]
}'''
DOCUMENT = r'''# Linux future-memory-lock decision

This source-only component expresses the numeric decision of the pinned Linux
`mlock_future_ok` helper for x86-64 LP64 and 4 KiB base pages. It accepts five
scalar values and returns a full-width numeric Boolean. It does not inspect a
task, invoke a capability check, obtain a VMA flag, change a mapping, update
locked-page accounting, or lock physical memory.

## Fixed interface

```text
native_linux_mlock_future_ok(
    is_vma_locked: u64,
    cap_ipc_lock: u64,
    bytes: u64,
    locked_vm_pages: u64,
    memlock_soft_bytes: u64
) -> u64
```

| Argument | Meaning | Unit and source obligation |
| --- | --- | --- |
| `is_vma_locked` | Already authenticated Linux `is_vma_locked` fact | Boolean encoded as 0 or 1 |
| `cap_ipc_lock` | Already authenticated result of `capable(CAP_IPC_LOCK)` | Boolean encoded as 0 or 1 |
| `bytes` | Proposed increase passed to the helper | Unsigned byte count |
| `locked_vm_pages` | Snapshot of the matching `mm->locked_vm` | Unsigned page count |
| `memlock_soft_bytes` | Current-process `rlimit(RLIMIT_MEMLOCK)` | Unsigned soft byte limit |

A Boolean word being 0 or 1 is only an encoding property. It does not establish
authority, process identity, the source of a capability result, or the current
VMA state. The caller must supply the authenticated facts and stable,
same-operation accounting values. This package contains no owner token,
synchronization protocol, permission implementation, or live-state adapter.

The two Boolean words must both be canonical. A noncanonical encoding returns
0 before the decision shortcuts. That refusal is an explicit transport rule;
Linux equivalence is asserted only for the authenticated canonical domain.
Even an unlocked request requires a canonical second word. On that unlocked
path the capability result does not affect the answer, and this function
performs no capability operation.

The return value is 0 for a refused decision or malformed fact encoding and 1
for an allowed decision. These are numeric Boolean values, not a Linux errno,
a break address, an `mlock` syscall return, or an authorization credential.
The wrapper returns a complete u64; no claim of binary ABI identity with the
original C `bool` return is made.

## Exact arithmetic and shortcuts

For valid fact encodings, the source follows the original decision order:

1. If `is_vma_locked == 0`, return 1.
2. If `cap_ipc_lock == 1`, return 1.
3. Compute `requested_pages = bytes >> 12`.
4. Compute `total = (requested_pages + locked_vm_pages) mod 2^64`.
5. Compute `limit_pages = memlock_soft_bytes >> 12`.
6. Return 1 exactly when unsigned `total <= limit_pages`.

The byte shift occurs **before** adding the existing page count. Both byte
quantities are truncated to pages; neither is rounded upward. Equality passes.
The addition follows the pinned unsigned-long wrap semantics, so the source
adds neither a saturation rule nor an overflow refusal. Actual valid accounting
states remain the caller's responsibility.

There is no infinity shortcut. `UINT64_MAX` is shifted to `2^52 - 1` pages and
participates in the same comparison. A byte limit below 4096 produces a zero
page budget. For instance, with no existing locked pages, an increase below
4096 also contributes zero pages. These are symbolic consequences of this
helper's expression, not evidence of an executed mapping or of a complete
memory-lock policy.

`RLIMIT_MEMLOCK` is the resource numbered 8 in the pinned generic resource
ABI; `CAP_IPC_LOCK` is capability 14. The limit here is the **soft** byte limit
read through `rlimit`, not the hard limit and not `RLIMIT_DATA`. No absolute
virtual-address ceiling is substituted for it.

## Released HIA representation

The component uses the unchanged
`hepta.hia.program.link-scalar.v1` profile, one export, five u64 parameters,
one u64 result, and no imports or memory roots. The source contains one
function, six blocks, 15 value instructions and six terminators. Its five
structural return paths contain at most 19 source instructions.

The original compiler has `int.shr.checked`; it has no unchecked right-shift
opcode in this profile. The two shifts therefore retain the required
`effects(trap)` declaration and expected metadata effect mask 8. Both shift
counts are the literal u64 12. Since 12 is less than the u64 width 64, the
source-level shift-count trap condition is unreachable for every input.

This statement does not remove the declared effect or qualify emitted machine
behavior. The original effect table assigns bit 8 to checked shifts, the
original effect validator requires that bit to be declared, and the frozen
scalar overlay rejects allocation bit 1 without rejecting trap bit 8. No
compiler, lock, or previous effect-free component is changed.

The expected closed-export metadata is `HIALNK01` version 1, one 320-byte
record in a 352-byte section, five u64 parameter codes, u64 result, effect mask
8, and zero external call sites. These fields are a source contract until a
separate exact original compilation observes them.

## Position in the Linux growth path

The reference is Linux commit
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

In this revision, [`mlock_future_ok`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L231-L246)
already takes a `bool is_vma_locked`, not a raw VMA bit mask. Its local page
counts and byte input use `unsigned long`.
[`mm->locked_vm`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h#L1280-L1287)
is also an unsigned-long page count.
[`rlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/signal.h#L778-L793)
reads the current process's soft limit through `task_rlimit`.

[`check_brk_limits`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L103-L115)
first captures the mm pointer and the default VMA locked-state Boolean. It
then calls `get_unmapped_area(NULL, addr, len, 0, MAP_FIXED)` and returns an
address-range error before reaching the memory-lock decision. Only after that
check succeeds does it call `mlock_future_ok`, converting its result to 0 or
`-EAGAIN`. The enclosing
[brk growth path](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L180-L198)
passes the aligned growth interval after its earlier raw-break checks and
routes a failure to the existing brk failure path.

This component does not implement those preceding or following stages. A
later integration must preserve their ordering and establish custody of the
correct mm, current-task resource limit and capability result. It must also
supply the address-range checks, VMA overlap and expansion rules, accounting
updates, fault/population work, concurrency and task-lifetime guarantees.
Neither a shared-VM route nor a syscall caller is enabled by this package.

The 64-bit width is pinned to x86-64 without ILP32 via
[`bitsperlong.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h).
The page shift is scoped to the 4 KiB x86 configuration: x86 selects
`HAVE_PAGE_SIZE_4KB`, `arch/Kconfig` assigns shift 12 to `PAGE_SIZE_4KB`,
and `include/vdso/page.h` uses that configuration value. The ABI records the
complete identities of these files and the other primary-source inputs.

## Source derivation and qualification

The author checks frozen repository dependencies, exact source bytes, types,
control-flow edge arguments, bounded fixed shifts, reachability and the
acyclic branch graph. It derives structural path lengths without evaluating
HIA instructions or enumerating test inputs. The accompanying derivation
states the numeric substitution and all five disjoint branch classes.

```sh
python3 -I -S -B tools/author_linux_mlock_future.py --check
python3 -I -S -B tools/author_linux_mlock_future.py --output-root FRESH
```

The author emits only HIA text, ABI JSON, a static derivation and this document,
then rereads all inputs and outputs. Native compilation, subject calls,
library loading, reference-kernel execution, runtime installation and guest
execution are not performed. Source reasoning is conditional on the declared
HIA semantics and does not prove the compiler or a complete CPU model.
Full Linux acceptance remains **HOLD**.
'''

def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def source_paths():
    return tuple(ROOT / row["path"] for row in PINNED)


def frozen_inputs():
    result = {}
    for row in PINNED:
        path = ROOT / row["path"]
        require(path.is_file() and not path.is_symlink(), "missing or symbolic input: " + row["path"])
        raw = path.read_bytes()
        actual = dict(path=row["path"], bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))
        require(actual == row, "frozen input changed: " + row["path"])
        result[row["path"]] = raw
    return result


def parameters(text):
    if not text:
        return []
    result = []
    for item in text.split(","):
        match = re.fullmatch(r"([a-z_]+):u64", item)
        require(match is not None, "non-u64 block parameter")
        result.append((match[1], "u64"))
    require(len(result) == len(set(name for name, _ in result)), "duplicate block parameter")
    return result


def source_graph(raw):
    """Inspect syntax/types/edges only; do not evaluate any HIA instruction."""
    require(len(raw) == 1860 and sha(raw) == SOURCE_SHA256, "reviewed source identity")
    require(raw.endswith(b"\n") and b"\r" not in raw, "canonical final LF")
    lines = raw.decode("ascii").splitlines()
    require(all(line.strip() for line in lines), "empty source line")
    require(lines[0] == "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf"
            and lines[1] == "exports(native_linux_mlock_future_ok)", "profile or export")
    expected_parameters = [
        ("is_vma_locked", "u64"), ("cap_ipc_lock", "u64"), ("bytes", "u64"),
        ("locked_vm_pages", "u64"), ("memlock_soft_bytes", "u64")]
    header = re.fullmatch(
        r"fn native_linux_mlock_future_ok\((.*?)\) -> \(u64\) effects\(trap\) entry\(begin\)",
        lines[2])
    require(header is not None and parameters(header[1]) == expected_parameters,
            "fixed public signature/effect")
    require(lines[-1] == "end" and sum(line.startswith("fn ") for line in lines) == 1,
            "one closed source function")
    blocks = {}
    current = None
    for line in lines[3:-1]:
        block = re.fullmatch(r"block ([a-z_]+)\((.*?)\)", line)
        if block:
            current = block[1]
            require(current not in blocks, "duplicate block")
            blocks[current] = dict(parameters=parameters(block[2]), lines=[])
        else:
            require(current is not None and line.startswith("  "), "instruction outside block")
            blocks[current]["lines"].append(line)
    require(list(blocks) == ["begin", "locked_state", "capability", "budget", "allowed", "denied"],
            "fixed block graph")
    require(blocks["begin"]["parameters"] == expected_parameters, "entry argument order")
    require([len(row["parameters"]) for row in blocks.values()] == [5, 5, 4, 3, 0, 0],
            "private block argument counts")
    all_names = set()
    edges, shifts, operations, terms = [], [], [], []
    value_count = 0
    for label, block in blocks.items():
        env = dict(block["parameters"])
        constants = {}
        for name in env:
            require(name not in all_names, "duplicate function-wide SSA parameter")
            all_names.add(name)
        terminated = False

        def operands(text):
            names = text.split(",") if text else []
            require(all(name in env for name in names), "undefined operand in " + label)
            return names

        def edge(target, text):
            require(target in blocks, "unknown CFG target")
            names = operands(text)
            require([env[name] for name in names] ==
                    [kind for _, kind in blocks[target]["parameters"]], "CFG argument types")
            edges.append(dict(source=label, target=target, arguments=names))

        for line in block["lines"]:
            require(not terminated, "instruction after terminator")
            branch = re.fullmatch(r"  branch ([a-z_]+) ([a-z_]+)\((.*?)\) ([a-z_]+)\((.*?)\)", line)
            ret = re.fullmatch(r"  ret\(([a-z_]+)\)", line)
            if branch:
                require(env.get(branch[1]) == "bool", "non-bool branch")
                edge(branch[2], branch[3])
                edge(branch[4], branch[5])
                terms.append(line.strip())
                terminated = True
                continue
            if ret:
                require(env.get(ret[1]) == "u64", "non-u64 return")
                require(constants.get(ret[1]) in (0, 1), "non-Boolean numeric result")
                terms.append(line.strip())
                terminated = True
                continue
            value = re.fullmatch(r"  ([a-z_]+):(u64|bool) = ([a-z.]+)\((.*?)\)(?: (\{.*\}))?", line)
            require(value is not None, "operation outside fixed scalar contract")
            name, kind, op, args, attributes = value.groups()
            require(name not in all_names and name not in env, "duplicate SSA result")
            attrs = json.loads(attributes) if attributes else {}
            names = operands(args)
            types = [env[name] for name in names]
            if op == "const":
                require(not names and kind == "u64" and set(attrs) == {"value"}
                        and type(attrs["value"]) is int and 0 <= attrs["value"] < 2**64,
                        "u64 constant shape")
                constants[name] = attrs["value"]
                inferred = "u64"
            elif op in ("compare.eq", "compare.le"):
                require(types == ["u64", "u64"] and not attrs, "unsigned comparison")
                inferred = "bool"
            elif op == "bool.and":
                require(types == ["bool", "bool"] and not attrs, "Boolean conjunction")
                inferred = "bool"
            elif op == "int.add.wrap":
                require(types == ["u64", "u64"] and not attrs, "wrapping addition")
                inferred = "u64"
            elif op == "int.shr.checked":
                require(types == ["u64", "u64"] and not attrs
                        and constants.get(names[1]) == 12 and 0 <= constants[names[1]] < 64,
                        "checked shift must use the fixed in-range u64 count")
                shifts.append(dict(block=label, result=name, input=names[0],
                                   count_operand=names[1], count=12, width=64, effect=8))
                inferred = "u64"
            else:
                raise ValueError("unsupported source operation: " + op)
            require(inferred == kind, "SSA result type")
            env[name] = kind
            all_names.add(name)
            operations.append(op)
            value_count += 1
        require(terminated, "unterminated source block")

    require(operations == [
        "const", "compare.le", "compare.le", "bool.and", "const", "compare.eq",
        "const", "compare.eq", "const", "int.shr.checked", "int.add.wrap",
        "int.shr.checked", "compare.le", "const", "const"], "symbolic expression changed")
    require(terms == [
        "branch encoding_valid locked_state(is_vma_locked,cap_ipc_lock,bytes,locked_vm_pages,memlock_soft_bytes) denied()",
        "branch is_unlocked allowed() capability(checked_cap,checked_bytes,checked_pages,checked_limit)",
        "branch cap_permitted allowed() budget(locked_bytes,locked_pages,locked_limit)",
        "branch within_limit allowed() denied()",
        "ret(allowed_result)", "ret(denied_result)"], "decision order changed")
    adjacency = {name: [row["target"] for row in edges if row["source"] == name] for name in blocks}
    paths = []

    def walk(label, prefix):
        require(label not in prefix, "source CFG cycle")
        path = prefix + [label]
        if not adjacency[label]:
            paths.append(dict(blocks=path, instructions=sum(len(blocks[name]["lines"]) for name in path)))
        else:
            for target in adjacency[label]:
                walk(target, path)

    walk("begin", [])
    require({name for path in paths for name in path["blocks"]} == set(blocks), "unreachable block")
    require(len(paths) == 5 and len(shifts) == 2 and len(edges) == 8, "fixed path/shift/edge inventory")
    structure = dict(functions=1, blocks=len(blocks), value_instructions=value_count,
                     terminators=len(terms), total_instructions=value_count+len(terms),
                     imports=0, calls=0, memory_operations=0, effects=["trap"],
                     maximum_source_path_instructions=max(row["instructions"] for row in paths))
    require(structure == dict(functions=1, blocks=6, value_instructions=15, terminators=6,
                total_instructions=21, imports=0, calls=0, memory_operations=0,
                effects=["trap"], maximum_source_path_instructions=19), "source counts")
    return dict(structure=structure, block_parameter_counts={
                    name:len(row["parameters"]) for name,row in blocks.items()},
                edges=edges, paths=paths, checked_shifts=shifts,
                all_operands_and_edges_type_checked=True, all_blocks_reachable=True,
                loops=0, source_instructions_evaluated=0)


def compose(frozen):
    graph = source_graph(SOURCE)
    lock = json.loads(frozen["compatibility/hia-link-scalar-toolchain-lock.json"])
    require(lock["profile"] == "hepta.hia.program.link-scalar.v1"
            and lock["compiler_sha256"] == "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"
            and lock["compiler_source_sha256"] == "5f0ad3e98b3587ee8ffd95886f0c8daea1e84081025aa086e96f159c04d52bf7"
            and lock["core_authoring_commit"] == "f33d8da316de8fdf27b504371f1a5310997ff548",
            "unchanged released scalar compiler")
    require(lock["public_parameters"] == "0..6 non-unit scalar values; no borrowed views or pointers",
            "released public scalar shape")
    capacity = lock["link_payload_limits"]
    require(graph["structure"]["functions"] <= capacity["functions"]
            and graph["structure"]["blocks"] <= capacity["blocks"]
            and graph["structure"]["total_instructions"] <= capacity["instructions"],
            "unchanged compiler capacity")
    linux = json.loads(frozen["compatibility/linux-source-lock.json"])
    require(linux["linux"]["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "pinned Linux baseline")
    overlay = frozen["tools/hia_link_scalar_overlay.py"].decode("ascii")
    require("if get(w, 200) != 0 and (effects & 1) != 0:" in overlay,
            "frozen scalar allocation refusal")
    abi = json.loads(ABI_TEMPLATE)
    proof = json.loads(PROOF_TEMPLATE)
    require(abi["source"] == SOURCE_PATH and abi["source_sha256"] == sha(SOURCE)
            and abi["exports"] == ["native_linux_mlock_future_ok"], "source/ABI binding")
    require([row["name"] for row in abi["parameters"]] ==
            ["is_vma_locked", "cap_ipc_lock", "bytes", "locked_vm_pages", "memlock_soft_bytes"]
            and all(row["type"] == "u64" for row in abi["parameters"]), "fixed input order")
    require(abi["machine_argument_words"] == 5 and abi["result"] == "u64"
            and abi["effects"] == ["trap"] and not abi["imports"] and not abi["memory_roots"],
            "closed scalar effect contract")
    metadata = abi["metadata"]
    require(metadata["magic"] == "HIALNK01" and metadata["version"] == 1
            and metadata["record_count"] == 1 and metadata["record_stride"] == 320
            and metadata["expected_section_bytes"] == 352 and metadata["imports"] == []
            and metadata["exports"] == [dict(kind=2, name="native_linux_mlock_future_ok",
                parameters=["u64"]*5, result="u64", effects=8, call_sites=0)],
            "expected closed scalar metadata")
    numeric = abi["numeric_contract"]
    require(numeric["word_bits"] == 64 and numeric["page_shift"] == 12
            and numeric["page_bytes"] == 4096
            and int(numeric["infinity_u64_decimal"]) == 2**64-1
            and int(numeric["infinity_after_shift_u64_decimal"]) == 2**52-1,
            "LP64 page geometry")
    require(all(numeric[key] is False for key in
                ("round_up", "overflow_refusal", "saturation", "infinity_shortcut")),
            "unrequested arithmetic rule")
    require(abi["boolean_fact_contract"]["canonical_values"] == [0,1]
            and abi["boolean_fact_contract"]["noncanonical_result"] == 0
            and abi["boolean_fact_contract"]["encoding_validation_authenticates_permission"] is False,
            "Boolean encoding versus permission")
    require(abi["source_inputs"] == PINNED and proof["source_inputs"] == PINNED,
            "complete fixed repository inputs")
    require(proof["source"] == SOURCE_PATH and proof["source_sha256"] == sha(SOURCE)
            and proof["source_structure"] == graph["structure"], "source derivation binding")
    path_lengths = {tuple(row["blocks"]):row["instructions"] for row in graph["paths"]}
    require(len(proof["cases"]) == len(path_lengths)
            and {tuple(row["source_path"]):row["source_path_instructions"] for row in proof["cases"]}
            == path_lengths, "complete structural return paths")
    require(abi["qualification"] == proof["qualification"]
            and abi["qualification"]["status"] == "AUTHORED_SOURCE_ONLY",
            "source-only qualification")
    abi_raw = canonical_json(abi)
    proof["abi_sha256"] = sha(abi_raw)
    proof["source_graph"] = graph
    return {SOURCE_PATH:SOURCE, ABI_PATH:abi_raw, PROOF_PATH:canonical_json(proof),
            DOCUMENT_PATH:DOCUMENT.encode("ascii")}, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--output-root", type=Path, help="write source artifacts to a fresh directory")
    args = parser.parse_args()
    try:
        author_before = Path(__file__).read_bytes()
        frozen = frozen_inputs()
        outputs, graph = compose(frozen)
        if args.check:
            destination = ROOT
        else:
            destination = args.output_root.resolve()
            require(not destination.exists(), "output root must be fresh")
            destination.mkdir(parents=True)
            for relative, raw in outputs.items():
                path = destination / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        for relative, raw in outputs.items():
            path = destination / relative
            require(path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
                    "generated output differs: " + relative)
        require(frozen_inputs() == frozen, "frozen input changed during authoring")
        require(Path(__file__).read_bytes() == author_before, "author source changed")
        for relative, raw in outputs.items():
            require((destination / relative).read_bytes() == raw, "final output readback changed")
        print(json.dumps(dict(
            schema="heptakernel.linux-mlock-future-author.v1", status="PASS",
            operation="check" if args.check else "write-source", output_root=str(destination),
            source_inputs=PINNED,
            author=dict(bytes=len(author_before), sha256=sha(author_before), git_blob=git_blob(author_before)),
            outputs={name:dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw)) for name,raw in outputs.items()},
            source_structure=graph["structure"], control_flow_edges=len(graph["edges"]),
            structural_return_paths=len(graph["paths"]), source_instructions_evaluated=0,
            complete_input_and_output_readback=True, native_compilations=0,
            subject_entries_executed=0, native_prelink_entries_executed=0,
            native_libraries_loaded=0, privileged_executions=0, guest_executions=0,
            runtime_activation=False), sort_keys=True, separators=(",",":")))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps(dict(schema="heptakernel.linux-mlock-future-author.v1",
                              status="FAILED", reason=str(exc), native_compilations=0,
                              subject_entries_executed=0), sort_keys=True, separators=(",",":")))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
