#!/usr/bin/env python3
"""Author and statically check the isolated Linux data-rlimit scalar source.

This program emits text and JSON only. It does not evaluate HIA, invoke a
compiler, construct machine code, load a library, or execute a subject entry.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA256 = "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8"
SOURCE = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_linux_check_data_rlimit)
fn native_linux_check_data_rlimit(rlim:u64,new_brk:u64,start_brk:u64,end_data:u64,start_data:u64) -> (u64) effects() entry(begin)
block begin(rlim:u64,new_brk:u64,start_brk:u64,end_data:u64,start_data:u64)
  infinity:u64 = const() {"value":18446744073709551615}
  finite:bool = compare.lt(rlim,infinity)
  branch finite limited(rlim,new_brk,start_brk,end_data,start_data) accept()
block limited(limited_rlim:u64,limited_new:u64,limited_start:u64,limited_end_data:u64,limited_start_data:u64)
  heap_bytes:u64 = int.sub.wrap(limited_new,limited_start)
  data_bytes:u64 = int.sub.wrap(limited_end_data,limited_start_data)
  total_bytes:u64 = int.add.wrap(heap_bytes,data_bytes)
  exceeded:bool = compare.gt(total_bytes,limited_rlim)
  branch exceeded refuse() accept()
block refuse()
  no_space:u64 = const() {"value":18446744073709551588}
  ret(no_space)
block accept()
  success:u64 = const() {"value":0}
  ret(success)
end
'''
ABI_TEMPLATE = r'''{
  "schema": "heptakernel.linux-data-rlimit-abi.v1",
  "profile": "hepta.hia.program.link-scalar.v1",
  "source": "src/linux_data_rlimit.hepta",
  "source_sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
  "exports": [
    "native_linux_check_data_rlimit"
  ],
  "parameters": [
    {
      "name": "rlim",
      "type": "u64",
      "linux_parameter": "rlim"
    },
    {
      "name": "new_brk",
      "type": "u64",
      "linux_parameter": "new"
    },
    {
      "name": "start_brk",
      "type": "u64",
      "linux_parameter": "start"
    },
    {
      "name": "end_data",
      "type": "u64",
      "linux_parameter": "end_data"
    },
    {
      "name": "start_data",
      "type": "u64",
      "linux_parameter": "start_data"
    }
  ],
  "result": "u64",
  "effects": [],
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
    "linux_architecture_scope": "x86_64 LP64, not x32/ILP32",
    "return_conversion": "Convert the signed C int value 0 or -ENOSPC numerically to u64; do not equate this export with the C int32 register ABI."
  },
  "numeric_contract": {
    "word_bits": 64,
    "arithmetic": "unsigned addition and subtraction modulo 2^64",
    "comparisons": "unsigned",
    "infinity_u64_decimal": "18446744073709551615",
    "finite_limit_test": "rlim < UINT64_MAX",
    "used_expression": "((new_brk - start_brk) + (end_data - start_data)) mod 2^64",
    "refusal_test": "finite_limit && used > rlim",
    "equality_is_allowed": true,
    "overflow_or_underflow_refusal": false,
    "range_order_checks": false,
    "page_alignment_checks": false
  },
  "returns": {
    "success": {
      "u64_decimal": "0",
      "linux_int_code": 0
    },
    "limit_exceeded": {
      "u64_decimal": "18446744073709551588",
      "u64_hex": "0xffffffffffffffe4",
      "linux_int_code": -28,
      "linux_errno": "ENOSPC"
    }
  },
  "metadata": {
    "section": ".hia.abi",
    "magic": "HIALNK01",
    "version": 1,
    "record_count": 1,
    "imports": [],
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_check_data_rlimit",
        "parameters": [
          "u64",
          "u64",
          "u64",
          "u64",
          "u64"
        ],
        "result": "u64",
        "effects": 0,
        "call_sites": 0
      }
    ]
  },
  "linux_basis": {
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "function": "check_data_rlimit",
    "files": [
      {
        "path": "include/linux/mm.h",
        "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
        "purpose": "check_data_rlimit, lines 4221-4233"
      },
      {
        "path": "include/linux/resource.h",
        "git_blob_sha": "4fdbc0c3f31546dd43e163218e3c2686fa2b3182",
        "purpose": "include of uapi/linux/resource.h"
      },
      {
        "path": "include/uapi/linux/resource.h",
        "git_blob_sha": "4fc22908bc0901ea401a1a99899de9b2d1be9ed6",
        "purpose": "asm/resource.h and RLIM64_INFINITY"
      },
      {
        "path": "include/uapi/asm-generic/resource.h",
        "git_blob_sha": "f12db7a0da643b6488391c955644b8321a707358",
        "purpose": "RLIMIT_DATA=2 and RLIM_INFINITY=(~0UL)"
      },
      {
        "path": "arch/x86/include/uapi/asm/bitsperlong.h",
        "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6",
        "purpose": "64-bit unsigned long for x86_64 without ILP32"
      },
      {
        "path": "include/uapi/asm-generic/errno-base.h",
        "git_blob_sha": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
        "purpose": "ENOSPC=28"
      },
      {
        "path": "include/uapi/asm-generic/Kbuild",
        "git_blob_sha": "ebb180aac74e310c6b03b3eb0acfee3e8ffa45c8",
        "purpose": "mandatory generic resource.h and errno.h"
      }
    ]
  },
  "compiler_contract": {
    "lock": "compatibility/hia-link-scalar-toolchain-lock.json",
    "lock_git_blob_sha": "2dc048e20e4c208c0eccb1bf280792bbc342ef08",
    "profile": "hepta.hia.program.link-scalar.v1",
    "compiler_sha256": "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936",
    "maximum_scalar_parameters": 6,
    "core_authoring_commit": "f33d8da316de8fdf27b504371f1a5310997ff548"
  },
  "qualification": {
    "status": "AUTHORED_SOURCE_ONLY",
    "native_compilation": false,
    "subject_entries_executed": 0,
    "guest_executions": 0,
    "runtime_activation": false,
    "full_linux_compatibility": false
  }
}'''
PROOF_TEMPLATE = r'''{
  "schema": "heptakernel.linux-data-rlimit-static-proof.v1",
  "source": "src/linux_data_rlimit.hepta",
  "source_sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
  "abi": "compatibility/linux-data-rlimit-abi.json",
  "scope": "Source-level numeric relation only, conditional on the declared HIA u64 operation semantics.",
  "method": "Exact canonical source identity and structure, followed by direct symbolic substitution and complete branch partition. No source evaluator, native entry, or machine-code execution.",
  "quantification": "All five u64 arguments, without hidden ordering or nonwrapping premises.",
  "definitions": {
    "M": "2^64",
    "MAX": "M-1",
    "H": "(new_brk-start_brk) mod M",
    "D": "(end_data-start_data) mod M",
    "U": "(H+D) mod M",
    "ENOSPC": 28
  },
  "source_substitutions": [
    {
      "source_value": "infinity",
      "formula": "M-1"
    },
    {
      "source_value": "finite",
      "formula": "rlim < M-1"
    },
    {
      "source_value": "heap_bytes",
      "formula": "H"
    },
    {
      "source_value": "data_bytes",
      "formula": "D"
    },
    {
      "source_value": "total_bytes",
      "formula": "U"
    },
    {
      "source_value": "exceeded",
      "formula": "U > rlim"
    },
    {
      "source_value": "no_space",
      "formula": "M-28"
    },
    {
      "source_value": "success",
      "formula": "0"
    }
  ],
  "cases": [
    {
      "condition": "rlim = M-1",
      "source_path": [
        "begin",
        "accept"
      ],
      "source_result": "0",
      "linux_result_as_u64": "0"
    },
    {
      "condition": "rlim < M-1 and U > rlim",
      "source_path": [
        "begin",
        "limited",
        "refuse"
      ],
      "source_result": "M-28",
      "linux_result_as_u64": "M-28"
    },
    {
      "condition": "rlim < M-1 and U <= rlim",
      "source_path": [
        "begin",
        "limited",
        "accept"
      ],
      "source_result": "0",
      "linux_result_as_u64": "0"
    }
  ],
  "reasoning": [
    "For rlim in [0,M-1], the outer cases rlim=M-1 and rlim<M-1 are disjoint and exhaustive.",
    "Both subtractions and their sum have unsigned-long width 64 in the scoped Linux helper and u64 wrap semantics in HIA.",
    "(H+D) mod M equals (new_brk-start_brk+end_data-start_data) mod M; carry and borrow do not create a refusal condition.",
    "Unsigned U>rlim and U<=rlim partition every finite-limit case, including equality and high-bit values.",
    "The C helper's signed int -28 converts to u64 as M-28, which is the exact authored refusal constant.",
    "Every branch ends in one of two returns; there are no loops, imports, calls, pointers, memory operations, or effects."
  ],
  "source_structure": {
    "functions": 1,
    "blocks": 4,
    "value_instructions": 8,
    "terminators": 4,
    "total_instructions": 12,
    "imports": 0,
    "calls": 0,
    "memory_operations": 0,
    "effects": [],
    "maximum_source_path_instructions": 10
  },
  "compiler_semantics_basis": {
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "source": "tools/generate_hia_selfhost.py",
    "typed_unsigned_compare_lines": [
      621,
      653
    ],
    "wrapping_arithmetic_lines": [
      654,
      670
    ],
    "export_wrapper_source": "tools/hia_selfhost_exports.py"
  },
  "limitations": [
    "No proof of native compiler correctness or emitted machine bytes.",
    "No native object, call, stack, or runtime evidence.",
    "No acquisition, synchronization, authorization, or update of a process resource limit.",
    "No min_brk, COMPAT_BRK, ASLR, address-range, or page-alignment policy.",
    "No physical heap, mapping, memory-accounting, ownership, or publication qualification.",
    "No change to the current shared coordinator or its trusted byte-ceiling contract."
  ],
  "subject_entries_executed": 0,
  "native_compilations": 0,
  "native_libraries_loaded": 0,
  "runtime_activation": false
}'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def source_structure(raw):
    """Inspect source text, without evaluating an instruction or a branch."""
    require(sha(raw) == SOURCE_SHA256, "source differs from the reviewed relation")
    require(raw.endswith(b"\n") and b"\r" not in raw, "source must use final LF")
    lines = raw.decode("ascii").splitlines()
    require(all(line.strip() for line in lines), "blank source line")
    require(lines[0] == "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf",
            "wrong scalar profile")
    require(lines[1] == "exports(native_linux_check_data_rlimit)", "wrong export")
    require(lines[2] ==
            "fn native_linux_check_data_rlimit(rlim:u64,new_brk:u64,start_brk:u64,end_data:u64,start_data:u64) -> (u64) effects() entry(begin)",
            "wrong scalar signature")
    require(lines[-1] == "end", "wrong function end")
    blocks = {}
    values = []
    operations = []
    terminators = []
    for line in lines[3:-1]:
        block = re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)", line)
        if block:
            name, parameters = block.groups()
            require(name not in blocks, "duplicate block")
            blocks[name] = [] if not parameters else parameters.split(",")
            continue
        value = re.fullmatch(r"  ([a-z_]+):(u64|bool) = ([a-z.]+)\(.*\)(?: .*)?", line)
        if value:
            values.append(value.group(1))
            operations.append(value.group(3))
            continue
        require(line.startswith("  branch ") or line.startswith("  ret("),
                "unexpected source operation")
        terminators.append(line.strip())
    require(list(blocks) == ["begin", "limited", "refuse", "accept"], "wrong graph")
    require([len(v) for v in blocks.values()] == [5, 5, 0, 0], "wrong block arity")
    require(all(p.endswith(":u64") for v in blocks.values() for p in v),
            "non-u64 argument")
    require(len(values) == len(set(values)) == 8, "duplicate or missing SSA value")
    require(operations == ["const", "compare.lt", "int.sub.wrap", "int.sub.wrap",
                           "int.add.wrap", "compare.gt", "const", "const"],
            "wrong symbolic expression")
    require(terminators == [
        "branch finite limited(rlim,new_brk,start_brk,end_data,start_data) accept()",
        "branch exceeded refuse() accept()",
        "ret(no_space)", "ret(success)"], "wrong control flow")
    return dict(functions=1, blocks=4, value_instructions=8, terminators=4,
                total_instructions=12, imports=0, calls=0, memory_operations=0,
                effects=[], maximum_source_path_instructions=10)


def compose():
    structure = source_structure(SOURCE)
    abi = json.loads(ABI_TEMPLATE)
    require(abi["source_sha256"] == sha(SOURCE), "ABI source identity")
    require(abi["parameters"] == [
        dict(name="rlim", type="u64", linux_parameter="rlim"),
        dict(name="new_brk", type="u64", linux_parameter="new"),
        dict(name="start_brk", type="u64", linux_parameter="start"),
        dict(name="end_data", type="u64", linux_parameter="end_data"),
        dict(name="start_data", type="u64", linux_parameter="start_data")],
        "ABI parameter order")
    require(abi["effects"] == [] and abi["imports"] == [] and abi["memory_roots"] == [],
            "non-scalar side effect")
    require(abi["machine_argument_words"] == 5 and abi["result"] == "u64",
            "ABI scalar width")
    require(int(abi["numeric_contract"]["infinity_u64_decimal"]) == (1 << 64) - 1,
            "infinity differs from LP64 Linux")
    require(int(abi["returns"]["limit_exceeded"]["u64_decimal"]) == (1 << 64) - 28,
            "C signed errno numeric conversion")
    abi_raw = canonical_json(abi)
    proof = json.loads(PROOF_TEMPLATE)
    require(proof["source_sha256"] == sha(SOURCE), "proof source identity")
    require(proof["source_structure"] == structure, "proof structure")
    proof["abi_sha256"] = sha(abi_raw)
    return SOURCE, abi_raw, canonical_json(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    source, abi, proof = compose()
    outputs = {
        "src/linux_data_rlimit.hepta": source,
        "compatibility/linux-data-rlimit-abi.json": abi,
        "compatibility/linux-data-rlimit-static-proof.json": proof,
    }
    for relative, raw in outputs.items():
        path = root / relative
        if args.check:
            require(path.is_file() and path.read_bytes() == raw,
                    "authored byte mismatch: " + relative)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps(dict(
        status="PASS", scope="static-source-identity-and-structure",
        mode="check" if args.check else "author",
        source_sha256=sha(source), abi_sha256=sha(abi), proof_sha256=sha(proof),
        source_structure=source_structure(source), native_compilations=0,
        subject_entries_executed=0, runtime_activation=False), sort_keys=True))


if __name__ == "__main__":
    main()
