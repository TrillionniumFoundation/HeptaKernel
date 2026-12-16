#!/usr/bin/env python3
"""Author and statically check the isolated Linux mmap hint helper.

This program emits text and JSON only. It does not evaluate HIA, invoke a
compiler, construct machine code, load a library, or execute a subject entry.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA256 = "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf"
SOURCE = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_linux_round_hint_to_min)
fn native_linux_round_hint_to_min(hint:u64,mmap_min_addr:u64) -> (u64) effects() entry(begin)
block begin(hint:u64,mmap_min_addr:u64)
  page_mask:u64 = const() {"value":18446744073709547520}
  floored_hint:u64 = bit.and(hint,page_mask)
  zero:u64 = const() {"value":0}
  nonzero:bool = compare.ne(floored_hint,zero)
  branch nonzero lower(floored_hint,mmap_min_addr,page_mask) keep(floored_hint)
block lower(lower_hint:u64,lower_minimum:u64,lower_mask:u64)
  below:bool = compare.lt(lower_hint,lower_minimum)
  branch below raise_min(lower_minimum,lower_mask) keep(lower_hint)
block raise_min(raise_minimum:u64,raise_mask:u64)
  page_bias:u64 = const() {"value":4095}
  raised:u64 = int.add.wrap(raise_minimum,page_bias)
  rounded_minimum:u64 = bit.and(raised,raise_mask)
  ret(rounded_minimum)
block keep(kept_hint:u64)
  ret(kept_hint)
end
'''
ABI_TEMPLATE = r'''{
  "schema": "heptakernel.linux-mmap-hint-abi.v1",
  "profile": "hepta.hia.program.link-scalar.v1",
  "source": "src/linux_mmap_hint.hepta",
  "source_sha256": "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf",
  "exports": [
    "native_linux_round_hint_to_min"
  ],
  "parameters": [
    {
      "name": "hint",
      "type": "u64",
      "linux_value": "unsigned long hint"
    },
    {
      "name": "mmap_min_addr",
      "type": "u64",
      "linux_value": "fixed value of the global mmap_min_addr used by the helper"
    }
  ],
  "result": "u64",
  "effects": [],
  "machine_argument_words": 2,
  "memory_roots": [],
  "imports": [],
  "calling_convention": {
    "target": "ELF64 x86-64 SysV scalar",
    "arguments": [
      "rdi",
      "rsi"
    ],
    "result": "rax",
    "architecture_scope": "x86_64 LP64, 4 KiB pages; not x32/ILP32 or another page size",
    "result_meaning": "Numeric address hint only; not a mapping, pointer dereference, address admission, or errno."
  },
  "numeric_contract": {
    "word_bits": 64,
    "page_shift": 12,
    "page_bytes": 4096,
    "page_bias_u64_decimal": "4095",
    "page_mask_u64_decimal": "18446744073709547520",
    "page_mask_u64_hex": "0xfffffffffffff000",
    "arithmetic": "unsigned addition modulo 2^64",
    "comparisons": "unsigned",
    "first_operation": "floored_hint = hint & PAGE_MASK",
    "zero_test": "Test floored_hint, not the original hint",
    "minimum_test": "floored_hint < mmap_min_addr, only after floored_hint != 0",
    "adjusted_result": "((mmap_min_addr + 4095) mod 2^64) & PAGE_MASK",
    "unchanged_result": "floored_hint",
    "equality_preserves_floored_hint": true,
    "overflow_refusal": false,
    "saturation": false,
    "all_u64_inputs_have_a_numeric_result": true
  },
  "future_call_contract": {
    "linux_call_site": "mm/mmap.c:364-369",
    "fixed_flag_preprocessing": "Linux first promotes MAP_FIXED_NOREPLACE to MAP_FIXED.",
    "call_condition": "Invoke the hint helper only if MAP_FIXED is absent after that preprocessing.",
    "flags_are_parameters": false,
    "minimum_value_custody": "Caller supplies a fixed mmap_min_addr value; this pure component does not read or synchronize the global configuration.",
    "runtime_route_enabled": false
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
        "name": "native_linux_round_hint_to_min",
        "parameters": [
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
    "function": "round_hint_to_min",
    "files": [
      {
        "path": "mm/mmap.c",
        "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
        "purpose": "round_hint_to_min lines222-229; non-fixed call site lines364-369"
      },
      {
        "path": "include/linux/mm.h",
        "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
        "purpose": "PAGE_ALIGN definition line225"
      },
      {
        "path": "arch/x86/include/asm/page_types.h",
        "git_blob_sha": "3e0801a0f7823b971a535efe56663d4bfef99f20",
        "purpose": "includes vdso/page.h"
      },
      {
        "path": "include/vdso/page.h",
        "git_blob_sha": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f",
        "purpose": "CONFIG_PAGE_SHIFT-based PAGE_SIZE and 64-bit PAGE_MASK"
      },
      {
        "path": "include/linux/align.h",
        "git_blob_sha": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
        "purpose": "includes vdso/align.h"
      },
      {
        "path": "include/vdso/align.h",
        "git_blob_sha": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
        "purpose": "ALIGN definition line8"
      },
      {
        "path": "include/vdso/const.h",
        "git_blob_sha": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
        "purpose": "includes uapi/linux/const.h"
      },
      {
        "path": "include/uapi/linux/const.h",
        "git_blob_sha": "565f309b9df8b158b8c5f91ccec25b55e957480d",
        "purpose": "typed unsigned __ALIGN_KERNEL and __ALIGN_KERNEL_MASK lines48-49"
      },
      {
        "path": "arch/x86/Kconfig",
        "git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
        "purpose": "HAVE_PAGE_SIZE_4KB selection line279"
      },
      {
        "path": "arch/Kconfig",
        "git_blob_sha": "45c65777236231a11cb1f6f306281d40f4d9c36b",
        "purpose": "PAGE_SIZE_4KB and PAGE_SHIFT=12"
      },
      {
        "path": "arch/x86/include/uapi/asm/bitsperlong.h",
        "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6",
        "purpose": "LP64 unsigned-long width; x32 excluded"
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
  "schema": "heptakernel.linux-mmap-hint-static-proof.v1",
  "source": "src/linux_mmap_hint.hepta",
  "source_sha256": "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf",
  "abi": "compatibility/linux-mmap-hint-abi.json",
  "scope": "Source-level numeric equivalence to the pinned helper for a fixed mmap_min_addr value, conditional on declared HIA u64 semantics and LP64 4 KiB constants.",
  "method": "Exact canonical source identity and structure, direct symbolic substitution, and exhaustive branch partition. No source evaluator, compiler, native entry, or machine-code execution.",
  "quantification": "All pairs of u64 inputs; no hidden alignment, canonical-address, minimum-order, or nonwrapping premise.",
  "definitions": {
    "M": "2^64",
    "P": "4096",
    "MASK": "M-P",
    "H": "hint & MASK",
    "A": "((mmap_min_addr + P - 1) mod M) & MASK"
  },
  "source_substitutions": [
    {
      "source_value": "page_mask",
      "formula": "MASK"
    },
    {
      "source_value": "floored_hint",
      "formula": "H"
    },
    {
      "source_value": "nonzero",
      "formula": "H != 0"
    },
    {
      "source_value": "below",
      "formula": "H < mmap_min_addr (unsigned), reached only if H != 0"
    },
    {
      "source_value": "page_bias",
      "formula": "P-1"
    },
    {
      "source_value": "raised",
      "formula": "(mmap_min_addr+P-1) mod M"
    },
    {
      "source_value": "rounded_minimum",
      "formula": "A"
    }
  ],
  "cases": [
    {
      "condition": "H = 0",
      "source_path": [
        "begin",
        "keep"
      ],
      "source_result": "H = 0",
      "linux_numeric_result": "0",
      "source_path_instructions": 6
    },
    {
      "condition": "H != 0 and H < mmap_min_addr",
      "source_path": [
        "begin",
        "lower",
        "raise_min"
      ],
      "source_result": "A",
      "linux_numeric_result": "A",
      "source_path_instructions": 11
    },
    {
      "condition": "H != 0 and H >= mmap_min_addr",
      "source_path": [
        "begin",
        "lower",
        "keep"
      ],
      "source_result": "H",
      "linux_numeric_result": "H",
      "source_path_instructions": 8
    }
  ],
  "reasoning": [
    "Masking happens before the zero test, so original hints 0..4095 all follow the zero path.",
    "For each H, H=0 and H!=0 are disjoint and exhaustive.",
    "For nonzero H, the unsigned relations H<mmap_min_addr and H>=mmap_min_addr partition every remaining input pair, with equality in the unchanged branch.",
    "In the adjusted branch, PAGE_ALIGN is the typed unsigned addition of 4095 followed by AND with the 64-bit page mask; the HIA operations compute exactly the same modulo 2^64 result.",
    "Under the scoped x86_64 ABI, the original zero-pointer comparison tests whether the unsigned hint is zero and does not dereference it.",
    "Every path reaches a return; there are no loops, calls, imports, loads, stores, borrowed views, or effects.",
    "The source-level helper is a future non-fixed mmap stage; the fixed-flag predicate remains an explicit caller obligation and is not silently supplied by this component."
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
    "maximum_source_path_instructions": 11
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
    "bitwise_and_lines": [
      678,
      681
    ],
    "export_wrapper_source": "tools/hia_selfhost_exports.py"
  },
  "limitations": [
    "No proof of native compiler correctness or emitted machine bytes.",
    "No native object, entry, stack, or runtime evidence.",
    "No read, authentication, update, or synchronization of mmap_min_addr.",
    "No flags preprocessing, MAP_FIXED or MAP_FIXED_NOREPLACE implementation.",
    "No free-area search, address-space bounds, security hook, VMA, page table, mapping, or physical ownership qualification.",
    "No modification to existing anonymous owners, the brk contract, or the shared VM coordinator."
  ],
  "native_compilations": 0,
  "subject_entries_executed": 0,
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
    """Inspect text without evaluating a source instruction or branch."""
    require(sha(raw) == SOURCE_SHA256, "source differs from the reviewed relation")
    require(raw.endswith(b"\n") and b"\r" not in raw, "source must use final LF")
    lines = raw.decode("ascii").splitlines()
    require(all(line.strip() for line in lines), "blank source line")
    require(lines[0] == "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf",
            "wrong scalar profile")
    require(lines[1] == "exports(native_linux_round_hint_to_min)", "wrong export")
    require(lines[2] ==
            "fn native_linux_round_hint_to_min(hint:u64,mmap_min_addr:u64) -> (u64) effects() entry(begin)",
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
    require(list(blocks) == ["begin", "lower", "raise_min", "keep"], "wrong graph")
    require([len(v) for v in blocks.values()] == [2, 3, 2, 1], "wrong block arity")
    require(all(p.endswith(":u64") for v in blocks.values() for p in v),
            "non-u64 argument")
    require(len(values) == len(set(values)) == 8, "duplicate or missing SSA value")
    require(operations == ["const", "bit.and", "const", "compare.ne",
                           "compare.lt", "const", "int.add.wrap", "bit.and"],
            "wrong symbolic expression")
    require(terminators == [
        "branch nonzero lower(floored_hint,mmap_min_addr,page_mask) keep(floored_hint)",
        "branch below raise_min(lower_minimum,lower_mask) keep(lower_hint)",
        "ret(rounded_minimum)", "ret(kept_hint)"], "wrong control flow")
    return dict(functions=1, blocks=4, value_instructions=8, terminators=4,
                total_instructions=12, imports=0, calls=0, memory_operations=0,
                effects=[], maximum_source_path_instructions=11)


def compose():
    structure = source_structure(SOURCE)
    abi = json.loads(ABI_TEMPLATE)
    require(abi["source_sha256"] == sha(SOURCE), "ABI source identity")
    require(abi["parameters"] == [
        dict(name="hint", type="u64", linux_value="unsigned long hint"),
        dict(name="mmap_min_addr", type="u64",
             linux_value="fixed value of the global mmap_min_addr used by the helper")],
        "ABI parameter order")
    require(abi["effects"] == [] and abi["imports"] == [] and abi["memory_roots"] == [],
            "non-scalar side effect")
    require(abi["machine_argument_words"] == 2 and abi["result"] == "u64",
            "ABI scalar width")
    numeric = abi["numeric_contract"]
    require(numeric["word_bits"] == 64 and numeric["page_shift"] == 12
            and numeric["page_bytes"] == 4096, "wrong LP64 page geometry")
    require(int(numeric["page_mask_u64_decimal"]) == (1 << 64) - 4096,
            "wrong page mask")
    require(int(numeric["page_bias_u64_decimal"]) == 4095, "wrong page bias")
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
        "src/linux_mmap_hint.hepta": source,
        "compatibility/linux-mmap-hint-abi.json": abi,
        "compatibility/linux-mmap-hint-static-proof.json": proof,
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
