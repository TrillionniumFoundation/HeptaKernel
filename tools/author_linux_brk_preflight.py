#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the pure, inactive Linux brk early-decision component.

Only canonical HIA text and JSON are emitted or checked. No instruction is
evaluated and no compiler, linker, library or subject entry is invoked.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA256 = "782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017"
SOURCE = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_linux_brk_preflight)
fn native_linux_brk_preflight(new_brk:u64,min_brk:u64,start_brk:u64,end_data:u64,start_data:u64,rlim:u64) -> (u64) effects() entry(begin)
block begin(new_brk:u64,min_brk:u64,start_brk:u64,end_data:u64,start_data:u64,rlim:u64)
  below_minimum:bool = compare.lt(new_brk,min_brk)
  branch below_minimum refuse() check_limit(rlim,new_brk,start_brk,end_data,start_data)
block check_limit(limit_rlim:u64,limit_new:u64,limit_start:u64,limit_end_data:u64,limit_start_data:u64)
  infinity:u64 = const() {"value":18446744073709551615}
  finite:bool = compare.lt(limit_rlim,infinity)
  branch finite limited(limit_rlim,limit_new,limit_start,limit_end_data,limit_start_data) accept()
block limited(limited_rlim:u64,limited_new:u64,limited_start:u64,limited_end_data:u64,limited_start_data:u64)
  heap_bytes:u64 = int.sub.wrap(limited_new,limited_start)
  data_bytes:u64 = int.sub.wrap(limited_end_data,limited_start_data)
  total_bytes:u64 = int.add.wrap(heap_bytes,data_bytes)
  exceeded:bool = compare.gt(total_bytes,limited_rlim)
  branch exceeded refuse() accept()
block refuse()
  rejected:u64 = const() {"value":0}
  ret(rejected)
block accept()
  admitted:u64 = const() {"value":1}
  ret(admitted)
end
'''
PARAMETERS = ("new_brk", "min_brk", "start_brk", "end_data", "start_data", "rlim")
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORT = "native_linux_brk_preflight"
SOURCE_PATH = "src/linux_brk_preflight.hepta"
ABI_PATH = "compatibility/linux-brk-preflight-abi.json"
PROOF_PATH = "compatibility/linux-brk-preflight-static-proof.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def source_structure(raw):
    """Inspect fixed syntax, without evaluating a source instruction."""
    require(sha(raw) == SOURCE_SHA256, "reviewed source identity changed")
    require(raw.endswith(b"\n") and b"\r" not in raw, "canonical LF")
    lines = raw.decode("ascii").splitlines()
    require(all(line.strip() for line in lines), "blank source line")
    require(lines[0] == "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf",
            "scalar profile")
    require(lines[1] == "exports(" + EXPORT + ")", "one export")
    signature = "fn " + EXPORT + "(" + ",".join(p + ":u64" for p in PARAMETERS)
    require(lines[2] == signature + ") -> (u64) effects() entry(begin)", "signature")
    require(lines[-1] == "end", "one function end")
    blocks, values, operations, terminators = {}, [], [], []
    for line in lines[3:-1]:
        block = re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)", line)
        if block:
            name, parameters = block.groups()
            require(name not in blocks, "duplicate block")
            blocks[name] = parameters.split(",") if parameters else []
            continue
        value = re.fullmatch(r"  ([a-z_]+):(u64|bool) = ([a-z.]+)\(.*\)(?: .*)?", line)
        if value:
            values.append(value.group(1))
            operations.append(value.group(3))
            continue
        require(line.startswith("  branch ") or line.startswith("  ret("),
                "unexpected source operation")
        terminators.append(line.strip())
    require(list(blocks) == ["begin", "check_limit", "limited", "refuse", "accept"],
            "control-flow graph")
    require(blocks["begin"] == [p + ":u64" for p in PARAMETERS], "entry order")
    require([len(v) for v in blocks.values()] == [6, 5, 5, 0, 0], "block arities")
    require(all(p.endswith(":u64") for args in blocks.values() for p in args),
            "scalar block types")
    require(len(values) == len(set(values)) == 9, "SSA value count")
    require(operations == ["compare.lt", "const", "compare.lt", "int.sub.wrap",
            "int.sub.wrap", "int.add.wrap", "compare.gt", "const", "const"],
            "ordered numeric operations")
    require(terminators == [
        "branch below_minimum refuse() check_limit(rlim,new_brk,start_brk,end_data,start_data)",
        "branch finite limited(limit_rlim,limit_new,limit_start,limit_end_data,limit_start_data) accept()",
        "branch exceeded refuse() accept()", "ret(rejected)", "ret(admitted)"],
        "ordered branches and argument forwarding")
    return dict(functions=1, blocks=5, value_instructions=9, terminators=5,
                total_instructions=14, imports=0, calls=0, memory_operations=0,
                effects=[], maximum_source_path_instructions=12)


def compose():
    structure = source_structure(SOURCE)
    basis = dict(repository="gregkh/linux", commit=LINUX_COMMIT,
        functions=["SYSCALL_DEFINE1(brk)", "check_data_rlimit"],
        files=[
            dict(path="mm/mmap.c", git_blob_sha="4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
                 lines=[132, 155], purpose="minimum, raw-byte limit, then page alignment"),
            dict(path="include/linux/mm.h", git_blob_sha="dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
                 lines=[4221, 4233], purpose="finite unsigned-long data-limit relation")])
    numeric = dict(word_bits=64, comparisons="unsigned",
        arithmetic="unsigned addition and subtraction modulo 2^64",
        infinity_u64_decimal="18446744073709551615",
        used_expression="((new_brk-start_brk)+(end_data-start_data)) mod 2^64",
        refusal="new_brk < min_brk OR (rlim < UINT64_MAX AND used > rlim)",
        minimum_has_priority=True, finite_limit_equality_allowed=True,
        page_alignment=False, same_page_bypass=False, shrink_bypass=False,
        overflow_or_underflow_refusal=False, added_range_order_checks=False)
    abi = dict(schema="heptakernel.linux-brk-preflight-abi.v1",
        profile="hepta.hia.program.link-scalar.v1", source=SOURCE_PATH,
        source_sha256=sha(SOURCE), exports=[EXPORT],
        parameters=[dict(name=p, type="u64") for p in PARAMETERS],
        result="u64", effects=[], imports=[], memory_roots=[], machine_argument_words=6,
        numeric_contract=numeric,
        returns=dict(admit_u64="1", refuse_u64="0",
            meaning="internal early decision; neither syscall break return nor C errno"),
        calling_convention=dict(target="ELF64 x86-64 SysV scalar",
            arguments=["rdi", "rsi", "rdx", "rcx", "r8", "r9"], result="rax",
            linux_architecture_scope="x86_64 LP64, not x32/ILP32"),
        metadata=dict(section=".hia.abi", magic="HIALNK01", version=1, record_count=1,
            imports=[], exports=[dict(kind=2, name=EXPORT, parameters=["u64"]*6,
            result="u64", effects=0, call_sites=0)]),
        linux_basis=basis,
        existing_relation=dict(source="src/linux_data_rlimit.hepta",
            source_sha256="e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
            integration="identical unsigned numeric test inlined; decision results are 0 and 1"),
        compiler_contract=dict(lock="compatibility/hia-link-scalar-toolchain-lock.json",
            lock_git_blob_sha="2dc048e20e4c208c0eccb1bf280792bbc342ef08",
            profile="hepta.hia.program.link-scalar.v1",
            compiler_sha256="399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936",
            maximum_scalar_parameters=6,
            core_authoring_commit="f33d8da316de8fdf27b504371f1a5310997ff548"),
        caller_obligations=[
            "Supply raw new_brk before PAGE_ALIGN and the authoritative caller-selected min_brk.",
            "Select min_brk from start_brk, or end_data under CONFIG_COMPAT_BRK without randomized brk.",
            "Supply file-backed ELF end_data separately from memory end and the address ceiling.",
            "Acquire all process scalars consistently with required ownership and synchronization.",
            "On refusal, preserve process state and return saved original brk; admission still requires later checks."],
        qualification=dict(status="AUTHORED_SOURCE_ONLY", native_compilation=False,
            subject_entries_executed=0, guest_executions=0, runtime_activation=False,
            full_linux_compatibility=False))
    abi_raw = canonical_json(abi)
    proof = dict(schema="heptakernel.linux-brk-preflight-static-proof.v1",
        source=SOURCE_PATH, source_sha256=sha(SOURCE), abi=ABI_PATH,
        abi_sha256=sha(abi_raw),
        scope="Source-level complete early-decision relation under HIA u64 semantics.",
        method="Fixed canonical syntax and direct symbolic substitution; no source or native execution.",
        quantification="All six u64 arguments, with no hidden range-order or nonwrapping premise.",
        definitions=dict(M="2^64", U="((new_brk-start_brk)+(end_data-start_data)) mod M",
                         B="new_brk < min_brk", F="rlim < M-1", G="U > rlim"),
        cases=[
            dict(condition="B", source_path=["begin","refuse"], result="0"),
            dict(condition="!B and !F", source_path=["begin","check_limit","accept"], result="1"),
            dict(condition="!B and F and G", source_path=["begin","check_limit","limited","refuse"], result="0"),
            dict(condition="!B and F and !G", source_path=["begin","check_limit","limited","accept"], result="1")],
        reasoning=[
            "B and !B partition all inputs. The minimum refusal occurs before computing the data-limit relation.",
            "For u64 rlim, !F means exactly M-1. Finite F and infinite !F partition every admitted minimum.",
            "The two u64 subtractions and one addition preserve modulo-M unsigned-long arithmetic.",
            "G and !G partition every finite-limit case, including finite equality and high-bit inputs.",
            "All four source paths terminate in the stated 0-or-1 decision, with no page or shrink bypass.",
            "This matches reaching Linux PAGE_ALIGN after lines 142-153, conditional on the caller's snapshots."],
        source_structure=structure, linux_basis=basis,
        limitations=[
            "No proof of the native compiler or emitted object is supplied by this source derivation.",
            "No process metadata acquisition, synchronization, ownership or resource-limit permission check.",
            "No computation of CONFIG_COMPAT_BRK, randomization or authoritative min_brk.",
            "No later Linux VMA collision, allocation, locked-memory or physical publication checks.",
            "No current coordinator or syscall dispatch change and no full Linux acceptance."],
        subject_entries_executed=0, native_compilations=0, native_libraries_loaded=0,
        runtime_activation=False)
    require(proof["source_structure"] == structure, "derivation graph")
    return {SOURCE_PATH: SOURCE, ABI_PATH: abi_raw, PROOF_PATH: canonical_json(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    outputs = compose()
    for relative, raw in outputs.items():
        path = args.root.resolve() / relative
        if args.check:
            require(path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
                    "authored byte mismatch: " + relative)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps(dict(status="PASS", mode="check" if args.check else "author",
        scope="static-source-identity-and-structure",
        files={p:dict(bytes=len(b),sha256=sha(b)) for p,b in outputs.items()},
        source_structure=source_structure(SOURCE), native_compilations=0,
        subject_entries_executed=0, runtime_activation=False), sort_keys=True))


if __name__ == "__main__":
    main()
