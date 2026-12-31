#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the complete unchanged pinned Linux CRC7 unit through host ABI shims."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_crc7_v1 as author
import hia_primitives_native as native

EXPORTS = ("oracle_crc7_be", "oracle_crc7_byte")
TABLE = "crc7_be_syndrome_table"
SCHEMA = "heptakernel.original-linux-crc7-reference.v1"
require, identity = native.require, native.identity
REFERENCE = ROOT / "tests/linux_reference"


def strict(raw):
    def pairs(rows):
        out = {}
        for k, v in rows:
            require(k not in out, "Duplicate JSON key"); out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def files():
    author.original_table(); lock = strict(author.LOCK.read_bytes()); out = []
    host = {"tests/linux_reference/crc7_v1.c", *(
        "tests/linux_reference/crc7_v1_shim/linux/" + name for name in ("types.h", "module.h", "export.h"))}
    require({r["local_path"] for r in lock["host_files"]} == host, "Host shim set changed")
    for row in [*lock["files"], *lock["host_files"]]:
        path = ROOT / row["local_path"]; raw = path.read_bytes()
        require(len(raw) == row["bytes"] and native.sha(raw) == row["sha256"], "Reference bytes changed")
        out.append(path)
    return out


def source_paths():
    return [Path(__file__).resolve(), *author.source_paths(), *files()]


def dependencies(path):
    text = Path(path).read_text().replace("\\\n", "")
    require(":" in text, "Missing compiler dependency target")
    return sorted({str(Path(p).resolve()) for p in shlex.split(text.split(":", 1)[1])})


def artifacts(output):
    return {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p != output / "report.json"}


def build(output):
    output = Path(output).resolve(); require(not output.is_relative_to(ROOT), "C output must be outside checkout")
    output.mkdir(parents=True, exist_ok=False)
    original = files(); compiler = shutil.which("gcc"); require(compiler is not None, "GNU C compiler required")
    compiler = str(Path(compiler).resolve())
    for p in original:
        target = output / "inputs" / p.relative_to(REFERENCE); target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(p.read_bytes())
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), compiler=identity(compiler),
                  source_inputs={str(p.relative_to(ROOT)): identity(p) for p in source_paths()},
                  original_source_modifications=0, native_calls=0, full_linux_acceptance="HOLD")
    try:
        result = subprocess.run([compiler, "--version"], capture_output=True, check=True)
        (output / "compiler-version.stdout").write_bytes(result.stdout)
        require(b"gcc" in result.stdout.lower() or b"free software foundation" in result.stdout.lower(), "GNU compiler required")
        for index in (1, 2):
            argv = [compiler, "-std=gnu11", "-O2", "-fPIC", "-fvisibility=hidden", "-fno-builtin", "-fno-stack-protector",
                    "-nostdlib", "-shared", "-Wl,--no-undefined", "-Wl,-Bsymbolic", "-Wl,--build-id=none", "-Wl,-z,noexecstack",
                    "-I" + str(output / "inputs/crc7_v1_locked/include"), "-I" + str(output / "inputs/crc7_v1_shim"),
                    "-MD", "-MF", str(output / f"reference-{index}.d"), str(output / "inputs/crc7_v1.c"),
                    "-o", str(output / f"reference-{index}.so")]
            result = subprocess.run(argv, capture_output=True, timeout=60)
            for name, raw in (("stdout", result.stdout), ("stderr", result.stderr)):
                (output / f"compile-{index}.{name}").write_bytes(raw)
            native.save(output / f"compile-{index}.json", dict(argv=argv, exit_code=result.returncode))
            require(result.returncode == 0 and not result.stderr, "Original C compilation failed")
        deps = dependencies(output / "reference-1.d")
        require(deps == dependencies(output / "reference-2.d"), "Repeated C dependencies differ")
        require({str((output / "inputs" / p.relative_to(REFERENCE)).resolve()) for p in original} <= set(deps),
                "Original C/header/shim did not enter the compiler")
        report["dependencies"] = {}
        for name in deps:
            target = output / "dependency-inputs" / name.lstrip("/"); target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(name).read_bytes())
            report["dependencies"][name] = dict(original=identity(name), snapshot=str(target.relative_to(output)))
        report.update(status="BUILT", library=identity(output / "reference-1.so"), artifacts=artifacts(output))
    finally:
        native.save(output / "report.json", report)
    return verify(output / "report.json")


def verify(report_path):
    report_path = Path(report_path).resolve(); report = strict(report_path.read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Incomplete C reference")
    output = Path(report["output"]); original = files()
    require(report_path == output / "report.json", "Reference report path differs")
    require(report["source_inputs"] == {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}, "C source closure changed")
    for p in original:
        require((output / "inputs" / p.relative_to(REFERENCE)).read_bytes() == p.read_bytes(), "Original C snapshot changed")
    require(identity(report["compiler"]["path"]) == report["compiler"], "GNU compiler identity changed")
    require(report["artifacts"] == artifacts(output), "Reference artifact inventory changed")
    parsed = []
    for index in (1, 2):
        receipt = strict((output / f"compile-{index}.json").read_bytes())
        require(receipt["exit_code"] == 0 and not (output / f"compile-{index}.stderr").read_bytes(), "C compilation did not pass")
        require(dependencies(output / f"reference-{index}.d") == sorted(report["dependencies"]), "C dependency set changed")
        parsed.append(native.inspect_oracle_library(output / f"reference-{index}.so", EXPORTS))
    require((output / "reference-1.so").read_bytes() == (output / "reference-2.so").read_bytes(), "Repeated complete C libraries differ")
    for name, row in report["dependencies"].items():
        require(identity(name) == row["original"], "C build dependency changed")
        require((output / row["snapshot"]).read_bytes() == Path(name).read_bytes(), "C dependency snapshot differs")
    table = parsed[0]["symbols"][TABLE]; section = parsed[0]["sections"][".rodata"]
    at = table["value"] - section["address"]
    require(table["size"] == 256 and section["flags"] == 2 and 0 <= at <= section["size"] - 256, "Original table mapping changed")
    require(section["data"][at:at + 256] == bytes(author.original_table()), "Original compiled table differs")
    require(identity(output / "reference-1.so") == report["library"], "Reference library identity changed")
    require(report["original_source_modifications"] == report["native_calls"] == 0, "C build scope changed")
    return report


def loaded(report):
    parsed = native.inspect_oracle_library(report["library"]["path"], EXPORTS)
    library = C.CDLL(report["library"]["path"])
    library.oracle_crc7_be.argtypes = [C.c_uint64, C.c_void_p, C.c_uint64]
    library.oracle_crc7_byte.argtypes = [C.c_uint64, C.c_uint64]
    for name in EXPORTS: getattr(library, name).restype = C.c_uint64
    base = C.cast(library.oracle_crc7_be, C.c_void_p).value - parsed["symbols"][EXPORTS[0]]["value"]
    expected = {"text": (parsed["sections"][".text"]["address"], parsed["sections"][".text"]["data"]),
                "table": (parsed["symbols"][TABLE]["value"], bytes(author.original_table()))}
    def check():
        result = {}
        for name, (offset, raw) in expected.items():
            result[name] = C.string_at(base + offset, len(raw))
            require(result[name] == raw, "Loaded original C text/table changed")
        return result
    check()
    return library, check


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path); group.add_argument("--verify-only", type=Path)
    args = parser.parse_args(); require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Use -I -S -B")
    result = verify(args.verify_only) if args.verify_only else build(args.output)
    print(json.dumps(dict(status=result["status"], library=result["library"], dependencies=len(result["dependencies"])), sort_keys=True))
