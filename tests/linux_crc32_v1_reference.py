#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build unchanged Linux CRC32 and its original table generator, twice each."""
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
import author_linux_crc32_v1 as author
import hia_primitives_native as native

EXPORTS = tuple("oracle_" + kind for kind in author.OPERATIONS)
TABLES = author.TABLES
CONFIG = ROOT / "tests/linux_reference/crc32_v1_shim/generated/autoconf.h"
CONFIG_TARGET = "inputs/crc32_v1_locked/include/generated/autoconf.h"
SCHEMA = "heptakernel.original-linux-crc32-reference.v1"
require, identity = native.require, native.identity
REFERENCE = ROOT / "tests/linux_reference"


def strict(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            require(key not in out, "Duplicate JSON key"); out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def files():
    author.original_tables(); lock = strict(author.LOCK.read_bytes()); out = []
    host = {"tests/linux_reference/crc32_v1.c", *(
        "tests/linux_reference/crc32_v1_shim/linux/" + name for name in ("types.h", "module.h", "export.h", "bitrev.h")), str(CONFIG.relative_to(ROOT))}
    require({row["local_path"] for row in lock["host_files"]} == host, "Host shim set changed")
    for row in [*lock["files"], *lock["host_files"], lock["generated_table"]]:
        path = ROOT / row["local_path"]; raw = path.read_bytes()
        require((len(raw), native.sha(raw)) == (row["bytes"], row["sha256"]), "Reference bytes changed")
        out.append(path)
    require(lock["generated_config"] == dict(source_local_path=str(CONFIG.relative_to(ROOT)),
        build_relative_path=CONFIG_TARGET, origin="Explicit host-generated generic configuration; not an upstream tracked file"),
        "Host-generated configuration mapping changed")
    return out


def source_paths():
    return sorted(set([Path(__file__).resolve(), *author.source_paths(), *files()]))


def dependencies(path):
    text = Path(path).read_text().replace("\\\n", "")
    require(":" in text, "Missing compiler dependency target")
    return sorted({str(Path(p).resolve()) for p in shlex.split(text.split(":", 1)[1])})


def artifacts(output):
    return {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p != output / "report.json"}


def build(output):
    output = Path(output).resolve(); require(not output.is_relative_to(ROOT), "C output must be outside checkout")
    output.mkdir(parents=True, exist_ok=False); original = files()
    compiler = shutil.which("gcc"); require(compiler is not None, "GNU C compiler required")
    compiler = str(Path(compiler).resolve())
    for path in original:
        target = output / "inputs" / path.relative_to(REFERENCE); target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    config_copy = output / CONFIG_TARGET; config_copy.parent.mkdir(parents=True, exist_ok=True)
    config_copy.write_bytes(CONFIG.read_bytes())
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), compiler=identity(compiler),
                  source_inputs={str(p.relative_to(ROOT)): identity(p) for p in source_paths()},
                  original_source_modifications=0, native_calls=0, generator_executions=2,
                  generated_config=dict(source=identity(CONFIG), compiled_copy=identity(config_copy)),
                  architecture_acceleration=False, full_linux_acceptance="HOLD")
    def execute(label, argv):
        result = subprocess.run(argv, capture_output=True, timeout=60)
        for name, raw in (("stdout", result.stdout), ("stderr", result.stderr)):
            (output / (label + "." + name)).write_bytes(raw)
        native.save(output / (label + ".json"), dict(argv=argv, exit_code=result.returncode))
        require(result.returncode == 0 and not result.stderr, "Original C command failed: " + label)
        return result.stdout
    try:
        version = execute("compiler-version", [compiler, "--version"])
        require(b"gcc" in version.lower() or b"free software foundation" in version.lower(), "GNU compiler required")
        for index in (1, 2):
            execute(f"compile-generator-{index}", [compiler, "-std=gnu11", "-O2", "-fno-stack-protector",
                "-Wl,--build-id=none", "-MD", "-MF", str(output / f"generator-{index}.d"),
                str(output / "inputs/crc32_v1_locked/lib/crc/gen_crc32table.c"), "-o", str(output / f"generator-{index}")])
            table = execute(f"generate-{index}", [str(output / f"generator-{index}")])
            require(table == author.GENERATED.read_bytes(), "Actual original generator output differs")
            execute(f"compile-reference-{index}", [compiler, "-std=gnu11", "-O2", "-fPIC", "-fvisibility=hidden",
                "-fno-builtin", "-fno-stack-protector", "-nostdlib", "-shared", "-Wl,--no-undefined",
                "-Wl,-Bsymbolic", "-Wl,--build-id=none", "-Wl,-z,noexecstack",
                "-I" + str(output / "inputs/crc32_v1_locked/include"), "-I" + str(output / "inputs/crc32_v1_shim"),
                "-I" + str(output / "inputs/crc32_v1_generated"), "-MD", "-MF", str(output / f"reference-{index}.d"),
                str(output / "inputs/crc32_v1.c"), "-o", str(output / f"reference-{index}.so")])
        deps = set()
        for kind in ("generator", "reference"):
            first = dependencies(output / f"{kind}-1.d")
            require(first == dependencies(output / f"{kind}-2.d"), "Repeated C dependencies differ")
            deps.update(first)
        required = {str(output / "inputs" / p.relative_to(REFERENCE)) for p in original if p.name != "Makefile" and p != CONFIG}
        required.add(str(config_copy))
        require(required <= deps, "Original C/header/generator/shim did not enter compiler")
        report["dependencies"] = {}
        for name in sorted(deps):
            target = output / "dependency-inputs" / name.lstrip("/"); target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(name).read_bytes())
            report["dependencies"][name] = dict(original=identity(name), snapshot=str(target.relative_to(output)))
        report.update(status="BUILT", library=identity(output / "reference-1.so"), artifacts=artifacts(output))
    finally:
        native.save(output / "report.json", report)
    return verify(output / "report.json")


def table_bytes(kind):
    return b"".join(value.to_bytes(4, "little") for value in author.original_tables()[kind])


def table_mapping(parsed, kind):
    symbol = parsed["symbols"][TABLES[kind]]; section = parsed["sections"][".rodata"]
    at = symbol["value"] - section["address"]; raw = table_bytes(kind)
    require(symbol["size"] == len(raw) and section["flags"] == 2 and 0 <= at <= section["size"] - len(raw), "Original table mapping changed")
    require(section["data"][at:at + len(raw)] == raw and symbol["value"] % 64 == 0, "Original table bytes/alignment differ")
    return symbol["value"], raw


def verify(report_path):
    report_path = Path(report_path).resolve(); report = strict(report_path.read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Incomplete C reference")
    output = Path(report["output"]); original = files()
    require(report_path == output / "report.json", "Reference report path differs")
    require(report["source_inputs"] == {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}, "C source closure changed")
    for path in original:
        require((output / "inputs" / path.relative_to(REFERENCE)).read_bytes() == path.read_bytes(), "Original C snapshot changed")
    require(report["generated_config"] == dict(source=identity(CONFIG), compiled_copy=identity(output / CONFIG_TARGET)),
            "Host-generated configuration identity changed")
    require((output / CONFIG_TARGET).read_bytes() == CONFIG.read_bytes(), "Compiled generic configuration differs")
    require(identity(report["compiler"]["path"]) == report["compiler"], "GNU compiler identity changed")
    require(report["artifacts"] == artifacts(output), "Reference artifact inventory changed")
    all_deps = set()
    for index in (1, 2):
        for label in (f"compile-generator-{index}", f"generate-{index}", f"compile-reference-{index}", "compiler-version"):
            receipt = strict((output / (label + ".json")).read_bytes())
            require(receipt["exit_code"] == 0 and not (output / (label + ".stderr")).read_bytes(), "C command did not pass")
        require((output / f"generate-{index}.stdout").read_bytes() == author.GENERATED.read_bytes(), "Original generator output changed")
        for kind in ("generator", "reference"):
            deps = dependencies(output / f"{kind}-{index}.d"); all_deps.update(deps)
            require(deps == dependencies(output / f"{kind}-1.d"), "Repeated dependency closure changed")
        parsed = native.inspect_oracle_library(output / f"reference-{index}.so", EXPORTS)
        for kind in TABLES: table_mapping(parsed, kind)
    require(all_deps == set(report["dependencies"]), "Dependency manifest changed")
    for pattern in ("generator-{}", "reference-{}.so"):
        require((output / pattern.format(1)).read_bytes() == (output / pattern.format(2)).read_bytes(), "Repeated complete C ELF differs")
    for name, row in report["dependencies"].items():
        require(identity(name) == row["original"], "C build dependency changed")
        require((output / row["snapshot"]).read_bytes() == Path(name).read_bytes(), "C dependency snapshot differs")
    require(identity(output / "reference-1.so") == report["library"], "Reference library changed")
    require(report["original_source_modifications"] == report["native_calls"] == 0 and report["generator_executions"] == 2,
            "C build scope changed")
    require(report["architecture_acceleration"] is False, "Unexpected C architecture path")
    return report


def loaded(report):
    parsed = native.inspect_oracle_library(report["library"]["path"], EXPORTS)
    library = C.CDLL(report["library"]["path"])
    for name in EXPORTS:
        getattr(library, name).argtypes = [C.c_uint64, C.c_void_p, C.c_uint64]
        getattr(library, name).restype = C.c_uint64
    base = C.cast(getattr(library, EXPORTS[0]), C.c_void_p).value - parsed["symbols"][EXPORTS[0]]["value"]
    expected = {"text": (parsed["sections"][".text"]["address"], parsed["sections"][".text"]["data"]),
                **{"table-" + kind: table_mapping(parsed, kind) for kind in TABLES}}
    def check():
        result = {}
        for name, (offset, raw) in expected.items():
            result[name] = C.string_at(base + offset, len(raw))
            require(result[name] == raw, "Loaded original C text/table changed")
        return result
    check(); return library, check


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path); group.add_argument("--verify-only", type=Path)
    args = parser.parse_args(); require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Use -I -S -B")
    result = verify(args.verify_only) if args.verify_only else build(args.output)
    print(json.dumps(dict(status=result["status"], library=result["library"], dependencies=len(result["dependencies"])), sort_keys=True))
