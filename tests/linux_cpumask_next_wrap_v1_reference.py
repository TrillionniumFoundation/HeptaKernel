#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and read back exact Linux cpumask_next_wrap C for fixed LP64 64/65.

The copied Linux regions remain unchanged. Only configuration/symbol-prefix
bridges and ABI assertions are supplied. Build performs two complete C
compilations; verification only reads files and pure ELF structures. Neither
operation loads or calls a subject. Native callers must consume this report.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Reference qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_bcmp_v1_reference as common

require, sha = common.require, common.sha
identity, mode, save = common.identity, common.mode, common.save
SCHEMA = "heptakernel.linux-cpumask-next-wrap-reference.v1"
LOCK = "compatibility/native-linux-cpumask-next-wrap-v1-linux-source-lock.json"
LOCK_SHA = "dbe0fc617ca66e007f879cc6bd4eeb1587c905b96d4b446e43da1c9db5f0ca36"
LOCK_BYTES = 30880
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
UNIT = "tests/linux_reference/cpumask_next_wrap_v1_translation_unit.c"
EXPORTS = ("oracle_cpumask_next_wrap_nr64", "oracle_cpumask_next_wrap_nr65")
exports = EXPORTS
FLAGS = (
    "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-type-limits",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-fno-semantic-interposition", "-fvisibility=hidden",
    "-frandom-seed=heptakernel-cpumask-next-wrap-reference-v1",
    "-fPIC", "-shared", "-nostdinc", "-nostdlib", "-Wl,--no-undefined",
    "-Wl,-z,noexecstack", "-Wl,--build-id=none",
    "-Wl,-soname,libheptakernel-cpumask-next-wrap-reference-v1.so", "-MD",
)
PREAMBLE = "/* SPDX-License-Identifier: GPL-2.0-only */\n/* Fixed LP64 host reference bridge. Complete original files and notices are\n * retained in cpumask_next_wrap_v1_locked; copied regions below are unchanged.\n */\n// SPDX-License-Identifier: GPL-2.0-or-later\n/* bit search implementation\n *\n * Copyright (C) 2004 Red Hat, Inc. All Rights Reserved.\n * Written by David Howells (dhowells@redhat.com)\n *\n * Copyright (C) 2008 IBM Corporation\n * 'find_last_bit' is written by Rusty Russell <rusty@rustcorp.com.au>\n * (Inspired by David Howell's find_next_bit implementation)\n *\n * Rewritten by Yury Norov <yury.norov@gmail.com> to decrease\n * size and improve performance, 2015.\n */\n\n\n#if !defined(__GNUC__) || defined(__clang__) || !defined(__x86_64__) || defined(__ILP32__)\n#error \"This reference profile requires GNU C on LP64 x86-64\"\n#endif\n#if defined(__CHECKER__) || defined(__ASSEMBLY__) || defined(__ASSEMBLER__) || defined(CONFIG_TRACE_BRANCH_PROFILING) || defined(CONFIG_DEBUG_PER_CPU_MAPS)\n#error \"Unsupported preprocessing profile\"\n#endif\n#if !__has_attribute(__error__)\n#error \"Original compiletime assertion attribute is required\"\n#endif\n#define CONFIG_64BIT 1\n#define CONFIG_FORCE_NR_CPUS 1\n_Static_assert(__CHAR_BIT__ == 8, \"eight-bit byte required\");\n_Static_assert(sizeof(int) == 4 && (int)-1 < 0, \"signed int32 required\");\n_Static_assert(sizeof(unsigned int) == 4 && (unsigned int)-1 > 0, \"unsigned int32 required\");\n_Static_assert(sizeof(long) == 8 && sizeof(unsigned long) == 8, \"LP64 long required\");\n_Static_assert(sizeof(void *) == 8 && sizeof(__SIZE_TYPE__) == 8, \"LP64 pointer and size_t required\");\n".encode()
PROFILE_BEFORE = {
    64: "\n/* Fixed original configuration NR_CPUS=64. */\n#define CONFIG_NR_CPUS 64\n#define cpumask cpumask_nr64\n#define cpumask_t cpumask_t_nr64\n#define cpu_max_bits_warn cpu_max_bits_warn_nr64\n#define cpumask_check cpumask_check_nr64\n#define cpumask_next_wrap cpumask_next_wrap_nr64\n".encode(),
    65: "\n/* Fixed original configuration NR_CPUS=65. */\n#define CONFIG_NR_CPUS 65\n#define cpumask cpumask_nr65\n#define cpumask_t cpumask_t_nr65\n#define cpu_max_bits_warn cpu_max_bits_warn_nr65\n#define cpumask_check cpumask_check_nr65\n#define cpumask_next_wrap cpumask_next_wrap_nr65\n".encode(),
}
PROFILE_AFTER = {
    64: "\n_Static_assert(small_cpumask_bits == 64, \"Original small_cpumask_bits differs\");\n_Static_assert(nr_cpu_ids == 64, \"CONFIG_FORCE_NR_CPUS is required\");\n_Static_assert(sizeof(struct cpumask) == 8, \"Original struct extent differs\");\n_Static_assert(sizeof(((struct cpumask *)0)->bits) == 8, \"Original array extent differs\");\n_Static_assert(__alignof__(struct cpumask) == 8, \"Original mask alignment differs\");\n_Static_assert(__builtin_offsetof(struct cpumask, bits) == 0, \"Original bits offset differs\");\n_Static_assert(__builtin_types_compatible_p(typeof(&cpumask_next_wrap),\n    unsigned int (*)(int, const struct cpumask *)), \"Original C function type differs\");\n__attribute__((visibility(\"default\")))\nunsigned int oracle_cpumask_next_wrap_nr64(int n, const struct cpumask *src)\n{\n    return cpumask_next_wrap(n, src);\n}\n#undef cpumask_next_wrap\n#undef cpumask_check\n#undef cpu_max_bits_warn\n#undef cpumask_t\n#undef cpumask\n#undef cpumask_bits\n#undef small_cpumask_bits\n#undef large_cpumask_bits\n#undef nr_cpu_ids\n#undef NR_CPUS\n#undef CONFIG_NR_CPUS\n".encode(),
    65: "\n_Static_assert(small_cpumask_bits == 65, \"Original small_cpumask_bits differs\");\n_Static_assert(nr_cpu_ids == 65, \"CONFIG_FORCE_NR_CPUS is required\");\n_Static_assert(sizeof(struct cpumask) == 16, \"Original struct extent differs\");\n_Static_assert(sizeof(((struct cpumask *)0)->bits) == 16, \"Original array extent differs\");\n_Static_assert(__alignof__(struct cpumask) == 8, \"Original mask alignment differs\");\n_Static_assert(__builtin_offsetof(struct cpumask, bits) == 0, \"Original bits offset differs\");\n_Static_assert(__builtin_types_compatible_p(typeof(&cpumask_next_wrap),\n    unsigned int (*)(int, const struct cpumask *)), \"Original C function type differs\");\n__attribute__((visibility(\"default\")))\nunsigned int oracle_cpumask_next_wrap_nr65(int n, const struct cpumask *src)\n{\n    return cpumask_next_wrap(n, src);\n}\n#undef cpumask_next_wrap\n#undef cpumask_check\n#undef cpu_max_bits_warn\n#undef cpumask_t\n#undef cpumask\n#undef cpumask_bits\n#undef small_cpumask_bits\n#undef large_cpumask_bits\n#undef nr_cpu_ids\n#undef NR_CPUS\n#undef CONFIG_NR_CPUS\n".encode(),
}


def strict(raw):
    def pairs(items):
        result = {}
        for name, value in items:
            require(name not in result, "Duplicate JSON key: " + name)
            result[name] = value
        return result
    def invalid(token):
        raise ValueError("Noninteger JSON number: " + token)
    return json.loads(raw, object_pairs_hook=pairs, parse_float=invalid, parse_constant=invalid)


def equal(observed, expected):
    if type(observed) is not type(expected):
        return False
    if isinstance(expected, dict):
        return observed.keys() == expected.keys() and all(equal(observed[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(observed) == len(expected) and all(equal(a, b) for a, b in zip(observed, expected, strict=True))
    return observed == expected


def same(observed, expected, message):
    require(equal(observed, expected), message)


def checked_lock(root=ROOT):
    path = Path(root) / LOCK
    raw = path.read_bytes()
    require((len(raw), sha(raw)) == (LOCK_BYTES, LOCK_SHA), "Pinned cpumask source lock changed")
    lock = strict(raw)
    require(lock["schema"] == "heptakernel.native-linux-cpumask-next-wrap-linux-source-lock.v1"
            and lock["repository"] == "gregkh/linux" and lock["commit"] == COMMIT,
            "Original Linux identity changed")
    require(len(lock["files"]) == 20 and len(lock["selected_regions"]) == 61
            and lock["original_region_bytes"] == 8213, "Original closure inventory changed")
    return lock


def original_sources(root=ROOT):
    root = Path(root).resolve(strict=True)
    lock = checked_lock(root)
    files = {}
    for row in lock["files"]:
        name = row["local_path"]
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == name and name not in files, "Invalid original source path")
        path = root / relative
        require(path.resolve(strict=True) == path and path.is_file(), "Indirect original source path")
        raw = path.read_bytes()
        require((len(raw), sha(raw), common.git_blob(raw), mode(path)) ==
                (row["bytes"], row["sha256"], row["git_blob"], row["mode"]),
                "Complete pinned Linux file changed: " + name)
        files[name] = dict(identity(path), git_blob=common.git_blob(raw), mode=mode(path))
    require(sum(row["bytes"] for row in files.values()) == 225155, "Original complete source size changed")
    return dict(lock=identity(root / LOCK), files=files, original_file_count=20,
                original_file_bytes=225155, unique_regions=61, unique_region_bytes=8213)


def original_definitions(root=ROOT):
    root = Path(root).resolve(strict=True)
    original_sources(root)
    lock = checked_lock(root)
    definitions = {}
    for row in lock["selected_regions"]:
        name = row["name"]
        require(name not in definitions, "Duplicate original region")
        raw = (root / row["local_path"]).read_bytes()
        selected = raw[row["offset"]:row["offset"] + row["bytes"]]
        require((len(selected), sha(selected)) == (row["bytes"], row["sha256"]),
                "Original region changed: " + name)
        definitions[name] = selected
    def section(name):
        row = next(row for row in lock["selected_regions"] if row["name"] == name)
        comment = "\n/* Original %s bytes %d..%d: %s. */\n" % (
            row["path"], row["offset"], row["offset"] + row["bytes"], name)
        return comment.encode() + definitions[name]
    blocks = [PREAMBLE]
    blocks.extend(section(name) for name in lock["common_region_order"])
    for capacity in (64, 65):
        blocks.append(PROFILE_BEFORE[capacity])
        blocks.extend(section(name) for name in lock["profile_region_order"])
        blocks.append(PROFILE_AFTER[capacity])
    unit = b"".join(blocks)
    expected = lock["translation_unit"]
    require(expected["path"] == UNIT and (len(unit), sha(unit)) ==
            (expected["bytes"], expected["sha256"]), "Assembled original translation unit changed")
    require((root / UNIT).read_bytes() == unit, "Saved translation unit differs from exact assembly")
    return unit, lock["selected_regions"]


def c_signatures():
    return {name: dict(result="unsigned-int32", parameters=["signed-int32", "const-cpumask-pointer"],
                       original_struct_bytes=8 if name.endswith("64") else 16,
                       original_struct_alignment=8) for name in EXPORTS}


def source_paths():
    original_sources()
    paths = set(common.source_paths())
    paths.update(ROOT / row["local_path"] for row in checked_lock()["files"])
    paths.update((ROOT / LOCK, ROOT / UNIT, Path(__file__).resolve(),
                  ROOT / "tests/test_linux_cpumask_next_wrap_v1_reference.py"))
    for path in paths:
        require(path.is_file() and path.resolve(strict=True) == path and path.is_relative_to(ROOT),
                "Missing, linked, or external reference input: " + str(path))
    return sorted(paths)


def source_manifest():
    return {str(path.relative_to(ROOT)): dict(identity(path), mode=mode(path)) for path in source_paths()}


def profile():
    return dict(original_profiles=checked_lock()["profiles"], original_result="unsigned-int32",
                original_cursor="signed-int32", original_function="cpumask_next_wrap",
                original_unique_regions=61, original_unique_region_bytes=8213,
                constant_nr_cpu_ids=True, warning_effects=False, signed_overflow_domain_extended=False,
                INT_MAX_called=False, out_of_object_C_paths_called=False)


def compile_argv(compiler, output, index):
    output = Path(output)
    return [str(compiler), *FLAGS, "-MF", str(output / ("reference-%d.d" % index)),
            "-MT", "reference.so", "-o", str(output / ("reference-%d.so" % index)),
            str(output / "cpumask-next-wrap-reference.c")]


def elf_identity(path):
    parsed = common.native.inspect_oracle_library(path, EXPORTS)
    text, entries = parsed["sections"][".text"], {}
    for name in EXPORTS:
        symbol = parsed["symbols"][name]
        start, length = symbol["value"] - text["address"], symbol["size"]
        require(0 <= start < start + length <= len(text["data"]), "Original export escapes complete text")
        entries[name] = dict(address=symbol["value"], bytes=length, sha256=sha(text["data"][start:start + length]))
    return dict(file=identity(path), exports=entries, text_bytes=len(text["data"]), text_sha256=sha(text["data"]),
                undefined_symbols=[], needed_libraries=[],
                original_elf_gate="hia_primitives_native.inspect_oracle_library")


def build(output, *, cc="/usr/bin/gcc"):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh external reference output required")
    preflight, sources = original_sources(), source_manifest()
    unit, regions = original_definitions()
    output.mkdir(parents=True, mode=0o700)
    (output / "temporary").mkdir(mode=0o700)
    source = output / "cpumask-next-wrap-reference.c"
    source.write_bytes(unit)
    env = common.environment(output)
    compiler = common.tool_path(cc, env)
    for name, row in sources.items():
        copied = output / "inputs" / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes((ROOT / name).read_bytes())
        copied.chmod(row["mode"])
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), commands=[], environment=env,
                  source_inputs=sources, source_preflight=preflight, source=identity(source), regions=regions,
                  compiler=identity(compiler), toolchain={}, exports=list(EXPORTS), signatures=c_signatures(),
                  configuration=profile(), original_c_compiler_attempts=0, original_c_compilations=0,
                  compiler_driver_processes_started=0, original_c_calls=0, hia_calls=0, library_loads=0,
                  guest_executions=0, actual_C_dependency_gate_passed=False, actual_ELF_gate_passed=False,
                  default_runtime_adopted=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        version = common.command(output, report, "compiler-version", [str(compiler), "--version"])
        require(b"gcc" in version.lower() or b"free software foundation" in version.lower(), "GNU C compiler required")
        for role in common.TOOL_ROLES:
            spelling = common.command(output, report, "locate-" + role,
                                      [str(compiler), "-print-prog-name=" + role]).decode().strip()
            report["toolchain"][role] = identity(common.tool_path(spelling, env))
        libraries, dependencies = [], []
        for index in (1, 2):
            common.command(output, report, "compile-%d" % index,
                           compile_argv(compiler, output, index), compilation=True)
            report["original_c_compilations"] += 1
            dependencies.append(common.dependency_binding(output / ("reference-%d.d" % index), source, output))
            libraries.append(elf_identity(output / ("reference-%d.so" % index)))
        require(Path(libraries[0]["file"]["path"]).read_bytes() == Path(libraries[1]["file"]["path"]).read_bytes(),
                "Two complete original C compilations differ")
        report.update(libraries=libraries, library=libraries[0]["file"], dependencies=dependencies,
                      actual_C_dependency_gate_passed=True, actual_ELF_gate_passed=True)
        report["output_files"], report["status"] = common.artifacts(output), "BUILT"
        save(output / "report.json", report)
        verify(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        save(output / "report.json", report)
        raise


def verify(report_path):
    """Read files and pure ELF structures only; no compiler, decoder, loader or entry."""
    report_path = Path(report_path).resolve(strict=True)
    report = strict(report_path.read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "BUILT", "Incomplete original cpumask reference")
    expected_keys = {
        "schema", "status", "output", "commands", "environment", "source_inputs", "source_preflight",
        "source", "regions", "compiler", "toolchain", "exports", "signatures", "configuration",
        "original_c_compiler_attempts", "original_c_compilations", "compiler_driver_processes_started",
        "original_c_calls", "hia_calls", "library_loads", "guest_executions",
        "actual_C_dependency_gate_passed", "actual_ELF_gate_passed", "default_runtime_adopted",
        "full_linux_acceptance", "libraries", "library", "dependencies", "output_files",
    }
    require(type(report) is dict and set(report) == expected_keys, "Reference report fields differ")
    output = Path(report["output"])
    require(output.resolve(strict=True) == output and report_path == output / "report.json",
            "Reference report location differs")
    same(report["source_preflight"], original_sources(), "Complete pinned source binding changed")
    same(report["source_inputs"], source_manifest(), "Complete reference source closure changed")
    for name, row in report["source_inputs"].items():
        original, copied = ROOT / name, output / "inputs" / name
        require(copied.resolve(strict=True) == copied and copied.read_bytes() == original.read_bytes(),
                "Complete source snapshot differs: " + name)
        same(mode(copied), row["mode"], "Snapshot mode changed")
        same(mode(original), row["mode"], "Original source mode changed")
    unit, regions = original_definitions()
    source = output / "cpumask-next-wrap-reference.c"
    require(source.read_bytes() == unit, "Generated translation unit differs")
    same(report["source"], identity(source), "Generated translation unit identity changed")
    same(report["regions"], regions, "Original selected regions changed")
    same(report["configuration"], profile(), "Original C configuration changed")
    same(report["exports"], list(EXPORTS), "Reference exports changed")
    same(report["signatures"], c_signatures(), "Reference ABI changed")
    same(report["environment"], common.environment(output), "Controlled reference environment changed")
    same(report["compiler"], identity(report["compiler"]["path"]), "Compiler identity changed")
    require(set(report["toolchain"]) == set(common.TOOL_ROLES), "Incomplete compiler toolchain")
    for role, row in report["toolchain"].items():
        same(row, identity(row["path"]), "Compiler helper changed: " + role)
        spelling = (output / ("locate-" + role + ".stdout")).read_text().strip()
        same(row, identity(common.tool_path(spelling, report["environment"])), "Located compiler helper changed")
    compiler = report["compiler"]["path"]
    commands = [("compiler-version", [compiler, "--version"], False)]
    commands.extend(("locate-" + role, [compiler, "-print-prog-name=" + role], False) for role in common.TOOL_ROLES)
    commands.extend(("compile-%d" % index, compile_argv(compiler, output, index), True) for index in (1, 2))
    require(type(report["commands"]) is list and len(report["commands"]) == len(commands) == 7,
            "Wrong compiler-driver inventory")
    for row, (label, argv, compilation) in zip(report["commands"], commands, strict=True):
        expected = dict(label=label, argv=argv, cwd=str(output), environment=report["environment"],
                        timeout_seconds=60, started=True, compilation=compilation, exit=0,
                        process_group_stopped=True, error=None,
                        stdout=identity(output / (label + ".stdout")), stderr=identity(output / (label + ".stderr")))
        same(row, expected, "Reference process/captures changed: " + label)
        require((output / (label + ".stderr")).read_bytes() == b"", "Compiler diagnostics changed")
    version = (output / "compiler-version.stdout").read_bytes().lower()
    require(b"gcc" in version or b"free software foundation" in version, "GNU C provenance missing")
    dependencies = [common.dependency_binding(output / ("reference-%d.d" % index), source, output)
                    for index in (1, 2)]
    same(report["dependencies"], dependencies, "Actual C dependencies changed")
    libraries = [elf_identity(output / ("reference-%d.so" % index)) for index in (1, 2)]
    same(report["libraries"], libraries, "Original C ELF evidence differs")
    same(report["library"], libraries[0]["file"], "Selected C image differs")
    require(libraries[0]["file"]["sha256"] == libraries[1]["file"]["sha256"], "Repeated complete C images differ")
    for key, value in (("original_c_compiler_attempts", 2), ("original_c_compilations", 2),
                       ("compiler_driver_processes_started", 7), ("original_c_calls", 0),
                       ("hia_calls", 0), ("library_loads", 0), ("guest_executions", 0),
                       ("actual_C_dependency_gate_passed", True), ("actual_ELF_gate_passed", True),
                       ("default_runtime_adopted", False), ("full_linux_acceptance", "HOLD")):
        same(report[key], value, "Reference count/scope changed: " + key)
    same(report["output_files"], common.artifacts(output), "Complete reference artifacts changed")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--output", type=Path)
    choice.add_argument("--verify-only", type=Path)
    parser.add_argument("--cc", default="/usr/bin/gcc")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Use isolated -I -S -B Python")
    report = verify(args.verify_only) if args.verify_only else build(args.output, cc=args.cc)
    print(json.dumps(dict(status=report["status"], library=report["library"], exports=report["exports"],
                         original_c_compilations=report["original_c_compilations"],
                         actual_dependency_counts=[row["count"] for row in report["dependencies"]],
                         original_c_calls=0, hia_calls=0, library_loads=0), sort_keys=True))


if __name__ == "__main__":
    main()
