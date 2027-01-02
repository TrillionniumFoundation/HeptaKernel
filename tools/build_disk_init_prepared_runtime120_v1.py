#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freshly compile the explicit prepared 120-object source graph.

This is a new builder with new evidence. It never reads a historical build
report or uses an old runtime ELF as a compiler input. Guest qualification and
default-runtime installation remain separate gates.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh prepared runtime building requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_prepared_runtime120_plan_v1 as plan
import disk_init_prepared_runtime120_admission_v1 as admission
import disk_init_prepared_runtime120_image_v1 as image_binding
from hia_object_snapshot import sealed_objects, verify_originals
from hia_python_imports import local_import_closure

identity, sha, require = plan.identity, plan.sha, plan.require
SCHEMA = "heptakernel.prepared-runtime120-fresh-build.v1"
COMMAND_SCHEMA = SCHEMA + ".command"
SYSTEM_TOOLS = ("as", "ld", "nm", "objcopy", "objdump", "readelf")


def write_json(path, value):
    Path(path).write_bytes(plan.encoded(value))


def source_paths():
    return (plan.source_paths() | admission.sources() | image_binding.source_paths() |
            local_import_closure(ROOT, [Path(__file__).resolve()]) |
            {ROOT / "tests/test_disk_init_prepared_runtime120_plan_v1.py"})


def sources():
    paths = source_paths()
    require(all(path.resolve().is_relative_to(ROOT) for path in paths), "Source escaped checkout")
    return {path.resolve().relative_to(ROOT).as_posix(): identity(path)
            for path in sorted(paths)}


def copy_sources(output, expected):
    for name, receipt in expected.items():
        source = ROOT / name
        require(identity(source) == receipt, "Source changed before frozen copy")
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream: stream.write(source.read_bytes())
        require(target.read_bytes() == source.read_bytes() and identity(source) == receipt,
                "Frozen source copy differs")


def tools():
    result = {"python": identity(Path(sys.executable).resolve())}
    for name in SYSTEM_TOOLS:
        path = shutil.which(name); require(path is not None, "Missing build tool: " + name)
        result[name] = identity(Path(path).resolve())
    return result


def run(output, name, argv, commands, *, input_bytes=None, compiler=False, pass_fds=(), timeout=300):
    """Retain actual argv, exact input identity and both streams for every command."""
    output = Path(output); require(output.is_dir(), "Command output directory missing")
    require(name and "/" not in name and name not in (".", ".."), "Invalid command name")
    command = [str(value) for value in argv]
    receipt = dict(schema=COMMAND_SCHEMA, name=name, argv=command, cwd=str(ROOT),
        empty_path=compiler, timeout_seconds=timeout, pass_fds=list(pass_fds),
        stdin=None if input_bytes is None else dict(bytes=len(input_bytes), sha256=sha(input_bytes)),
        completed=False, returncode=None, timed_out=False)
    before = time.monotonic_ns()
    stdout = stderr = b""
    try:
        value = subprocess.run(command, input=input_bytes, cwd=ROOT,
            capture_output=True, timeout=timeout, pass_fds=pass_fds,
            env={"PATH": ""} if compiler else None)
        stdout, stderr = value.stdout, value.stderr
        receipt.update(completed=True, returncode=value.returncode)
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        receipt.update(timed_out=True, error=repr(error))
        raise
    except BaseException as error:
        receipt["error"] = repr(error); raise
    finally:
        receipt["duration_monotonic_ns"] = time.monotonic_ns() - before
        for label, raw in (("stdout", stdout), ("stderr", stderr)):
            path = output / (name + "." + label)
            with path.open("xb") as stream: stream.write(raw)
            receipt[label] = identity(path)
        path = output / (name + ".command.json")
        require(not path.exists(), "Command receipt would be overwritten")
        write_json(path, receipt); commands.append(identity(path))
    require(receipt["returncode"] == 0, "Command failed: " + name + " " + repr(receipt["returncode"]))
    return stdout


def compile_objects(output, source_plan, compilers, system_tools, report):
    root = output / "objects"; root.mkdir()
    objects, originals = [], []
    for row in source_plan["objects"]:
        directory = root / ("%03d" % row["index"]); directory.mkdir()
        source, rename, _ = plan.source_for(row["recipe"])
        require((len(source), sha(source), rename) ==
                (row["source_bytes"], row["source_sha256"], row["renamed_export"]),
                "Authored source differs from reviewed compile plan")
        source_path = directory / "source.hepta"
        with source_path.open("xb") as stream: stream.write(source)
        compiler = compilers[row["compiler_profile"]]
        before = identity(compiler); copies = []
        for index in range(2):
            report["subject_compiler_attempts"] += 1
            copies.append(run(directory, "compile-" + str(index), [compiler], report["commands"],
                              input_bytes=source, compiler=True))
            report["subject_compiler_invocations"] += 1
        require(copies[0] == copies[1] and copies[0].startswith(b"\x7fELF"),
                "Repeated native compiles differ")
        original = directory / "native.o"
        with original.open("xb") as stream: stream.write(copies[0])
        named = original
        if rename is not None:
            require(not run(directory, "undefined", [system_tools["nm"]["path"], "-u", original],
                            report["commands"]).strip(), "Closed terminal has undefined symbols")
            named = directory / "named.o"
            run(directory, "rename", [system_tools["objcopy"]["path"], "--redefine-sym",
                "f0=" + rename, original, named], report["commands"])
        require(identity(compiler) == before and source_path.read_bytes() == source,
                "Compiler or authored source changed during compilation")
        objects.append(named); originals.append(original)
        report["compiled_objects"].append(dict(index=row["index"], profile=row["compiler_profile"],
            source=identity(source_path), compiler=before, original=identity(original),
            object=identity(named), empty_path_identical_compiles=2,
            public_symbol_rename=rename))
        write_json(output / "report.json", report)
        print(json.dumps(dict(stage="compiled", index=row["index"],
                              object_sha256=identity(named)["sha256"])), flush=True)
    return objects, originals


def link_images(output, source_plan, objects, system_tools, report):
    directory = output / "image"; directory.mkdir()
    observer = directory / "observer.o"
    boot = image_binding.BOOT
    boot_before = identity(boot)
    with sealed_objects([boot], [boot_before["sha256"]]) as assembly:
        run(directory, "assemble", [system_tools["as"]["path"], "--64", "-o", observer,
            assembly["paths"][0]], report["commands"], pass_fds=assembly["descriptors"])
        verify_originals([boot], assembly["payloads"])
        assembly_receipt = dict(source=boot_before, linux_memfd_seals=assembly["seals"],
                                source_bytes_sealed=True)
    disassembly = run(directory, "observer-disassembly", [system_tools["objdump"]["path"],
        "-dr", observer], report["commands"])
    image_binding.original_runtime.check_assembly_disassembly(disassembly.decode(), observer)
    linked, image = directory / "guest.elf", directory / "guest32.elf"
    before = [identity(path) for path in objects]
    linker = directory / "prepared-runtime120.ld"
    with sealed_objects(objects, [row["sha256"] for row in before]) as selected:
        with linker.open("xb") as stream:
            stream.write(image_binding.linker_source(selected["paths"], source_plan["objects"]))
        transport = [linker, observer]
        transport_before = [identity(path) for path in transport]
        with sealed_objects(transport, [row["sha256"] for row in transport_before]) as observer_snapshot:
            run(directory, "link", [system_tools["ld"]["path"], "-nostdlib", "-z", "noexecstack",
                "-z", "max-page-size=0x1000", "-T", observer_snapshot["paths"][0],
                "-o", linked, observer_snapshot["paths"][1], *selected["paths"]],
                report["commands"], pass_fds=selected["descriptors"] + observer_snapshot["descriptors"])
            verify_originals(transport, observer_snapshot["payloads"])
            transport_receipt = dict(linker=transport_before[0], observer=transport_before[1],
                linux_memfd_seals=observer_snapshot["seals"], sealed_original_transport=True)
        verify_originals(objects, selected["payloads"])
        sealed = dict(objects=120, object_sha256=selected["sha256"],
            linux_memfd_seals=selected["seals"], original_input_paths=[str(p) for p in objects],
            descriptor_paths=[str(p) for p in selected["paths"]],
            immutable_link_inputs=True, assembly=assembly_receipt, transport=transport_receipt)
    require(not run(directory, "undefined", [system_tools["nm"]["path"], "-u", linked],
                    report["commands"]).strip(), "Final image has undefined symbols")
    run(directory, "convert", [system_tools["objcopy"]["path"], "-O", "elf32-i386",
        linked, image], report["commands"])
    run(directory, "image-headers", [system_tools["readelf"]["path"], "-W", "-h", "-l", "-S", linked],
        report["commands"])
    result = image_binding.bind(objects, source_plan["objects"], observer, linked, image)
    result.update(sealed_inputs=sealed, linker=identity(linker), assembly_source=boot_before)
    return result


def artifacts(output):
    result = {}
    for path in sorted(output.rglob("*")):
        require(not path.is_symlink(), "Symlink in fresh build evidence")
        if path.is_dir(): continue
        require(path.is_file(), "Special file in fresh build evidence")
        if path == output / "report.json": continue
        result[path.relative_to(output).as_posix()] = identity(path)
    return result


def build(output, *, profile_root, panoncall_compiler_dir):
    output = Path(output).resolve(); profile_root = Path(profile_root).resolve()
    panoncall_compiler_dir = Path(panoncall_compiler_dir).resolve()
    require(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
            "Fresh build output must be separate from the source checkout")
    for path in (profile_root, panoncall_compiler_dir):
        require(not output.is_relative_to(path) and not path.is_relative_to(output),
                "Fresh build output overlaps qualified compiler inputs")
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_root=str(ROOT),
        profile_root=str(profile_root), panoncall_compiler_dir=str(panoncall_compiler_dir),
        commands=[], compiled_objects=[], ordinary_admission_started=False,
        ordinary_admission_completed=False, subject_compiler_attempts=0,
        subject_compiler_invocations=0, ordinary_gate_compiler_invocations=0,
        ordinary_native_gate_calls=0, runtime_subject_calls=0, guest_executions=0,
        runtime_qualified=False, default_runtime_adopted=False, full_linux_acceptance="HOLD",
        historical_builders_restored=False, historical_build_reports_rewritten=False,
        historical_full_build_reader_reexecuted=False, historical_source_equivalence_claimed=False,
        old_images_used_as_compile_inputs=False, static_component_execution_guards_modified=False,
        mixed_profile_native_gate=False, privileged_objects_in_ordinary_gates=0)
    started = time.monotonic_ns()
    write_json(output / "report.json", report)
    try:
        source_plan = plan.build_plan()
        report["reviewed_source_plan"] = identity(plan.MANIFEST)
        report["source_plan"] = source_plan
        report["typed_source_provider_bindings"] = admission.provider_plan(source_plan["objects"])
        report["profile_input_files"] = admission.profile_artifacts(profile_root, panoncall_compiler_dir)
        report["qualified_profiles"] = admission.qualify_profiles(profile_root, panoncall_compiler_dir)
        report["source_derivations"] = admission.source_bindings()
        report["assembly_source_derivation"] = image_binding.source_derivation()
        report["tools"] = tools()
        report["source_inputs"] = sources()
        copy_sources(output, report["source_inputs"])
        _, compilers = admission.profile_paths(profile_root, panoncall_compiler_dir)
        write_json(output / "report.json", report)
        objects, originals = compile_objects(output, source_plan, compilers, report["tools"], report)
        report["compiled_object_inspection"] = admission.inspect_compiled(
            source_plan["objects"], objects, originals)
        require(report["compiled_object_inspection"]["typed_provider_bindings"] ==
                report["typed_source_provider_bindings"], "Source/native provider graph differs")
        report["ordinary_admission_started"] = True
        report["ordinary_gate_compiler_invocations"] = None
        report["ordinary_native_gate_calls"] = None
        write_json(output / "report.json", report)
        report["ordinary_admission"] = admission.admit_ordinary(
            source_plan, objects, compilers["core"], output / "ordinary-admission")
        report["ordinary_gate_compiler_invocations"] = report["ordinary_admission"]["gate_compiler_invocations"]
        report["ordinary_native_gate_calls"] = report["ordinary_admission"]["native_gate_calls"]
        report["ordinary_admission_completed"] = True
        write_json(output / "report.json", report)
        report["executable"] = link_images(output, source_plan, objects, report["tools"], report)
        report["image_proofs"] = image_binding.prove(report["executable"])
        require(plan.build_plan() == source_plan and sources() == report["source_inputs"],
                "Source closure changed during fresh build")
        require(admission.profile_artifacts(profile_root, panoncall_compiler_dir) == report["profile_input_files"],
                "Qualified compiler input changed during fresh build")
        require(admission.qualify_profiles(profile_root, panoncall_compiler_dir) == report["qualified_profiles"],
                "Original compiler qualification changed during fresh build")
        require(tools() == report["tools"], "System build tool changed during fresh build")
        for name, receipt in report["source_inputs"].items():
            require((output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes() and
                    identity(ROOT / name) == receipt, "Frozen source copy changed")
        require(len(report["compiled_objects"]) == 120 and
                report["subject_compiler_attempts"] == report["subject_compiler_invocations"] == 240,
                "Fresh subject compilation count incomplete")
        require(report["ordinary_native_gate_calls"] == report["ordinary_gate_compiler_invocations"] ==
                len(source_plan["graph"]["ordinary_admission_groups"]), "Fresh ordinary gate count incomplete")
        report.update(status="BUILT", native_linked_object_count=120,
            ordinary_objects=93, closed_terminal_objects=19, special_objects=8,
            hia_compiler_invocations=report["subject_compiler_invocations"] +
                                     report["ordinary_gate_compiler_invocations"],
            actual_native_gate_calls=report["ordinary_native_gate_calls"],
            all_inputs_reread=True, whole_original_text_bound=True,
            original_outer_stack_budgets_unchanged=True)
        report["artifacts"] = artifacts(output)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        report["duration_monotonic_ns"] = time.monotonic_ns() - started
        write_json(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-root", required=True, type=Path,
                        help="Unchanged restored 13-profile directory including core")
    parser.add_argument("--panoncall-compiler-dir", required=True, type=Path,
                        help="Separate released contract-11 directory passing original qualification")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = build(args.output, profile_root=args.profile_root,
                   panoncall_compiler_dir=args.panoncall_compiler_dir)
    print(json.dumps({name: report[name] for name in
        ("status", "native_linked_object_count", "subject_compiler_invocations",
         "ordinary_gate_compiler_invocations", "ordinary_native_gate_calls",
         "runtime_subject_calls", "guest_executions", "runtime_qualified",
         "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
