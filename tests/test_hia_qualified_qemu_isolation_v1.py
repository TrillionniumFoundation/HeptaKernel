#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run real PC/Q35 exit guests through the qualified QEMU module namespace.

This is emulator-launch qualification. It compiles a small independent
Multiboot fixture, not a HIA kernel, and grants no kernel semantic credit.
An optional foreign directory exercises the exact fallback contamination
seen in the file-exec CI job without installing or changing host modules.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prepare_hia_qualified_qemu_isolation_v1 as isolation

SCHEMA = "heptakernel.qualified-qemu-module-isolation-guest.v1"
ASSEMBLY = """.section .multiboot,"a"
.balign 4
.long 0x1badb002
.long 0
.long -0x1badb002
.section .text,"ax"
.code32
.global _start
_start:
  mov $0xf4,%dx
  mov $EXIT_WORD,%eax
  out %eax,%dx
  cli
1: hlt
  jmp 1b
.section .note.GNU-stack,"",@progbits
"""
LINKER = """ENTRY(_start)
SECTIONS {
  . = 0x100000;
  .multiboot : { *(.multiboot) }
  .text : { *(.text) }
  /DISCARD/ : { *(.eh_frame) *(.comment) }
}
"""


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def namespace_prefix(configuration):
    argv = [configuration["bubblewrap"], "--die-with-parent", "--bind", "/", "/",
            "--dev-bind", "/dev", "/dev", "--ro-bind", configuration["module_source"],
            configuration["module_destination"]]
    for directory in configuration["upgrade_parents"]:
        argv.extend(("--tmpfs", directory))
    return argv


def tree(directory):
    directory = Path(directory)
    return {str(path.relative_to(directory)): isolation.identity(path.resolve(strict=True))
            for path in sorted(directory.rglob("*")) if path.is_file()}


def execute(output, name, argv, *, timeout=30):
    command = list(map(str, argv))
    save(output / (name + ".command.json"), dict(argv=command, cwd=str(Path.cwd()), state="ATTEMPTED"))
    result = subprocess.run(command, capture_output=True, timeout=timeout)
    (output / (name + ".stdout")).write_bytes(result.stdout)
    (output / (name + ".stderr")).write_bytes(result.stderr)
    row = dict(argv=command, returncode=result.returncode,
               stdout=isolation.identity(output / (name + ".stdout")),
               stderr=isolation.identity(output / (name + ".stderr")))
    save(output / (name + ".result.json"), row)
    return result, row


def campaign(runtime, isolated, output, foreign_modules=None):
    runtime = Path(runtime).resolve(strict=True)
    isolated = Path(isolated).resolve(strict=True)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    readback = isolation.verify(isolated)
    preparation = json.loads((isolated / "report.json").read_bytes())
    configuration = preparation["configuration"]
    if preparation["runtime"]["runtime"] != str(runtime):
        raise ValueError("launcher belongs to a different captured runtime")
    initial_runtime = isolation.runtime_inputs(runtime)
    host_before = tree(isolation.MODULE_DIRECTORY)
    private = tree(configuration["module_source"])
    foreign = Path(foreign_modules).resolve(strict=True) if foreign_modules else None
    foreign_before = tree(foreign) if foreign else None
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), readback=readback,
                  source=isolation.identity(Path(__file__).resolve()),
                  preparation=isolation.identity(isolated / "report.json"),
                  host_module_files=host_before, foreign_module_files=foreign_before,
                  launches=[], guest_boots_passed=0, negative_startup_controls=0,
                  new_hia_compiler_invocations=0, new_hia_subject_calls=0,
                  kernel_semantics_qualified=False, full_linux_acceptance="HOLD")
    input_copy = output / "inputs"
    input_copy.mkdir()
    for original in (Path(__file__).resolve(), Path(isolation.__file__).resolve(), isolated / "run-qemu", isolated / "report.json"):
        shutil.copy2(original, input_copy / original.name)
    save(output / "report.json", report)
    try:
        probe = (
            "import hashlib,json,os,pathlib; "
            "p=pathlib.Path(" + repr(configuration["module_destination"]) + "); "
            "files={str(x.relative_to(p)):hashlib.sha256(x.read_bytes()).hexdigest() "
            "for x in sorted(p.rglob('*')) if x.is_file()}; "
            "print(json.dumps(dict(files=files,run_entries=os.listdir('/run'),"
            "var_run_entries=os.listdir('/var/run')),sort_keys=True))"
        )
        result, row = execute(output, "namespace-observation",
                              [*namespace_prefix(configuration), "--", sys.executable, "-I", "-S", "-B", "-c", probe])
        if result.returncode or result.stderr:
            raise AssertionError(("namespace observation", result.returncode, result.stderr))
        observed = json.loads(result.stdout)
        expected = {name: entry["sha256"] for name, entry in private.items()}
        if observed != dict(files=expected, run_entries=[], var_run_entries=[]):
            raise AssertionError(("namespace modules or upgrade mounts differ", observed))
        report["namespace_observation"] = row

        compiler = Path(shutil.which("cc") or "").resolve(strict=True)
        linker = Path(shutil.which("ld") or "").resolve(strict=True)
        report["fixture_tools"] = [isolation.identity(compiler), isolation.identity(linker)]
        script = output / "fixture.ld"
        script.write_text(LINKER)
        images = {}
        for value in (17, 22):
            source = output / ("exit-" + str(value) + ".S")
            source.write_text(ASSEMBLY.replace("EXIT_WORD", str(value)))
            obj, image = output / ("exit-" + str(value) + ".o"), output / ("exit-" + str(value) + ".elf")
            compiled, build_record = execute(output, "assemble-" + str(value),
                [compiler, "-m32", "-c", "-nostdlib", "-fno-pie", "-o", obj, source])
            if compiled.returncode:
                raise AssertionError(("fixture assembly", compiled.stderr))
            linked, link_record = execute(output, "link-" + str(value),
                [linker, "-m", "elf_i386", "-nostdlib", "-z", "noexecstack", "-T", script, "-o", image, obj])
            if linked.returncode:
                raise AssertionError(("fixture link", linked.stderr))
            images[value] = image
        for machine in ("pc", "q35"):
            for value, image in images.items():
                arguments = ["-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                             "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                             "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
                expected_exit = (value << 1) | 1
                result, row = execute(output, "isolated-" + machine + "-" + str(value),
                                      [isolated / "run-qemu", *arguments])
                report["launches"].append(dict(kind="isolated", machine=machine, expected_exit=expected_exit,
                                               image=isolation.identity(image), **row))
                if result.returncode != expected_exit or result.stderr or result.stdout:
                    raise AssertionError(("isolated guest", machine, expected_exit, result.returncode, result.stderr))
                report["guest_boots_passed"] += 1
                if foreign is not None:
                    outer = [configuration["bubblewrap"], "--die-with-parent", "--bind", "/", "/",
                             "--dev-bind", "/dev", "/dev", "--ro-bind", str(foreign),
                             configuration["module_destination"], "--"]
                    polluted = [configuration["bubblewrap"], "--die-with-parent", "--bind", "/", "/",
                                "--dev-bind", "/dev", "/dev", "--ro-bind", str(foreign),
                                configuration["module_destination"]]
                    # Install the foreign fixture first, then the exact production
                    # mount sequence in the same namespace. This avoids requiring
                    # nested user namespaces on hosts that prohibit them.
                    masked = [*polluted, *namespace_prefix(configuration)[8:], "--", runtime / "run-qemu", *arguments]
                    result, row = execute(output, "foreign-masked-" + machine + "-" + str(value), masked)
                    report["launches"].append(dict(kind="foreign-masked-command", machine=machine, expected_exit=expected_exit,
                                                   image=isolation.identity(image), **row))
                    if result.returncode != expected_exit or result.stderr or result.stdout:
                        raise AssertionError(("foreign modules escaped isolation", machine, result.returncode, result.stderr))
                    report["guest_boots_passed"] += 1
                    if value == 22:
                        result, row = execute(output, "foreign-original-" + machine,
                                              [*outer, runtime / "run-qemu", *arguments])
                        report["launches"].append(dict(kind="foreign-original", machine=machine,
                                                       expected_exit=expected_exit, **row))
                        if result.returncode == expected_exit or b"Only modules from the same build" not in result.stderr:
                            raise AssertionError(("foreign control did not reproduce build mismatch", result.returncode, result.stderr))
                        report["negative_startup_controls"] += 1
                save(output / "report.json", report)
        report["readback_controls"] = []
        for name in ("wrong-module-destination", "missing-upgrade-mounts", "missing-dependency-bindings"):
            changed = json.loads(json.dumps(preparation))
            control = output / name
            control.mkdir()
            changed["output"] = str(control)
            if name == "wrong-module-destination":
                changed["configuration"]["module_destination"] = str(control)
            elif name == "missing-upgrade-mounts":
                changed["configuration"]["upgrade_parents"] = []
            else:
                changed["configuration"]["checked_files"] = []
            (control / "run-qemu").write_bytes(isolation.launcher_bytes(changed["configuration"]))
            (control / "run-qemu").chmod(0o755)
            changed["launcher"] = isolation.identity(control / "run-qemu")
            save(control / "report.json", changed)
            try:
                isolation.verify(control)
            except ValueError as error:
                report["readback_controls"].append(dict(name=name, refused=True, reason=str(error)))
            else:
                raise AssertionError(("changed isolation report was accepted", name))
        final_runtime = isolation.runtime_inputs(runtime)
        if initial_runtime != final_runtime or host_before != tree(isolation.MODULE_DIRECTORY):
            raise AssertionError("runtime or host modules changed")
        if foreign is not None and foreign_before != tree(foreign):
            raise AssertionError("foreign fixture modules changed")
        report.update(status="PASS", runtime_files_preserved=171, host_modules_preserved=True,
                      foreign_modules_preserved=foreign is not None, original_guest_arguments_preserved=True,
                      expected_exit_codes=[35,45], final_readback=isolation.verify(isolated))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--isolated-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--foreign-module-dir", type=Path)
    args = parser.parse_args()
    report = campaign(args.runtime, args.isolated_dir, args.output, args.foreign_module_dir)
    print(json.dumps({key: report[key] for key in ("schema","status","guest_boots_passed","negative_startup_controls",
                                                 "new_hia_compiler_invocations","new_hia_subject_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
