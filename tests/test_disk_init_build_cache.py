#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify repeat builds and stable executable/report publication without QEMU."""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Build-cache qualification requires assertions; disable optimization")
ROOT = Path(__file__).resolve().parent.parent
COMPILERS = ("core-compiler", "kernel-compiler-dir", "views-compiler-dir",
             "subviews-compiler-dir", "disjoint-compiler-dir",
             "capture-compiler-dir", "user-frame-compiler-dir", "irq-compiler-dir",
             "vm-views-compiler-dir", "user-views-compiler-dir")

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def invoke(command: list[str], output: Path, name: str) -> None:
    write_json(output / (name + ".command.json"), command)
    with (output / (name + ".stdout")).open("wb") as stdout, \
         (output / (name + ".stderr")).open("wb") as stderr:
        result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, timeout=1800)
    write_json(output / (name + ".status.json"), {"exit_code": result.returncode})
    assert result.returncode == 0, (name, result.returncode)

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--runtime-cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cache, output = args.runtime_cache.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.disk-init-build-cache-test.v1", status="FAIL",
                  runtime_qualified=False, qemu_boots=0, failure_injection_qualified=False,
                  power_loss_durability_qualified=False, output=str(output))
    try:
        sources = {p: sha(p.read_bytes()) for p in
                   (Path(__file__).resolve(), ROOT / "tools/ensure_disk_init_runtime.py",
                    ROOT / "tools/build_disk_init_runtime.py")}
        for path, digest in sources.items():
            data = path.read_bytes()
            assert sha(data) == digest
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        selected = (cache / "current").resolve()
        assert selected.is_relative_to(cache / "revisions")
        revisions = sorted(p.name for p in (cache / "revisions").iterdir())
        names = ("report.json", "kernel-multiboot.elf", "kernel.elf")
        before = {name: (cache / name).read_bytes() for name in names}
        links = {name: os.readlink(cache / name) for name in ("current", *names)}
        assert json.loads(before["report.json"])["status"] == "BUILT"
        assert json.loads(before["report.json"])["runtime_qualified"] is False
        for name, data in before.items():
            (output / ("before-" + name)).write_bytes(data)
        arguments = [value for name in COMPILERS
                     for value in ("--" + name, getattr(args, name.replace("-", "_")))]
        invoke([sys.executable, "-B", str(ROOT / "tools/ensure_disk_init_runtime.py"),
                *arguments, "--output", str(cache)], output, "repeat-build")
        assert (cache / "current").resolve() == selected
        assert sorted(p.name for p in (cache / "revisions").iterdir()) == revisions
        assert {name: os.readlink(cache / name) for name in links} == links
        for name, data in before.items():
            actual = (cache / name).read_bytes()
            assert actual == data, name
            (output / ("after-" + name)).write_bytes(actual)
        invoke([sys.executable, "-B", str(ROOT / "tools/build_disk_init_runtime.py"),
                "--verify-only", str(cache / "report.json")], output, "stable-report")
        build = json.loads(before["report.json"])
        assert (cache / "kernel-multiboot.elf").resolve() == Path(build["executable"]["image"]["path"])
        assert (cache / "kernel.elf").resolve() == Path(build["executable"]["linked"]["path"])
        assert all(sha(path.read_bytes()) == digest for path, digest in sources.items())
        report.update(status="PASS", selected_build_report=str(selected / "report.json"),
                      selected_revision_unchanged=True, no_new_build_revision=True,
                      complete_reports_and_images_unchanged=True, stable_symlinks=links,
                      revisions=revisions, image=build["executable"]["image"],
                      identities={name: dict(bytes=len(data), sha256=sha(data))
                                  for name, data in before.items()},
                      source_inputs={str(path.relative_to(ROOT)): digest
                                     for path, digest in sources.items()})
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
                      ("status", "runtime_qualified", "qemu_boots", "image")}))

if __name__ == "__main__":
    main()
