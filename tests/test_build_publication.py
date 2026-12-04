#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native object publication when the external inspector fails.

The compiler is the real locked HIA executable. An independent PATH interposer
models an unavailable/failed nm, then a successful inspector reporting an
undefined symbol. Neither may publish or replace the last accepted object.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (
    "x86-shootdown-admit", "x86-shootdown-page-bound", "x86-shootdown-full-cohort",
)


def main(compiler: str) -> None:
    compiler = str(Path(compiler).resolve())
    expected = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())["compiler_sha256"]
    if hashlib.sha256(Path(compiler).read_bytes()).hexdigest() != expected:
        raise SystemExit("compiler differs from the locked HIA executable")
    observations = []
    with tempfile.TemporaryDirectory(prefix="heptakernel-build-publication-") as raw:
        project = Path(raw)
        shutil.copy2(ROOT / "Makefile", project / "Makefile")
        shutil.copytree(ROOT / "tools", project / "tools")
        shutil.copytree(ROOT / "src", project / "src")
        binaries = project / "test-bin"
        binaries.mkdir()
        inspector = binaries / "nm"
        normal = dict(os.environ)
        hostile = dict(normal, PATH=str(binaries) + os.pathsep + normal["PATH"])

        def make(target: str, environment: dict) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["make", "--no-print-directory", "-B", "-s",
                 "HEPTA_COMPILER=" + compiler, "build/" + target + ".o"],
                cwd=project, env=environment, text=True, capture_output=True, timeout=30,
            )

        for target in TARGETS:
            obj = project / "build" / (target + ".o")
            accepted = make(target, normal)
            if accepted.returncode or not obj.is_file():
                raise AssertionError("baseline native build failed: " + accepted.stderr)
            good = obj.read_bytes()
            if subprocess.check_output(["nm", "-u", obj]).strip():
                raise AssertionError("baseline object imports unresolved symbols")
            for name, script in (
                ("inspector-exit", "#!/bin/sh\nexit 17\n"),
                ("unresolved-symbol", "#!/bin/sh\nprintf '                 U missing_kernel_symbol\\n'\n"),
            ):
                inspector.write_text(script)
                inspector.chmod(0o755)
                for existing in (False, True):
                    if existing:
                        obj.write_bytes(good)
                    else:
                        obj.unlink(missing_ok=True)
                    result = make(target, hostile)
                    if result.returncode == 0:
                        raise AssertionError(f"{target} accepted {name}")
                    if existing:
                        if obj.read_bytes() != good:
                            raise AssertionError("rejected rebuild replaced the accepted object")
                    elif obj.exists():
                        raise AssertionError("rejected build published an object")
                    if list((project / "build").glob(".*")):
                        raise AssertionError("failed compilation left an unpublished temporary file")
                    observations.append({"target": target, "fault": name,
                                         "existing_object_preserved": existing,
                                         "make_exit": result.returncode})
            recovered = make(target, normal)
            if recovered.returncode or obj.read_bytes() != good:
                raise AssertionError("native bytes changed after inspector recovery")
    report = {"schema": "heptakernel.build-publication.v1", "status": "PASS",
              "compiler_sha256": expected, "native_targets": len(TARGETS),
              "refusal_observations": observations,
              "production_sources_changed": False}
    (ROOT / "build").mkdir(exist_ok=True)
    (ROOT / "build/build-publication-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": "PASS", "native_targets": len(TARGETS),
                      "refusal_cases": len(observations)}))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_build_publication.py /absolute/path/to/native-compiler")
    main(sys.argv[1])
