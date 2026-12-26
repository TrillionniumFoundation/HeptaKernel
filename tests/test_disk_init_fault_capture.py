#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential fault publication with stand-in CR reads and exact mapped roots."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_fault_capture as capture

MASK = (1 << 64) - 1
HOST = ROOT / "tests/fixtures/disk_init_fault_capture_host.c"


def host_object(output, compiler, words):
    # Compiled as a separate host-only object. No privileged CR reads are executed.
    source = capture.source()
    for register, value in zip((2, 3, 0, 4), words, strict=True):
        opcode = f"x86.cr{register}.read()".encode()
        require(source.count(opcode) == 1, "unexpected CR read count")
        source = source.replace(opcode, b'const() {"value":' + str(value).encode() + b"}")
    require(b"x86.cr" not in source, "host CR read remains")
    raw = run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""})
    path = output / "host-only.o"
    path.write_bytes(raw)
    return path


def suite(output, compiler):
    _, objects, _ = inputs(output)
    obj = capture.compile_owner(output, compiler, objects)
    cases = [(0, 0x41F000, 0x80010011, 0x20),
             (1 << 63, MASK, 0x1234567890ABCDEF, 1 << 32)]
    refused = published = 0
    for index, words in enumerate(cases):
        directory = output / str(index)
        directory.mkdir()
        substitute = host_object(directory, compiler, words)
        binary = directory / "test"
        run("cc", "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror", "-Wl,-z,noexecstack",
            "-o", binary, HOST, substitute, objects[87])
        failed, accepted = map(int, run(binary, *map(str, words), cwd=directory).split())
        require((failed, accepted) == (192, 48), "incomplete differential test matrix")
        refused += failed
        published += accepted
    return dict(status="PASS", object_sha256=capture.digest(obj), refused=refused, published=published,
                total=refused + published, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().fault_compiler), sort_keys=True))
