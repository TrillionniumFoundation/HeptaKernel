#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise both the ordinary and edge select frames after shortening."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_short_select as bridge
from disk_init_boot_observe import digest, require, run
from virtio_blk_legacy_support import elf
import test_disk_init_compat_matrix as matrix
import test_disk_init_select as select
import test_disk_init_poll as poll


def exercise(base, compiler, output):
    report = matrix.verify(base)
    require(report.get("select") and bridge.NAME in report["providers"], "expected a select build")
    image = base / "image"
    providers = []
    for name, pin in report["providers"].items():
        if name == bridge.NAME:
            continue
        candidates = [p for p in image.rglob(name) if p.name == name and digest(p) == pin]
        require(bool(candidates), "missing provider")
        providers.append(candidates[0])
    groups = {}
    for kind, pin in (("disjoint", bridge.PLAIN), ("edge", bridge.EDGE)):
        build = output / kind
        (build / "native").mkdir(parents=True)
        original = build / "native" / bridge.NAME
        source = bridge.sources(pin)[0]
        original.write_bytes(run(compiler, input=source, cwd=build, env={"PATH": ""}))
        require(digest(original) == pin, "frame predecessor changed")
        slots = [None] * bridge.SLOT + [original]
        bridge.provider(build, slots, compiler, pin)
        frame = slots[bridge.SLOT]
        raw = frame.read_bytes()
        shared = build / "providers.so"
        run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, frame, *providers)
        bridge.short.bind(elf(shared.read_bytes()), raw)
        details = dict(bridge.proof(original.read_bytes(), raw))
        parsed = bridge.short.frames.elf(raw)
        for name in (".text", ".rela.text", ".hia.abi"):
            mutated = bytearray(raw)
            mutated[parsed["sections"][name]["offset"]] ^= 1
            try:
                bridge.proof(original.read_bytes(), bytes(mutated))
            except ValueError:
                continue
            raise AssertionError("accepted modified select frame")
        groups[kind] = dict(poll=poll.host_checks(shared), select=select.host_checks(shared),
                            instructions=details["instructions"], rejected=3,
                            text_savings=details["text_before"] - details["text_after"])
    require(groups["disjoint"]["select"] == groups["edge"]["select"] > 4096 and
            groups["disjoint"]["poll"] == groups["edge"]["poll"] > 4096, "missing frame coverage")
    return dict(status="PASS", groups=groups, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-select-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.compiler.resolve(), Path(tmp)), sort_keys=True))
