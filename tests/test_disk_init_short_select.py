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


def exercise(base, compiler, output, *, slot_compiler=None):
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
        if slot_compiler is not None:
            import disk_init_slot_select as local
            local.provider(build, slots, compiler, slot_compiler, pin)
        frame = slots[bridge.SLOT]
        raw = frame.read_bytes()
        shared = build / "providers.so"
        run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, frame, *providers)
        bridge.short.bind(elf(shared.read_bytes()), raw)
        if slot_compiler is None:
            check = bridge.proof
            details = dict(check(original.read_bytes(), raw))
            rejected = 0
        else:
            host = elf(shared.read_bytes())
            record = bridge.metadata(build, [host, host])
            details = dict(instructions=record["proof"]["instructions_after"],
                           text_before=record["slots"]["address"]["text_before"],
                           text_after=record["proof"]["text_after"])
            archive = frame.parent / "slots"
            archive_objects = tuple((archive / name).read_bytes() for name in local.ARCHIVE)
            def check(prior, selected):
                local.check(prior, *archive_objects, selected)
            rejected = 0
            for path in sorted(archive.iterdir()):
                saved = path.read_bytes()
                try:
                    path.write_bytes(saved + b"\n")
                    bridge.metadata(build, [host, host])
                except ValueError:
                    rejected += 1
                else:
                    raise AssertionError("modified slot evidence accepted")
                finally:
                    path.write_bytes(saved)
            require(rejected == 6 and digest(frame) == local.ACTIVE, "slot receipt inventory")
        parsed = bridge.short.frames.elf(raw)
        for name in (".text", ".rela.text", ".hia.abi"):
            mutated = bytearray(raw)
            mutated[parsed["sections"][name]["offset"]] ^= 1
            try:
                check(original.read_bytes(), bytes(mutated))
            except ValueError:
                continue
            raise AssertionError("accepted modified select frame")
        groups[kind] = dict(poll=poll.host_checks(shared), select=select.host_checks(shared),
                            instructions=details["instructions"], rejected=3+rejected,
                            text_savings=details["text_before"] - details["text_after"])
    require(groups["disjoint"]["select"] == groups["edge"]["select"] > 4096 and
            groups["disjoint"]["poll"] == groups["edge"]["poll"] > 4096, "missing frame coverage")
    return dict(status="PASS", groups=groups, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--slot-views-compiler", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-select-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.compiler.resolve(), Path(tmp),
                                  slot_compiler=args.slot_views_compiler), sort_keys=True))
