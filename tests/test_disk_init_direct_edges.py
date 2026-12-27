#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check HIA direct block-parameter copies, including VM and VFS callers."""
import argparse
import gzip
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require
import disk_init_direct_edges as proof
import disk_init_direct_providers as direct
import test_disk_init_short_views as views
import test_disk_init_short_io as io
import test_disk_init_short_vm as vm
from virtio_blk_legacy_support import elf


def refused(function, *args):
    try:
        function(*args)
    except ValueError:
        return 1
    raise AssertionError("accepted altered direct copy")


def controls():
    # Two source words and two target words, with the signed
    # frame displacements kept independent from the actual compiler fixtures.
    def op(opcode, offset):
        return bytes((0x48, opcode, 0x85)) + offset.to_bytes(4, "little", signed=True)
    load = lambda offset: op(0x8b, offset)
    store = lambda offset: op(0x89, offset)
    jump = b"\xe9\x00\x00\x00\x00"
    staged = [load(-32), store(-1024), load(-48), store(-1008),
              load(-1024), store(-64), load(-1008), store(-80), jump]
    active = [staged[0], staged[5], staged[2], staged[7], jump]
    require(proof.copy_words(staged, active, 0, 0, 1024) == 2, "unexpected control shape")
    n = 0
    for index, change in ((0, load(-1008)), (1, store(-1000)), (2, load(-64)), (3, store(-1024)),
                          (4, load(-1008)), (5, store(-32)), (6, load(-1024)), (7, store(-64)),
                          (8, b"\xc3")):
        altered = staged.copy()
        altered[index] = change
        candidate = [altered[0], altered[5], altered[2], altered[7], altered[8]]
        n += refused(proof.copy_words, altered, candidate, 0, 0, 1024)
    n += refused(proof.copy_words, staged, active[::-1], 0, 0, 1024)
    return n


def mutations(build, group, shared):
    linked = elf(shared.read_bytes())
    n = 0
    for row in direct.records(group):
        directory = build / ("short-" + group)
        raw = (directory / row["filename"]).read_bytes()
        prior = (directory / "staged" / row["filename"]).read_bytes()
        archive = directory / "slots"
        if archive.exists():
            import disk_init_slot_providers as slots
            payloads = [(archive / name / row["filename"]).read_bytes() for name in slots.ARCHIVE] + [raw]
            slots.check(row["slot"], *payloads)
            for i in range(len(payloads)):
                changed = list(payloads)
                changed[i] = changed[i][:-1]
                n += refused(slots.check, row["slot"], *changed)
            prior = payloads[2]
        proof.short.bind(linked, raw)
        sections = proof.short.frames.elf(raw)["sections"]
        for name in (".text", ".rela.text", ".hia.abi"):
            section = sections[name]
            if section["size"]:
                changed = bytearray(raw)
                changed[section["offset"]] ^= 1
                if archive.exists():
                    n += refused(slots.check, row["slot"], *payloads[:3], bytes(changed))
                else:
                    n += refused(proof.compare, prior, bytes(changed))
    return n


def exercise(output, compiler, core, edge, *, slot_compiler=None):
    functions, receipts, libraries = views.oracle.support.originals(core, output / "originals")
    require(len(libraries) == len(receipts) == len(functions), "missing VFS reference")
    refused_copies = controls()
    groups = []
    for count in (0, 2, 6, 14):
        case = output / str(count)
        case.mkdir()
        _, objects, _ = views.build.inputs(case)
        if count:
            views.short.edges.providers(case, objects, edge, scalar=count >= 6, descriptors=count == 14)
        native = direct.providers(case, objects, compiler, core, "views", edge_count=count, slot_compiler=slot_compiler)
        shared = Path(native["linked"]["path"])
        library, fn, receipt = views.oracle.load_checked(shared)
        directed = views.oracle.campaign(fn, functions, case)
        persistent = views.oracle.interleaved(fn, functions, case)
        guards = views.oracle.guards(fn, functions)
        require(views.oracle.load_checked(shared)[2] == receipt, "loaded VFS changed")
        groups.append(dict(count=count, directed=directed["calls"], persistent=persistent["calls"],
                           guards=guards, sha256=receipt["full_loaded_text_sha256"]))
        if count:
            continue
        refused_copies += mutations(case, "views", shared)
        graph = direct.providers(case, objects, compiler, core, "io", slot_compiler=slot_compiler)
        path = Path(graph["linked"]["path"])
        refused_copies += mutations(case, "io", path)
        io_calls = io.calls(path)
        graph = direct.providers(case, objects, compiler, core, "vm", slot_compiler=slot_compiler)
        path = Path(graph["linked"]["path"])
        refused_copies += mutations(case, "vm", path)
        lib, table = vm.descriptor.load_function(path)
        vm_calls = vm.paging_cases(lib) + vm.descriptor_cases(table)
        with gzip.open(case / "anon.gz", "wt", compresslevel=1) as stream:
            history = vm.anon.Campaign({"shared_library": {"path": str(path)}}, stream)
            for campaign in (vm.anon.admission_cases, vm.anon.transition_cases,
                             vm.anon.shadow_cases, vm.anon.histories):
                campaign(history)
            vm_calls += history.counts["native_calls"]
            require(len(history.histories) == 6, "missing VM histories")
    require(len({g["sha256"] for g in groups}) == 1, "different VFS text for the same direct providers")
    return dict(status="PASS", groups=groups, rejected=refused_copies,
                io_calls=sum(io_calls.values()), vm_calls=vm_calls, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--core-compiler", type=Path, required=True)
    p.add_argument("--edge-compiler", type=Path, required=True)
    p.add_argument("--slot-views-compiler", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="direct-edges-") as folder:
        print(json.dumps(exercise(Path(folder), args.compiler.resolve(), args.core_compiler.resolve(),
                                  args.edge_compiler.resolve(), slot_compiler=args.slot_views_compiler), sort_keys=True))
