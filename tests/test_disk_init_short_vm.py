#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test compact VM providers against the paging, descriptor and VMA oracles."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_short_vm as vm
from disk_init_boot_observe import require
from virtio_blk_legacy_support import elf
import test_disk_init_anon_model as anon
import test_disk_init_user_paging as paging
import test_disk_init_descriptor_tables as descriptor


def shape(fn, roots):
    total = 0
    for i, root in enumerate(roots):
        for size in (0, len(root) - 1, len(root) + 1, (1 << 64) - 1):
            sizes = list(map(len, roots))
            sizes[i] = size
            status, actual, _ = descriptor.invoke(fn, roots, sizes)
            require(status == 1 and actual == roots, "invalid VM argument extent")
            total += 1
    return total


def paging_cases(lib):
    fn = getattr(lib, paging.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    rng = random.Random(117)
    total = 0
    for i in range(32):
        layout = [0x100000 + i * 4096, 0x400000 + i * 4096,
                  *(paging.POOL_START + i * 4096 + j * 8192 for j in range(6))]
        request = paging.request_for(layout)
        for mode in (0, 32, 64, 96, None):
            initial = paging.bootstrap(layout[0], mode) if mode is not None else paging.bootstrap(layout[0], rng=rng)
            roots = request, initial, bytes(32)
            status, actual, _ = descriptor.invoke(fn, roots)
            require(status == 0 and actual == (request, *paging.published(request, initial)), "paging result")
            paging.assert_translations(request, actual[1])
            total += 1
        for at in (0, 8, 16, 24, 56, 64, 72, 80, 88, 192):
            changed = request[:at] + bytes(8) + request[at+8:]
            before = changed, initial, bytes(32)
            status, actual, _ = descriptor.invoke(fn, before)
            require(status == 2 and actual == before, "invalid paging request")
            total += 1
    return total + shape(fn, roots)


def descriptor_cases(fn):
    oracle = descriptor.oracle
    rng = random.Random(119)
    total = descriptor.guarded_calls(fn)["native_calls"]
    for i in range(32):
        targets = [rng.randrange(0x100000, 0x5df000) for _ in range(256)]
        delta = 4096 * i
        query = oracle.request(0x180000 + delta, 0x200000 + delta, 0x300000 + delta, targets,
                               irq_stack=0x260000 + delta)
        for accessed in range(8):
            gdt = oracle.bootstrap_gdt(accessed)
            roots = query, bytes(4200), gdt
            status, actual, _ = descriptor.invoke(fn, roots)
            require(status == 0 and actual == oracle.expected_roots(query, gdt), "descriptor result")
            oracle.assert_descriptor_fields(*actual)
            total += 1
        before = query[:-8] + bytes(8), bytes(4200), gdt
        status, actual, _ = descriptor.invoke(fn, before)
        require(status == 4 and actual == before, "invalid descriptor target")
        total += 1
    return total + shape(fn, roots)


def exercise(image, compiler, core, build):
    slots = [None] * (max(vm.SLOTS) + 1)
    (build / "native").mkdir()
    rows = vm.records()["providers"]
    for row in rows:
        source = image / "native" / row["filename"]
        path = build / "native" / source.name
        path.write_bytes(source.read_bytes())
        slots[row["slot"]] = path
    native = vm.providers(build, slots, compiler, core)
    shared = Path(native["linked"]["path"])
    linked = elf(shared.read_bytes())
    rejected = 0
    for row in rows:
        original = (build / "native" / row["filename"]).read_bytes()
        raw = slots[row["slot"]].read_bytes()
        vm.short.bind(linked, raw)
        obj = vm.short.frames.elf(raw)
        for name in (".text", ".hia.abi"):
            changed = bytearray(raw)
            changed[obj["sections"][name]["offset"]] ^= 1
            try:
                vm.proof(original, bytes(changed))
            except ValueError:
                rejected += 1
                continue
            raise AssertionError("accepted altered VM provider")
    library, function = descriptor.load_function(shared)
    paging_total = paging_cases(library)
    table_total = descriptor_cases(function)
    with gzip.open(build / "anon.gz", "wt", compresslevel=1) as stream:
        campaign = anon.Campaign({"shared_library": {"path": str(shared)}}, stream)
        anon.admission_cases(campaign)
        anon.transition_cases(campaign)
        anon.shadow_cases(campaign)
        anon.histories(campaign)
    require(len(campaign.histories) == 6 and campaign.counts["shadow_publications"] > 0 and
            campaign.counts["ledger_publications"] > 0, "missing anonymous VM history")
    counts = dict(paging=paging_total, descriptors=table_total,
                  map=campaign.counts["map_calls"], shadow=campaign.counts["shadow_calls"])
    return dict(status="PASS", calls=counts, total_calls=sum(counts.values()), histories=len(campaign.histories),
                rejected=rejected, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--core-compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-vm-") as tmp:
        print(json.dumps(exercise(args.build.resolve() / "image", args.compiler.resolve(),
                                  args.core_compiler.resolve(), Path(tmp)), sort_keys=True))
