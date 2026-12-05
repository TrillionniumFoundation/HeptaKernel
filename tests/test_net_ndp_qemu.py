#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual e1000 Neighbor Discovery traffic and independent MTA observations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ndp_support import (ROOT, SOURCE, CORE_SHA, BAD, QUEUE, QUEUE_NAMES, BOOT, LINKER,
    BAD_KINDS, sha, run, section, compile_subject, bind_text, validate_compiler,
    packet, oracle, corrupt, mutations)
from test_net_ipv6_qemu import run_peer
from test_net_native_pci import observe as observe_pci

MCAST = ROOT / "src/x86_e1000_ndp_multicast.hepta"
MCAST_OBSERVER = ROOT / "tests/fixtures/net_ndp_multicast_observer.S"
PCI = ROOT / "src/x86_e1000_pci.hepta"
PCI_OBSERVER = ROOT / "tests/fixtures/net_native_pci_observer.S"
PAIRS = 42
FRAMES = 1 + 2 * PAIRS


def traffic(rng):
    plan = [("valid", packet(rng, 0))]
    for i in range(PAIRS):
        mode = i % 4
        units = (0, 1, 7, 63, 179)[i % 5]
        extra = bytes((253, units)) + rng.randbytes(units * 8 - 2) if units else b""
        valid = packet(rng, i + 1, dad=mode == 3, unicast=mode == 2,
                       slla=mode in (0, 2) and units < 179, options=extra, padding=i % 5)
        bad = corrupt(packet(rng, i + 1), BAD_KINDS[i % len(BAD_KINDS)])
        plan.extend(((BAD_KINDS[i % len(BAD_KINDS)], bad), ("valid", valid)))
    for kind, frame in plan:
        assert (oracle(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    return plan


def build_image(directory, queue, protocol, pci, mcast):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / n for n in ("transport.o", "guest.elf", "guest32.elf"))
    observers = []
    for name, source in (("pci", PCI_OBSERVER), ("mcast", MCAST_OBSERVER)):
        observed = directory / (name + "-observer.o")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", observed])
        observers.append(observed)
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DHEPTAKERNEL_NATIVE_E1000_PCI",
         "-DHEPTAKERNEL_NATIVE_NDP_MCAST", "-DNET_PROTOCOL_ENTRY=net_ndp_reply",
         "-DNET_MIN_REPLY=86", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    subjects = [queue, protocol, pci, mcast]
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, *observers, *(s["path"] for s in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "native_text": bind_text(elf, subjects, directory),
                   "observer_sha256": {p.name: sha(p.read_bytes()) for p in (obj, *observers)}}


def multicast_mutants():
    source = MCAST.read_bytes()
    replacements = {
        "omit-solicited-filter": (b's_solicited:u32 = const() {"value":1}', b's_solicited:u32 = const() {"value":0}'),
        "omit-allnodes-filter": (b's_allnodes:u32 = const() {"value":65536}', b's_allnodes:u32 = const() {"value":0}'),
        "overwrite-filter-bits": (b"bit.or(s_old0,s_allnodes)", b"bit.or(s_allnodes,s_allnodes)"),
        "ignore-if": (b"compare.eq(active,zero)", b"compare.eq(active,active)"),
        "ignore-alignment": (b"compare.eq(a_bits,a_zero)", b"compare.eq(a_bits,a_bits)"),
        "injected-readback-failure": (b"compare.eq(s_now0,s_want0)", b"compare.ne(s_now0,s_want0)"),
    }
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1
        result[name] = source.replace(old, new)
    return result


def observe_mcast(path):
    data = path.read_bytes()
    assert data[:4] == b"MTA1" and (len(data) - 4) % 1080 == 0, ("mcast receipt", len(data))
    rows = []
    for offset in range(4, len(data), 1080):
        ident, expected, actual, before, after, base, rb, ra = struct.unpack_from("<QqqQQQII", data, offset)
        mb = list(struct.unpack_from("<128I", data, offset + 56))
        ma = list(struct.unpack_from("<128I", data, offset + 568))
        wanted = mb.copy()
        if expected == 0: wanted[0] |= 0x10000; wanted[1] |= 1
        mismatch = [i for i, (a, b) in enumerate(zip(wanted, ma)) if a != b]
        rows.append({"case": ident, "expected": expected, "actual": actual, "base": hex(base),
                     "if_preserved": (before ^ after) & 512 == 0, "rctl_before": rb, "rctl_after": ra,
                     "mta_before": mb, "mta_after": ma, "mismatched_indices": mismatch,
                     "valid": actual == expected and (before ^ after) & 512 == 0 and rb == ra and not mismatch})
    return {"calls": len(rows), "all_match": all(r["valid"] for r in rows),
            "receipt_sha256": sha(data), "records": rows}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (SOURCE, QUEUE, MCAST, MCAST_OBSERVER, PCI, PCI_OBSERVER, BOOT, LINKER,
             ROOT / "tests/net_ndp_support.py", ROOT / "tests/net_ipv6_support.py",
             ROOT / "tests/test_net_ipv6_qemu.py", ROOT / "tests/test_net_native_pci.py", Path(__file__))
    identities = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    report = {"schema": "heptakernel.net-ndp-device.v1", "status": "FAIL", "source_sha256": identities,
              "core_compiler_sha256": CORE_SHA, "kernel_compiler": validate_compiler(args.compiler_dir),
              "full_linux_acceptance": "HOLD", "cases": [], "exclusive_owner_only": True}
    try:
        compiler = args.compiler_dir / "compiler-rebuilt-2"
        queue = compile_subject(compiler, QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
        pci = compile_subject(compiler, PCI.read_bytes(), out / "pci", {"f0": "native_e1000_pci"})
        mcast = compile_subject(compiler, MCAST.read_bytes(), out / "multicast", {"f0": "native_ndp_multicast"})
        protocol = compile_subject(core, SOURCE.read_bytes(), out / "protocol", {"f0": "net_ndp_reply"})
        sources = {"native": (protocol, mcast)}
        for name, source in mutations().items():
            sources[name] = (compile_subject(core, source, out / name, {"f0": "net_ndp_reply"}), mcast)
        for name, source in multicast_mutants().items():
            sources[name] = (protocol, compile_subject(compiler, source, out / name, {"f0": "native_ndp_multicast"}))
        report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
        for name, (proto, multicast) in sources.items():
            image, binding = build_image(out / (name + "-image"), queue, proto, pci, multicast)
            for machine in ("pc", "q35"):
                receipt = image.parent / (machine + ".mta.bin")
                pci_receipt = image.parent / (machine + ".pci.bin")
                extra = ("-chardev", "file,id=mta,path=" + str(receipt), "-device", "isa-debugcon,iobase=0xeb,chardev=mta",
                         "-chardev", "file,id=pci,path=" + str(pci_receipt), "-device", "isa-debugcon,iobase=0xea,chardev=pci")
                row = {"case": name, "machine": machine, "status": "FAIL", **binding}
                report["cases"].append(row)
                row.update(run_peer(args.qemu, image, machine, image.parent,
                                    traffic_factory=traffic, response_oracle=oracle, extra_args=extra))
                row["multicast"] = observe_mcast(receipt)
                row["pci"] = observe_pci(pci_receipt, 0)
                assert len(row["pci"]["calls"]) == 10 and row["pci"]["mismatches"] == 0
                assert not row["timed_out"], "a timeout is a failure"
                if name in multicast_mutants():
                    assert row["exit"] == 35 and row["received_frames"] == 0
                    if name == "ignore-alignment":
                        # The typed MMIO instruction rejects the unaligned address before an
                        # observation can return; the fixture's installed exception gate emits FX.
                        assert row["serial"] == "FX" and row["multicast"]["calls"] == 1
                        assert row["multicast"]["all_match"]
                        row["typed_mmio_alignment_fault"] = True
                    else:
                        assert row["serial"] == "FM" and not row["multicast"]["all_match"]
                    if name == "injected-readback-failure":
                        last = row["multicast"]["records"][-1]
                        assert last["actual"] == -5 and last["mta_before"] == last["mta_after"]
                        row["rollback_restored_original_table"] = True
                else:
                    assert row["multicast"]["calls"] == 6 and row["multicast"]["all_match"]
                    assert row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["truncated_wire_bytes"] == 0
                    if name == "native":
                        assert row["received_frames"] == row["matching_frames"] == PAIRS + 1
                        assert row["serial"][9:] == "R." + "d." * PAIRS + "P"
                        row["RX_wraps"], row["TX_wraps"] = FRAMES // 16, (PAIRS + 1) // 16
                    else:
                        assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                row["status"] = "PASS"
                print(name, machine, "PASS", flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
