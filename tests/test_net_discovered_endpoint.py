#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose dynamic PCI discovery, native multicast/queues and all five protocols."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_net_endpoint as endpoint
import test_net_discovered_pci as pci
from test_net_ndp_qemu import MCAST, MCAST_OBSERVER, observe_mcast
from test_net_neighbor_learning import learned_peer
from test_net_ipv6_qemu import run_peer
from net_ipv6_support import (ROOT, CORE_SHA, QUEUE_NAMES, BOOT, LINKER,
    sha, run, section, compile_subject, bind_text, validate_compiler)


def build(out, discovery, initializer, queue, protocol, mcast, frames, *, burst=False):
    out.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (out / n for n in ("transport.o", "guest.elf", "guest32.elf"))
    observers = []
    sources = [pci.OBSERVER, MCAST_OBSERVER]
    if burst: sources.append(ROOT / "tests/fixtures/net_burst_observer.S")
    for source in sources:
        observer = out / (source.stem + ".o")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", observer])
        observers.append(observer)
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *(["-DNET_BURST_RX"] if burst else []), "-DHEPTAKERNEL_NATIVE_E1000_DISCOVERY",
         "-DHEPTAKERNEL_NATIVE_NDP_MCAST", "-DNET_PROTOCOL_ENTRY=net_endpoint",
         "-DNET_FRAME_COUNT=" + str(frames), "-DNET_MIN_REPLY=60", BOOT, "-o", obj])
    assembly = run(["objdump", "-d", obj]).decode()
    assert not re.search(r"\bout\s+%[a-z]+,\(?%dx\)?", assembly)
    subjects = [discovery, initializer, queue, protocol, mcast]
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, *observers, *(s["path"] for s in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, out / "elf.text") == section(image, out / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "native_text": bind_text(elf, subjects, out),
                   "observer_sha256": {p.name: sha(p.read_bytes()) for p in (obj, *observers)},
                   "transport_has_no_dx_output": True}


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
    paths = [endpoint.SOURCE, *endpoint.UNITS, pci.DISCOVER, pci.INITIALIZE, pci.QUEUE,
             pci.OBSERVER, MCAST, MCAST_OBSERVER, BOOT, LINKER, Path(__file__)]
    paths += [ROOT / ("tests/" + name + ".py") for name in ("net_ipv6_support", "net_ndp_support",
        "net_arp_support", "net_udp_support", "test_net_ipv6_qemu", "test_net_endpoint",
        "test_net_neighbor_learning", "test_net_discovered_pci", "test_net_ndp_qemu",
        "test_net_native_pci", "test_net_e1000_qemu", "net_icmp4_support", "test_net_icmp4")]
    paths += [ROOT / "tests/net_udp6_support.py", ROOT / "tests/test_net_udp6.py"]
    identities = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    report = {"schema": "heptakernel.discovered-endpoint.v1", "status": "FAIL",
              "source_sha256": identities, "core_compiler_sha256": CORE_SHA,
              "kernel_compiler": validate_compiler(args.compiler_dir),
              "inherited_protocol_units": endpoint.inherited_units(), "full_linux_acceptance": "HOLD",
              "device_cases": [], "learning_cases": []}
    try:
        compiler = args.compiler_dir / "compiler-rebuilt-2"
        discovery = compile_subject(compiler, pci.DISCOVER.read_bytes(), out / "discovery", {"f0": "native_e1000_discover"})
        initializer = compile_subject(compiler, pci.INITIALIZE.read_bytes(), out / "initializer", {"f0": "native_discovered_pci"})
        queue = compile_subject(compiler, pci.QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
        mcast = compile_subject(compiler, MCAST.read_bytes(), out / "multicast", {"f0": "native_ndp_multicast"})
        protocol = compile_subject(core, endpoint.SOURCE.read_bytes(), out / "protocol", {"f0": "net_endpoint"})
        image, binding = build(out / "native-image", discovery, initializer, queue, protocol, mcast, endpoint.FRAMES)
        cases = [("native-" + name, name, image, binding, False) for name in list(pci.TOPOLOGIES)[:7]]
        for index, (name, source) in enumerate(endpoint.mutations().items()):
            mutant = compile_subject(core, source, out / name, {"f0": "net_endpoint"})
            built, identity = build(out / (name + "-image"), discovery, initializer, queue, mutant, mcast, endpoint.FRAMES)
            cases.append((name, ("root4", "function7", "bridge", "nested")[index % 4], built, identity, True))
        for name, topology, guest, identity, mutant in cases:
            model, address, before, target = pci.TOPOLOGIES[topology]
            for machine in ("pc", "q35"):
                directory = out / (name + "-" + machine); directory.mkdir()
                pcd, mta = directory / "pci.bin", directory / "mta.bin"
                extra = ("-chardev", "file,id=pci,path=" + str(pcd), "-device", "isa-debugcon,iobase=0xea,chardev=pci",
                         "-chardev", "file,id=mta,path=" + str(mta), "-device", "isa-debugcon,iobase=0xeb,chardev=mta")
                row = {"case": name, "topology": topology, "mutant": mutant, "status": "FAIL", **identity}
                report["device_cases"].append(row)
                row.update(run_peer(args.qemu, guest, machine, directory, traffic_factory=endpoint.traffic,
                    response_oracle=endpoint.oracle, device_model=model, device_address=address,
                    before_device_args=before, extra_args=extra))
                row["pci"] = pci.observe(pcd, 0, target)
                row["multicast"] = observe_mcast(mta)
                assert not row["timed_out"] and row["exit"] == 33, (name, machine, row["serial"])
                assert len(row["pci"]["calls"]) == 13 and row["pci"]["mismatches"] == 0
                assert row["multicast"]["calls"] == 6 and row["multicast"]["all_match"]
                assert row["fully_sent_frames"] == row["completed_RX_frames"] == endpoint.FRAMES
                assert not row["truncated_wire_bytes"]
                if mutant:
                    assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                else:
                    assert row["matching_frames"] == row["received_frames"] == endpoint.PAIRS + 1
                    assert row["serial"][9:] == "R." + "d." * endpoint.PAIRS + "P"
                row["status"] = "PASS"; print(name, machine, "PASS", flush=True)
        learned, report["learning_image"] = build(out / "learning-image", discovery, initializer, queue, protocol, mcast, 2)
        for topology in ("root4", "function7", "bridge", "nested"):
            for machine in ("pc", "q35"):
                directory = out / ("learning-" + topology + "-" + machine); directory.mkdir()
                row = learned_peer(args.qemu, learned, machine, directory, False, topology=topology)
                report["learning_cases"].append(row); print("learning", topology, machine, "PASS", flush=True)
        positives = [r for r in report["device_cases"] if not r["mutant"]]
        assert len({r["image_sha256"] for r in positives}) == 1
        report["summary"] = {"same_image_topologies": 7, "mixed_runs": len(report["device_cases"]),
                             "adaptive_learning_runs": len(report["learning_cases"])}
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest, path
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
