#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Learn the destination MAC from an actual NA before constructing the next Echo."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import random
import secrets
import selectors
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_ndp_support as ndp
import net_ipv6_support as ipv6
from net_ipv6_support import (ROOT, CORE_SHA, QUEUE, QUEUE_NAMES, BOOT, LINKER,
    sha, run, section, compile_subject, bind_text, validate_compiler)
from test_net_native_pci import observe as observe_pci
from test_net_ndp_qemu import observe_mcast

SOURCE = ROOT / "src/net_ethernet_endpoint.hepta"
MCAST = ROOT / "src/x86_e1000_ndp_multicast.hepta"
PCI = ROOT / "src/x86_e1000_pci.hepta"
OBSERVERS = [ROOT / ("tests/fixtures/" + n) for n in
             ("net_native_pci_observer.S", "net_ndp_multicast_observer.S")]


def build_image(out, subjects):
    obj, elf, image = (out / n for n in ("transport.o", "guest.elf", "guest32.elf"))
    observers = []
    for source in OBSERVERS:
        observer = out / (source.stem + ".o")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", observer])
        observers.append(observer)
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DHEPTAKERNEL_NATIVE_E1000_PCI",
         "-DHEPTAKERNEL_NATIVE_NDP_MCAST", "-DNET_PROTOCOL_ENTRY=net_endpoint",
         "-DNET_FRAME_COUNT=2", "-DNET_MIN_REPLY=60", BOOT, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, *observers, *(s["path"] for s in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, out / "elf.text") == section(image, out / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "native_text": bind_text(elf, subjects, out),
                   "transport_sha256": {p.name: sha(p.read_bytes()) for p in (obj, *observers)}}


def learned_peer(qemu, image, machine, out, unicast, *, topology=None):
    peer, device = socket.socketpair()
    peer.setblocking(False)
    raw, wire, pending = bytearray(), bytearray(), bytearray()
    sent, outputs, inputs = [], [], []
    rng = None
    stage = "ready"
    echo_waiting = False
    pci_receipt, mta_receipt = out / "pci.bin", out / "mta.bin"
    before, device_address = (), 3
    if topology is not None:
        from test_net_discovered_pci import TOPOLOGIES
        model, device_address, before, target = TOPOLOGIES[topology]
        assert model == "e1000" and target is not None
    command = [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "64M",
        "-accel", "tcg", "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
        "-global", "isa-debugcon.iobase=0xe9", "-netdev", f"socket,id=n0,fd={device.fileno()}",
        *before, "-device", f"e1000,netdev=n0,mac=52:54:00:12:34:56,addr={device_address},romfile=", "-kernel", str(image),
        "-chardev", "file,id=pci,path=" + str(pci_receipt), "-device", "isa-debugcon,iobase=0xea,chardev=pci",
        "-chardev", "file,id=mta,path=" + str(mta_receipt), "-device", "isa-debugcon,iobase=0xeb,chardev=mta"]
    start = time.monotonic()
    timed_out = False
    with (out / "stderr.log").open("wb") as err:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err, pass_fds=(device.fileno(),))
        device.close()
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, "serial")
        selector.register(peer, selectors.EVENT_READ, "wire")
        def enqueue(frame):
            assert not pending
            inputs.append(frame)
            pending.extend(struct.pack("!I", len(frame)) + frame)
            selector.modify(peer, selectors.EVENT_READ | selectors.EVENT_WRITE, "wire")
        try:
            while selector.get_map():
                remaining = 25 - (time.monotonic() - start)
                if remaining <= 0: timed_out = True; break
                for key, events in selector.select(min(remaining, 0.2)):
                    if key.data == "serial":
                        data = os.read(proc.stdout.fileno(), 4096)
                        if not data: selector.unregister(proc.stdout); continue
                        raw.extend(data)
                        if stage == "ready" and len(raw) >= 10 and raw[:1] == b"I" and raw[9:10] == b"R":
                            seed = secrets.token_bytes(32)
                            rng = random.Random(int.from_bytes(seed, "big"))
                            request = ndp.packet(rng, 0, unicast=unicast)
                            enqueue(request)
                            stage = "advertisement"
                        if echo_waiting and b"." in raw[10:]:
                            enqueue(echo)
                            echo_waiting = False
                        continue
                    if events & selectors.EVENT_WRITE and pending:
                        count = peer.send(pending)
                        del pending[:count]
                        if not pending:
                            sent.append(len(inputs) - 1)
                            selector.modify(peer, selectors.EVENT_READ, "wire")
                    if events & selectors.EVENT_READ:
                        data = peer.recv(65536)
                        if not data: selector.unregister(peer); continue
                        wire.extend(data)
                        while len(wire) >= 4:
                            length = struct.unpack("!I", wire[:4])[0]
                            assert 14 <= length <= 65536
                            if len(wire) < 4 + length: break
                            reply = bytes(wire[4:4 + length]); del wire[:4 + length]
                            outputs.append(reply)
                            if stage == "advertisement":
                                assert reply == ndp.oracle(request, 2048)[1]
                                assert reply[78:80] == b"\x02\x01"
                                # These destination bytes come only from the just-received NA.
                                learned_mac, learned_ip = reply[80:86], reply[62:78]
                                echo = bytearray(ipv6.packet(rng, 1, 513))
                                echo[:6], echo[38:54] = learned_mac, learned_ip
                                echo[6:12], echo[22:38] = request[6:12], request[22:38]
                                ipv6.recalc(echo)
                                echo = bytes(echo)
                                assert len(inputs) == 1 and sent == [0]
                                stage = "echo"
                                # The queue observer checks exclusive ownership until its RX
                                # completion marker. Wait for both that marker and the NA.
                                echo_waiting = True
                                if b"." in raw[10:]:
                                    enqueue(echo)
                                    echo_waiting = False
                            elif stage == "echo":
                                assert reply == ipv6.oracle(echo, 2048)[1]
                                stage = "complete"
                            else: raise AssertionError("unsolicited extra output")
            if timed_out: proc.kill()
            code = proc.wait(timeout=3)
        finally:
            if proc.poll() is None: proc.kill(); proc.wait(timeout=3)
            selector.close(); peer.close(); proc.stdout.close()
    (out / "stdout.log").write_bytes(raw)
    assert not timed_out and code == 33 and stage == "complete", (code, stage, raw)
    assert sent == [0, 1] and len(outputs) == 2 and not wire
    assert raw[9:] == b"R..P"
    if topology is None:
        pci = observe_pci(pci_receipt, 0)
        assert len(pci["calls"]) == 10
    else:
        from test_net_discovered_pci import observe
        pci = observe(pci_receipt, 0, target)
        assert len(pci["calls"]) == 13
    mcast = observe_mcast(mta_receipt)
    assert pci["mismatches"] == 0
    assert mcast["calls"] == 6 and mcast["all_match"]
    return {"status": "PASS", "machine": machine, "unicast_solicitation": unicast, "topology": topology,
            "seed_after_guest_ready": seed.hex(), "command": command, "exit": code,
            "serial": raw.decode(), "seconds": time.monotonic() - start,
            "echo_constructed_after_actual_advertisement": True,
            "second_input_waited_for_first_rx_completion": True,
            "learned_mac": learned_mac.hex(), "learned_ipv6": learned_ip.hex(),
            "inputs": [p.hex() for p in inputs], "outputs": [p.hex() for p in outputs],
            "pci": pci, "multicast": mcast}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    assert sha(args.core_compiler.read_bytes()) == CORE_SHA
    paths = [SOURCE, MCAST, PCI, QUEUE, BOOT, LINKER, *OBSERVERS, Path(__file__)]
    paths += [ROOT / ("tests/" + n) for n in ("net_ipv6_support.py", "net_ndp_support.py",
              "test_net_ndp_qemu.py", "test_net_native_pci.py", "test_net_e1000_qemu.py")]
    hashes = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    report = {"schema": "heptakernel.neighbor-learning.v1", "status": "FAIL", "cases": [],
              "source_sha256": hashes, "full_linux_acceptance": "HOLD",
              "kernel_compiler": validate_compiler(args.compiler_dir), "core_compiler_sha256": CORE_SHA}
    try:
        kernel = args.compiler_dir / "compiler-rebuilt-2"
        subjects = [compile_subject(kernel, QUEUE.read_bytes(), out / "queue", QUEUE_NAMES),
                    compile_subject(kernel, PCI.read_bytes(), out / "pci", {"f0": "native_e1000_pci"}),
                    compile_subject(kernel, MCAST.read_bytes(), out / "mcast", {"f0": "native_ndp_multicast"}),
                    compile_subject(args.core_compiler, SOURCE.read_bytes(), out / "endpoint", {"f0": "net_endpoint"})]
        image, report["image"] = build_image(out, subjects)
        for machine in ("pc", "q35"):
            for unicast in (False, True):
                directory = out / (machine + ("-unicast" if unicast else "-multicast")); directory.mkdir()
                row = learned_peer(args.qemu, image, machine, directory, unicast)
                report["cases"].append(row); print(machine, unicast, "PASS", flush=True)
        for path, digest in hashes.items(): assert sha((ROOT / path).read_bytes()) == digest
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
