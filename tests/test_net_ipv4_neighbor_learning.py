#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Learn the actual ARP reply before constructing and sending IPv4 Echo."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import random
import secrets
import select
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_arp_support as arp
import net_icmp4_support as icmp4
import test_net_endpoint as endpoint
import test_net_discovered_pci as pci
from test_net_discovered_endpoint import build
from test_net_ndp_qemu import MCAST, MCAST_OBSERVER, observe_mcast
from net_ipv6_support import (ROOT, CORE_SHA, BOOT, LINKER, QUEUE_NAMES,
                              sha, compile_subject, validate_compiler)


def learned_peer(qemu, image, machine, out, topology):
    model, address, before, target = pci.TOPOLOGIES[topology]
    peer, device = socket.socketpair(); peer.settimeout(2)
    pcd, mta, burst = (out / n for n in ("pci.bin", "mta.bin", "burst.bin"))
    command = [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "64M",
        "-accel", "tcg", "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
        "-global", "isa-debugcon.iobase=0xe9", "-netdev", f"socket,id=n0,fd={device.fileno()}", *before,
        "-device", f"{model},netdev=n0,mac=52:54:00:12:34:56,addr={address},romfile=", "-kernel", str(image),
        "-chardev", "file,id=pci,path=" + str(pcd), "-device", "isa-debugcon,iobase=0xea,chardev=pci",
        "-chardev", "file,id=mta,path=" + str(mta), "-device", "isa-debugcon,iobase=0xeb,chardev=mta",
        "-chardev", "file,id=burst,path=" + str(burst), "-device", "isa-debugcon,iobase=0xec,chardev=burst"]
    raw, wire, inputs, outputs = bytearray(), bytearray(), [], []
    stage, timed_out, start = "ready", False, time.monotonic()
    with (out / "stderr.log").open("wb") as err:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err, pass_fds=(device.fileno(),))
        device.close(); readers = [proc.stdout, peer]
        def send(frame):
            peer.sendall(struct.pack("!I", len(frame)) + frame)
            inputs.append(frame)
        try:
            while readers:
                remaining = 25 - (time.monotonic() - start)
                if remaining <= 0: timed_out = True; break
                ready, _, _ = select.select(readers, [], [], min(remaining, 0.2))
                for channel in ready:
                    if channel is proc.stdout:
                        data = os.read(proc.stdout.fileno(), 4096)
                        if not data: readers.remove(channel); continue
                        raw.extend(data)
                        if stage == "ready" and len(raw) >= 10 and raw[:1] == b"I" and raw[9:10] == b"R":
                            seed = secrets.token_bytes(32); rng = random.Random(int.from_bytes(seed, "big"))
                            request = arp.packet(rng, 0, broadcast=True)
                            send(request); stage = "arp"
                        continue
                    try: data = peer.recv(65536)
                    except ConnectionResetError: data = b""
                    if not data: readers.remove(channel); continue
                    wire.extend(data)
                    while len(wire) >= 4:
                        size = struct.unpack("!I", wire[:4])[0]; assert 14 <= size <= 65536
                        if len(wire) < size + 4: break
                        reply = bytes(wire[4:4 + size]); del wire[:4 + size]; outputs.append(reply)
                        if stage == "arp":
                            assert reply == arp.oracle(request, 2048)[1]
                            learned_mac, learned_ip = reply[22:28], reply[28:32]
                            assert len(inputs) == 1
                            echo = bytearray(icmp4.packet(rng, 1, 513))
                            echo[:6], echo[30:34] = learned_mac, learned_ip
                            echo[6:12], echo[26:30] = request[22:28], request[28:32]
                            icmp4.recalc(echo); echo = bytes(echo)
                            # This image uses the concurrent-DMA observer. Transmission
                            # depends on the real ARP reply, with no guest RX-marker wait.
                            send(echo); stage = "echo"
                        elif stage == "echo":
                            assert reply == icmp4.oracle(echo, 2048)[1]
                            stage = "complete"
                        else: raise AssertionError("unsolicited output")
            if timed_out: proc.kill()
            code = proc.wait(timeout=3)
        finally:
            if proc.poll() is None: proc.kill(); proc.wait(timeout=3)
            peer.close(); proc.stdout.close(); (out / "stdout.log").write_bytes(raw)
    assert not timed_out and code == 33 and stage == "complete", (code, stage, raw)
    assert len(inputs) == len(outputs) == 2 and not wire and raw[9:] == b"R..P"
    config, multicast = pci.observe(pcd, 0, target), observe_mcast(mta)
    assert len(config["calls"]) == 13 and config["mismatches"] == 0
    assert multicast["calls"] == 6 and multicast["all_match"]
    data = burst.read_bytes(); assert data[:4] == b"BUR1" and len(data) == 44
    rows = [struct.unpack_from("<5I", data, at) for at in (4, 24)]
    assert [r[:2] for r in rows] == [(0, 0), (1, 1)]
    assert all(r[2] < 16 and r[3] < 16 and r[4] & (1 << r[1]) for r in rows)
    return {"status": "PASS", "machine": machine, "topology": topology, "command": command,
            "exit": code, "seconds": time.monotonic() - start, "serial": raw.decode(),
            "seed_after_ready": seed.hex(), "echo_constructed_after_actual_arp_reply": True,
            "second_input_waited_for_first_rx_completion": False,
            "learned_mac": learned_mac.hex(), "learned_ipv4": learned_ip.hex(),
            "inputs": [p.hex() for p in inputs], "outputs": [p.hex() for p in outputs],
            "pci": config, "multicast": multicast, "rx_observations": rows}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args(); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    core = args.core_compiler.resolve(); assert sha(core.read_bytes()) == CORE_SHA
    paths = [endpoint.SOURCE, *endpoint.UNITS, pci.DISCOVER, pci.INITIALIZE, pci.QUEUE, pci.OBSERVER,
        MCAST, MCAST_OBSERVER, BOOT, LINKER, ROOT / "tests/fixtures/net_burst_observer.S", Path(__file__)]
    paths += [ROOT / ("tests/" + n + ".py") for n in ("net_ipv6_support", "net_arp_support", "net_icmp4_support",
        "test_net_discovered_endpoint", "test_net_discovered_pci", "test_net_ndp_qemu")]
    paths += [ROOT / "tests/net_udp6_support.py", ROOT / "tests/test_net_udp6.py"]
    hashes = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.ipv4-neighbor-learning.v1", "status": "FAIL", "cases": [],
              "source_sha256": hashes, "core_compiler_sha256": CORE_SHA,
              "kernel_compiler": validate_compiler(args.compiler_dir), "full_linux_acceptance": "HOLD"}
    try:
        compiler = args.compiler_dir / "compiler-rebuilt-2"
        discovery = compile_subject(compiler, pci.DISCOVER.read_bytes(), out / "discovery", {"f0": "native_e1000_discover"})
        initializer = compile_subject(compiler, pci.INITIALIZE.read_bytes(), out / "initializer", {"f0": "native_discovered_pci"})
        queue = compile_subject(compiler, pci.QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
        mcast = compile_subject(compiler, MCAST.read_bytes(), out / "mcast", {"f0": "native_ndp_multicast"})
        protocol = compile_subject(core, endpoint.SOURCE.read_bytes(), out / "protocol", {"f0": "net_endpoint"})
        image, report["image"] = build(out / "image", discovery, initializer, queue, protocol, mcast, 2, burst=True)
        for topology in ("root4", "function7", "bridge", "nested"):
            for machine in ("pc", "q35"):
                directory = out / (topology + "-" + machine); directory.mkdir()
                report["cases"].append(learned_peer(args.qemu, image, machine, directory, topology))
                print(topology, machine, "PASS", flush=True)
        for path, digest in hashes.items(): assert sha((ROOT / path).read_bytes()) == digest, path
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
