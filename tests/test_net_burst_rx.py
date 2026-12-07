#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded eight-frame RX bursts while native e1000 consumers process earlier frames."""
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
import test_net_discovered_pci as pci
import test_net_endpoint as endpoint
from test_net_discovered_endpoint import build
from test_net_ndp_qemu import MCAST, MCAST_OBSERVER, observe_mcast
from net_ipv6_support import (ROOT, CORE_SHA, QUEUE_NAMES, BOOT, LINKER,
    sha, replace_once, compile_subject, validate_compiler)

BURST = 8


def queue_controls(source):
    # The discovered-context exports wrap separately named queue algorithms.
    # Mutate the called algorithm or one export, leaving every ownership guard.
    before, rest = source.split(b"fn f4(", 1)
    f4, after = rest.split(b"fn f5(", 1)
    coupled = replace_once(f4, b'{"function":"queue_tx_done"}',
                           b'{"function":"queue_recycle"}')
    controls = {
        "tx-completion-recycles-rx": (before + b"fn f4(" + coupled + b"fn f5(" + after, "FC"),
        "no-tx-doorbell": (replace_once(source,
            b'  b6_w2:u64 = call(b6_base,b6_tail_at,b6_next32) {"function":"write_reg"}\n',
            b'  b6_w2:u64 = const() {"value":0}\n'), "FT"),
    }
    before, release = source.split(b"fn queue_rx_release(", 1)
    for name, identifier, old in (
        ("no-rx-tail", b"b8_w2", b'  b8_w2:u64 = call(b8_base,b8_tail_at,b8_next) {"function":"write_reg"}\n'),
        ("no-rx-status-clear", b"b8_w1", b'  b8_w1:u64 = call(b8_descriptor,b8_status_at,b8_zero) {"function":"write_reg"}\n')):
        changed = replace_once(release, old, b"  " + identifier + b':u64 = const() {"value":0}\n')
        controls[name] = (before + b"fn queue_rx_release(" + changed, "FH")
    return controls


def burst_peer(qemu, image, machine, directory, topology):
    model, address, before, target = pci.TOPOLOGIES[topology]
    peer, device = socket.socketpair(); peer.setblocking(False)
    raw, wire, pending = bytearray(), bytearray(), bytearray()
    plan, outputs, boundaries, batches = [], [], [], []
    sent = queued = completed = consumed = total_written = 0
    ready = timed_out = False
    seed = None
    pcd, mta, bursts = (directory / n for n in ("pci.bin", "mta.bin", "burst.bin"))
    command = [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "64M",
        "-accel", "tcg", "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
        "-global", "isa-debugcon.iobase=0xe9", "-netdev", f"socket,id=n0,fd={device.fileno()}", *before,
        "-device", f"{model},netdev=n0,mac=52:54:00:12:34:56,addr={address},romfile=", "-kernel", str(image),
        "-chardev", "file,id=pci,path=" + str(pcd), "-device", "isa-debugcon,iobase=0xea,chardev=pci",
        "-chardev", "file,id=mta,path=" + str(mta), "-device", "isa-debugcon,iobase=0xeb,chardev=mta",
        "-chardev", "file,id=burst,path=" + str(bursts), "-device", "isa-debugcon,iobase=0xec,chardev=burst"]
    start = time.monotonic()
    with (directory / "stderr.log").open("wb") as err:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err, pass_fds=(device.fileno(),))
        device.close()
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, "serial")
        selector.register(peer, selectors.EVENT_READ, "wire")
        def enqueue_batch():
            nonlocal queued
            assert not pending and queued == completed
            end = min(queued + BURST, len(plan))
            batches.append({"first": queued, "count": end - queued, "completed_before_queue": completed})
            for i in range(queued, end):
                frame = plan[i][1]
                pending.extend(struct.pack("!I", len(frame)) + frame)
                boundaries.append(total_written + len(pending))
            queued = end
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
                        if not ready and len(raw) >= 10 and raw[:1] == b"I" and raw[9:10] == b"R":
                            ready = True; consumed = 10; seed = secrets.token_bytes(32)
                            plan = endpoint.traffic(random.Random(int.from_bytes(seed, "big")))
                            enqueue_batch()
                        if ready:
                            completed += sum(x in b".d" for x in raw[consumed:]); consumed = len(raw)
                            if queued < len(plan) and completed == queued:
                                enqueue_batch()
                        continue
                    if events & selectors.EVENT_WRITE and pending:
                        try: n = peer.send(pending)
                        except (BrokenPipeError, ConnectionResetError): selector.unregister(peer); continue
                        del pending[:n]; total_written += n
                        sent = sum(bound <= total_written for bound in boundaries)
                        if not pending: selector.modify(peer, selectors.EVENT_READ, "wire")
                    if events & selectors.EVENT_READ:
                        try: data = peer.recv(65536)
                        except ConnectionResetError: data = b""
                        if not data:
                            if peer in selector.get_map(): selector.unregister(peer)
                            continue
                        wire.extend(data)
                        while len(wire) >= 4:
                            n = struct.unpack("!I", wire[:4])[0]
                            assert 14 <= n <= 65536
                            if len(wire) < 4 + n: break
                            outputs.append(bytes(wire[4:4 + n])); del wire[:4 + n]
            if timed_out: proc.kill()
            code = proc.wait(timeout=3)
        finally:
            if proc.poll() is None: proc.kill(); proc.wait(timeout=3)
            selector.close(); peer.close(); proc.stdout.close()
    (directory / "stdout.log").write_bytes(raw)
    expected = [endpoint.oracle(frame, 2048)[1] for kind, frame in plan[:sent] if kind == "valid"]
    config, multicast = pci.observe(pcd, 0, target), observe_mcast(mta)
    assert len(config["calls"]) == 13 and config["mismatches"] == 0
    assert multicast["calls"] == 6 and multicast["all_match"]
    data = bursts.read_bytes()
    observations = []
    if data:
        assert data[:4] == b"BUR1" and (len(data) - 4) % 20 == 0
        for offset in range(4, len(data), 20):
            index, slot, head, tail, mask = struct.unpack_from("<5I", data, offset)
            assert index == len(observations) and slot == index % 16 and head < 16 and tail < 16
            observations.append({"index": index, "slot": slot, "rdh": head, "rdt": tail,
                                 "completed_bitmap": mask, "completed_descriptors": mask.bit_count()})
    return {"machine": machine, "topology": topology, "command": command, "exit": code,
            "timed_out": timed_out, "serial": raw.decode(errors="replace"), "seed_after_ready": seed.hex() if seed else None,
            "seconds": time.monotonic() - start, "sent": sent, "completed": completed,
            "received": len(outputs), "expected": len(expected),
            "matching": sum(a == b for a, b in zip(outputs, expected)), "truncated_wire_bytes": len(wire),
            "batches": batches, "maximum_completed_rx_descriptors": max((r["completed_descriptors"] for r in observations), default=0),
            "rx_observations": observations, "pci": config, "multicast": multicast,
            "inputs": [{"kind": k, "hex": f.hex()} for k, f in plan[:sent]], "outputs": [f.hex() for f in outputs]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--smoke", action="store_true")
    args = p.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = [BOOT, LINKER, pci.DISCOVER, pci.INITIALIZE, pci.QUEUE, pci.OBSERVER, MCAST, MCAST_OBSERVER,
             ROOT / "tests/fixtures/net_burst_observer.S", endpoint.SOURCE, *endpoint.UNITS, Path(__file__)]
    paths += [ROOT / ("tests/" + n + ".py") for n in ("test_net_discovered_endpoint", "test_net_discovered_pci",
        "test_net_endpoint", "test_net_ndp_qemu", "test_net_ipv6_qemu", "net_ipv6_support", "net_ndp_support",
        "net_arp_support", "net_udp_support", "net_icmp4_support")]
    paths += [ROOT / "tests/net_udp6_support.py", ROOT / "tests/test_net_udp6.py"]
    identities = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    report = {"schema": "heptakernel.e1000-burst-rx.v1", "status": "FAIL", "source_sha256": identities,
              "kernel_compiler": validate_compiler(args.compiler_dir), "core_compiler_sha256": CORE_SHA,
              "maximum_inflight_frames": BURST, "full_linux_acceptance": "HOLD", "cases": []}
    try:
        compiler = args.compiler_dir / "compiler-rebuilt-2"
        discovery = compile_subject(compiler, pci.DISCOVER.read_bytes(), out / "discovery", {"f0": "native_e1000_discover"})
        initializer = compile_subject(compiler, pci.INITIALIZE.read_bytes(), out / "initializer", {"f0": "native_discovered_pci"})
        queue = compile_subject(compiler, pci.QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
        mcast = compile_subject(compiler, MCAST.read_bytes(), out / "mcast", {"f0": "native_ndp_multicast"})
        protocol = compile_subject(core, endpoint.SOURCE.read_bytes(), out / "protocol", {"f0": "net_endpoint"})
        image, binding = build(out / "native-image", discovery, initializer, queue, protocol, mcast, endpoint.FRAMES, burst=True)
        cases = [("native-" + t, t, image, binding, None) for t in ("root4", "function7", "bridge", "nested")]
        if not args.smoke:
            # Queue controls must produce exact independent-observer failures, never timeouts.
            for name, (source, marker) in queue_controls(pci.QUEUE.read_bytes()).items():
                changed = compile_subject(compiler, source, out / name, QUEUE_NAMES)
                guest, ident = build(out / (name + "-image"), discovery, initializer, changed, protocol, mcast, endpoint.FRAMES, burst=True)
                cases.append((name, "nested", guest, ident, marker))
        for name, topology, guest, ident, marker in cases:
            for machine in ("pc", "q35"):
                directory = out / (name + "-" + machine); directory.mkdir()
                row = {"case": name, "status": "FAIL", **ident}; report["cases"].append(row)
                row.update(burst_peer(args.qemu, guest, machine, directory, topology))
                assert not row["timed_out"], "timeouts never pass"
                if marker is None:
                    assert row["exit"] == 33 and row["sent"] == row["completed"] == endpoint.FRAMES, (name, machine, row["serial"])
                    assert row["received"] == row["matching"] == endpoint.PAIRS + 1
                    assert row["serial"][9:] == "R." + "d." * endpoint.PAIRS + "P"
                    assert row["maximum_completed_rx_descriptors"] >= 2, "no overlapping receive was observed"
                    assert len(row["rx_observations"]) == endpoint.FRAMES
                else:
                    assert row["exit"] == 35 and row["serial"].endswith(marker), (name, machine, row["serial"])
                assert not row["truncated_wire_bytes"]
                row["status"] = "PASS"; print(name, machine, "PASS", row["maximum_completed_rx_descriptors"], flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest, path
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
