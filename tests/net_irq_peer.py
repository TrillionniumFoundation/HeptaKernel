# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequential packet peer with inherited anonymous QMP transport.

The peer body is retained from test_net_ipv6_qemu.run_peer except for explicit
extra_pass_fds support; the IRQ harness checks that textual inheritance.
"""
from __future__ import annotations
import os
import random
import secrets
import selectors
import socket
import struct
import subprocess
import time
from net_ipv6_support import sha, oracle
from test_net_ipv6_qemu import traffic


def run_peer(qemu, image, machine, directory, *, single=False,
             traffic_factory=traffic, response_oracle=oracle,
             device_model="e1000", device_address=3, extra_args=(), before_device_args=(), extra_pass_fds=()):
    peer, device = socket.socketpair()
    peer.setblocking(False)
    stdout, incoming, pending = bytearray(), bytearray(), bytearray()
    plan, wire = [], []
    sent = queued = completed = 0
    ready = timed_out = False
    seed = None
    consumed_serial = 10
    device_args = [] if device_model is None else ["-device", f"{device_model},netdev=n0,mac=52:54:00:12:34:56,addr={device_address},romfile="]
    command = [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
               "-m", "64M", "-accel", "tcg", "-nodefaults", "-display", "none",
               "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
               "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
               "-netdev", f"socket,id=n0,fd={device.fileno()}", *before_device_args,
               *device_args,
               "-kernel", str(image), *extra_args]
    err_path = directory / (machine + ".stderr.log")
    start = time.monotonic()
    with err_path.open("wb") as errors:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors,
                                pass_fds=(device.fileno(), *extra_pass_fds))
        device.close()
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        selector.register(peer, selectors.EVENT_READ, "wire")

        def enqueue():
            nonlocal queued
            assert not pending and queued < len(plan)
            frame = plan[queued][1]
            pending.extend(struct.pack("!I", len(frame)) + frame)
            queued += 1
            selector.modify(peer, selectors.EVENT_READ | selectors.EVENT_WRITE, "wire")

        try:
            while selector.get_map():
                remaining = 25 - (time.monotonic() - start)
                if remaining <= 0:
                    timed_out = True
                    break
                for key, events in selector.select(min(remaining, 0.2)):
                    if key.data == "stdout":
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            selector.unregister(proc.stdout)
                            continue
                        stdout.extend(chunk)
                        if not ready and len(stdout) >= 10 and stdout[:1] == b"I" and stdout[9:10] == b"R":
                            ready = True
                            seed = secrets.token_bytes(32)
                            plan = traffic_factory(random.Random(int.from_bytes(seed, "big")))
                            if single:
                                plan = plan[:1]
                            enqueue()
                        if ready:
                            for marker in stdout[consumed_serial:]:
                                if marker in b".d":
                                    completed += 1
                                    if queued < len(plan):
                                        enqueue()
                            consumed_serial = len(stdout)
                        continue
                    if events & selectors.EVENT_WRITE and pending:
                        try:
                            count = peer.send(pending)
                        except (BrokenPipeError, ConnectionResetError):
                            selector.unregister(peer)
                            continue
                        del pending[:count]
                        if not pending:
                            sent += 1
                            selector.modify(peer, selectors.EVENT_READ, "wire")
                    if events & selectors.EVENT_READ:
                        try:
                            chunk = peer.recv(65536)
                        except ConnectionResetError:
                            chunk = b""
                        if not chunk:
                            if peer in selector.get_map():
                                selector.unregister(peer)
                            continue
                        incoming.extend(chunk)
                        while len(incoming) >= 4:
                            length = struct.unpack("!I", incoming[:4])[0]
                            assert 14 <= length <= 65536, (machine, length)
                            if len(incoming) < 4 + length:
                                break
                            wire.append(bytes(incoming[4:4 + length]))
                            del incoming[:4 + length]
            if timed_out:
                proc.kill()
            code = proc.wait(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            selector.close()
            peer.close()
            proc.stdout.close()
    (directory / (machine + ".stdout.log")).write_bytes(stdout)
    expected = [(index, response_oracle(frame, 2048)[1]) for index, (kind, frame) in enumerate(plan)
                if kind == "valid" and index < sent]
    records = []
    for index, frame in enumerate(wire):
        input_index, wanted = expected[index] if index < len(expected) else (None, b"")
        records.append({"index": index, "expected_input_index": input_index,
                        "output_hex": frame.hex(), "matches": frame == wanted,
                        "observed_sha256": sha(frame), "expected_sha256": sha(wanted)})
    inputs = [{"index": i, "kind": kind, "input_hex": frame.hex(), "input_sha256": sha(frame),
               "expected_output_hex": (reply.hex() if (reply := response_oracle(frame, 2048)[1]) is not None else None)}
              for i, (kind, frame) in enumerate(plan[:sent])]
    return {"machine": machine, "command": command, "exit": code,
            "seconds": time.monotonic() - start, "timed_out": timed_out,
            "serial": stdout.decode("ascii", errors="replace"),
            "stderr": err_path.read_text(errors="replace"),
            "tipg_readback": int(stdout[1:9], 16) if stdout[:1] == b"I" and len(stdout) >= 10 else None,
            "seed_after_guest_ready": seed.hex() if seed is not None else None,
            "queued_frames": queued, "fully_sent_frames": sent,
            "completed_RX_frames": completed, "received_frames": len(wire),
            "expected_frames": len(expected), "matching_frames": sum(r["matches"] for r in records),
            "truncated_wire_bytes": len(incoming), "inputs": inputs, "frames": records}

