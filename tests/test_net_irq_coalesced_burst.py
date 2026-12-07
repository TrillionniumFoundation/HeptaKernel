#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real e1000 burst/quiet-gap qualification of the phase-masked native owner.

The optional UART gates are explicitly test-only scheduling controls. They
never manufacture DMA completion or driver state. The peer sends original
framed Ethernet through QEMU's NIC and QMP reads the resulting descriptors.
Lost wakeup controls require observed DD, HLT, phase and device mask/cause;
an explicit NMI then captures evidence. No deadline is accepted as a pass.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import random
import re
import secrets
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_irq_coalesced_support as support
import net_ipv6_support as ipv6
import net_tcp6_support as tcp
import test_net_e1000_irq as irq
import test_net_tcp6_endpoint as protocol
import test_net_tcp6_irq as tcp_irq
from net_ipv6_support import ROOT, BAD, CORE_SHA, sha, run, symbol
from tools.bootstrap_hia_kernel_rf import validate_compiler

SYNC = ROOT / "tests/fixtures/net_irq_coalesced_sync.inc.S"
CASES = {
    "reply-burst": (1, 35), "drop-burst": (2, 35), "quiet-gap": (3, 2),
    "skipped-icr-clear": (3, 2), "no-ics": (2, 2),
    "wrong-phase-mask": (5, 2), "false-rx-cause": (4, 2),
    "worker-unmasked": (6, 2),
}


def replace_once(data, before, after):
    assert data.count(before) == 1, before
    return data.replace(before, after)


def observer_source():
    data = support.observer_source()
    data = replace_once(data, b"    movl $1,burst_active(%rip)\n    jmp frame_loop\n",
                        b"    movl $1,burst_active(%rip)\n    call coalesced_gate_initial\n    jmp frame_loop\n")
    data = replace_once(data, b"    WAIT_PHASE 2,3,tx_wait\n",
                        b"    call coalesced_gate_tx\n    WAIT_PHASE 2,3,tx_wait\n")
    data = replace_once(data, b"    movq %r14,%rsi\n    call native_e1000_irq_submit\n",
                        b"    movq %r14,%rsi\n    call coalesced_before_submit\n    call native_e1000_irq_submit\n")
    data = replace_once(data, b"    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n",
                        b"    call coalesced_gate_release\n    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n")
    return data + b"\n" + SYNC.read_bytes()


def mutations(kind):
    if kind == "skipped-icr-clear":
        return {"irq": replace_once(support.SOURCE.read_bytes(),
            b'clear_cause_icr_offset:u64 = const() {"value":192}',
            b'clear_cause_icr_offset:u64 = const() {"value":200}')}
    if kind == "no-ics":
        return {"worker": replace_once(support.WORKER.read_bytes(),
            b'  request_rx_requested:u64 = call(request_rx_mmio,request_rx_ics_offset,request_rx_rx_cause) {"function":"write_reg"}\n', b"")}
    if kind == "wrong-phase-mask":
        return {"worker": replace_once(support.WORKER.read_bytes(),
            b'pending_tx_enable:u32 = const() {"value":1}',
            b'pending_tx_enable:u32 = const() {"value":129}')}
    return {}


def traffic(kind, count, seed):
    rng = random.Random(int.from_bytes(seed, "big"))
    initial = tcp.model(b"", 2048, tcp.fresh(support.peer.device.ISS))[2]
    state = initial
    result = dict(plan=[], protocols=[], states=[], results=[], replies=[], initial=initial)
    for index in range(count):
        frame = ipv6.packet(rng, index, 17 + (index * 13 % 97))
        drop = index % 5 == 2
        if kind in ("drop-burst", "no-ics") and index % 7 == 0:
            drop = True
        if kind in ("quiet-gap", "skipped-icr-clear"):
            drop = True
        if drop:
            broken = bytearray(frame)
            broken[56] ^= 1
            frame = bytes(broken)
        status, reply, state = protocol.model(frame, 2048, state)
        assert (status == BAD) == drop
        assert state == initial, "stateless burst changed the independent TCP model"
        result["plan"].append(("refused" if drop else "valid", frame))
        result["protocols"].append("icmp6-refused" if drop else "icmp6")
        result["states"].append(state)
        result["results"].append(status)
        result["replies"].append(reply)
    return result


class QMP:
    def __init__(self, connection):
        self.connection = connection
        connection.settimeout(2)
        self.stream = connection.makefile("rwb", buffering=0)
        self.greeting = json.loads(self.stream.readline())
        assert "QMP" in self.greeting
        self.sequence = 0
        self.command("qmp_capabilities")

    def command(self, execute, arguments=None):
        self.sequence += 1
        request = dict(execute=execute, id=self.sequence)
        if arguments is not None:
            request["arguments"] = arguments
        self.stream.write(json.dumps(request).encode() + b"\n")
        while True:
            line = self.stream.readline()
            assert line, "QMP connection ended"
            response = json.loads(line)
            if response.get("id") == self.sequence:
                assert "return" in response, response
                return response["return"]

    def human(self, text):
        return self.command("human-monitor-command", {"command-line": text})

    def physical(self, address, count=1, size="w"):
        raw = self.human(f"xp /{count}{size}x 0x{address:x}")
        values = [int(value, 16) for line in raw.splitlines()
                  for value in re.findall(r"0x([0-9a-f]+)", line.split(":", 1)[-1], re.I)]
        assert len(values) == count, (address, raw, count)
        return values, raw

    def snapshot(self):
        state, state_raw = self.physical(irq.STATE, 32, "g")
        descriptors, descriptors_raw = self.physical(irq.DMA, 64)
        # ICS is a non-clearing observation in the qualified QEMU e1000 model.
        # Reading ICR here would change the subject's event stream.
        cause, cause_raw = self.physical(0xF00000C8)
        mask, mask_raw = self.physical(0xF00000D0)
        registers = self.human("info registers")
        return dict(state=state, descriptors=descriptors, cause=cause[0], mask=mask[0],
                    registers=registers, state_raw=state_raw, descriptors_raw=descriptors_raw,
                    cause_raw=cause_raw, mask_raw=mask_raw)

    def close(self):
        self.stream.close()
        self.connection.close()


def run_peer(qemu, image, board, directory, kind, binding, timeout):
    peer, device = socket.socketpair()
    sync, sync_device = socket.socketpair()
    qmp_peer, qmp_device = socket.socketpair()
    peer.setblocking(False)
    sync.setblocking(False)
    ports = []
    for name, port in (("owner", "e8"), ("pci", "ea"), ("mcast", "eb"), ("diag", "ec")):
        ports += ["-chardev", f"file,id={name},path={directory / (board + '.' + name + '.bin')}",
                  "-device", f"isa-debugcon,iobase=0x{port},chardev={name}"]
    command = [str(qemu), "-machine", board, "-cpu", "qemu64", "-smp", "1", "-m", "64M",
        "-accel", "tcg", "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
        "-global", "isa-debugcon.iobase=0xe9", "-netdev", f"socket,id=n0,fd={device.fileno()}",
        "-device", "e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=",
        "-chardev", f"socket,id=sync,fd={sync_device.fileno()}", "-device", "isa-serial,chardev=sync,index=0",
        "-chardev", f"socket,id=qmp,fd={qmp_device.fileno()}", "-mon", "chardev=qmp,mode=control",
        "-kernel", str(image), "-d", "int", "-D", str(directory / (board + ".trace.log")), *ports]
    (directory / (board + ".command.json")).write_text(json.dumps(command, indent=2) + "\n")
    stdout, sync_bytes, incoming, pending = bytearray(), bytearray(), bytearray(), bytearray()
    wire, gates, diagnoses = [], [], []
    expected, seed, gate, qmp = None, None, None, None
    queued = sent = consumed_sync = 0
    quiet_observations = 0
    gap_released = nmi = timed_out = False
    start, last_poll = time.monotonic(), 0.0
    err_path = directory / (board + ".stderr.log")
    selector = selectors.DefaultSelector()
    with err_path.open("wb") as errors:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors,
            pass_fds=(device.fileno(), sync_device.fileno(), qmp_device.fileno()))
        device.close(); sync_device.close(); qmp_device.close()
        try:
            qmp = QMP(qmp_peer)
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(peer, selectors.EVENT_READ, "wire")
            selector.register(sync, selectors.EVENT_READ, "sync")

            def enqueue(stop):
                nonlocal queued
                assert expected is not None and not pending and queued <= stop <= len(expected["plan"])
                while queued < stop:
                    frame = expected["plan"][queued][1]
                    pending.extend(struct.pack("!I", len(frame)) + frame)
                    queued += 1
                if pending:
                    selector.modify(peer, selectors.EVENT_READ | selectors.EVENT_WRITE, "wire")

            while selector.get_map():
                remaining = timeout - (time.monotonic() - start)
                if remaining <= 0:
                    timed_out = True
                    break
                for key, events in selector.select(min(remaining, 0.01)):
                    if key.data == "stdout":
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if chunk:
                            stdout.extend(chunk)
                            if seed is None and len(stdout) >= 10 and stdout[0:1] == b"I" and stdout[9:10] == b"R":
                                seed = secrets.token_bytes(32)
                                expected = traffic(kind, binding["frames"], seed)
                        else:
                            selector.unregister(proc.stdout)
                        continue
                    if key.data == "sync":
                        try:
                            data = sync.recv(4096)
                        except ConnectionResetError:
                            data = b""
                        if data:
                            sync_bytes.extend(data)
                        else:
                            selector.unregister(sync)
                        continue
                    if events & selectors.EVENT_WRITE and pending:
                        try:
                            n = peer.send(pending)
                        except (BrokenPipeError, ConnectionResetError):
                            selector.unregister(peer)
                            continue
                        del pending[:n]
                        if not pending:
                            sent = queued
                            selector.modify(peer, selectors.EVENT_READ, "wire")
                    if events & selectors.EVENT_READ:
                        try:
                            data = peer.recv(65536)
                        except ConnectionResetError:
                            data = b""
                        if not data:
                            if peer.fileno() in selector.get_map():
                                selector.unregister(peer)
                            continue
                        incoming.extend(data)
                        while len(incoming) >= 4:
                            size = struct.unpack("!I", incoming[:4])[0]
                            assert 14 <= size <= 65536
                            if len(incoming) < size + 4:
                                break
                            wire.append(bytes(incoming[4:4 + size]))
                            del incoming[:4 + size]
                if proc.poll() is not None:
                    continue
                if expected is not None and gate is None and consumed_sync + 2 <= len(sync_bytes):
                    tag, completed = sync_bytes[consumed_sync:consumed_sync + 2]
                    consumed_sync += 2
                    tag = chr(tag)
                    assert tag in "ITR"
                    if tag == "I":
                        stop = 0 if kind == "false-rx-cause" else (min(7, len(expected["plan"]))
                            if kind in ("drop-burst", "no-ics") else 1)
                    elif tag == "T":
                        assert kind == "reply-burst" and completed == 0
                        stop = 7
                    else:
                        assert kind in ("reply-burst", "drop-burst") and completed == queued
                        stop = min(completed + 7, len(expected["plan"]))
                    first = queued
                    enqueue(stop)
                    gate = dict(tag=tag, completed=completed, first=first, stop=stop)
                now = time.monotonic()
                if now - last_poll < 0.01:
                    continue
                last_poll = now
                if gate is not None and not pending:
                    snap = qmp.snapshot()
                    assert not re.search(r"\bHLT=1\b", snap["registers"]), "test gate was not executing"
                    assert snap["state"][11] == gate["completed"]
                    good = True
                    for index in range(gate["first"], gate["stop"]):
                        slot = index % 16
                        desc = snap["descriptors"][4 * slot:4 * slot + 4]
                        good &= desc[0] == irq.DMA + 0x2000 + slot * 2048 and desc[1] == 0
                        good &= desc[3] & 0xFF03 == 3 and desc[2] & 0xFFFF == len(expected["plan"][index][1])
                    if not good:
                        continue
                    if gate["tag"] == "T":
                        assert snap["state"][6] == 2 and snap["mask"] == 1
                        assert snap["cause"] & 0x81 == 0x81, "RX/TX causes did not actually coalesce"
                    else:
                        assert snap["state"][6] == 0 and snap["mask"] == 128
                        if gate["stop"] > gate["first"]:
                            assert snap["cause"] & 128
                    gates.append({**gate, "qmp": snap})
                    assert sync.send(b"g") == 1
                    gate = None
                elif kind in ("quiet-gap", "no-ics") and expected is not None and not gap_released and not nmi:
                    if stdout[10:].count(b"d") != 1:
                        continue
                    snap = qmp.snapshot()
                    if not re.search(r"\bHLT=1\b", snap["registers"]):
                        continue
                    state = snap["state"]
                    if state[6] != 0 or state[11] != 1:
                        continue
                    assert state[8:11] == [1, 1, 0] and state[4:6] == [1, 0]
                    assert snap["mask"] == 128
                    next_dd = snap["descriptors"][7] & 3
                    assert next_dd == (3 if kind == "no-ics" else 0)
                    assert snap["cause"] & 128 == 0
                    diagnoses.append(dict(kind="lost-rearm" if kind == "no-ics" else "quiet-gap", qmp=snap))
                    quiet_observations += 1
                    if quiet_observations < 2:
                        continue
                    if kind == "no-ics":
                        qmp.command("inject-nmi")
                        nmi = True
                    else:
                        assert kind == "quiet-gap", "skipped ICR control incorrectly reached a quiet gap"
                        enqueue(2)
                        gap_released = True
            if timed_out:
                proc.kill()
            code = proc.wait(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill(); proc.wait(timeout=3)
            selector.close()
            for sock in (peer, sync, qmp_device, sync_device, device):
                sock.close()
            if qmp:
                qmp.close()
            else:
                qmp_peer.close()
            proc.stdout.close()
            (directory / (board + ".stdout.log")).write_bytes(stdout)
            (directory / (board + ".sync.bin")).write_bytes(sync_bytes)
    assert expected is not None, ("guest never reached ready", stdout, err_path.read_text())
    observed = dict(command=command, exit=code, timed_out=timed_out, seconds=time.monotonic() - start,
        serial=stdout.decode(errors="replace"), seed_after_guest_ready=seed.hex(),
        fully_sent_frames=sent, completed_RX_frames=stdout[10:].count(b".") + stdout[10:].count(b"d"),
        received_frames=len(wire), wire_hex=[frame.hex() for frame in wire],
        truncated_wire_bytes=len(incoming), gates=gates, diagnoses=diagnoses,
        injected_nmi=nmi, quiet_gap_released=gap_released,
        inputs=[dict(kind=k, hex=f.hex(), sha256=sha(f)) for k, f in expected["plan"][:sent]])
    (directory / (board + ".peer.json")).write_text(json.dumps(observed, indent=2) + "\n")
    return observed, expected, wire


def inspect(directory, board, kind, binding, peer, expected, wire):
    assert not peer["timed_out"], "deadline never establishes device qualification"
    assert peer["truncated_wire_bytes"] == 0
    data, diag, extra, snapshot, raw, state, dma = irq.parse_diagnostic(directory / (board + ".diag.bin"))
    header = state[:32]
    events = irq.hardware_events((directory / (board + ".trace.log")).read_text())
    assert events and events[-1]["vector"] == diag[20]
    irq.compare_frame(diag[:20], events[-1], kind + "/final")
    line = header[1]
    assert 8 <= line <= 15 and header[0] == binding["symbols"]["native_e1000_irq_dispatch"]
    assert header[2:4] == (0xF0000000, irq.DMA)
    count, received, transmitted, completed = header[8:12]
    assert count == received + transmitted and completed == header[17] + header[18]
    assert peer["completed_RX_frames"] == completed
    assert header[29:] == (0, 0, 0)
    logs = [state[32 + 16 * i:48 + 16 * i] for i in range(count)]
    assert state[32 + 16 * count:] == (irq.SENTINEL,) * (8192 - 16 * count)
    interrupts = events[:-1]
    assert count <= len(interrupts) <= count + 1
    assert all(e["vector"] == 32 + line and not e["software"] and e["cpl"] == 0 for e in interrupts)
    rx = tx = 0
    for record, event in zip(logs, interrupts):
        cause, phase, rx_slot, tx_slot, before, after, pci, value = record[:8]
        assert before == 4 | (1 << line) and after == 0 and pci & 0x80000 == 0
        assert record[14] == event["rip"] and (record[15] ^ event["rflags"]) & ~0x10000 == 0
        assert event["rflags"] & 0x200 and event["registers"]["rsp"] == binding["symbols"]["stack_top"]
        assert rx_slot == (rx if phase == 0 else rx - 1) % 16 and tx_slot == tx % 16
        assert record[9] == (rx_slot - 1) % 16 and 0 <= record[8] < 16
        assert record[12] >> 32 & 0xFF03 == 3
        if phase == 0:
            assert cause & 128 and value == len(expected["plan"][rx][1]) == record[12] & 0xFFFF
            assert record[10:12] == (tx_slot, tx_slot)
            assert event["rip"] == binding["symbols"]["rx_wait_resume"]
            rx += 1
        else:
            assert phase == 2 and cause & 1 and value == 1
            assert record[13] >> 32 == 1 and record[13] & 0xFFFF == expected["results"][rx - 1]
            assert record[10:12] == ((tx_slot + 1) % 16,) * 2
            assert event["rip"] == binding["symbols"]["tx_wait_resume"]
            tx += 1
    assert (rx, tx) == (received, transmitted)
    owner_path = directory / (board + ".owner.bin")
    owner_bytes = owner_path.read_bytes()
    assert len(owner_bytes) % 676 == 0
    if not owner_bytes:
        # The ABI adapter initializes lazily on its first real packet call.
        # False RX cause must be rejected before entering it at all.
        assert kind == "false-rx-cause"
        calls = 0
        owner = dict(records=[], matching_records=0, lazy_initialization_not_entered=True,
                     raw_sha256=sha(owner_bytes))
    else:
        calls = len(owner_bytes) // 676 - 1
        owner = tcp_irq.observe_owner(owner_path, expected, calls)
        assert owner["matching_records"] == calls + 1
    wanted_wire = ([] if kind == "worker-unmasked" else
                   [reply for reply in expected["replies"][:calls] if reply])
    assert wire == wanted_wire, "real NIC replies differ from independent packet oracle"
    positive = kind in ("reply-burst", "drop-burst", "quiet-gap")
    if kind in ("skipped-icr-clear", "wrong-phase-mask", "false-rx-cause"):
        final = events[-1]
        assert final["vector"] == 6 and final["error"] == 0 and not final["software"] and final["cpl"] == 0
        assert final["rip"] == binding["native_irq_post_frame_null"], "wrong native rejection guard"
        assert final["registers"]["rax"] == 0, "dispatcher did not refuse its return frame"
        irq.compare_frame(raw, interrupts[-1], kind + "/original-native-IRQ-frame")
    if positive:
        frames = binding["frames"]
        replies = sum(result != BAD for result in expected["results"])
        assert peer["exit"] == 33 and events[-1]["rip"] == binding["symbols"]["completion_fault"]
        assert completed == received == calls == peer["fully_sent_frames"] == frames
        assert transmitted == replies and count == len(interrupts) == frames + replies
        assert header[4:7] == (frames % 16, replies % 16, 0)
        assert header[17:19] == (replies, frames - replies)
        assert extra[:2] == (count, count)
        assert diag[21:23] == (0, 0) and diag[25] & 0x80000 == 0 and diag[27] == 0
        assert diag[28:32] == (frames % 16, (frames - 1) % 16, replies % 16, replies % 16)
        buffers = [bytearray(b"\xa5" * 2048) for _ in range(16)]
        for index, (_, frame) in enumerate(expected["plan"]):
            buffers[index % 16][:len(frame)] = frame
        for slot in range(16):
            assert struct.unpack_from("<Q", dma, slot * 16)[0] == irq.DMA + 0x2000 + slot * 2048
            assert struct.unpack_from("<Q", dma, slot * 16 + 8)[0] == 0
            assert dma[0x2000 + slot * 2048:0x2800 + slot * 2048] == buffers[slot]
        if kind == "reply-burst":
            assert len(peer["gates"]) == 6 and peer["gates"][1]["tag"] == "T"
            assert any(record[1] == 2 and record[0] & 0x81 == 0x81 for record in logs)
        if kind in ("reply-burst", "drop-burst"):
            assert any(g["first"] < 16 < g["stop"] for g in peer["gates"])
            assert max(g["stop"] - g["first"] for g in peer["gates"]) == 7
        else:
            assert peer["quiet_gap_released"] and len(peer["diagnoses"]) >= 2
    elif kind == "no-ics":
        assert peer["exit"] == 35 and peer["injected_nmi"] and len(peer["diagnoses"]) >= 2
        assert events[-1]["vector"] == 2 and events[-1]["rip"] == binding["symbols"]["rx_wait_resume"]
        assert (count, received, transmitted, completed, calls, len(interrupts)) == (1, 1, 0, 1, 1, 1)
        assert header[4:7] == (1, 0, 0) and diag[27] == 128
        assert struct.unpack_from("<I", dma, 16 + 12)[0] & 0xFF03 == 3
    elif kind == "skipped-icr-clear":
        assert peer["exit"] == 35 and not peer["injected_nmi"]
        assert (count, received, transmitted, completed, calls, len(interrupts)) == (1, 1, 0, 1, 1, 2)
        assert header[4:7] == (1, 0, 0) and header[12] & 128 and diag[27] == 0
        assert struct.unpack_from("<I", dma, 16 + 12)[0] & 1 == 0
    elif kind == "wrong-phase-mask":
        assert peer["exit"] == 35 and (count, received, transmitted, completed, calls, len(interrupts)) == (1, 1, 0, 0, 1, 2)
        assert header[4:7] == (0, 0, 2) and diag[27] == 129
        assert struct.unpack_from("<I", dma, 12)[0] & 0xFF03 == 3
        assert struct.unpack_from("<I", dma, 0x100c)[0] == 1
    elif kind == "worker-unmasked":
        assert peer["exit"] == 35 and (count, received, transmitted, completed, calls, len(interrupts)) == (1, 1, 0, 0, 1, 1)
        assert header[4:7] == (0, 0, 1) and header[17:19] == (0, 0)
        assert diag[27] == 1 and diag[28:32] == (1, 15, 0, 0)
        assert events[-1]["vector"] == 6 and events[-1]["error"] == 0 and not events[-1]["software"]
        assert events[-1]["rip"] == binding["symbols"]["worker_fault"] and events[-1]["registers"]["rax"] == 0
        assert struct.unpack_from("<I", dma, 12)[0] & 0xFF03 == 3
        assert struct.unpack_from("<Q", dma, 0x1008)[0] == 1 << 32, "refused f8 already submitted TX"
        assert dma[0x2000:0x2000 + len(expected["plan"][0][1])] == expected["plan"][0][1]
        assert peer["fully_sent_frames"] == 1 and not wire
    else:
        assert kind == "false-rx-cause" and peer["exit"] == 35
        assert (count, received, transmitted, completed, calls, len(interrupts)) == (0, 0, 0, 0, 0, 1)
        assert peer["fully_sent_frames"] == 0 and header[12] & 128 and diag[27] == 0
        assert struct.unpack_from("<I", dma, 12)[0] == 0
    pci = irq.observe_pci(directory / (board + ".pci.bin"), 0)
    multicast = irq.observe_mcast(directory / (board + ".mcast.bin"))
    assert pci["mismatches"] == 0 and len(pci["calls"]) == 10
    assert multicast["all_match"] and multicast["calls"] == 6
    return dict(status="PASS", hardware_irqs=len(interrupts), published_irqs=count,
        rx_completions=received, tx_completions=transmitted, completed=completed,
        irq_header=header, irq_records=logs, hardware_events=events, diagnostic=diag,
        owner=owner, pci=pci, multicast=multicast, actual_wire_matches=True,
        diag_sha256=sha(data), dma_sha256=sha(dma))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--kernel-compiler-dir", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--qemu-binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--case", action="append", choices=tuple(CASES))
    parser.add_argument("--board", action="append", choices=("pc", "q35"))
    parser.add_argument("--timeout", type=int, default=25)
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    core, kernel = args.core_compiler.resolve(), args.kernel_compiler_dir.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    compiler = validate_compiler(kernel)
    qualification = json.loads((kernel / "report.json").read_text())["kernel_rf"]
    paths = {Path(__file__).resolve(), SYNC, support.SOURCE, support.WORKER, irq.BOOT,
        support.peer.BURST, support.peer.device.ADAPTER, support.peer.ndp.PCI_OBSERVER,
        support.peer.ndp.MCAST_OBSERVER, support.LINKER}
    paths.update(p for p, _ in support.SUBJECTS.values())
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
        if getattr(m, "__file__", None) and str(Path(m.__file__).resolve()).startswith(str(ROOT) + "/")
        and str(m.__file__).endswith(".py"))
    frozen = {}
    for path in sorted(paths):
        relative = path.relative_to(ROOT)
        data = path.read_bytes()
        target = out / "inputs" / relative; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data); frozen[str(relative)] = sha(data)
    binaries = {name: Path(shutil.which(name)).resolve() for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")}
    binaries.update(python=Path(sys.executable).resolve(), qemu_launcher=args.qemu.resolve(), qemu_binary=args.qemu_binary.resolve())
    identities = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in binaries.items()}
    report = dict(schema="heptakernel.native-e1000-coalesced-burst.v1", status="FAIL",
        compiler=compiler, core_compiler_sha256=CORE_SHA, source_sha256=frozen,
        execution_binary_identities=identities, qemu=run([args.qemu, "--version"]).decode().splitlines()[0],
        test_only_uart_gates=True, host_descriptor_or_phase_writes=False,
        runtime_completion_descriptor_polling=False, one_shot_native_rearm_check=True,
        maximum_queued_burst=7, production_mixed_irq_nmi=False, physical_hardware_qualified=False,
        full_linux_acceptance="HOLD", cases=[])
    try:
        source = observer_source()
        for kind in args.case or CASES:
            mode, frames = CASES[kind]
            image, binding = support.build(out / kind, core, kernel, mutations=mutations(kind), frames=frames,
                observer=source, extra_flags=("-DCOALESCED_MODE=" + str(mode),))
            binding["symbols"]["coalesced_uart_wait"] = symbol(image.parent / "guest.elf", "coalesced_uart_wait")
            raw_export_offset = symbol(image.parent / "native-raw/native.o", "f0")
            binding["native_irq_post_frame_null"] = (binding["symbols"]["native_kernel_rf_irq"]
                + qualification["guard_offsets"]["post-frame-null"] - raw_export_offset)
            for board in args.board or ("pc", "q35"):
                row = dict(case=kind, board=board, status="FAIL", **binding)
                report["cases"].append(row)
                peer, expected, wire = run_peer(args.qemu, image, board, image.parent, kind, binding, args.timeout)
                row["peer"] = peer
                row.update(inspect(image.parent, board, kind, binding, peer, expected, wire))
                assert sha(image.read_bytes()) == binding["image_sha256"]
                assert sha((image.parent / "guest.elf").read_bytes()) == binding["elf_sha256"]
                print(kind, board, "PASS", row["hardware_irqs"], "hardware IRQs", flush=True)
                (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        for relative, expected in frozen.items():
            assert sha((ROOT / relative).read_bytes()) == expected, "input changed: " + relative
        assert validate_compiler(kernel) == compiler and sha(core.read_bytes()) == CORE_SHA
        for name, path in binaries.items():
            assert sha(path.read_bytes()) == identities[name]["sha256"], "binary changed: " + name
        report.update(status="PASS", inputs_reread_unchanged=True)
    except Exception:
        report["error"] = traceback.format_exc()
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
