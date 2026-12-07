#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual e1000 TCP6 packets, complete owner records and native PCI setup."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import random
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import test_net_tcp6 as host
import test_net_native_pci as pci_test
from test_net_ipv6_qemu import run_peer
from net_ipv6_support import (ROOT, CORE_SHA, BAD, BOOT, LINKER, QUEUE, QUEUE_NAMES,
    sha, run, section, symbol, compile_subject, bind_text, validate_compiler)

ADAPTER = ROOT / "arch/x86_64/net_tcp6_views.S"
ISS = 0xfffffff0


def traffic(rng):
    """Fresh independent peer transcript; expected state is never guest input."""
    plan, states, replies, results = [], [], {}, []
    state = tcp.model(b"", 2048, tcp.fresh(ISS))[2]
    initial = state
    peer = dict(peer_mac=bytes([2]) + rng.randbytes(5),
                peer_ip=bytes([253]) + rng.randbytes(15), port=rng.randrange(1024, 65536))
    irs = 0xfffffff0 + rng.randrange(16)
    def send(*, seq=None, ack=None, flags=16, data=b"", window=4096, damage=None, **extra):
        nonlocal state
        frame = tcp.packet(seq=tcp.get(state, 20) if seq is None else seq,
            ack=tcp.get(state, 16) if ack is None else ack, flags=flags, data=data,
            window=window, flow=0x60000000 | len(plan), **(peer | extra))
        if damage:
            frame = damage(frame)
        result, reply, state = tcp.model(frame, 2048, state)
        assert frame not in replies
        kind = "valid" if result not in (BAD, 0) else "refused" if result == BAD else "consumed"
        plan.append((kind, frame)); replies[frame] = (result, reply)
        results.append(result); states.append(state)
        return frame, reply
    def drain():
        while tcp.get(state, 64, 2) or state[4] == tcp.LAST_ACK:
            send(window=31)
    syn_opts = b"\x02\x04\x00\x07\x01\x03\x03\x07\x04\x02\0\0"
    send(seq=irs, ack=0, flags=2, options=syn_opts)
    send(seq=irs, ack=0, flags=2, options=syn_opts)
    send(ack=(tcp.get(state, 16) + 1) & tcp.MASK)
    send()
    # An established ACK beyond NXT must be refused independently of the
    # stricter third-handshake ACK equality gate.
    send(ack=(tcp.get(state, 16) + 1) & tcp.MASK)
    def checksum_damage(frame):
        value = bytearray(frame); value[70] ^= 1; return bytes(value)
    send(data=b"checksum-control", flags=24, damage=checksum_damage)
    send(data=b"peer-control", peer_ip=bytes.fromhex("fd000000000000000000000000000003"))
    for n in (1, 7, 8, 17, 63, 127, 512):
        data = rng.randbytes(n)
        before_seq, before_ack = tcp.get(state, 20), tcp.get(state, 16)
        send(data=data, flags=24, window=0)
        # Zero-credit packets cannot discard queued application bytes.
        send(window=0)
        send(window=1)
        if n > 1:
            send(window=31)
        if ((tcp.get(state, 16) - tcp.get(state, 12)) & tcp.MASK) > 1:
            send(ack=(tcp.get(state, 12) + 1) & tcp.MASK, window=31)
            send(ack=(tcp.get(state, 16) + 1) & tcp.MASK, window=31)
        send(seq=before_seq, ack=before_ack, flags=24, data=data)
        drain()
        send(seq=before_seq, ack=before_ack, flags=24, data=data)
        send(seq=(tcp.get(state, 20) + 1) & tcp.MASK, data=b"future", flags=24)
    send(data=rng.randbytes(11), flags=25, window=0)
    send(window=0)
    drain()
    assert state[4] == tcp.CLOSED and not any(state[128:])
    send(flags=2, seq=rng.getrandbits(32))
    return dict(plan=plan, states=states, replies=replies, results=results, initial=initial)


FRAME_COUNT = len(traffic(random.Random(0))["plan"])


def build(directory, queue, pci, owner):
    directory.mkdir(parents=True, exist_ok=False)
    boot, adapter, pci_observer, elf, image = (directory / name for name in
        ("boot.o", "adapter.o", "pci-observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DHEPTAKERNEL_NATIVE_E1000_PCI",
         "-DNET_PROTOCOL_ENTRY=net_tcp6_entry", "-DNET_MIN_REPLY=74",
         "-DNET_FRAME_COUNT=" + str(FRAME_COUNT), BOOT, "-o", boot])
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_TCP6_ISS=" + str(ISS), ADAPTER, "-o", adapter])
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", pci_test.OBSERVER, "-o", pci_observer])
    text = run(["objdump", "-d", boot]).decode()
    assert not re.search(r"\bout\s+%[a-z]+,\(?%dx\)?", text), "assembly PCI programming remains"
    subjects = [queue, pci, owner]
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, boot, adapter, pci_observer, *(s["path"] for s in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    state_address = symbol(elf, "tcp_state")
    assert state_address % 16 == 0 and 0x100000 <= state_address < 0x400000 - 656
    return image, dict(image_sha256=sha(image.read_bytes()), elf_sha256=sha(elf.read_bytes()),
        boot_object_sha256=sha(boot.read_bytes()), adapter_object_sha256=sha(adapter.read_bytes()),
        pci_observer_object_sha256=sha(pci_observer.read_bytes()), native_text=bind_text(elf, subjects, directory),
        owner_record_address=state_address, frame_count=FRAME_COUNT)


def execute(qemu, image, machine, directory):
    retained = {}
    def factory(rng):
        retained.update(traffic(rng))
        return retained["plan"]
    def oracle(frame, capacity):
        assert capacity >= 586
        return retained["replies"][frame]
    owner_path = directory / (machine + ".owner.bin")
    pci_path = directory / (machine + ".pci.bin")
    row = run_peer(qemu, image, machine, directory, traffic_factory=factory,
        response_oracle=oracle, extra_args=(
            "-chardev", "file,id=tcp-state,path=" + str(owner_path),
            "-device", "isa-debugcon,iobase=0xe8,chardev=tcp-state",
            "-chardev", "file,id=pci-observer,path=" + str(pci_path),
            "-device", "isa-debugcon,iobase=0xea,chardev=pci-observer"))
    assert not row["timed_out"] and row["exit"] == 33, (machine, row["serial"], row["stderr"])
    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAME_COUNT
    assert row["truncated_wire_bytes"] == 0
    raw = owner_path.read_bytes()
    assert len(raw) == (FRAME_COUNT + 1) * 676
    expected_results = [0] + retained["results"]
    expected_states = [retained["initial"]] + retained["states"]
    observations = []
    for i, (result, state) in enumerate(zip(expected_results, expected_states)):
        record = raw[i * 676:(i + 1) * 676]
        actual_result = struct.unpack_from("<I", record)[0]
        assert record[4:20] == b"\x96" * 16 and record[660:] == b"\x69" * 16
        actual_state = record[20:660]
        observations.append(dict(call=i, expected_result=result, actual_result=actual_result,
            expected_state_hex=state.hex(), actual_state_hex=actual_state.hex(),
            result_matches=actual_result == result, state_matches=actual_state == state,
            expected_state_sha256=sha(state), actual_state_sha256=sha(actual_state)))
    row.update(owner_records=observations, owner_raw_sha256=sha(raw),
               owner_matching_records=sum(o["state_matches"] and o["result_matches"] for o in observations),
               pci=pci_test.observe(pci_path, 0), RX_wraps=FRAME_COUNT // 16,
               TX_wraps=row["received_frames"] // 16)
    assert row["pci"]["mismatches"] == 0
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, required=True)
    ap.add_argument("--kernel-compiler-dir", type=Path, required=True)
    ap.add_argument("--qemu", required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--positive-only", action="store_true")
    args = ap.parse_args()
    core, kernel, output = args.compiler.resolve(), args.kernel_compiler_dir.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    dependencies = (ADAPTER, BOOT, LINKER, QUEUE, pci_test.SOURCE, pci_test.OBSERVER)
    frozen = host.frozen_inputs(dependencies)
    report = dict(schema="heptakernel.native-tcp6-owner-device.v1", status="FAIL",
        full_linux_acceptance="HOLD", positive_only=args.positive_only, inputs=frozen,
        kernel_compiler=validate_compiler(kernel), core_compiler_sha256=CORE_SHA,
        qemu=run([args.qemu, "--version"]).decode().splitlines()[0], cases=[],
        automatic_retransmission=False, socket_abi=False, interrupt_driven=False)
    try:
        queue = compile_subject(kernel / "compiler-rebuilt-2", QUEUE.read_bytes(), output / "queue", QUEUE_NAMES)
        pci = compile_subject(kernel / "compiler-rebuilt-2", pci_test.SOURCE.read_bytes(), output / "pci", {"f0": "native_e1000_pci"})
        sources = {"native": host.SOURCE.read_bytes()}
        if not args.positive_only:
            sources.update(host.mutations(sources["native"]))
        for name, source in sources.items():
            owner = compile_subject(core, source, output / (name + "-subject"), {"f0": "net_tcp6_owner"})
            image, binding = build(output / name, queue, pci, owner)
            for machine in ("pc", "q35"):
                row = dict(case=name, status="FAIL", **binding)
                report["cases"].append(row)
                row.update(execute(args.qemu, image, machine, image.parent))
                exact = (row["owner_matching_records"] == FRAME_COUNT + 1 and
                    row["received_frames"] == row["matching_frames"] == row["expected_frames"])
                assert exact if name == "native" else not exact, (name, machine, "oracle did not distinguish subject")
                row["status"] = "PASS"
                print(name, machine, "PASS", FRAME_COUNT, row["received_frames"], row["owner_matching_records"], flush=True)
        assert host.frozen_inputs(dependencies) == frozen
        assert sha(core.read_bytes()) == CORE_SHA and validate_compiler(kernel) == report["kernel_compiler"]
        report["status"] = "PASS"
    finally:
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
