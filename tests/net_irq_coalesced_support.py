#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native phase-masked INTx subjects and independent boot transport.

Only the initial-mask observation and the selected termination condition differ
from the original transport. HIA emits all IRQ and descriptor ownership code.
"""
from pathlib import Path
import re

import test_net_tcp6_linux_peer as peer
import test_net_tcp6_irq as tcp_irq
import test_net_e1000_irq as irq
from net_ipv6_support import ROOT, LINKER, sha, run, section, symbol, compile_subject, bind_text

SOURCE = ROOT / "src/net_e1000_irq_coalesced.hepta"
WORKER = ROOT / "src/net_e1000_irq_coalesced_worker.hepta"
SUBJECTS = {
    **tcp_irq.SUBJECTS,
    "irq": (SOURCE, {"f6": "native_e1000_irq_dispatch", "f7": "native_e1000_irq_setup"}),
    "worker": (WORKER, {"f8": "native_e1000_irq_submit", "f9": "native_e1000_irq_complete"}),
}


def observer_source(*, linux_peer=False):
    source = irq.BOOT.read_bytes()
    source = peer.replace_once(source, b"    cmpl $0x81,0xd0(%rbx)\n",
                               b"    cmpl $0x80,0xd0(%rbx)\n")
    # This observer tolerates actual hardware writes to other receive slots;
    # it never fills descriptors or publishes driver state itself.
    source = peer.replace_once(source, b"    jmp frame_loop\n\n.macro SAVE_GPRS",
                               b"    movl $1,burst_active(%rip)\n    jmp frame_loop\n\n.macro SAVE_GPRS")
    if linux_peer:
        source = peer.replace_once(source, b"    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n",
                                   b"    cmpb $4,tcp_state+4(%rip)\n    jne frame_loop\n")
    return source


def build(directory, core, kernel, *, mutations=None, frames=255, linux_peer=False,
          observer=None, extra_flags=()):
    directory.mkdir()
    mutations = mutations or {}
    assert set(mutations) <= set(SUBJECTS)
    subjects = {
        name: compile_subject(core if name == "protocol" else kernel / "compiler-rebuilt-2",
            mutations.get(name, source.read_bytes()), directory / ("native-" + name), names)
        for name, (source, names) in SUBJECTS.items()
    }
    source = observer if observer is not None else observer_source(linux_peer=linux_peer)
    derived = directory / "observer-input.S"
    derived.write_bytes(source)
    objects = []
    for name, path in (("observer", derived), ("owner-views", peer.device.ADAPTER),
                       ("pci", peer.ndp.PCI_OBSERVER), ("mcast", peer.ndp.MCAST_OBSERVER),
                       ("burst-check", peer.BURST)):
        obj = directory / (name + ".o")
        flags = ["-DNET_FRAME_COUNT=" + str(frames), "-DNET_BURST_RX",
                 "-DNET_PROTOCOL_ENTRY=net_tcp6_entry", "-DNET_TCP6_ISS=" + str(peer.device.ISS),
                 *extra_flags]
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, path, "-o", obj])
        objects.append(obj)
    assert not re.search(r"\b(?:iretq?|iretl|sysretq?|lidt)\s",
                         run(["objdump", "-d", objects[0]]).decode())
    elf, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", elf, *objects, *(s["path"] for s in subjects.values())])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    symbols = {name: symbol(elf, name) for name in (
        "native_kernel_rf_irq", "native_e1000_irq_dispatch", "native_e1000_irq_submit",
        "native_e1000_irq_complete", "stack_top", "rx_wait_resume", "tx_wait_resume",
        "completion_fault", "worker_fault", "tcp_state")}
    return image, dict(image_sha256=sha(image.read_bytes()), elf_sha256=sha(elf.read_bytes()),
        native_text=bind_text(elf, list(subjects.values()), directory), symbols=symbols,
        observer_sha256={p.name: sha(p.read_bytes()) for p in objects},
        observer_source_sha256=sha(source), frames=frames, linux_peer=linux_peer)


def inspect_irq_records(row, binding):
    """Check hardware ownership and every publication, independently of HIA."""
    state, records = row["irq_header"], row["irq_records"]
    events = row["hardware_events"]
    assert state[0] == binding["symbols"]["native_e1000_irq_dispatch"]
    line = state[1]
    assert 8 <= line <= 15
    assert state[2:4] == (0xF0000000, irq.DMA)
    assert state[8] == state[9] + state[10] == len(records) == len(events) - 1
    assert state[29:] == (0, 0, 0)
    assert row["extra"][:2] == (state[8], state[8]), "native returns changed a GPR or RSP"
    assert row["extra"][2] & (1 << (line - 8))
    assert row["extra"][3] == 0x80000010, "PCI selector was not preserved"
    assert row["diagnostic"][21:23] == (0, 0)
    assert row["diagnostic"][25] & 0x80000 == 0
    before = 4 | (1 << (line - 8 + 8))
    rx = tx = 0
    for record, event in zip(records, events[:-1]):
        cause, phase, rx_slot, tx_slot, isr_before, isr_after, pci, result = record[:8]
        assert phase in (0, 2)
        assert isr_before == before and isr_after == 0 and pci & 0x80000 == 0
        assert event["vector"] == 32 + line and not event["software"] and event["cpl"] == 0
        assert event["rflags"] & 0x200
        assert event["registers"]["rsp"] == binding["symbols"]["stack_top"]
        assert event["rip"] == binding["symbols"]["rx_wait_resume" if phase == 0 else "tx_wait_resume"]
        assert rx_slot == (rx if phase == 0 else rx - 1) % 16
        assert tx_slot == tx % 16
        assert 0 <= record[8] < 16 and record[9] == (rx_slot - 1) % 16
        if phase == 0:
            assert cause & 128 and 14 <= result <= 1518
            status = record[12] >> 32
            assert status & 3 == 3 and status & 0xFF00 == 0  # DD|EOP, zero errors; IXSM may be set
            assert record[12] & 0xFFFF == result
            assert record[10:12] == [tx_slot, tx_slot]
            rx += 1
        else:
            assert cause & 1 and result == 1
            assert record[13] >> 32 == 1  # actual TX DD, no error bits
            assert record[10:12] == [(tx_slot + 1) % 16] * 2
            tx += 1
        # Keep the existing RF-profile observation contract: this pinned TCG
        # records pre-entry flags in its trace and RF in the delivered frame.
        # HIA must preserve the delivered bit; the two observation moments are
        # not interchangeable. Every other flag bit must agree exactly.
        assert record[14] == event["rip"]
        assert (record[15] ^ event["rflags"]) & ~0x10000 == 0
        assert record[15] & 0x200 and record[15] & ~0x10AD7 == 0
    assert (rx, tx) == (state[9], state[10])
    row["irq_records_independently_checked"] = len(records)

