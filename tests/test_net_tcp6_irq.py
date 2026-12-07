#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seven native HIA protocols with persistent TCP ownership through real INTx."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import re
import shutil
import socket
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import test_net_tcp6 as tcp_host
import test_net_tcp6_qemu as tcp_device
import test_net_tcp6_endpoint as composed
import test_net_e1000_irq as irq
from net_ipv6_support import ROOT, BAD, CORE_SHA, LINKER, sha, run, section, symbol, compile_subject, bind_text, public_identity

SUBJECTS = {**irq.SUBJECTS, "protocol": (composed.SOURCE, {"f0": "net_tcp6_owner"})}
PROTOCOL_CONTROLS = ("misroute-tcp6", "stateless-clobbers-tcp-owner")


def traffic(rng):
    """Keep all TCP steps and insert one seven-shape batch in each owner phase.

    179 TCP + 70 stateless inputs fit the unchanged IRQ target <= 255 and
    512-record log. The ESTABLISHED batch runs while the echo queue is retained.
    The peer does not inject expected owner state or output into the guest.
    """
    base = tcp_device.traffic(rng)
    state = tcp.model(b"", 2048, tcp.fresh(tcp_device.ISS))[2]
    result = dict(plan=[], protocols=[], states=[], results=[], replies={}, initial=state)
    phases = set()
    retained_calls = 0

    def append(protocol, frame):
        nonlocal state, retained_calls
        before = state
        value, reply, state = composed.model(frame, 2048, state)
        kind = "refused" if value == BAD else "consumed" if value == 0 else "valid"
        result["plan"].append((kind, frame))
        result["protocols"].append(protocol)
        result["states"].append(state)
        result["results"].append(value)
        if frame in result["replies"]:
            assert result["replies"][frame] == (value, reply)
        result["replies"][frame] = (value, reply)
        if protocol != "tcp6":
            assert state == before
            retained_calls += int(tcp.get(state, 64, 2) > 0)

    def batch():
        phases.add(state[4])
        for protocol, frame in composed.stateless_frames(rng, len(result["plan"])):
            append(protocol, frame)

    batch()
    for kind, frame in base["plan"]:
        append("tcp6", frame)
        if state[4] not in phases and (state[4] != tcp.ESTABLISHED or tcp.get(state, 64, 2)):
            batch()
    assert phases == set(range(5)) and retained_calls >= 14
    assert state[4] == tcp.CLOSED and not any(state[128:])
    assert len(result["plan"]) == 249
    replies = sum(value not in (0, BAD) for value in result["results"])
    assert replies == 187 and len(result["plan"]) + replies < 512
    result.update(stateless_phases=sorted(phases), stateless_calls_while_queue_retained=retained_calls)
    return result


FRAME_COUNT = 249


def dependencies():
    paths = {irq.BOOT, LINKER, tcp_device.ADAPTER, composed.SOURCE,
             ROOT / "tools/net_tcp6_irq.mk", ROOT / "tools/net_e1000_irq.mk",
             ROOT / "tools/net_tcp6_endpoint.mk",
             ROOT / ".github/workflows/net-tcp6-irq.yml",
             ROOT / "compatibility/hia-kernel-rf-toolchain-lock.json"}
    paths.update(path for path, names in SUBJECTS.values())
    paths.update(ROOT / "tests/fixtures" / name for name in (
        "net_native_pci_observer.S", "net_ndp_multicast_observer.S"))
    return paths


def build(directory, subjects, masked=False):
    directory.mkdir()
    objects = []
    for name, path in (("observer", irq.BOOT), ("owner-views", tcp_device.ADAPTER),
                       ("pci-observer", ROOT / "tests/fixtures/net_native_pci_observer.S"),
                       ("mcast-observer", ROOT / "tests/fixtures/net_ndp_multicast_observer.S")):
        obj = directory / (name + ".o")
        flags = ["-DNET_FRAME_COUNT=" + str(FRAME_COUNT), "-DNET_PROTOCOL_ENTRY=net_tcp6_entry",
                 "-DNET_TCP6_ISS=" + str(tcp_device.ISS)]
        if masked:
            flags.append("-DNET_IRQ_MASKED")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, path, "-o", obj])
        objects.append(obj)
    assembly = run(["objdump", "-d", objects[0]]).decode()
    assert not re.search(r"\b(?:iretq?|iretl|sysretq?|lidt)\s", assembly), "foreign IRQ entry/return"
    elf, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", elf, *objects, *(subject["path"] for subject in subjects.values())])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    symbols = {name: symbol(elf, name) for name in (
        "native_kernel_rf_irq", "native_e1000_irq_dispatch", "stack_top", "tcp_state",
        "rx_wait_resume", "tx_wait_resume", "completion_fault", "worker_fault")}
    owner_start, owner_end = symbols["tcp_state"] - 16, symbols["tcp_state"] + 656
    stack_start, stack_end = symbols["stack_top"] - 65536, symbols["stack_top"]
    assert owner_start % 16 == 0 and 0x100000 <= owner_start < owner_end < 0x400000
    assert owner_end <= stack_start or owner_start >= stack_end
    assert stack_end < irq.DMA
    binding = bind_text(elf, list(subjects.values()), directory)
    return image, dict(elf_sha256=sha(elf.read_bytes()), image_sha256=sha(image.read_bytes()),
        native_text=binding, symbols=symbols, frames=FRAME_COUNT, masked_fixture=masked,
        observer_sha256={path.name: sha(path.read_bytes()) for path in objects},
        owner_extent=[owner_start, owner_end], stack_extent=[stack_start, stack_end])


def observe_owner(path, expected, completed):
    data = path.read_bytes()
    assert len(data) == (completed + 1) * 676, "missing/extra owner invocation"
    rows, statuses = [], []
    want_results = [0] + expected["results"][:completed]
    want_states = [expected["initial"]] + expected["states"][:completed]
    for index, (wanted, state) in enumerate(zip(want_results, want_states)):
        record = data[index * 676:(index + 1) * 676]
        assert record[4:20] == b"\x96" * 16 and record[660:] == b"\x69" * 16
        actual = struct.unpack_from("<I", record)[0]
        assert actual in (0, BAD) or 60 <= actual <= 1518
        statuses.append(actual)
        rows.append(dict(index=index, protocol="init" if not index else expected["protocols"][index - 1],
            expected_status=wanted, actual_status=actual, status_matches=actual == wanted,
            expected_state_hex=state.hex(), actual_state_hex=record[20:660].hex(),
            state_matches=record[20:660] == state))
    assert statuses[0] == 0 and rows[0]["state_matches"], "native initialization differs"
    return dict(records=rows, raw_sha256=sha(data),
        matching_records=sum(row["status_matches"] and row["state_matches"] for row in rows),
        statuses=statuses[1:], consumed=statuses[1:].count(0), refused=statuses[1:].count(BAD))


def inspect_completed(directory, board, binding, peer, expected):
    """Require correct device ownership even for protocol semantic controls."""
    assert not peer["timed_out"] and peer["exit"] == 33, "crash/timeout is not protocol-control detection"
    assert peer["truncated_wire_bytes"] == 0 and len(peer["seed_after_guest_ready"]) == 64
    assert peer["fully_sent_frames"] == peer["completed_RX_frames"] == FRAME_COUNT
    owner = observe_owner(directory / (board + ".owner.bin"), expected, FRAME_COUNT)
    statuses = owner["statuses"]
    replies = sum(value not in (0, BAD) for value in statuses)
    serial = "R" + "".join("d" if value in (0, BAD) else "." for value in statuses) + "P"
    assert peer["serial"][9:] == serial
    assert peer["received_frames"] == replies
    data, diagnostic, extra, snapshot, raw, state, dma = irq.parse_diagnostic(directory / (board + ".diag.bin"))
    header = state[:32]
    assert header[0] == binding["symbols"]["native_e1000_irq_dispatch"]
    line, mmio, dma_base = header[1:4]
    assert 8 <= line <= 15 and (mmio, dma_base) == (0xF0000000, irq.DMA)
    assert header[16] == FRAME_COUNT and header[29:] == (0, 0, 0)
    trace_path = directory / (board + ".trace.log")
    trace = trace_path.read_text()
    events = irq.hardware_events(trace)
    assert events and diagnostic[20] == events[-1]["vector"] == 6
    irq.compare_frame(diagnostic[:20], events[-1], "tcp6-intx/final")
    assert events[-1]["rip"] == binding["symbols"]["completion_fault"]
    interrupts = events[:-1]
    vector = 32 + line
    assert all(event["vector"] == vector and not event["software"] and event["cpl"] == 0
               and event["rflags"] & 0x200 for event in interrupts)
    assert trace.count(f"Servicing hardware INT=0x{vector:02x}") == len(interrupts)
    assert all(event["rip"] in (binding["symbols"]["rx_wait_resume"], binding["symbols"]["tx_wait_resume"])
               for event in interrupts), "IRQ did not interrupt a sleeping worker"
    assert all(event["registers"]["rsp"] == binding["symbols"]["stack_top"] for event in interrupts)
    pic_before = 4 | ((1 << (line - 8)) << 8)
    assert diagnostic[23:25] == (0xFB, 0xFF ^ (1 << (line - 8)))
    assert extra[2] & (1 << (line - 8)) and extra[3] == 0x80000010
    count, received, transmitted, completed = header[8:12]
    assert received == completed == FRAME_COUNT and transmitted == replies
    assert header[17:19] == (replies, FRAME_COUNT - replies)
    assert count == len(interrupts) == FRAME_COUNT + replies
    assert header[4:7] == (FRAME_COUNT % 16, replies % 16, 0)
    assert extra[:2] == (count, count), "native IRQ returns did not preserve GPRs"
    assert diagnostic[21:23] == (0, 0) and diagnostic[25] & 0x80000 == 0
    assert diagnostic[26:28] == (0, 0x81)
    assert diagnostic[28:32] == (FRAME_COUNT % 16, (FRAME_COUNT - 1) % 16, replies % 16, replies % 16)
    logs = [state[32 + 16 * index:48 + 16 * index] for index in range(count)]
    assert state[32 + 16 * count:] == (irq.SENTINEL,) * (8192 - 16 * count)
    rx_count = tx_count = 0
    for log, event in zip(logs, interrupts):
        cause, phase, rx_slot, tx_slot, before, after, pci, result = log[:8]
        rdh, rdt, tdh, tdt, rx_desc, tx_desc, rip, flags = log[8:]
        assert before == pic_before and after == 0 and pci & 0x80000 == 0
        assert rip == event["rip"] and (flags ^ event["rflags"]) & ~0x10000 == 0
        assert flags & 0x200 and flags & ~0x10AD7 == 0
        assert rx_slot == (rx_count % 16 if phase == 0 else (rx_count - 1) % 16)
        assert tx_slot == tx_count % 16
        assert (rx_desc >> 32) & 0xFF03 == 3
        assert rdh == (rx_slot + 1) % 16 and rdt == (rx_slot - 1) % 16
        if phase == 0:
            assert cause & 0x81 == 0x80 and 14 <= result <= 1518
            assert result == rx_desc & 0xFFFF
            assert result == len(expected["plan"][rx_count][1])
            assert tdh == tdt == tx_slot and rip == binding["symbols"]["rx_wait_resume"]
            rx_count += 1
        else:
            assert phase == 2 and cause & 0x81 == 1 and result == 1
            assert statuses[rx_count - 1] not in (0, BAD)
            assert tx_desc >> 32 == 1 and tx_desc & 0xFFFF == statuses[rx_count - 1]
            assert tdh == tdt == (tx_slot + 1) % 16 and rip == binding["symbols"]["tx_wait_resume"]
            tx_count += 1
    assert (rx_count, tx_count) == (FRAME_COUNT, replies)
    assert header[20:24] == (FRAME_COUNT % 16, (FRAME_COUNT - 2) % 16, replies % 16, replies % 16)
    assert header[24] == binding["symbols"]["stack_top"] - 160
    pci = irq.observe_pci(directory / (board + ".pci.bin"), 0)
    multicast = irq.observe_mcast(directory / (board + ".mcast.bin"))
    assert pci["mismatches"] == 0 and len(pci["calls"]) == 10
    assert multicast["all_match"] and multicast["calls"] == 6
    exact = owner["matching_records"] == FRAME_COUNT + 1 and peer["received_frames"] == peer["matching_frames"] == peer["expected_frames"]
    return dict(status="PASS", board=board, line=line, hardware_irqs=len(interrupts),
        published_irqs=count, rx_completions=received, tx_completions=transmitted,
        owner=owner, protocol_oracle_exact=exact, header=header, diagnostic=diagnostic,
        extra=extra, last_wait_gprs_and_rsp=snapshot, raw_frame=raw, logs=logs,
        hardware_events=events, pci=pci, multicast=multicast,
        diagnostic_sha256=sha(data), trace_sha256=sha(trace_path.read_bytes()), dma_sha256=sha(dma),
        rx_wraps=FRAME_COUNT // 16, tx_wraps=replies // 16,
        stateless_phases=expected["stateless_phases"],
        stateless_calls_while_queue_retained=expected["stateless_calls_while_queue_retained"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler_dir, core = args.compiler_dir.resolve(), args.core_compiler.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    compiler_receipt = irq.validate_compiler(compiler_dir)
    qualification = json.loads((compiler_dir / "report.json").read_text())["kernel_rf"]
    binary_paths = {name: Path(shutil.which(name)).resolve() for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")}
    binary_paths["python"] = Path(sys.executable).resolve()
    binary_paths["qemu_launcher"] = Path(shutil.which(args.qemu) or args.qemu).resolve()
    if args.qemu_binary:
        binary_paths["qemu_binary"] = args.qemu_binary.resolve()
    else:
        assert binary_paths["qemu_launcher"].read_bytes().startswith(b"\x7fELF"), "launcher needs --qemu-binary"
        binary_paths["qemu_binary"] = binary_paths["qemu_launcher"]
    identities = {name: dict(path=str(path), sha256=sha(path.read_bytes()), bytes=path.stat().st_size)
                  for name, path in binary_paths.items()}
    frozen = tcp_host.frozen_inputs(dependencies())
    for relative, digest in frozen.items():
        target = output / "inputs" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / relative).read_bytes(); assert sha(data) == digest
        target.write_bytes(data)
    suite = {"native": "positive", "wrong-eoi": "wrong-eoi", "skipped-icr-clear": "skipped-icr-clear", "masked-ims": "masked-ims"}
    suite.update({name: "protocol-control" for name in PROTOCOL_CONTROLS})
    if args.case:
        suite = {name: suite[name] for name in args.case}
    report = dict(schema="heptakernel.native-tcp6-intx.v1", status="FAIL", full_linux_acceptance="HOLD",
        inputs=frozen, compiler=compiler_receipt, core_compiler_sha256=CORE_SHA,
        execution_binary_identities=identities, inheritance=dict(irq=irq.inherited_bodies(), endpoint=composed.inherited()),
        runtime_rx_tx_descriptor_polling=False, single_frame_in_flight=True,
        single_connection=True, automatic_retransmission=False, socket_abi=False,
        native_irq_entry="src/x86_native_kernel_rf_irq.hepta",
        non_HIA="unchanged bootstrap, sleeping worker/owner ABI and independent byte observers",
        original_u32_status_recorded=True, consumed_and_refused_share_no_tx_transport=True,
        qemu=run([args.qemu, "--version"]).decode().splitlines()[0], subjects={}, cases=[])
    report_path = output / "report.json"
    def save():
        temporary = report_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        temporary.replace(report_path)
    save()
    try:
        subjects = {}
        for name, (path, symbols) in SUBJECTS.items():
            subjects[name] = compile_subject(core if name == "protocol" else compiler_dir / "compiler-rebuilt-2",
                                            path.read_bytes(), output / ("object-" + name), symbols)
            report["subjects"][name] = public_identity(subjects[name])
        irq_controls = irq.variants()
        protocol_controls = composed.mutations(composed.SOURCE.read_bytes())
        for name, kind in suite.items():
            current = dict(subjects)
            if kind in irq_controls:
                current["irq"] = compile_subject(compiler_dir / "compiler-rebuilt-2", irq_controls[kind],
                    output / ("object-" + name), SUBJECTS["irq"][1])
                assert current["irq"]["text_sha256"] != subjects["irq"]["text_sha256"]
            elif kind == "protocol-control":
                current["protocol"] = compile_subject(core, protocol_controls[name], output / ("object-" + name), SUBJECTS["protocol"][1])
                assert current["protocol"]["text_sha256"] != subjects["protocol"]["text_sha256"]
            image, binding = build(output / name, current, kind == "masked-ims")
            for board in ("pc", "q35"):
                row = dict(case=name, kind=kind, board=board, status="FAIL", **binding)
                report["cases"].append(row); save()
                directory = image.parent
                extra = tuple(argument for tag, port in (("diag", "ec"), ("owner", "e8"), ("pci", "ea"), ("mcast", "eb"))
                    for argument in ("-chardev", "file,id=" + tag + ",path=" + str(directory / (board + "." + tag + ".bin")),
                                     "-device", "isa-debugcon,iobase=0x" + port + ",chardev=" + tag))
                extra += ("-d", "int", "-D", str(directory / (board + ".trace.log")))
                retained = {}
                def factory(rng):
                    retained.update(traffic(rng)); return retained["plan"]
                def oracle(frame, capacity):
                    assert capacity == 2048
                    return retained["replies"][frame]
                lost, qmp_device, inherited_fds = None, None, ()
                if kind == "masked-ims":
                    qmp_peer, qmp_device = socket.socketpair()
                    inherited_fds = (qmp_device.fileno(),)
                    extra += ("-chardev", "socket,id=qmp,fd=" + str(qmp_device.fileno()), "-mon", "chardev=qmp,mode=control")
                    lost = irq.LostIRQObserver(qmp_peer); lost.start()
                try:
                    peer = irq.run_peer(args.qemu, image, board, directory,
                        single=kind not in ("positive", "protocol-control"), traffic_factory=factory,
                        response_oracle=oracle, extra_args=extra, extra_pass_fds=inherited_fds)
                    row["peer"] = peer
                    (directory / (board + ".peer.json")).write_text(json.dumps(peer, indent=2) + "\n")
                finally:
                    if qmp_device:
                        qmp_device.close()
                    observer = lost.finish() if lost else None
                    if lost:
                        (directory / (board + ".qmp.json")).write_text(json.dumps(observer, indent=2) + "\n")
                if kind in ("positive", "protocol-control"):
                    row.update(inspect_completed(directory, board, binding, peer, retained))
                    assert row["protocol_oracle_exact"] == (kind == "positive"), "protocol oracle failed to distinguish subject"
                    if kind == "positive":
                        assert row["owner"]["consumed"] > 0 and row["owner"]["refused"] > 0
                else:
                    row.update(irq.inspect(directory, board, kind, binding, peer, qualification, subjects["raw"], observer))
                    assert (directory / (board + ".owner.bin")).read_bytes() == b"", "owner ran without IRQ publication"
                    row["owner_records"] = 0
                assert sha(image.read_bytes()) == binding["image_sha256"]
                assert sha((directory / "guest.elf").read_bytes()) == binding["elf_sha256"]
                row["status"] = "PASS"; save()
                print(name, board, "PASS", row["hardware_irqs"], row.get("owner", {}).get("matching_records", 0), flush=True)
        assert tcp_host.frozen_inputs(dependencies()) == frozen
        assert irq.validate_compiler(compiler_dir) == compiler_receipt and sha(core.read_bytes()) == CORE_SHA
        assert all(sha(path.read_bytes()) == identities[name]["sha256"] for name, path in binary_paths.items())
        report["inputs_reread_unchanged"] = True
        report["status"] = "PASS"
    finally:
        save()


if __name__ == "__main__":
    main()
