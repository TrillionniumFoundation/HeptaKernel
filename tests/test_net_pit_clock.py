#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PIT0 and e1000 IRQs, conservative epochs and pending-read controls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_net_tcp6_irq as net
from net_ipv6_support import ROOT, CORE_SHA, sha, run, compile_subject, public_identity, symbol

irq = net.irq
SOURCE = ROOT / "src/net_e1000_pit_clock.hepta"
BOOT = ROOT / "tests/fixtures/net_e1000_pit_clock.S"
OBSERVER = ROOT / "tests/fixtures/net_pit_clock_observer.inc.S"
CHANGES = ROOT / "tests/net_pit_clock_fixture_changes.json"
CLOCK = 0x520000
CLOCK_BYTES = 114816
U64 = (1 << 64) - 1
BUSY = U64 - 15
SYMBOLS = {"f7": "native_e1000_irq_setup", "f10": "native_pit_prepare",
           "f11": "native_pit_enable", "f12": "native_e1000_irq_dispatch",
           "f13": "native_pit_epoch_read", "f14": "native_pit_stop"}
SUBJECTS = {**net.SUBJECTS, "irq": (SOURCE, SYMBOLS),
            "pit2": (ROOT / "src/x86_pit_channel2.hepta",
                {"f0": "native_pit2_prepare", "f1": "native_pit2_start",
                 "f2": "native_pit2_wait", "f3": "native_pit2_stop"})}
NORMAL_CONTROLS = ("pending-read-admitted", "next-epoch-read")


def dependencies():
    return net.dependencies() | {SOURCE, BOOT, OBSERVER, CHANGES,
        SUBJECTS["pit2"][0], ROOT / "tools/net_pit_clock.mk",
        ROOT / ".github/workflows/net-pit-clock.yml"}


def inherited():
    before = irq.SOURCE.read_bytes().split(b"\n", 2)[2]
    assert SOURCE.read_bytes().endswith(before), "original NIC function bodies changed"
    fixture = irq.BOOT.read_text()
    changes = json.loads(CHANGES.read_text())
    for old, new in changes:
        assert fixture.count(old) == 1
        fixture = fixture.replace(old, new)
    prefix = ("/* The bounded transport is derived from net_e1000_irq.S by the exact\n"
              " * transformations checked by the PIT clock harness. Clock loops below are\n"
              " * independent test observations, not a TCP timer or retransmission policy. */\n"
              ".set CLOCK_STATE,0x520000\n.set CLOCK_BYTES,114816\n")
    assert BOOT.read_text() == prefix + fixture + '\n#include "net_pit_clock_observer.inc.S"\n'
    return dict(complete_nic_body_sha256=sha(before), fixture_transformations=len(changes),
        clock_functions=len(irq.function_bodies(SOURCE.read_bytes())) - len(irq.function_bodies(irq.SOURCE.read_bytes())),
        unchanged_tcp_endpoint=net.composed.inherited())


def variants():
    source = SOURCE.read_bytes()
    prefix, original = source.split(b"fn f1(base:", 1)
    result = {name: prefix + changed.split(b"\n", 2)[2] for name, changed in irq.variants().items()}
    # Restrict each clock mutation to the named native function body.
    bodies = irq.function_bodies(source)
    arm = bodies["clock_interrupt"]
    old = b'v19:u8 = const() {"value":96}'
    assert arm.count(old) == 1
    result["wrong-clock-eoi"] = source.replace(arm, arm.replace(old, b'v19:u8 = const() {"value":97}'))
    reader = bodies["f13"]
    # Keep both CFG successors reachable in the IR. The locked compiler rejects
    # the previous control with an orphaned busy block before emitting an ELF.
    # Masking both real pending bits out is a compiled semantic defect instead.
    changed = reader
    for old, new in ((b'v36:u64 = const() {"value":128}', b'v36:u64 = const() {"value":0}'),
                     (b'v40:u64 = const() {"value":1}', b'v40:u64 = const() {"value":0}')):
        assert changed.count(old) == 1
        changed = changed.replace(old, new)
    result["pending-read-admitted"] = source.replace(reader, changed)
    publish, tail = reader.split(b"block publish(", 1)
    match = re.search(rb'  ret\((\w+)\)\nblock bad', tail)
    assert match
    old = match[0]
    changed = (b'  wrong_one:u64 = const() {"value":1}\n'
               b'  wrong_epoch:u64 = int.add.wrap(' + match[1] + b',wrong_one)\n'
               b'  ret(wrong_epoch)\nblock bad')
    result["next-epoch-read"] = source.replace(reader, publish + b"block publish(" + tail.replace(old, changed, 1))
    return result


def build(directory, subjects, masked=False):
    old = irq.BOOT
    irq.BOOT = BOOT
    try:
        image, binding = net.build(directory, subjects, masked)
    finally:
        irq.BOOT = old
    binding["symbols"]["clock_wait_resume"] = symbol(directory / "guest.elf", "clock_wait_resume")
    binding["clock_extent"] = [CLOCK - 16, CLOCK + CLOCK_BYTES + 16]
    assert binding["clock_extent"][0] > irq.STATE + irq.STATE_BYTES
    assert binding["owner_extent"][1] < irq.DMA < irq.DMA + irq.DMA_BYTES < irq.STATE
    assert binding["stack_extent"][1] < irq.DMA
    return image, binding


def clock_records(directory, board, binding, events, kind):
    raw = (directory / (board + ".clock.bin")).read_bytes()
    assert len(raw) == 5 + 64 + CLOCK_BYTES + 32 and raw[:5] == b"PCLK1"
    probe = struct.unpack_from("<8Q", raw, 5)
    words = struct.unpack_from("<" + str((CLOCK_BYTES + 32) // 8) + "Q", raw, 69)
    assert words[:2] == words[-2:] == (irq.SENTINEL,) * 2
    state = words[2:-2]
    header, count = state[:16], state[2]
    assert header[0] == 0x50495443 and header[3:5] == (60000, 512)
    assert count <= 512 and header[6] <= count
    assert 58976 <= header[7] <= 60000 and header[13:] == (0, 0, 0)
    assert probe[2:4] == (0xB0, 0xB0) and probe[4:6] == (0, 0)
    assert all(value <= 0xFFFF for value in probe[:2])
    timer_events = [event for event in events[:-1] if event["vector"] == 32]
    unreturned = 1 if kind == "wrong-clock-eoi" else 0
    assert len(timer_events) == count + unreturned
    records = [state[16 + 28 * index:44 + 28 * index] for index in range(count)]
    assert state[16 + 28 * count:] == (irq.SENTINEL,) * (512 * 28 - 28 * count)
    for index, (record, event) in enumerate(zip(records, timer_events)):
        assert record[:5] == (index + 1, index, 1, 0, 0xB0)
        assert 58976 <= record[5] <= 60000
        assert record[6] <= header[5] and record[7] <= header[12]
        assert not event["software"] and event["cpl"] == 0 and event["rflags"] & 0x200
        irq.compare_frame(record[8:], event, "clock/full-native-frame")
        allowed = (binding["symbols"]["rx_wait_resume"], binding["symbols"]["tx_wait_resume"], binding["symbols"]["clock_wait_resume"])
        assert event["rip"] in allowed
        expected_rsp = binding["symbols"]["stack_top"] - (16 if event["rip"] == allowed[2] else 0)
        assert event["registers"]["rsp"] == expected_rsp
    sample_raw = (directory / (board + ".samples.bin")).read_bytes()
    assert len(sample_raw) % 320 == 0
    samples, mismatches = [], []
    previous_epoch = 0
    for index in range(len(sample_raw) // 320):
        value = struct.unpack_from("<40Q", sample_raw, 320 * index)
        tag, result = value[:2]
        before, after = value[2:18], value[18:34]
        out_before, out_after, irr_before, irr_after, flags, magic = value[34:]
        assert magic == 0x50495453 and flags & 0x200 == 0
        assert before[2] == after[2] >= previous_epoch
        previous_epoch = after[2]
        assert before[0] == after[0] == 0x50495443
        expected = list(before)
        if before[1] == 3:
            possible = {U64}
        else:
            assert before[1] == 2 and out_before & 0x7F == out_after & 0x7F == 0x30
            definitely_pending = bool(out_before & 0x80 or irr_before & 1)
            definitely_active = not (out_after & 0x80 or irr_after & 1)
            possible = {BUSY} if definitely_pending else {before[2]} if definitely_active else {BUSY, before[2]}
        matches = result in possible
        if result == BUSY:
            expected[12] += 1
        elif result != U64:
            # Even a wrong returned value must not rewrite the epoch. This
            # separately verifies exactly the permitted sampling side effects.
            expected[5] += 1
            expected[6] = before[2]
        assert tuple(expected) == after, "clock read changed an unowned field"
        row = dict(index=index, tag=tag, result=result, admitted_results=sorted(possible),
            matches=matches, before=before, after=after,
            out_before=out_before, out_after=out_after, irr_before=irr_before, irr_after=irr_after)
        samples.append(row)
        if not matches:
            mismatches.append(index)
    assert len(samples) >= 2 and [row["tag"] for row in samples[:2]] == [0, 6]
    assert all(row["before"][2] == 0 and row["out_before"] == 0xB0 and row["irr_before"] & 1
               for row in samples[:2]), "pending clock read did not observe real expiry/IRR"
    if kind in ("positive", "read-control"):
        assert header[1] == 3 and count >= 21
        assert samples[-1]["tag"] == 5 and samples[-1]["result"] == U64
        assert any(row["tag"] == 1 for row in samples) and any(row["tag"] == 3 for row in samples)
        assert any(row["tag"] == 2 for row in samples)
    if kind == "positive":
        assert count >= 22 and not mismatches
    elif kind == "read-control":
        assert mismatches, "read oracle accepted the compiled semantic control"
    elif kind != "wrong-clock-eoi":
        assert not mismatches
    return dict(header=header, records=records, hardware_events=timer_events,
        published_epochs=count, unreturned_hardware_irqs=unreturned,
        probe=probe, samples=samples, sample_mismatches=mismatches,
        raw_sha256=sha(raw), samples_sha256=sha(sample_raw))


def wait_records(directory, board, events, clock, extra, binding, kind):
    """Bind each STI/HLT attempt, including back-to-back IRQs, to full CPU state.

    IRQ0 and INTx can both return to the same CLI instruction before the worker
    executes it once. A test-only r10 generation identifies that one wait; all
    events in its group must retain the exact GPR image and return frame. The
    subsequent CHECK_GPRS covers one complete wait, not one interrupt source.
    """
    attempts, observed_wakeups = clock["probe"][6:]
    completed = kind in ("positive", "read-control")
    waiting_events = events[:-1] + (events[-1:] if kind == "masked-ims" else [])
    assert waiting_events and 1 <= attempts < 1048576
    wait_raw = (directory / (board + ".waits.bin")).read_bytes()
    assert len(wait_raw) == attempts * 144
    observations = [struct.unpack_from("<18Q", wait_raw, index * 144) for index in range(attempts)]
    for index, observation in enumerate(observations):
        assert observation[0] == index + 1 and observation[1] & 0x200 == 0
        assert observation[2 + irq.REGISTERS.index("r10")] == index + 1
    groups = []
    for event in waiting_events:
        number = event["registers"]["r10"]
        assert 1 <= number <= attempts
        observation = observations[number - 1]
        # The independent pre-STI observer captures all 15 GPRs, RSP and
        # RFLAGS. The RIP must also be one of the linked sleep continuations.
        assert event["rip"] in tuple(binding["symbols"][name] for name in
            ("rx_wait_resume", "tx_wait_resume", "clock_wait_resume"))
        frame = (*observation[2:17], event["rip"], 0x18,
                 observation[1] | 0x200, observation[17], 0x10)
        irq.compare_frame(frame, event, "independent-wait/every-IRQ")
        if not groups or number != groups[-1][0]:
            assert number == len(groups) + 1, "missing or repeated wait generation"
            groups.append((number, []))
        group = groups[-1][1]
        if group:
            first = group[0]
            assert event["registers"] == first["registers"]
            assert (event["rip"], event["cs"], event["cpl"]) == (first["rip"], first["cs"], first["cpl"])
            assert (event["rflags"] ^ first["rflags"]) & ~0x10000 == 0
        group.append(event)
    assert len(groups) == attempts
    expected_wakeups = attempts if completed else attempts - 1
    assert extra[:2] == (expected_wakeups,) * 2
    assert observed_wakeups == expected_wakeups
    return dict(attempts=attempts, completed=expected_wakeups,
        groups=[dict(generation=number, vectors=[event["vector"] for event in group],
                     rip=group[0]["rip"], full_gprs=group[0]["registers"])
                for number, group in groups],
        observations=observations, raw_sha256=sha(wait_raw),
        fully_compared_interrupts=len(waiting_events),
        grouped_interrupts=sum(len(group) - 1 for number, group in groups))


def inspect(directory, board, kind, binding, peer, expected, qualification, raw_subject, host_observer):
    trace = (directory / (board + ".trace.log")).read_text()
    events = irq.hardware_events(trace)
    assert events and not peer["timed_out"]
    decoded = irq.parse_diagnostic(directory / (board + ".diag.bin"))
    raw, diagnostic, extra, snapshot, captured, state, dma = decoded
    line = state[1]
    assert 8 <= line <= 15
    assert all(event["vector"] in (32, 32 + line) and not event["software"]
               and event["cpl"] == 0 and event["rflags"] & 0x200 for event in events[:-1])
    assert trace.count("Servicing hardware INT=0x20") == sum(event["vector"] == 32 for event in events[:-1])
    clock = clock_records(directory, board, binding, events, kind)
    published_clock = clock["published_epochs"]
    waits = wait_records(directory, board, events, clock, extra, binding, kind)
    if kind == "wrong-clock-eoi":
        assert peer["exit"] == 35 and peer["serial"][9:] == "RFR"
        assert len(events) == 2 and events[0]["vector"] == 32 and events[-1]["vector"] == 6
        wanted = binding["symbols"]["native_kernel_rf_irq"] + qualification["guard_offsets"]["post-frame-null"] - raw_subject["offset"]
        assert events[-1]["rip"] == wanted
        irq.compare_frame(diagnostic[:20], events[-1], "clock-eoi/final")
        irq.compare_frame(captured, events[0], "clock-eoi/native-capture")
        assert captured[:15] == snapshot[:15] and captured[18] == snapshot[15]
        assert diagnostic[21:23] == (1, 0) and diagnostic[23] == 0xFA
        assert state[8:12] == (0, 0, 0, 0) and extra[:2] == (0, 0)
        assert clock["header"][1:3] == (2, 0) and clock["header"][8:11] == (1, 1, 0xB0)
        assert (directory / (board + ".owner.bin")).read_bytes() == b""
        return dict(status="PASS", kind=kind, board=board, clock=clock, full_hardware_events=events,
            raw_diagnostic=diagnostic, raw_extra=extra, waits=waits, native_exact_refusal=True)

    # Reuse the existing complete network oracle through an explicit derived
    # view. No raw file or event is changed. Full timer frames are checked above;
    # each wait has already been checked against its complete hardware-event
    # group above. The old single-source oracle's "extra" counters express one
    # interrupt per wait; its derived view receives network publication counts,
    # while the actual complete wait counts remain in raw_extra and waits.
    network_events = [event for event in events[:-1] if event["vector"] != 32] + events[-1:]
    assert len(events) - 1 == state[8] + published_clock + (0 if kind in ("positive", "read-control", "masked-ims") else 1)
    assert diagnostic[23] == (0xFB if kind in ("positive", "read-control") else 0xFA)
    projected_extra = (state[8], state[8], *extra[2:])
    projected_diagnostic = tuple(diagnostic[:23]) + (diagnostic[23] | 1,) + tuple(diagnostic[24:])
    original_events, original_parse = irq.hardware_events, irq.parse_diagnostic
    def network_trace(value):
        assert value == trace
        return network_events
    def network_state(path):
        assert path == directory / (board + ".diag.bin")
        return raw, projected_diagnostic, projected_extra, snapshot, captured, state, dma
    irq.hardware_events, irq.parse_diagnostic = network_trace, network_state
    try:
        if kind in ("positive", "read-control"):
            result = net.inspect_completed(directory, board, binding, peer, expected)
            assert result["protocol_oracle_exact"]
        else:
            result = irq.inspect(directory, board, kind, binding, peer, qualification, raw_subject, host_observer)
            assert (directory / (board + ".owner.bin")).read_bytes() == b""
    finally:
        irq.hardware_events, irq.parse_diagnostic = original_events, original_parse
    result.update(clock=clock, waits=waits, full_hardware_events=events, raw_diagnostic=diagnostic, raw_extra=extra,
        projection="network events and publication counts after independent full wait-group validation; PIC mask viewed with IRQ0 excluded")
    return result


class LostNICIRQObserver(irq.LostIRQObserver):
    """Pause and recheck HLT before NMI, avoiding the new timer's wakeup race."""
    def run(self):
        connection, paused = self.connection, False
        deadline = time.monotonic() + 22
        try:
            connection.settimeout(2)
            stream = connection.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline()); assert "QMP" in greeting
            self.receipt["greeting"] = greeting
            sequence = 0
            def command(execute, arguments=None):
                nonlocal sequence
                sequence += 1
                value = {"execute": execute, "id": sequence}
                if arguments is not None:
                    value["arguments"] = arguments
                stream.write(json.dumps(value).encode() + b"\n")
                while True:
                    response = json.loads(stream.readline())
                    if response.get("id") == sequence:
                        assert "return" in response
                        return response["return"]
            def human(value):
                return command("human-monitor-command", {"command-line": value})
            def physical(address, count=1, size="w"):
                response = human(f"xp /{count}{size}x 0x{address:x}")
                values = [int(value, 16) for line in response.splitlines()
                    for value in re.findall(r"0x([0-9a-f]+)", line.split(":", 1)[-1], re.I)]
                assert len(values) == count
                return values, response
            command("qmp_capabilities")
            while not self.stop.is_set():
                assert time.monotonic() < deadline, "no diagnosed DMA and sleeping worker"
                desc, text = physical(irq.DMA + 12)
                if desc[0] & 3 != 3 or not re.search(r"\bHLT=1\b", human("info registers")):
                    self.stop.wait(0.01); continue
                command("stop"); paused = True
                registers = human("info registers")
                if not re.search(r"\bHLT=1\b", registers):
                    command("cont"); paused = False; continue
                phase, phase_text = physical(irq.STATE + 48, 3, "g")
                ims, ims_text = physical(0xF00000D0)
                epoch, epoch_text = physical(CLOCK + 16, 1, "g")
                assert phase == [0, 0, 0] and ims == [0]
                self.receipt["observations"].append(dict(rx_descriptor_status=desc[0], descriptor_response=text,
                    phase_length_irq_count=phase, state_response=phase_text, ims=ims[0], ims_response=ims_text,
                    clock_epoch=epoch[0], clock_response=epoch_text, registers=registers,
                    diagnosis="external RX DMA, paused CPU in HLT, no NIC IRQ publication; timer isolated"))
                self.receipt["nmi_response"] = command("inject-nmi")
                self.receipt["injected_nmi"] = True
                command("cont"); paused = False
                self.receipt["status"] = "PASS"
                break
            stream.close()
        except Exception as error:
            self.receipt["error"] = repr(error)
        finally:
            connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler_dir, core = args.compiler_dir.resolve(), args.core_compiler.resolve()
    compiler_receipt = irq.validate_compiler(compiler_dir)
    assert sha(core.read_bytes()) == CORE_SHA
    qualification = json.loads((compiler_dir / "report.json").read_text())["kernel_rf"]
    paths = {name: Path(shutil.which(name)).resolve() for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")}
    paths.update(python=Path(sys.executable).resolve(),
        qemu_launcher=Path(shutil.which(args.qemu) or args.qemu).resolve(),
        qemu_binary=Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve())
    identities = {name: dict(path=str(path), sha256=sha(path.read_bytes()), bytes=path.stat().st_size) for name, path in paths.items()}
    frozen = net.tcp_host.frozen_inputs(dependencies())
    for relative, digest in frozen.items():
        target = output / "inputs" / relative; target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / relative).read_bytes(); assert sha(data) == digest; target.write_bytes(data)
    suite = {"native": "positive", "wrong-eoi": "wrong-eoi", "skipped-icr-clear": "skipped-icr-clear",
             "masked-ims": "masked-ims", "wrong-clock-eoi": "wrong-clock-eoi",
             **{name: "read-control" for name in NORMAL_CONTROLS}}
    if args.case:
        suite = {name: suite[name] for name in args.case}
    report = dict(schema="heptakernel.native-net-pit-clock.v1", status="FAIL", full_linux_acceptance="HOLD",
        inputs=frozen, compiler=compiler_receipt, core_compiler_sha256=CORE_SHA,
        execution_binary_identities=identities, inheritance=inherited(), subjects={}, cases=[],
        clock="completed one-shot epochs only; credit max(0, delta-1)*58976 cycles as a lower bound",
        bounded_service_delay=False, automatic_retransmission=False, socket_abi=False,
        single_connection=True, single_frame_in_flight=True,
        qemu=run([args.qemu, "--version"]).decode().splitlines()[0])
    report_path = output / "report.json"
    def save():
        temp = report_path.with_suffix(".tmp"); temp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n"); temp.replace(report_path)
    save()
    try:
        subjects = {}
        for name, (path, names) in SUBJECTS.items():
            subjects[name] = compile_subject(core if name == "protocol" else compiler_dir / "compiler-rebuilt-2",
                path.read_bytes(), output / ("object-" + name), names)
            report["subjects"][name] = public_identity(subjects[name])
        mutants = variants()
        for name, kind in suite.items():
            current = dict(subjects)
            if name in mutants:
                current["irq"] = compile_subject(compiler_dir / "compiler-rebuilt-2", mutants[name], output / ("object-" + name), SYMBOLS)
                assert current["irq"]["text_sha256"] != subjects["irq"]["text_sha256"]
            image, binding = build(output / name, current, kind == "masked-ims")
            for board in ("pc", "q35"):
                row = dict(case=name, kind=kind, board=board, status="FAIL", **binding)
                report["cases"].append(row); save()
                directory = image.parent
                extra = tuple(argument for tag, port in (("diag", "ec"), ("owner", "e8"), ("pci", "ea"), ("mcast", "eb"), ("clock", "ed"), ("samples", "e7"), ("waits", "ee"))
                    for argument in ("-chardev", "file,id=" + tag + ",path=" + str(directory / (board + "." + tag + ".bin")),
                                     "-device", "isa-debugcon,iobase=0x" + port + ",chardev=" + tag))
                extra += ("-d", "int", "-D", str(directory / (board + ".trace.log")))
                retained = {}
                def factory(rng):
                    retained.update(net.traffic(rng)); return retained["plan"]
                def oracle(frame, capacity):
                    assert capacity == 2048
                    return retained["replies"][frame]
                lost, qmp_device, inherited_fds = None, None, ()
                if kind == "masked-ims":
                    qmp_peer, qmp_device = socket.socketpair(); inherited_fds = (qmp_device.fileno(),)
                    extra += ("-chardev", "socket,id=qmp,fd=" + str(qmp_device.fileno()), "-mon", "chardev=qmp,mode=control")
                    lost = LostNICIRQObserver(qmp_peer); lost.start()
                try:
                    peer = irq.run_peer(args.qemu, image, board, directory, single=kind not in ("positive", "read-control"),
                        traffic_factory=factory, response_oracle=oracle, extra_args=extra, extra_pass_fds=inherited_fds)
                    row["peer"] = peer; (directory / (board + ".peer.json")).write_text(json.dumps(peer, indent=2) + "\n")
                finally:
                    if qmp_device:
                        qmp_device.close()
                    host = lost.finish() if lost else None
                    if lost:
                        (directory / (board + ".qmp.json")).write_text(json.dumps(host, indent=2) + "\n")
                row.update(inspect(directory, board, kind, binding, peer, retained, qualification, subjects["raw"], host))
                assert sha(image.read_bytes()) == binding["image_sha256"] and sha((directory / "guest.elf").read_bytes()) == binding["elf_sha256"]
                row["status"] = "PASS"; save()
                print(name, board, "PASS", row["clock"]["published_epochs"], len(row["clock"]["samples"]), len(row["clock"]["sample_mismatches"]), flush=True)
        assert net.tcp_host.frozen_inputs(dependencies()) == frozen
        assert irq.validate_compiler(compiler_dir) == compiler_receipt and sha(core.read_bytes()) == CORE_SHA
        assert all(sha(path.read_bytes()) == identities[name]["sha256"] for name, path in paths.items())
        report["inputs_reread_unchanged"] = True
        report["status"] = "PASS"
    finally:
        save()


if __name__ == "__main__":
    main()
