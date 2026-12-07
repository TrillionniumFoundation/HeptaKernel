#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only independent review of retained real QEMU retransmission receipts.

This does not execute guests or import either retransmission implementation or
its Python policy oracle. The existing raw CPU/diagnostic decoders are reused;
wire parsing, elapsed-window bounds and submission-to-DD joins are independent.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import test_net_e1000_irq as irq

PIT_HZ = 1193182
WINDOW_MIN = 58976
BUSY = (1 << 64) - 16
MASK = (1 << 32) - 1


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksum(data):
    data += bytes(len(data) & 1)
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total


def packet(frame):
    assert len(frame) >= 74 and frame[12:14] == b"\x86\xdd"
    assert frame[14] >> 4 == 6 and frame[20] == 6
    length = int.from_bytes(frame[18:20], "big")
    assert len(frame) == 54 + length
    tcp = frame[54:]
    header = (tcp[12] >> 4) * 4
    assert 20 <= header <= length
    pseudo = frame[22:54] + struct.pack("!I", length) + b"\0\0\0\x06"
    assert checksum(pseudo + tcp) == 65535
    seq, ack = struct.unpack_from("!II", tcp, 4)
    return dict(seq=seq, ack=ack, flags=tcp[13], payload=tcp[header:],
                options=tcp[20:header], ports=tcp[:4], endpoints=frame[:12] + frame[22:54])


def framed_stream(data):
    frames = []
    while data:
        assert len(data) >= 4
        length = int.from_bytes(data[:4], "big")
        assert 74 <= length <= 586 and len(data) >= 4 + length
        frames.append(data[4:4 + length])
        data = data[4 + length:]
    return frames


def timer_records(data):
    records = []
    while data:
        assert len(data) >= 1024
        header = struct.unpack_from("<8Q", data)
        row = dict(header=header, owner=data[64:704], before=data[704:864], after=data[864:1024])
        result = header[1]
        length = 0 if result in (0, MASK) else result
        assert length <= 586 and len(data) >= 1024 + length
        row["prepared"] = data[1024:1024 + length]
        records.append(row)
        data = data[1024 + length:]
    return records


def review_case(directory, case):
    board = case["board"]
    symbols = case["binding"]["symbols"]
    peer = json.loads((directory / (board + ".peer.json")).read_text())
    assert peer == case["peer"]
    assert peer["exit"] == 33 and not peer["timed_out"] and peer["phase"] == "done"
    frames = framed_stream((directory / (board + ".wire.bin")).read_bytes())
    assert frames == [bytes.fromhex(item["frame_hex"]) for item in peer["wire"]]
    decoded = [packet(frame) for frame in frames]
    inputs = [bytes.fromhex(item["frame_hex"]) for item in peer["inputs"]]
    input_packets = [packet(frame) for frame in inputs]
    events = irq.hardware_events((directory / (board + ".trace.log")).read_text())
    final = events[-1]
    assert (final["vector"], final["error"], final["software"], final["cpl"], final["rip"]) == (
        6, 0, False, 0, symbols["completion_fault"])
    _, diagnostic, extra, _, _, state, dma = irq.parse_diagnostic(directory / (board + ".diag.bin"))
    irq.compare_frame(diagnostic[:20], final, "independent terminal")
    assert diagnostic[20] == 6 and diagnostic[21:23] == (0, 0)
    assert diagnostic[27] == 0  # This fixture explicitly masks NIC interrupts.
    for slot, frame in enumerate(inputs):
        assert dma[0x2000 + 2048 * slot:0x2000 + 2048 * slot + len(frame)] == frame
    for slot, frame in enumerate(frames):
        assert dma[0xa000 + 2048 * slot:0xa000 + 2048 * slot + len(frame)] == frame
        address, command, status = struct.unpack_from("<QII", dma, 0x1000 + 16 * slot)
        assert (address, command, status) == (0x40a000 + 2048 * slot, 0x0b000000 | len(frame), 1)

    clock = (directory / (board + ".clock.bin")).read_bytes()
    assert clock[:5] == b"PCLK1" and len(clock) == 5 + 64 + 114816 + 32
    words = struct.unpack_from("<" + "Q" * ((len(clock) - 69) // 8), clock, 69)
    assert words[:2] == words[-2:] == (irq.SENTINEL,) * 2
    header = words[2:18]
    count = header[2]
    assert header[1] == 3 and count == len(events) - 1
    clock_rows = []
    for index, event in enumerate(events[:-1]):
        assert (event["vector"], event["error"], event["software"], event["cpl"], event["rip"]) == (
            32, 0, False, 0, symbols["rt_wait_resume"])
        row = words[18 + 28 * index:46 + 28 * index]
        assert row[:5] == (index + 1, index, 1, 0, 0xb0)
        assert WINDOW_MIN <= row[5] <= 60000
        irq.compare_frame(row[8:], event, "independent PIT IRQ")
        clock_rows.append(row)
    assert words[18 + 28 * count:-2] == (irq.SENTINEL,) * (28 * (512 - count))
    waits = (directory / (board + ".waits.bin")).read_bytes()
    assert len(waits) == count * 144
    for index, event in enumerate(events[:-1]):
        row = struct.unpack_from("<18Q", waits, index * 144)
        assert row[0] == index + 1 and not row[1] & 512
        assert row[2:17] == tuple(event["registers"][name] for name in irq.REGISTERS)
        assert row[17] == event["registers"]["rsp"]
    assert extra[:2] == (count, count)

    samples = (directory / (board + ".samples.bin")).read_bytes()
    assert len(samples) % 320 == 0
    admitted = []
    for offset in range(0, len(samples), 320):
        row = struct.unpack_from("<40Q", samples, offset)
        tag, result = row[:2]
        before, after = row[2:18], row[18:34]
        out_before, out_after, irr_before, irr_after, flags, magic = row[34:]
        assert not flags & 512 and magic == 0x50495453 and before[2] == after[2] <= count
        if before[1] == 3:
            assert result == BUSY + 15
        else:
            assert before[1] == 2 and out_before & 127 == out_after & 127 == 0x30
            if out_before & 128 or irr_before & 1:
                assert result == BUSY
            elif not (out_after & 128 or irr_after & 1):
                assert result == before[2]
            else:
                assert result in (before[2], BUSY)
        if tag in (17, 18, 19) and result < BUSY:
            admitted.append((tag - 16, result))

    records = timer_records((directory / (board + ".timer.bin")).read_bytes())
    assert admitted == [struct.unpack_from("<QQ", row["before"]) for row in records]
    errors = []
    completion_joins = []
    deadlines = []
    completed = 0
    previous = bytes(160)
    for index, row in enumerate(records):
        before, after = row["before"], row["after"]
        op, epoch, generation, una, nxt = struct.unpack_from("<QQQII", before)
        assert row["header"][0] == index + 1 and before[32:] == previous[32:]
        if row["prepared"]:
            assert op == 3 and before[36] == 1 and after[36] == 2
            origin = int.from_bytes(before[40:48], "little")
            seconds = int.from_bytes(before[56:64], "little")
            assert seconds in (1, 2, 4, 8, 16, 32, 60)
            minimum = 1 + (seconds * PIT_HZ + WINDOW_MIN - 1) // WINDOW_MIN
            if epoch - origin < minimum:
                errors.append(dict(kind="early-deadline", record=index + 1, observed=epoch-origin, required=minimum))
            deadlines.append(dict(record=index+1, origin=origin, epoch=epoch, elapsed_epochs=epoch-origin,
                                  required_epochs=minimum, rto_seconds=seconds))
        if op == 1:
            assert index > 0 and previous[36] == 2
            ticket = (int.from_bytes(previous[112:120], "little"),
                      int.from_bytes(previous[64:68], "little"), int.from_bytes(previous[68:72], "little"))
            assert (generation, una, nxt) == ticket
            _, result, slot, tdh, tdt, command, status, tx_count = row["header"]
            assert result == 0 and slot == completed and tdh == tdt == slot + 1
            assert status == 1 and tx_count == completed + 1
            frame, item = frames[completed], decoded[completed]
            assert command == 0x0b000000 | len(frame)
            if records[index-1]["prepared"]:
                assert frame == records[index-1]["prepared"]
            span = len(item["payload"]) + bool(item["flags"] & 2) + bool(item["flags"] & 1)
            if item["seq"] != una or (item["seq"] + span) & MASK != nxt:
                errors.append(dict(kind="sequence-span", tx=completed+1, seq=item["seq"], end=(item["seq"]+span)&MASK,
                                   ticket_una=una, ticket_nxt=nxt))
            completion_joins.append(dict(tx=completed+1, record=index+1, slot=slot, ticket=ticket,
                                         descriptor_dd=status, command=command, bytes=len(frame)))
            completed += 1
        assert row["header"][7] == completed
        previous = after
    assert completed == len(frames)

    # The peer receives the original, deliberately withholds its ACK, then ACKs
    # the retry. This is receiver-drop/ACK-suppression qualification, not proof
    # of a physical link drop or a Linux TCP peer.
    phases = [item["phase"] for item in peer["wire"]]
    expected_phases = (["syn_original", "syn_retry", "data_original"] if case["scenario"] == "syn"
                       else ["syn_original", "data_original", "data_retry", "tail_retry"])
    assert phases == expected_phases
    suppressed = (0,) if case["scenario"] == "syn" else (1,)
    for first in suppressed:
        start, end = peer["wire"][first]["seconds"], peer["wire"][first+1]["seconds"]
        assert not any(start < item["seconds"] < end for item in peer["inputs"])
    if case["scenario"] == "syn":
        assert decoded[0] == decoded[1]
        assert input_packets[1]["ack"] == (decoded[0]["seq"] + 1) & MASK
    else:
        original, retry, tail = decoded[1:]
        payload = original["payload"]
        assert len(payload) == 61
        acknowledged = len(payload) // 2
        assert input_packets[3]["ack"] == (original["seq"] + acknowledged) & MASK
        if retry != original:
            errors.append(dict(kind="whole-retry-packet", tx=3))
        if not (tail["payload"] == payload[acknowledged:] and tail["flags"] == original["flags"]
                and tail["seq"] == (original["seq"] + acknowledged) & MASK
                and tail["ack"] == original["ack"] and tail["endpoints"] == original["endpoints"]
                and tail["ports"] == original["ports"]):
            errors.append(dict(kind="trimmed-retry-packet", tx=4))
    kinds = {item["kind"] for item in errors}
    if case["kind"] == "positive":
        assert not errors, errors
    elif case["name"] == "credit-partly-elapsed-first-window":
        assert kinds == {"early-deadline"}, errors
    elif case["name"] == "retransmit-acknowledged-prefix":
        assert kinds == {"sequence-span", "trimmed-retry-packet"}, errors
    elif case["name"] == "omit-fin-on-retransmit":
        assert kinds == {"sequence-span", "whole-retry-packet", "trimmed-retry-packet"}, errors
    else:
        raise AssertionError("unknown control")
    return dict(name=case["name"], board=board, kind=case["kind"],
                status="PASS" if not errors else "DETECTED", clock_irqs=count,
                clock_min_loaded=min(row[5] for row in clock_rows),
                exact_terminal_rip=final["rip"], fully_compared_irq_frames=count,
                actual_rx_dma_frames=len(inputs), actual_tx_dma_dd_frames=len(frames),
                timer_calls=len(records), completion_joins=completion_joins, deadlines=deadlines,
                control_evidence=errors)


def review_clock_probe(campaign, production):
    report = json.loads((campaign / "report.json").read_text())
    assert report["status"] == "PASS"
    manifest = [{"path": str(path.relative_to(campaign)), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}
                for path in sorted(campaign.rglob("*")) if path.is_file()]
    def bodies(source):
        return {match[1]: match[0] for match in re.finditer(rb"^fn (\w+)\(.*?^end\n", source, re.M | re.S)}
    original = bodies(production)
    modes = {}
    for mode in ("one-late-active-window", "eight-late-active-windows", "pending-window"):
        altered = (campaign / ("object-" + mode) / "source.hepta").read_bytes()
        functions = bodies(altered)
        for name, body in original.items():
            if name not in (b"clock_arm", b"clock_retry_arm"):
                assert functions[name] == body
        retry = functions[b"clock_retry_arm"].replace(
            b'loaded:u64 = call(attempt_count) {"function":"clock_arm"}',
            b'loaded:u64 = call() {"function":"clock_arm"}')
        assert retry == original[b"clock_retry_arm"]
        arm = functions[b"clock_arm"].replace(
            b"fn clock_arm(arm_attempt:u64)", b"fn clock_arm()").replace(
            b"block start(arm_attempt:u64)", b"block start()")
        arm, replacements = re.subn(rb"branch v8 delay\(arm_attempt\) bad\(\)\n.*?block count\(count_attempt:u64\)",
                                    b"branch v8 count() bad()\nblock count()", arm, flags=re.S)
        assert replacements == 1
        arm = arm.replace(b'  observed:u64 = call(count_attempt,v17) {"function":"probe_emit"}\n', b"")
        assert arm == original[b"clock_arm"]
        for name in (b"probe_count", b"probe_irr", b"probe_emit_word", b"probe_emit", b"probe_wait"):
            assert all(forbidden not in functions[name] for forbidden in (b"mmio.write", b"irq_store", b"clock_record"))
        modes[mode] = sha(altered)
    cases = []
    for case in report["cases"]:
        mode, board = case["mode"], case["board"]
        directory = campaign / mode
        process = json.loads((directory / (board + ".process.json")).read_text())
        assert process["exit"] == 33 and process["stderr"] == ""
        assert not irq.hardware_events((directory / (board + ".trace.log")).read_text())
        raw = (directory / (board + ".prepare.bin")).read_bytes()
        attempt_raw = (directory / (board + ".attempts.bin")).read_bytes()
        assert len(raw) == 16 + 114816 + 32 and len(attempt_raw) % 40 == 0
        returned, flags = struct.unpack_from("<2Q", raw)
        assert not flags & 512
        words = struct.unpack_from("<" + "Q" * ((len(raw) - 16) // 8), raw, 16)
        assert words[:2] == words[-2:] == (irq.SENTINEL,) * 2
        header = words[2:18]
        assert words[18:-2] == (irq.SENTINEL,) * (28 * 512)
        rows = [struct.unpack_from("<5Q", attempt_raw, offset) for offset in range(0, len(attempt_raw), 40)]
        assert [row[0] for row in rows] == list(range(len(rows)))
        assert all(not row[4] & 512 for row in rows)
        assert header[2] == 0
        if mode == "one-late-active-window":
            assert returned == 1 and 2 <= len(rows) <= 8
            assert all(0 < row[1] < WINDOW_MIN and row[2] == 0x30 and not row[3] & 1 for row in rows[:-1])
            assert WINDOW_MIN <= rows[-1][1] <= 60000 and rows[-1][2] == 0x30 and not rows[-1][3] & 1
            assert header == (0x50495443, 1, 0, 60000, 512, 0, 0, rows[-1][1], 0, 0, 0, 0, 0, 0, 0, 0)
        elif mode == "eight-late-active-windows":
            assert returned == 0 and len(rows) == 8 and header == (0,) * 16
            assert all(0 < row[1] < WINDOW_MIN and row[2] == 0x30 and not row[3] & 1 for row in rows)
        else:
            assert returned == 0 and len(rows) == 1 and header == (0,) * 16
            assert rows[0][1] > 60000 and rows[0][2] == 0xb0 and rows[0][3] & 1
        binding = case["binding"]
        assert sha((directory / "image/guest.elf").read_bytes()) == binding["elf_sha256"]
        assert sha((directory / "image/guest32.elf").read_bytes()) == binding["image_sha256"]
        subject = next(item for item in binding["native_text"] if item["anchor"] == "native_e1000_irq_setup")
        assert subject["source_sha256"] == modes[mode]
        cases.append(dict(mode=mode, board=board, attempts=rows, prepare_result=returned,
                          published_epochs=header[2], record_canaries_unchanged=True,
                          original_count_admission_unchanged=True, original_retry_cfg_unchanged=True,
                          source_sha256=modes[mode], prepare_sha256=sha(raw), attempts_sha256=sha(attempt_raw)))
    assert len(cases) == 6
    for item in manifest:
        data = (campaign / item["path"]).read_bytes()
        assert len(data) == item["bytes"] and sha(data) == item["sha256"]
    return dict(status="PASS", campaign=str(campaign), campaign_report_sha256=sha((campaign/"report.json").read_bytes()),
                cases=cases, original_artifacts=manifest, original_artifacts_reread_unchanged=True,
                production_clock_sha256=sha(production), published_epochs=0,
                scope="Real port-I/O wait controls inserted before the unchanged count admission; prepare path, IF=0.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", type=Path)
    parser.add_argument("--clock-probe", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    campaign = args.campaign.resolve()
    report = json.loads((campaign / "report.json").read_text())
    assert report["status"] == "PASS"
    manifests = [{"path": str(path.relative_to(campaign)), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}
                 for path in sorted(campaign.rglob("*")) if path.is_file()]
    results = [review_case(campaign / case["name"], case) for case in report["cases"]]
    source = (ROOT / "src/net_tcp6_retransmit_clock.hepta").read_bytes()
    assert sha(source) == report["inputs"]["src/net_tcp6_retransmit_clock.hepta"]
    retry = source.split(b"fn clock_retry_arm()", 1)[1]
    assert b'last:u64 = const() {"value":7}' in retry and b"compare.lt(active_count,last)" in retry
    assert b'expected_status:u64 = const() {"value":48}' in retry
    assert b"compare.eq(active_status,expected_status)" in retry and b"compare.eq(pending,no_pending)" in retry
    assert all(item not in retry for item in (b"irq_store", b"mmio.write", b"store(", b"clock_record"))
    # Re-read all original evidence after analysis, before writing this report.
    for item in manifests:
        data = (campaign / item["path"]).read_bytes()
        assert len(data) == item["bytes"] and sha(data) == item["sha256"]
    result = dict(schema="heptakernel.tcp6-retransmit-independent-device-review.v1", status="PASS",
                  reviewed_campaign=str(campaign), campaign_report_sha256=sha((campaign/"report.json").read_bytes()),
                  independent_script_sha256=sha(Path(__file__).read_bytes()),
                  cpu_decoder_sha256=sha((ROOT/"tests/test_x86_kernel_rf_pit.py").read_bytes()),
                  diagnostic_decoder_sha256=sha((ROOT/"tests/test_net_e1000_irq.py").read_bytes()),
                  native_clock_sha256=sha(source), source_inputs=report["inputs"],
                  original_artifacts=manifests, original_artifacts_reread_unchanged=True,
                  cases=results, executions=len(results), positive=sum(c["kind"]=="positive" for c in results),
                  controls=sum(c["kind"]=="control" for c in results),
                  clock_irqs=sum(c["clock_irqs"] for c in results),
                  actual_dd_joins=sum(c["actual_tx_dma_dd_frames"] for c in results),
                  retry_has_no_epoch_publication=True, maximum_arm_attempts=8,
                  scope={"linux_peer":False,"physical_link_loss":False,"receiver_discard_ack_suppression":True,
                         "nic_completion_polling":True,"real_pit_interrupts":True,
                         "actual_delayed_dd_ack_race":False,"new_guest_runs_by_this_review":0,
                         "failures_or_timeouts_counted_as_detection":False},
                  analysis=["Only admitted real PIT IRQs publish epochs; retry writes no clock state.",
                            "A retry discards uncredited partial time and cannot shorten the elapsed-time lower bound.",
                            "The OUT/IRR check-to-rearm race can cause fail-closed refusal; this is not a progress guarantee under arbitrary descheduling.",
                            "Original frames reach the scripted peer; ACK suppression models receiver-side loss.",
                            "The serial fixture saves the native generation/UNA/NXT ticket before publication and only commits it after real DD.",
                            "Live ACK-before-delayed-DD interleaving is not exercised by these device cases."])
    if args.clock_probe:
        result["clock_retry_controls"] = review_clock_probe(args.clock_probe.resolve(), source)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")
    print(json.dumps({key:result[key] for key in ("status","executions","positive","controls","clock_irqs","actual_dd_joins")}))


if __name__ == "__main__":
    main()
