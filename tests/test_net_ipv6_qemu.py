#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native e1000 RX/TX with a fresh independent Ethernet/ICMPv6 peer."""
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
from net_ipv6_support import (ROOT, CORE_SHA, BAD, ADMIT, FINISH, REPLY, QUEUE,
    ADAPTER, BOOT, LINKER, QUEUE_NAMES, BAD_KINDS, sha, run, section,
    compile_subject, compile_protocol, bind_text, inherited_sources, packet,
    oracle, corrupt, replace_once, protocol_mutations, validate_compiler)

PAIRS = 40
FRAMES = 1 + 2 * PAIRS


def build_image(directory, queue, protocol, adapter, macro=None):
    directory.mkdir(parents=True, exist_ok=False)
    observer, elf, image = (directory / n for n in ("observer.o", "guest.elf", "guest32.elf"))
    flags = ["-D" + macro] if macro else []
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags,
         "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", observer])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", elf, observer, adapter, queue["path"],
         *(subject["path"] for subject in protocol)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    binding = bind_text(elf, [queue, *protocol], directory)
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "observer_object_sha256": sha(observer.read_bytes()),
                   "adapter_object_sha256": sha(adapter.read_bytes()), "native_text": binding}


def traffic(rng):
    lengths = (0, 1, 2, 3, 7, 15, 16, 17, 63, 64, 127, 511, 1232, 1452, 1456)
    result = [("valid", packet(rng, 0, 64))]
    for pair in range(PAIRS):
        n = lengths[pair % len(lengths)]
        kind = BAD_KINDS[pair % len(BAD_KINDS)]
        malformed = corrupt(packet(rng, len(result), max(n, 17)), kind)
        result.append((kind, malformed))
        padding = min(pair % 8, 1456 - n)
        result.append(("valid", packet(rng, len(result), n, padding)))
    assert len(result) == FRAMES and result[-1][0] == "valid"
    for kind, frame in result:
        expected, _ = oracle(frame, 2048)
        assert (expected != BAD) == (kind == "valid"), kind
    return result


def run_peer(qemu, image, machine, directory, *, single=False,
             traffic_factory=traffic, response_oracle=oracle,
             device_model="e1000", device_address=3, extra_args=(), before_device_args=()):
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
                                pass_fds=(device.fileno(),))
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


def queue_mutations(source):
    before_f4, remainder = source.split(b"fn f4(", 1)
    f4, f5 = remainder.split(b"fn f5(", 1)
    f4, f5 = b"fn f4(" + f4, b"fn f5(" + f5
    coupled = source[source.index(b"fn f3("):source.index(b"fn admit(")]
    result = {
        "unpublished-tx-completion": (replace_once(source, b"  branch c_valid completed() hardware_error()\n", b"  jump completed()\n"), "FG"),
        "coupled-rx-release": (before_f4 + f4 + coupled.replace(b"fn f3(", b"fn f5(", 1), "FH"),
        "tx-completion-recycles-rx": (before_f4 + coupled.replace(b"fn f3(", b"fn f4(", 1) + f5, "FC"),
        "no-tx-doorbell": (replace_once(source,
            b'  b6_w2:u64 = call(b6_base,b6_tail_at,b6_next32) {"function":"write_reg"}\n',
            b'  b6_w2:u64 = const() {"value":0}\n'), "FT"),
    }
    for name, old in (("no-rx-tail", b'  b8_w2:u64 = call(b8_base,b8_tail_at,b8_next) {"function":"write_reg"}\n'),
                      ("no-rx-status-clear", b'  b8_w1:u64 = call(b8_descriptor,b8_status_at,b8_zero) {"function":"write_reg"}\n')):
        identifier = b"b8_w2" if name == "no-rx-tail" else b"b8_w1"
        altered = replace_once(f5, old, b"  " + identifier + b':u64 = const() {"value":0}\n')
        result[name] = (before_f4 + f4 + altered, "FH")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--qemu", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--smoke", action="store_true", help="only execute the two positive boards")
    args = p.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    core, kernel_dir = args.core_compiler.resolve(), args.compiler_dir.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    compiler_receipt = validate_compiler(kernel_dir)
    paths = (ADMIT, FINISH, REPLY, QUEUE, ADAPTER, BOOT, LINKER, Path(__file__).resolve(),
             Path(__file__).with_name("net_ipv6_support.py"), ROOT / "tools/net_ipv6.mk",
             ROOT / "src/net_e1000_queue.hepta", ROOT / "src/ipv6_echo_input.hepta")
    sources = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    queue = compile_subject(kernel_dir / "compiler-rebuilt-2", QUEUE.read_bytes(), output / "queue", QUEUE_NAMES)
    protocol, adapter = compile_protocol(core, output / "protocol")
    cases = [("native", queue, protocol, adapter, None, "exact")]
    if not args.smoke:
        refusals = (("rx-address", "RX_ADDRESS"), ("rx-length", "RX_LENGTH"),
                    ("rx-eop", "RX_EOP"), ("rx-error", "RX_ERROR"),
                    ("rx-owner", "RX_OWNER"), ("geometry", "GEOMETRY"),
                    ("tx-address", "TX_ADDRESS"), ("tx-status", "TX_STATUS"),
                    ("tx-head", "TX_HEAD"), ("tx-tail", "TX_TAIL"),
                    ("tx-length", "TX_LENGTH"), ("tx-command", "TX_COMMAND"))
        for name, macro in refusals:
            kind = "tx-refusal" if name.startswith("tx-") else "rx-refusal"
            cases.append((name + "-refusal", queue, protocol, adapter, "NET_SPLIT_BAD_" + macro, kind))
        for name, (source, marker) in queue_mutations(QUEUE.read_bytes()).items():
            subject = compile_subject(kernel_dir / "compiler-rebuilt-2", source,
                                      output / (name + "-subject"), QUEUE_NAMES)
            cases.append((name, subject, protocol, adapter, None, "failure:" + marker))
        for name, replacements in protocol_mutations().items():
            subjects, view = compile_protocol(core, output / (name + "-subjects"), replacements)
            cases.append((name, queue, subjects, view, None, "wire-mismatch"))
    receipt = {"schema": "heptakernel.native-e1000-ipv6.v1", "status": "FAIL",
               "smoke_only": args.smoke, "compiler": compiler_receipt,
               "core_compiler_sha256": CORE_SHA, "source_sha256": sources,
               "inherited_sources": inherited_sources(), "cases": [],
               "frames_per_positive": FRAMES, "replies_per_positive": PAIRS + 1,
               "invalid_frames_per_positive": PAIRS, "all_target_code_hia": False,
               "non_HIA_view_adapter": "fixed +14 pointer / -14 length and status sequencing",
               "interrupt_driven": False, "ndp": False, "general_sockets": False,
               "physical_hardware_qualified": False, "full_linux_acceptance": "HOLD",
               "tipg_readback_and_wire_timing_qualified": False,
               "host_deadline_seconds": 25, "qemu_rx_startup_delay_ms": 1000,
               "qemu": run([args.qemu, "--version"]).decode().splitlines()[0]}
    try:
        for name, q, protocol_subjects, view, macro, kind in cases:
            directory = output / name
            image, binding = build_image(directory, q, protocol_subjects, view, macro)
            for machine in ("pc", "q35"):
                row = {"case": name, "kind": kind, **binding, "status": "FAIL"}
                receipt["cases"].append(row)
                row.update(run_peer(args.qemu, image, machine, directory, single=kind.endswith("refusal")))
                assert not row["timed_out"], (name, machine, "timeout is not evidence")
                assert row["truncated_wire_bytes"] == 0
                if kind == "exact":
                    assert row["exit"] == 33 and row["serial"][9:] == "R." + "d." * PAIRS + "P", (name, machine, row["exit"], row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["received_frames"] == row["expected_frames"] == row["matching_frames"] == PAIRS + 1
                    row["invalid_no_reply_confirmed_by_following_valid_fences"] = PAIRS
                    row["RX_wraps"] = FRAMES // 16
                    row["TX_wraps"] = (PAIRS + 1) // 16
                    row["different_RX_TX_indices_exercised"] = True
                elif kind.endswith("refusal"):
                    assert (row["exit"], row["serial"][9:]) == (33, "RJ"), (name, machine, row["exit"], row["serial"])
                    assert row["fully_sent_frames"] == 1
                    expected_count = 1 if kind == "tx-refusal" else 0
                    assert row["received_frames"] == row["matching_frames"] == expected_count
                elif kind == "wire-mismatch":
                    assert row["exit"] == 33 and row["serial"].endswith("P")
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["received_frames"] >= PAIRS + 1
                    assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                elif kind.startswith("failure:"):
                    marker = kind.split(":", 1)[1]
                    assert row["exit"] == 35 and row["serial"].endswith(marker), (name, machine, row["exit"], row["serial"])
                    assert "FX" not in row["serial"], "an unrelated CPU fault is not mutation evidence"
                else:
                    raise AssertionError(kind)
                row["status"] = "PASS"
                print(name, machine, "PASS", row["fully_sent_frames"], row["received_frames"], flush=True)
        for name, digest in sources.items():
            assert sha((ROOT / name).read_bytes()) == digest, "source changed: " + name
        assert sha(core.read_bytes()) == CORE_SHA
        assert validate_compiler(kernel_dir) == compiler_receipt
        receipt["compiler_inputs_reread_unchanged"] = True
        receipt["status"] = "PASS"
    finally:
        (output / "report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
