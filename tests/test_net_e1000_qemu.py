#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native queue bytes to an actual NIC and an independent socket peer."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import secrets
import selectors
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

QUEUE = ROOT / "src/net_e1000_queue.hepta"
ECHO = ROOT / "src/net_ethernet_echo.hepta"
BOOT = ROOT / "tests/fixtures/net_e1000.S"
LINKER = ROOT / "tests/fixtures/net_e1000.ld"
CORE_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
FRAMES = 40


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def run(argv, **kwargs):
    return subprocess.run([str(x) for x in argv], check=True,
                          capture_output=True, timeout=40, **kwargs).stdout


def section(path, output):
    original = path.read_bytes()
    run(["objcopy", "-O", "binary", "--only-section=.text", path, output])
    assert path.read_bytes() == original, "inspection changed the subject"
    return output.read_bytes()


def symbol(path, name):
    matches = [int(row[0], 16) for line in run(["nm", "-n", path]).decode().splitlines()
               if len(row := line.split()) >= 3 and row[-1] == name]
    assert len(matches) == 1, (path, name, matches)
    return matches[0]


def compile_subject(compiler, source, directory, names):
    directory.mkdir(parents=True)
    (directory / "source.hepta").write_bytes(source)
    raw = run([compiler], input=source, env={"PATH": ""})
    assert raw == run([compiler], input=source, env={"PATH": ""})
    obj, linked = directory / "native.o", directory / "linked.o"
    obj.write_bytes(raw)
    assert not run(["nm", "-u", obj]).strip()
    machine = section(obj, directory / "native.text")
    rename = directory / "rename.txt"
    rename.write_text("".join(f"{old} {new}\n" for old, new in names.items()))
    run(["objcopy", "--redefine-syms=" + str(rename), obj, linked])
    assert section(linked, directory / "linked.text") == machine
    assert obj.read_bytes() == raw
    first = next(iter(names))
    return {"path": linked, "text": machine, "anchor": names[first],
            "offset": symbol(obj, first), "source_sha256": sha(source),
            "object_sha256": sha(raw), "text_sha256": sha(machine)}


def build_image(directory, queue, echo, macro=None):
    directory.mkdir(parents=True)
    observer, elf, image = (directory / n for n in ("observer.o", "guest.elf", "guest32.elf"))
    flags = ["-D" + macro] if macro else []
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags,
         "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", observer])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", elf, observer, queue["path"], echo["path"]])
    run(["objcopy", "-O", "elf32-i386", elf, image])
    text64 = section(elf, directory / "elf.text")
    text32 = section(image, directory / "image.text")
    assert text64 == text32
    rows = [r for line in run(["objdump", "-h", elf]).decode().splitlines()
            if len(r := line.split()) >= 6 and r[1] == ".text"]
    assert len(rows) == 1
    address = int(rows[0][3], 16)
    bindings = []
    for subject in (queue, echo):
        offset = symbol(elf, subject["anchor"]) - address - subject["offset"]
        assert offset >= 0
        assert text64[offset:offset + len(subject["text"])] == subject["text"]
        bindings.append({"source_sha256": subject["source_sha256"],
                         "object_sha256": subject["object_sha256"],
                         "text_sha256": subject["text_sha256"],
                         "text_offset": offset, "text_bytes": len(subject["text"])})
    return image, {"image_sha256": sha(image.read_bytes()),
                   "elf_sha256": sha(elf.read_bytes()), "native_text": bindings}


def packet(rng, index):
    lengths = (60, 61, 62, 63, 64, 127, 128, 129, 255, 512, 1023, 1514, 1518)
    n = lengths[index % len(lengths)]
    header = bytes.fromhex("52540012345602000000000188b5")
    return header + struct.pack("!I", index) + rng.randbytes(n - 18)


def response(frame):
    return frame[6:12] + frame[:6] + frame[12:]


def replace_once(source, old, new):
    assert source.count(old) == 1, old
    result = source.replace(old, new)
    assert result != source
    return result


def negative_subjects(kernel, core, queue_source, echo_source, output, queue_names, queue, echo):
    cases = []
    deletes = (
        ("no-rx-enable", b'  w16:u64 = call(base,o16,v16) {"function":"write_reg"}\n', b'  w16:u64 = const() {"value":0}\n', "failure:FE"),
        ("no-tx-doorbell", b'  b6_w2:u64 = call(b6_base,b6_tail_at,b6_next32) {"function":"write_reg"}\n', b'  b6_w2:u64 = const() {"value":0}\n', "failure:FT"),
        ("no-rx-tail", b'  b8_w2:u64 = call(b8_base,b8_tail_at,b8_next) {"function":"write_reg"}\n', b'  b8_w2:u64 = const() {"value":0}\n', "failure:FC"),
        ("no-rx-status-clear", b'  b8_w1:u64 = call(b8_descriptor,b8_status_at,b8_zero) {"function":"write_reg"}\n', b'  b8_w1:u64 = const() {"value":0}\n', "failure:FC"),
    )
    for name, old, new, kind in deletes:
        source = replace_once(queue_source, old, new)
        subject = compile_subject(kernel, source, output / (name + "-subject"), queue_names)
        cases.append((name, subject, echo, None, kind))
    no_swap = replace_once(echo_source, b'b6_six:usize = const() {"value":6}', b'b6_six:usize = const() {"value":0}')
    no_swap = replace_once(no_swap, b'b8_six:usize = const() {"value":6}', b'b8_six:usize = const() {"value":0}')
    corrupt = replace_once(echo_source, b'  _ = buffer.store(b9_b,b9_to,b9_byte)\n',
        b'  mutation_header:usize = const() {"value":14}\n'
        b'  mutation_payload:bool = compare.ge(b9_to,mutation_header)\n'
        b'  mutation_one:u8 = const() {"value":1}\n'
        b'  mutation_wrong:u8 = bit.xor(b9_byte,mutation_one)\n'
        b'  mutation_byte:u8 = select(mutation_payload,mutation_wrong,b9_byte)\n'
        b'  _ = buffer.store(b9_b,b9_to,mutation_byte)\n')
    for name, source in (("echo-no-mac-swap", no_swap), ("echo-corrupt-payload", corrupt)):
        subject = compile_subject(core, source, output / (name + "-subject"), {"f0": "net_echo"})
        cases.append((name, queue, subject, None, "wire-mismatch"))
    return cases


def run_peer(qemu, image, machine, directory, *, refusal=False):
    peer, device = socket.socketpair()
    peer.setblocking(False)
    stdout = bytearray()
    incoming = bytearray()
    pending = bytearray()
    inputs, records = [], []
    sent = 0
    ready = False
    seed = None
    rng = None
    timed_out = False
    command = [qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
               "-m", "64M", "-accel", "tcg", "-nodefaults", "-display", "none",
               "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
               "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
               "-netdev", f"socket,id=n0,fd={device.fileno()}",
               "-device", "e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=",
               "-kernel", str(image)]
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
            assert rng is not None and not pending
            frame = packet(rng, len(inputs))
            inputs.append(frame)
            pending.extend(struct.pack("!I", len(frame)) + frame)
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
                            rng = random.Random(int.from_bytes(seed, "big"))
                            enqueue()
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
                            frame = bytes(incoming[4:4 + length])
                            del incoming[:4 + length]
                            index = len(records)
                            expected = response(inputs[index]) if index < len(inputs) else b""
                            records.append({"index": index, "received_bytes": length,
                                            "input_hex": inputs[index].hex() if index < len(inputs) else None,
                                            "output_hex": frame.hex(), "matches": frame == expected,
                                            "expected_sha256": sha(expected), "observed_sha256": sha(frame)})
                            if not refusal and len(inputs) < FRAMES:
                                enqueue()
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
    return {"machine": machine, "command": command, "exit": code,
            "seconds": time.monotonic() - start, "timed_out": timed_out,
            "serial": stdout.decode("ascii", errors="replace"),
            "tipg_readback": int(stdout[1:9], 16) if stdout[:1] == b"I" and len(stdout) >= 10 else None,
            "stderr": err_path.read_text(errors="replace"),
            "seed_after_guest_ready": seed.hex() if seed is not None else None,
            "queued_frames": len(inputs), "fully_sent_frames": sent,
            "received_frames": len(records), "matching_frames": sum(r["matches"] for r in records),
            "truncated_wire_bytes": len(incoming), "frames": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true", help="only execute the two positive boards")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    kernel_dir = args.compiler_dir.resolve()
    core = args.core_compiler.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    compiler_receipt = validate_compiler(kernel_dir)
    sources = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (QUEUE, ECHO, BOOT, LINKER, Path(__file__).resolve(), ROOT / "tools/net_e1000.mk")}
    queue_bytes, echo_bytes = QUEUE.read_bytes(), ECHO.read_bytes()
    queue_names = {"f0": "net_init", "f1": "net_poll", "f2": "net_submit", "f3": "net_recycle"}
    queue = compile_subject(kernel_dir / "compiler-rebuilt-2", queue_bytes,
                            output / "queue", queue_names)
    echo = compile_subject(core, echo_bytes, output / "echo", {"f0": "net_echo"})
    cases = [("native", queue, echo, None, "exact")]
    if not args.smoke:
        for name, macro in (("rx-address-refusal", "NET_BAD_RX_ADDRESS"),
                            ("rx-length-refusal", "NET_BAD_RX_LENGTH"),
                            ("rx-eop-refusal", "NET_BAD_RX_EOP"),
                            ("rx-error-refusal", "NET_BAD_RX_ERROR"),
                            ("geometry-refusal", "NET_BAD_GEOMETRY")):
            cases.append((name, queue, echo, macro, "refusal"))
        cases.extend(negative_subjects(kernel_dir / "compiler-rebuilt-2", core, queue_bytes, echo_bytes, output, queue_names, queue, echo))
    receipt = {"schema": "heptakernel.native-e1000-dma.v1", "status": "FAIL",
               "smoke_only": args.smoke, "compiler": compiler_receipt,
               "core_compiler_sha256": CORE_SHA, "source_sha256": sources,
               "frames_per_positive": FRAMES, "cases": [],
               "full_linux_acceptance": "HOLD", "physical_hardware_qualified": False,
               "interrupt_driven": False, "iommu_isolation": False,
               "all_target_code_hia": False,
               "tipg_readback_and_wire_timing_qualified": False,
               "host_deadline_seconds": 25,
               "qemu_rx_startup_delay_ms": 1000,
               "qemu": run([args.qemu, "--version"]).decode().splitlines()[0]}
    try:
        for name, q, e, macro, kind in cases:
            directory = output / name
            image, binding = build_image(directory, q, e, macro)
            for machine in ("pc", "q35"):
                row = {"case": name, "kind": kind, **binding, "status": "FAIL"}
                receipt["cases"].append(row)
                row.update(run_peer(args.qemu, image, machine, directory, refusal=kind == "refusal"))
                assert not row["timed_out"], row["case"] + " timed out"
                assert row["truncated_wire_bytes"] == 0
                if kind == "exact":
                    assert row["exit"] == 33 and row["serial"][9:] == "R" + "." * FRAMES + "P", (name, machine, row["exit"], row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["received_frames"] == row["matching_frames"] == FRAMES
                elif kind == "refusal":
                    assert (row["exit"], row["serial"][9:]) == (33, "RJ"), (name, machine, row["exit"], row["serial"])
                    assert row["fully_sent_frames"] == 1 and row["received_frames"] == 0
                elif kind == "wire-mismatch":
                    assert row["exit"] == 33 and row["serial"][9:] == "R" + "." * FRAMES + "P"
                    assert row["fully_sent_frames"] == row["received_frames"] == FRAMES
                    assert row["matching_frames"] == 0
                elif kind.startswith("failure:"):
                    marker = kind.split(":", 1)[1]
                    assert row["exit"] == 35 and row["serial"].endswith(marker), (name, machine, row["exit"], row["serial"])
                    assert "FX" not in row["serial"], "an unrelated CPU fault is not a valid mutation observation"
                else:
                    raise AssertionError("unrecognized case kind")
                row["status"] = "PASS"
                print(name, machine, "PASS", row["received_frames"], flush=True)
        for name, digest in sources.items():
            assert sha((ROOT / name).read_bytes()) == digest, "source changed during execution: " + name
        assert sha(core.read_bytes()) == CORE_SHA, "Core compiler changed during execution"
        assert validate_compiler(kernel_dir) == compiler_receipt, "kernel compiler receipt changed during execution"
        receipt["compiler_inputs_reread_unchanged"] = True
        receipt["status"] = "PASS"
    finally:
        (output / "report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
