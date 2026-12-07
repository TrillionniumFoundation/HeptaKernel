#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real e1000 INTx owns RX/TX completion; the worker sleeps until publication."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (
    ROOT, CORE_SHA, QUEUE, QUEUE_NAMES, LINKER, sha, run, section, symbol,
    compile_subject, bind_text, public_identity,
)
import test_net_endpoint as endpoint
import test_net_udp6_atomic as atomic
from net_irq_peer import run_peer
from test_net_native_pci import observe as observe_pci
from test_net_ndp_qemu import observe_mcast
from test_x86_kernel_rf_pit import hardware_events, compare_frame, REGISTERS
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel_rf import validate_compiler

SOURCE = ROOT / "src/net_e1000_irq_queue.hepta"
WORKER = ROOT / "src/net_e1000_irq_worker.hepta"
BOOT = ROOT / "tests/fixtures/net_e1000_irq.S"
STATE = 0x500000
STATE_BYTES = 65792
DMA = 0x400000
DMA_BYTES = 0x14000
SENTINEL = 0xA5A5A5A5A5A5A5A5
SUBJECTS = {
    "queue": (QUEUE, QUEUE_NAMES),
    "irq": (SOURCE, {"f6": "native_e1000_irq_dispatch", "f7": "native_e1000_irq_setup"}),
    "worker": (WORKER, {"f8": "native_e1000_irq_submit", "f9": "native_e1000_irq_complete"}),
    "raw": (ROOT / "src/x86_native_kernel_rf_irq.hepta", {"f0": "native_kernel_rf_irq"}),
    "idt": (ROOT / "src/x86_idt_activate.hepta", {"f0": "native_idt_activate"}),
    "pci": (ROOT / "src/x86_e1000_pci.hepta", {"f0": "native_e1000_pci"}),
    "multicast": (ROOT / "src/x86_e1000_ndp_multicast.hepta", {"f0": "native_ndp_multicast"}),
    "protocol": (endpoint.SOURCE, {"f0": "net_endpoint"}),
}


def function_bodies(source):
    return {re.match(rb"fn (\w+)", body)[1].decode(): body
            for body in re.findall(rb"fn [\s\S]*?\nend\n", source)}


def inherited_bodies():
    original = function_bodies(QUEUE.read_bytes())
    result = {}
    for path in (SOURCE, WORKER):
        bodies = function_bodies(path.read_bytes())
        retained = sorted(set(bodies) & set(original))
        assert all(bodies[name] == original[name] for name in retained)
        assert len(bodies) <= 16, "locked compiler function bound"
        result[str(path.relative_to(ROOT))] = {
            "function_count": len(bodies), "unchanged_queue_functions": retained,
            "function_sha256": {name: sha(bodies[name]) for name in retained},
        }
    irq = function_bodies(SOURCE.read_bytes())
    worker = function_bodies(WORKER.read_bytes())
    for name in ("irq_load", "irq_store", "irq_admit"):
        assert irq[name] == worker[name], "state admission drift"
    fixture = BOOT.read_text()
    active = fixture.split("frame_loop:\n", 1)[1].split("/* Independent preflight", 1)[0]
    assert not re.search(r"\b(?:net_poll|net_tx_done|net_submit|net_rx_release)\b", active)
    assert "WAIT_PHASE 0,1,rx_wait" in active and "WAIT_PHASE 2,3,tx_wait" in active
    original_peer = (ROOT / "tests/test_net_ipv6_qemu.py").read_text()
    original_peer = original_peer.split("def run_peer(", 1)[1].split("\n\ndef queue_mutations", 1)[0]
    original_peer = "def run_peer(" + original_peer
    inherited_peer = original_peer.replace(
        'device_model="e1000", device_address=3, extra_args=(), before_device_args=()):',
        'device_model="e1000", device_address=3, extra_args=(), before_device_args=(), extra_pass_fds=()):')
    inherited_peer = inherited_peer.replace("pass_fds=(device.fileno(),))",
                                            "pass_fds=(device.fileno(), *extra_pass_fds))")
    assert inherited_peer != original_peer
    assert (ROOT / "tests/net_irq_peer.py").read_text().endswith(inherited_peer + "\n")
    result["peer_inheritance"] = "original sequential peer plus explicit extra inherited descriptors"
    result["endpoint_units"] = endpoint.inherited_units()
    return result


def variants():
    source = SOURCE.read_bytes()
    replacements = {
        "wrong-eoi": (b'master_eoi:u8 = const() {"value":98}',
                      b'master_eoi:u8 = const() {"value":99}'),
        "skipped-icr-clear": (b'icr_offset:u64 = const() {"value":192}',
                              b'icr_offset:u64 = const() {"value":200}'),
        "masked-ims": (b'interrupts:u32 = const() {"value":129}',
                       b'interrupts:u32 = const() {"value":0}'),
    }
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1, name
        result[name] = source.replace(old, new)
    return result


def protocol_family(frame):
    if frame[12:14] == b"\x08\x06":
        return "arp"
    if frame[12:14] == b"\x08\x00":
        return {1: "icmp4", 17: "udp"}.get(frame[23], "other")
    if frame[12:14] == b"\x86\xdd":
        if frame[20] == 17 or (frame[20] == 44 and frame[54] == 17):
            return "udp6"
        return "ndp" if frame[54] == 135 else "icmp6"
    return "other"


def traffic(rng, frames):
    plan = endpoint.traffic(rng)[:frames]
    udp6_sequence = 0
    for index, (kind, frame) in enumerate(plan):
        if kind != "valid" or protocol_family(frame) != "udp6":
            continue
        sequence = udp6_sequence
        udp6_sequence += 1
        if sequence % 4 == 3:
            continue
        assert index > 0 and plan[index - 1][0] != "valid"
        # Keep ordinary UDP6 in the mixed stream as well. The inserted atomic
        # cases use real extension bytes and independent existing wire oracles.
        if len(frame) + 8 <= 1514:
            valid = atomic.fragment(frame, identification=rng.randrange(1 << 32),
                                    reserved=rng.randrange(256), flags=2 * (sequence % 4))
        else:
            valid = atomic.packet(rng, index, atomic.MAX_PAYLOAD,
                                  reserved=rng.randrange(256), flags=2 * (sequence % 4))
        defect = atomic.EXTRA_BAD[sequence % len(atomic.EXTRA_BAD)]
        plan[index - 1] = ("atomic-" + defect, atomic.corrupt(valid, defect))
        plan[index] = ("valid", valid)
    for kind, frame in plan:
        assert (endpoint.oracle(frame, 2048)[1] is not None) == (kind == "valid"), kind
    return plan


def build(directory, subjects, frames, masked=False):
    directory.mkdir()
    observer_objects = []
    for name, path in (("observer", BOOT),
                       ("pci-observer", ROOT / "tests/fixtures/net_native_pci_observer.S"),
                       ("mcast-observer", ROOT / "tests/fixtures/net_ndp_multicast_observer.S")):
        obj = directory / (name + ".o")
        flags = ["-DNET_FRAME_COUNT=" + str(frames)]
        if masked:
            flags.append("-DNET_IRQ_MASKED")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, path, "-o", obj])
        observer_objects.append(obj)
    assembly = run(["objdump", "-d", observer_objects[0]]).decode()
    assert not re.search(r"\b(?:iretq?|iretl|sysretq?|lidt)\s", assembly), "foreign IRQ return/activation"
    elf, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", elf, *observer_objects, *(s["path"] for s in subjects.values())])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    table = {name: symbol(elf, name) for name in (
        "native_kernel_rf_irq", "native_e1000_irq_dispatch", "stack_top",
        "rx_wait_resume", "tx_wait_resume", "completion_fault", "worker_fault",
    )}
    binding = bind_text(elf, list(subjects.values()), directory)
    return image, {"elf_sha256": sha(elf.read_bytes()), "image_sha256": sha(image.read_bytes()),
                   "native_text": binding, "symbols": table,
                   "observer_sha256": {p.name: sha(p.read_bytes()) for p in observer_objects},
                   "frames": frames, "masked_fixture": masked}


class LostIRQObserver:
    """Read-only host diagnosis followed by an explicit NMI, never timeout=PASS."""
    def __init__(self, connection):
        self.connection = connection
        self.stop = threading.Event()
        self.receipt = {"status": "FAIL", "observations": [], "injected_nmi": False}
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self):
        self.thread.start()

    def finish(self):
        self.stop.set()
        self.thread.join(3)
        assert not self.thread.is_alive(), "QMP observer did not finish"
        return self.receipt

    def run(self):
        connection = self.connection
        deadline = time.monotonic() + 22
        try:
            connection.settimeout(2)
            stream = connection.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline())
            assert "QMP" in greeting
            self.receipt["greeting"] = greeting
            sequence = 0

            def command(execute, arguments=None):
                nonlocal sequence
                sequence += 1
                request = {"execute": execute, "id": sequence}
                if arguments is not None:
                    request["arguments"] = arguments
                stream.write(json.dumps(request).encode() + b"\n")
                while True:
                    response = json.loads(stream.readline())
                    if response.get("id") == sequence:
                        assert "return" in response, response
                        return response["return"]

            def human(text):
                return command("human-monitor-command", {"command-line": text})

            def physical(address, count=1, size="w"):
                response = human(f"xp /{count}{size}x 0x{address:x}")
                values = [int(value, 16) for line in response.splitlines()
                          for value in re.findall(r"0x([0-9a-f]+)", line.split(":", 1)[-1], re.I)]
                assert len(values) == count, (response, count)
                return values, response

            command("qmp_capabilities")
            while not self.stop.is_set():
                assert time.monotonic() < deadline, "no diagnosed DMA completion before deadline"
                status, text = physical(DMA + 12)
                if status[0] & 3 != 3:
                    self.stop.wait(0.01)
                    continue
                registers = human("info registers")
                if not re.search(r"\bHLT=1\b", registers):
                    self.stop.wait(0.01)
                    continue
                phase, phase_text = physical(STATE + 48, 3, "g")
                ims, ims_text = physical(0xF00000D0)
                assert phase == [0, 0, 0], ("worker progressed without IRQ", phase)
                assert ims == [0], ("negative control did not mask IMS", ims)
                self.receipt["observations"].append({
                    "rx_descriptor_status": status[0], "descriptor_response": text,
                    "phase_length_irq_count": phase, "state_response": phase_text,
                    "ims": ims[0], "ims_response": ims_text, "registers": registers,
                    "diagnosis": "external RX DMA completed; CPU halted; no IRQ publication",
                })
                self.receipt["nmi_response"] = command("inject-nmi")
                self.receipt["injected_nmi"] = True
                self.receipt["status"] = "PASS"
                break
            stream.close()
        except Exception as error:
            self.receipt["error"] = repr(error)
        finally:
            connection.close()


def parse_diagnostic(path):
    data = path.read_bytes()
    expected = 5 + 256 + 32 + 128 + 160 + STATE_BYTES + 32 + DMA_BYTES
    assert len(data) == expected and data[:5] == b"EIRQ1", (len(data), expected, data[:20])
    offset = 5

    def words(count):
        nonlocal offset
        result = struct.unpack_from("<" + str(count) + "Q", data, offset)
        offset += 8 * count
        return result

    diagnostic, extra, snapshot, raw = words(32), words(4), words(16), words(20)
    low, state, high = words(2), words(STATE_BYTES // 8), words(2)
    dma = data[offset:]
    assert low == high == (SENTINEL,) * 2, "IRQ state reservation overrun"
    assert len(dma) == DMA_BYTES
    return data, diagnostic, extra, snapshot, raw, state, dma


def inspect(directory, board, kind, binding, peer, qualification, raw_subject, host_observer):
    assert not peer["timed_out"], "timeout is not negative-control evidence"
    assert peer["truncated_wire_bytes"] == 0
    assert len(peer["seed_after_guest_ready"]) == 64
    data, diagnostic, extra, snapshot, raw, state, dma = parse_diagnostic(directory / (board + ".diag.bin"))
    header = state[:32]
    assert header[0] == binding["symbols"]["native_e1000_irq_dispatch"]
    line, base, dma_base = header[1:4]
    assert 8 <= line <= 15 and (base, dma_base) == (0xF0000000, DMA)
    assert header[16] == binding["frames"]
    vector = 32 + line
    trace_path = directory / (board + ".trace.log")
    trace = trace_path.read_text()
    events = hardware_events(trace)
    assert events and diagnostic[20] == events[-1]["vector"]
    compare_frame(diagnostic[:20], events[-1], kind + "/final")
    interrupts = events[:-1]
    assert all(e["vector"] == vector and not e["software"] and e["cpl"] == 0
               and e["rflags"] & 0x200 for e in interrupts), (kind, events)
    assert trace.count(f"Servicing hardware INT=0x{vector:02x}") == len(interrupts)
    assert all(e["rip"] in (binding["symbols"]["rx_wait_resume"], binding["symbols"]["tx_wait_resume"])
               for e in interrupts), "IRQ did not interrupt an explicit sleeping worker"
    assert all(e["registers"]["rsp"] == binding["symbols"]["stack_top"] for e in interrupts)
    pic_before = 4 | ((1 << (line - 8)) << 8)
    assert diagnostic[23:25] == (0xFB, 0xFF ^ (1 << (line - 8)))
    assert extra[2] & (1 << (line - 8)), "INTx route was not configured as level triggered"
    assert extra[3] == 0x80000010, "IRQ-time PCI status access did not preserve CF8"
    count, received, transmitted, completed = header[8:12]
    logs = [state[32 + 16 * i:48 + 16 * i] for i in range(count)]
    assert state[32 + 16 * count:] == (SENTINEL,) * (8192 - 16 * count), "unpublished log changed"
    assert header[29:] == (0, 0, 0)
    protocol_counts = {}
    atomic_valid = atomic_refusals = 0
    if kind == "positive":
        frames = binding["frames"]
        replies = (frames + 1) // 2
        assert peer["exit"] == 33 and peer["serial"][9:] == "R." + "d." * ((frames - 1) // 2) + "P"
        assert peer["fully_sent_frames"] == peer["completed_RX_frames"] == completed == received == frames
        assert peer["received_frames"] == peer["matching_frames"] == transmitted == replies
        assert header[17:19] == (replies, frames - replies)
        for item in peer["inputs"]:
            if item["kind"] == "valid":
                family = protocol_family(bytes.fromhex(item["input_hex"]))
                protocol_counts[family] = protocol_counts.get(family, 0) + 1
                frame = bytes.fromhex(item["input_hex"])
                atomic_valid += int(family == "udp6" and frame[20] == 44)
            else:
                atomic_refusals += int(item["kind"].startswith("atomic-"))
        assert set(protocol_counts) == {"arp", "udp", "icmp4", "icmp6", "ndp", "udp6"}
        assert sum(protocol_counts.values()) == replies
        assert atomic_valid == atomic_refusals and atomic_valid > 0
        assert atomic_valid < protocol_counts["udp6"], "ordinary UDP6 coverage was displaced"
        assert count == len(interrupts) == frames + replies
        assert header[4:7] == (frames % 16, replies % 16, 0)
        assert extra[:2] == (count, count), "GPR-preserving native returns not observed"
        assert diagnostic[21:23] == (0, 0) and diagnostic[25] & 0x80000 == 0
        assert diagnostic[26:28] == (0, 0x81)
        assert events[-1]["rip"] == binding["symbols"]["completion_fault"]
        assert diagnostic[28:32] == (frames % 16, (frames - 1) % 16, replies % 16, replies % 16)
        rx_count = tx_count = 0
        for index, (log, event) in enumerate(zip(logs, interrupts)):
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
                assert tdh == tdt == tx_slot
                assert rip == binding["symbols"]["rx_wait_resume"]
                rx_count += 1
            else:
                assert phase == 2 and cause & 0x81 == 1 and result == 1
                assert tx_desc >> 32 == 1
                assert tdh == tdt == (tx_slot + 1) % 16
                assert rip == binding["symbols"]["tx_wait_resume"]
                tx_count += 1
        assert (rx_count, tx_count) == (frames, replies)
        # The last IRQ observes the still-owned RX descriptor. The subsequent
        # native worker release advances RDT exactly once before final capture.
        assert header[20:24] == (frames % 16, (frames - 2) % 16, replies % 16, replies % 16)
        assert header[24] == binding["symbols"]["stack_top"] - 160
    elif kind == "masked-ims":
        assert host_observer and host_observer["status"] == "PASS" and host_observer["injected_nmi"]
        assert peer["exit"] == 35 and peer["serial"][9:] == "RFR"
        assert count == received == transmitted == completed == len(interrupts) == 0
        assert header[4:8] == (0, 0, 0, 0) and header[17:19] == (0, 0)
        assert extra[:2] == (0, 0) and diagnostic[21:23] == (0, 0)
        assert diagnostic[26] & 0x80 and diagnostic[27] == 0
        assert events[-1]["vector"] == 2 and not events[-1]["software"]
        assert events[-1]["rip"] == binding["symbols"]["rx_wait_resume"]
        assert diagnostic[:15] == snapshot[:15] and diagnostic[18] == snapshot[15]
        assert diagnostic[28:32] == (1, 15, 0, 0)
    else:
        assert kind in ("wrong-eoi", "skipped-icr-clear")
        assert peer["exit"] == 35 and peer["serial"][9:] == "RFR"
        assert len(interrupts) == 1 and count == received == transmitted == completed == 0
        assert header[4:8] == (0, 0, 0, 0) and header[17:19] == (0, 0)
        assert diagnostic[20] == 6 and header[12] & 0x81 == 0x80 and header[13] == 0x81
        expected_rip = (binding["symbols"]["native_kernel_rf_irq"]
                        + qualification["guard_offsets"]["post-frame-null"] - raw_subject["offset"])
        assert events[-1]["rip"] == expected_rip, ("wrong refusal guard", events[-1], expected_rip)
        compare_frame(raw, interrupts[0], kind + "/native-raw-capture")
        assert raw[:15] == snapshot[:15] and raw[18] == snapshot[15]
        assert header[14] == pic_before and extra[:2] == (0, 0)
        assert diagnostic[28:32] == (1, 15, 0, 0)
        if kind == "wrong-eoi":
            assert header[15] == 4 and diagnostic[21:23] == (4, 0)
            assert header[19] & 0x80000 == 0 and diagnostic[25] & 0x80000 == 0
            assert diagnostic[26] == 0
        else:
            assert header[15] == 0 and diagnostic[21:23] == (4, 1 << (line - 8))
            assert header[19] & 0x80000 and diagnostic[25] & 0x80000
            assert diagnostic[26] & 0x80
    if kind != "positive":
        assert peer["fully_sent_frames"] == 1 and peer["completed_RX_frames"] == peer["received_frames"] == 0
        packet = bytes.fromhex(peer["inputs"][0]["input_hex"])
        assert dma[0x2000:0x2000 + len(packet)] == packet, "external frame was not received by DMA"
        assert struct.unpack_from("<I", dma, 12)[0] & 0xFF03 == 3
    pci = observe_pci(directory / (board + ".pci.bin"), 0)
    multicast = observe_mcast(directory / (board + ".mcast.bin"))
    assert pci["mismatches"] == 0 and len(pci["calls"]) == 10
    assert multicast["all_match"] and multicast["calls"] == 6
    return {
        "status": "PASS", "board": board, "kind": kind, "line": line,
        "hardware_irqs": len(interrupts), "published_irqs": count,
        "rx_completions": received, "tx_completions": transmitted,
        "valid_inputs_by_protocol": protocol_counts,
        "atomic_udp6_replies": atomic_valid, "atomic_fragment_refusal_recovery_pairs": atomic_refusals,
        "header": header, "diagnostic": diagnostic, "extra": extra,
        "last_wait_gprs_and_rsp": snapshot, "raw_frame": raw, "logs": logs,
        "hardware_events": events, "pic_eoi_verified": kind == "positive",
        "pci": pci, "multicast": multicast, "host_observer": host_observer,
        "diagnostic_sha256": sha(data), "trace_sha256": sha(trace_path.read_bytes()),
        "dma_sha256": sha(dma),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path,
                        help="actual ELF executable when --qemu names a launcher script")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler_dir = args.compiler_dir.resolve()
    compiler = compiler_dir / "compiler-rebuilt-2"
    core = args.core_compiler.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    binary_paths = {name: Path(shutil.which(name)).resolve()
                    for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")}
    binary_paths["python"] = Path(sys.executable).resolve()
    binary_paths["qemu_launcher"] = Path(shutil.which(args.qemu) or args.qemu).resolve()
    if args.qemu_binary:
        binary_paths["qemu_binary"] = args.qemu_binary.resolve()
    elif binary_paths["qemu_launcher"].read_bytes().startswith(b"\x7fELF"):
        binary_paths["qemu_binary"] = binary_paths["qemu_launcher"]
    else:
        raise AssertionError("a QEMU launcher requires --qemu-binary for execution identity")
    binary_identities = {name: {"path": str(path), "sha256": sha(path.read_bytes()),
                                "bytes": path.stat().st_size}
                         for name, path in binary_paths.items()}
    compiler_receipt = validate_compiler(compiler_dir)
    qualification = json.loads((compiler_dir / "report.json").read_text())["kernel_rf"]
    paths = {BOOT, LINKER, SOURCE, WORKER, Path(__file__).resolve(), *endpoint.UNITS,
             ROOT / "tools/net_e1000_irq.mk"}
    paths.update(source for source, names in SUBJECTS.values())
    paths.update(ROOT / "tests/fixtures" / name for name in (
        "net_native_pci_observer.S", "net_ndp_multicast_observer.S"))
    paths.update(ROOT / "compatibility" / name for name in (
        "hia-kernel-toolchain-lock.json", "hia-kernel-rf-toolchain-lock.json"))
    paths.update(Path(module.__file__).resolve() for module in tuple(sys.modules.values())
                 if getattr(module, "__file__", None) and str(Path(module.__file__).resolve()).startswith(str(ROOT) + "/")
                 and str(module.__file__).endswith(".py"))
    frozen = {}
    for path in sorted(paths):
        relative = path.relative_to(ROOT)
        data = path.read_bytes()
        target = out / "inputs" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        frozen[str(relative)] = sha(data)
    suite = {
        "native-61": ("positive", 61),
        "native-241": ("positive", 241),
        "wrong-eoi": ("wrong-eoi", 61),
        "skipped-icr-clear": ("skipped-icr-clear", 61),
        "masked-ims": ("masked-ims", 61),
    }
    if args.case:
        suite = {name: suite[name] for name in args.case}
    report = {
        "schema": "heptakernel.native-e1000-intx.v1", "status": "FAIL",
        "compiler": compiler_receipt, "core_compiler_sha256": CORE_SHA,
        "source_sha256": frozen, "inheritance": inherited_bodies(),
        "runtime_rx_tx_descriptor_polling": False, "single_frame_in_flight": True,
        "native_irq_entry": "x86_native_kernel_rf_irq.hepta",
        "non_HIA": "bootstrap, explicit sleeping worker/protocol ABI transport, independent diagnostic observer",
        "physical_hardware_qualified": False, "full_linux_acceptance": "HOLD",
        "qemu": run([args.qemu, "--version"]).decode().splitlines()[0],
        "execution_binary_identities": binary_identities,
        "cases": [], "subjects": {},
    }
    try:
        subjects = {}
        for name, (path, names) in SUBJECTS.items():
            subjects[name] = compile_subject(core if name == "protocol" else compiler,
                                            path.read_bytes(), out / ("object-" + name), names)
            report["subjects"][name] = public_identity(subjects[name])
        mutated = variants()
        for name, (kind, frames) in suite.items():
            current = dict(subjects)
            if kind in mutated:
                current["irq"] = compile_subject(compiler, mutated[kind],
                                                out / ("object-" + name), SUBJECTS["irq"][1])
            image, binding = build(out / name, current, frames, kind == "masked-ims")
            for board in ("pc", "q35"):
                row = {"case": name, "board": board, "kind": kind, "status": "FAIL", **binding}
                report["cases"].append(row)
                directory = image.parent
                extra = tuple(argument for tag, port in (("diag", "ec"), ("pci", "ea"), ("mcast", "eb"))
                              for argument in ("-chardev", "file,id=" + tag + ",path=" + str(directory / (board + "." + tag + ".bin")),
                                               "-device", "isa-debugcon,iobase=0x" + port + ",chardev=" + tag))
                extra += ("-d", "int", "-D", str(directory / (board + ".trace.log")))
                lost, qmp_device = None, None
                inherited_fds = ()
                if kind == "masked-ims":
                    qmp_peer, qmp_device = socket.socketpair()
                    inherited_fds = (qmp_device.fileno(),)
                    extra += ("-chardev", "socket,id=qmp,fd=" + str(qmp_device.fileno()),
                              "-mon", "chardev=qmp,mode=control")
                    lost = LostIRQObserver(qmp_peer)
                    lost.start()
                try:
                    peer = run_peer(args.qemu, image, board, directory, single=kind != "positive",
                                    traffic_factory=lambda rng: traffic(rng, frames),
                                    response_oracle=endpoint.oracle, extra_args=extra,
                                    extra_pass_fds=inherited_fds)
                    row["peer"] = peer
                    (directory / (board + ".peer.json")).write_text(json.dumps(peer, indent=2) + "\n")
                finally:
                    if qmp_device:
                        qmp_device.close()
                    host = lost.finish() if lost else None
                    if lost:
                        (directory / (board + ".qmp.json")).write_text(json.dumps(host, indent=2) + "\n")
                row.update(inspect(directory, board, kind, binding, peer, qualification, subjects["raw"], host))
                assert sha(image.read_bytes()) == binding["image_sha256"]
                assert sha((directory / "guest.elf").read_bytes()) == binding["elf_sha256"]
                print(name, board, "PASS", row["hardware_irqs"], flush=True)
        for relative, digest in frozen.items():
            assert sha((ROOT / relative).read_bytes()) == digest, "source changed: " + relative
        assert sha(core.read_bytes()) == CORE_SHA and validate_compiler(compiler_dir) == compiler_receipt
        for name, path in binary_paths.items():
            assert sha(path.read_bytes()) == binary_identities[name]["sha256"], "tool changed: " + name
        report["inputs_reread_unchanged"] = True
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
