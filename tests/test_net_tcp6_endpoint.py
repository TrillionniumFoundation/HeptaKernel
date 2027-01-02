#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seven-protocol HIA dispatch with persistent TCP ownership and real NIC I/O."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import random
import re
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import test_net_tcp6 as host
import test_net_tcp6_qemu as tcp_device
import test_net_endpoint as legacy
import test_net_udp6_atomic as atomic
import test_net_ndp_qemu as ndp_device
from test_net_ipv6_qemu import run_peer
from net_ipv6_support import (ROOT, BAD, CORE_SHA, BOOT, LINKER, QUEUE, QUEUE_NAMES,
    sha, run, section, symbol, compile_subject, bind_text, validate_compiler)
SOURCE = ROOT / "src/net_ethernet_tcp6_endpoint.hepta"

def inherited():
    owner = host.SOURCE.read_bytes().split(b"\n", 1)[1]
    old = legacy.SOURCE.read_bytes().split(b"\n", 1)[1]
    old = old.replace(b"fn ethernet_endpoint(", b"fn tcp6_stateless_dispatch(", 1)
    pattern = rb'(?m)^(  \w+:bool = )compare.eq\((\w*extra),(\w+)\)$'
    internal, count = re.subn(pattern, rb'\1const() {"value":true}', old)
    assert count == 6 and SOURCE.read_bytes().endswith(owner + internal)
    return dict(standalone_owner_body_preserved=True, stateless_internal_aux_gates_changed=count,
        public_stateless_source_sha256=sha(legacy.SOURCE.read_bytes()),
        standalone_owner_source_sha256=sha(host.SOURCE.read_bytes()),
        public_protocol_units=legacy.inherited_units())

def model(frame, capacity, state):
    if len(state) != 640: return BAD, b"", state
    if not frame: return tcp.model(frame, capacity, state)
    if not tcp.valid_state(state): return BAD, b"", state
    if len(frame) >= 21 and frame[12:14] == b"\x86\xdd" and frame[20] == 6:
        return tcp.model(frame, capacity, state)
    result, wire = legacy.oracle(frame, capacity)
    return result, wire or b"", state

def check(fn, frame, state, capacity=2048):
    wanted, wire, after = model(frame, capacity, state)
    guard = b"\x96" * 32
    inputs = guard + frame + guard
    original = guard + state + guard
    p, o, s = (C.create_string_buffer(value) for value in
        (inputs, guard + b"\xa5" * capacity + guard, original))
    got = fn(C.addressof(p) + 32, len(frame), C.addressof(o) + 32, capacity,
             C.addressof(s) + 32, len(state))
    assert got == wanted, ("status", got, wanted)
    assert p.raw[:-1] == inputs
    assert o.raw[:-1] == guard + wire + b"\xa5" * (capacity - len(wire)) + guard
    assert s.raw[:-1] == guard + after + guard, "owner record changed incorrectly"
    return after

def stateless_frames(rng, index):
    dad = bool(index & 1)
    frames = [
        ("arp", legacy.arp.packet(rng, index, broadcast=True)),
        ("udp4", legacy.udp.packet(rng, index, 17)),
        ("icmp4", legacy.icmp4.packet(rng, index, 17)),
        ("icmp6", legacy.ipv6.packet(rng, index, 17)),
        ("ndp", legacy.ndp.packet(rng, index, dad=dad, slla=not dad)),
        ("udp6", legacy.udp6.packet(rng, index, 17, trailing=1 + index % 7)),
        ("udp6-atomic", atomic.packet(rng, index, 17, reserved=255, flags=6,
                                     trailing=1 + index % 7))]
    result = []
    for name, frame in frames:
        assert legacy.oracle(frame, 2048)[0] != BAD
        bad = bytearray(frame); bad[12:14] = b"\x88\xcc"
        assert legacy.oracle(bytes(bad), 2048)[0] == BAD
        result.extend(((name + "-refused", bytes(bad)), (name, frame)))
    return result

def traffic(rng):
    base = tcp_device.traffic(rng)
    state = tcp.model(b"", 2048, tcp.fresh(tcp_device.ISS))[2]
    result = dict(plan=[], states=[], replies={}, results=[], protocols=[], initial=state)
    def append(protocol, frame):
        nonlocal state
        value, reply, state = model(frame, 2048, state)
        result["plan"].append(("valid" if value not in (BAD, 0) else "refused" if value == BAD else "consumed", frame))
        result["states"].append(state); result["results"].append(value)
        result["protocols"].append(protocol)
        if frame in result["replies"]: assert result["replies"][frame] == (value, reply)
        result["replies"][frame] = (value, reply)
    def batch():
        for protocol, frame in stateless_frames(rng, len(result["plan"])): append(protocol, frame)
    batch()
    phase = state[4]
    for index, (_, frame) in enumerate(base["plan"]):
        append("tcp6", frame)
        if state[4] != phase or index % 31 == 30:
            phase = state[4]; batch()
    assert state[4] == tcp.CLOSED
    return result

FRAME_COUNT = len(traffic(random.Random(0))["plan"])

def mixed_host(fn):
    plan = traffic(random.Random(0x7a20261207))
    state = check(fn, b"", tcp.fresh(tcp_device.ISS))
    phases, busy, counts = set(), 0, {}
    for protocol, (_, frame) in zip(plan["protocols"], plan["plan"]):
        before = state
        state = check(fn, frame, state)
        counts[protocol] = counts.get(protocol, 0) + 1
        if protocol != "tcp6":
            assert state == before
            phases.add(state[4]); busy += bool(tcp.get(state, 64, 2))
    assert phases == set(range(5)) and busy > 0
    frame = stateless_frames(random.Random(4), 1)[1][1]
    for where, value in ((34, 1), (40, 255)):
        bad = bytearray(state); bad[where] = value
        assert model(frame, 2048, bytes(bad))[0] == BAD
        check(fn, frame, bytes(bad))
    for where, size in ((34, 6), (40, 16)):
        bad = bytearray(state); bad[where:where + size] = bytes(size)
        assert model(frame, 2048, bytes(bad))[0] == BAD
        check(fn, frame, bytes(bad))
    for address in (tcp.IP, bytes(15) + b"\x01"):
        bad = bytearray(state); bad[40:56] = address
        assert model(frame, 2048, bytes(bad))[0] == BAD
        check(fn, frame, bytes(bad))
    return dict(inputs=len(plan["plan"]), native_initializations=1,
        invalid_peer_record_cases=6, protocol_counts=counts,
        stateless_owner_phases=sorted(phases), stateless_calls_while_queue_retained=busy)

def mutations(source):
    result = host.mutations(source)
    first, rest = source.split(b"fn tc_bound_peer(", 1)
    before = b'const() {"value":6}'
    assert first.count(before) == 1
    result["misroute-tcp6"] = first.replace(before, b'const() {"value":250}') + b"fn tc_bound_peer(" + rest
    anchor = b'  ret(v28)\nblock bad()'
    assert first.count(anchor) == 1
    corruption = b'''  owner_clobber_at:usize = const() {"value":20}
  owner_clobber_value:u8 = const() {"value":1}
  _ = buffer.store(b8_state,owner_clobber_at,owner_clobber_value)
  ret(v28)
block bad()'''
    result["stateless-clobbers-tcp-owner"] = first.replace(anchor, corruption) + b"fn tc_bound_peer(" + rest
    arp_start = source.index(b"fn ethernet_arp_reply(")
    at = source.index(b'  start_empty:bool = const() {"value":true}', arp_start)
    old = b'  start_empty:bool = const() {"value":true}'
    replacement = b'  start_empty:bool = compare.eq(start_extra,start_zero)'
    result["restore-internal-empty-aux-gate"] = source[:at] + source[at:].replace(old, replacement, 1)
    return result

def build(directory, queue, pci, mcast, owner):
    directory.mkdir(parents=True, exist_ok=False)
    boot, adapter, elf, image = (directory / name for name in ("boot.o", "adapter.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DHEPTAKERNEL_NATIVE_E1000_PCI",
         "-DHEPTAKERNEL_NATIVE_NDP_MCAST", "-DNET_PROTOCOL_ENTRY=net_tcp6_entry", "-DNET_MIN_REPLY=60",
         "-DNET_FRAME_COUNT=" + str(FRAME_COUNT), BOOT, "-o", boot])
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_TCP6_ISS=" + str(tcp_device.ISS), tcp_device.ADAPTER, "-o", adapter])
    objects = [boot, adapter]
    for name, source in (("pci", ndp_device.PCI_OBSERVER), ("mcast", ndp_device.MCAST_OBSERVER)):
        obj = directory / (name + "-observer.o")
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", obj]); objects.append(obj)
    assert not re.search(r"\bout\s+%[a-z]+,\(?%dx\)?", run(["objdump", "-d", boot]).decode())
    subjects = [queue, pci, mcast, owner]
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, *objects, *(s["path"] for s in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    state_at = symbol(elf, "tcp_state")
    assert state_at % 16 == 0 and 0x100000 <= state_at < 0x400000 - 656
    return image, dict(image_sha256=sha(image.read_bytes()), elf_sha256=sha(elf.read_bytes()),
        observer_objects={p.name:sha(p.read_bytes()) for p in objects},
        native_text=bind_text(elf, subjects, directory), owner_record_address=state_at)

def execute(qemu, image, machine):
    directory = image.parent
    retained = {}
    def factory(rng):
        retained.update(traffic(rng)); return retained["plan"]
    def oracle(frame, capacity):
        assert capacity == 2048
        return retained["replies"][frame]
    paths = {name:directory / (machine + "." + name + ".bin") for name in ("owner", "pci", "mcast")}
    extra = []
    for name, port in (("owner", "0xe8"), ("pci", "0xea"), ("mcast", "0xeb")):
        extra += ["-chardev", "file,id=" + name + ",path=" + str(paths[name]),
                  "-device", "isa-debugcon,iobase=" + port + ",chardev=" + name]
    row = run_peer(qemu, image, machine, directory, traffic_factory=factory, response_oracle=oracle, extra_args=extra)
    assert not row["timed_out"] and row["exit"] == 33, (machine, row["serial"], row["stderr"])
    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAME_COUNT and not row["truncated_wire_bytes"]
    raw = paths["owner"].read_bytes()
    assert len(raw) == (FRAME_COUNT + 1) * 676
    observations = []
    for index, (wanted, state) in enumerate(zip([0] + retained["results"], [retained["initial"]] + retained["states"])):
        record = raw[index * 676:(index + 1) * 676]
        assert record[4:20] == b"\x96" * 16 and record[660:] == b"\x69" * 16
        actual = struct.unpack_from("<I", record)[0]
        observations.append(dict(index=index, protocol="init" if index == 0 else retained["protocols"][index - 1],
            expected_result=wanted, actual_result=actual, result_matches=actual == wanted,
            expected_state_hex=state.hex(), actual_state_hex=record[20:660].hex(), state_matches=state == record[20:660]))
    row.update(owner_records=observations, owner_raw_sha256=sha(raw),
        owner_matching_records=sum(o["result_matches"] and o["state_matches"] for o in observations),
        pci=tcp_device.pci_test.observe(paths["pci"], 0), multicast=ndp_device.observe_mcast(paths["mcast"]),
        RX_wraps=FRAME_COUNT // 16, TX_wraps=row["received_frames"] // 16)
    assert row["pci"]["mismatches"] == 0 and len(row["pci"]["calls"]) == 10
    assert row["multicast"]["calls"] == 6 and row["multicast"]["all_match"]
    return row

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", required=True, type=Path)
    ap.add_argument("--kernel-compiler-dir", type=Path)
    ap.add_argument("--qemu")
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    core, output = args.compiler.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    dependencies = (SOURCE, tcp_device.ADAPTER, BOOT, LINKER, QUEUE, ndp_device.PCI,
                    ndp_device.PCI_OBSERVER, ndp_device.MCAST, ndp_device.MCAST_OBSERVER,
                    ROOT / "tools/net_tcp6_endpoint.mk", ROOT / ".github/workflows/net-tcp6-endpoint.yml")
    frozen = host.frozen_inputs(dependencies)
    source = SOURCE.read_bytes()
    report = dict(schema="heptakernel.native-tcp6-composed-endpoint.v1", status="FAIL",
        full_linux_acceptance="HOLD", inputs=frozen, inherited=inherited(), mutants={}, device_cases=[])
    try:
        fn, identity = host.load(core, source, output / "native-host")
        report["host"] = dict(identity=identity, tcp_calls=host.campaign(fn),
            protected_page_calls=host.protected_pages(fn), mixed=mixed_host(fn))
        state = C.create_string_buffer(b"A" * 16 + tcp.model(b"", 586, tcp.fresh(123))[2] + b"B" * 16)
        def proxy(p, n, o, cap, extra, extra_len):
            if extra_len: return fn(p, n, o, cap, extra, extra_len)
            before = state.raw
            value = fn(p, n, o, cap, C.addressof(state) + 16, 640)
            assert state.raw == before
            return value
        report["host"]["stateless_with_live_context"] = legacy.campaign(proxy)
        report["host"]["atomic_with_live_context"] = atomic.campaign(proxy)
        controls = mutations(source)
        owner_controls = set(host.mutations(source))
        for name, altered in controls.items():
            mutant, bound = host.load(core, altered, output / (name + "-host"))
            assert bound["native_text"][0]["text_sha256"] != identity["native_text"][0]["text_sha256"]
            try:
                if name in owner_controls: host.campaign(mutant)
                mixed_host(mutant)
            except AssertionError as error:
                report["mutants"][name] = dict(identity=bound, detected=str(error)[:400])
            else: raise AssertionError("undetected compiled control: " + name)
        if args.qemu:
            assert args.kernel_compiler_dir is not None
            kernel = args.kernel_compiler_dir.resolve()
            report["kernel_compiler"] = validate_compiler(kernel)
            queue = compile_subject(kernel / "compiler-rebuilt-2", QUEUE.read_bytes(), output / "queue", QUEUE_NAMES)
            pci = compile_subject(kernel / "compiler-rebuilt-2", ndp_device.PCI.read_bytes(), output / "pci", {"f0":"native_e1000_pci"})
            mcast = compile_subject(kernel / "compiler-rebuilt-2", ndp_device.MCAST.read_bytes(), output / "mcast", {"f0":"native_ndp_multicast"})
            for name, body in {"native":source, **controls}.items():
                owner = compile_subject(core, body, output / (name + "-device"), {"f0":"net_tcp6_owner"})
                image, binding = build(output / (name + "-image"), queue, pci, mcast, owner)
                for machine in ("pc", "q35"):
                    row = dict(case=name, status="FAIL", **binding)
                    report["device_cases"].append(row)
                    row.update(execute(args.qemu, image, machine))
                    exact = (row["owner_matching_records"] == FRAME_COUNT + 1 and
                             row["received_frames"] == row["matching_frames"] == row["expected_frames"])
                    assert exact if name == "native" else not exact
                    row["status"] = "PASS"
                    print(name, machine, "PASS", FRAME_COUNT, row["received_frames"], row["owner_matching_records"], flush=True)
            assert validate_compiler(kernel) == report["kernel_compiler"]
        assert host.frozen_inputs(dependencies) == frozen and sha(core.read_bytes()) == CORE_SHA
        report["status"] = "PASS"
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

if __name__ == "__main__":
    main()
