#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Coalesced native IRQ/worker ownership against the unchanged real Linux peer."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_net_tcp6_linux_peer as peer
import test_net_tcp6_irq as composed
import test_net_e1000_irq as irq
from net_ipv6_support import ROOT, CORE_SHA, LINKER, BAD, sha, run, section, symbol, compile_subject, bind_text

IRQ = ROOT / "src/net_e1000_coalesced_irq.hepta"
WORKER = ROOT / "src/net_e1000_coalesced_worker.hepta"
OBSERVER = ROOT / "tests/fixtures/net_coalesced_observer.S"
SUBJECTS = {**composed.SUBJECTS,
    "irq": (IRQ, {"f6": "native_e1000_irq_dispatch", "f7": "native_e1000_irq_setup"}),
    "worker": (WORKER, {"f8": "native_e1000_irq_submit", "f9": "native_e1000_irq_complete",
                        "f10": "native_e1000_service"})}
LINUX_IMAGE_SHA = "501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b"
U64 = (1 << 64) - 1


def fixture():
    source = irq.BOOT.read_bytes()
    changes = []
    def replace(old, new):
        nonlocal source
        assert source.count(old) == 1, old
        source = source.replace(old, new)
        changes.append([old.decode(), new.decode()])
    replace(b"    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n",
            b"    cmpb $4,tcp_state+4(%rip)\n    jne frame_loop\n")
    replace(b"    jmp frame_loop\n\n.macro SAVE_GPRS",
            b"    movl $1,burst_active(%rip)\n    jmp frame_loop\n\n.macro SAVE_GPRS")
    replace(b"gpr_snapshot: .skip 128", b".global gpr_snapshot\ngpr_snapshot: .skip 128")
    replace(b".macro WAIT_PHASE pending,wanted,label\n", br""".macro COAL_CALL operation,number
    movq $\number,coal_worker_op(%rip)
    call coal_before
    call \operation
    call coal_after
.endm
.macro WAIT_PHASE pending,wanted,label
""")
    replace(b"\\label\\()_check:\n    cmpq $\\wanted,IRQ_STATE+48\n    je \\label\\()_ready\n",
            b"""\\label\\()_check:
    movl $IRQ_STATE,%edi
    COAL_CALL native_e1000_service,10
    cmpq $\\wanted,%rax
    je \\label\\()_ready
    testq %rax,%rax
    jne fail64
""")
    replace(b"    SAVE_GPRS\n\\label\\()_halt:\n",
            b"""    movq $\\pending,coal_wait_phase(%rip)
    incq coal_wait_id(%rip)
    movq coal_wait_id(%rip),%r10
    SAVE_GPRS
    pushfq
    popq coal_wait_flags(%rip)
    call coal_emit_wait
\\label\\()_halt:
""")
    # Both f8 sites are separately checked instead of an unrestricted replace.
    replace(b"    movq %r14,%rsi\n    call native_e1000_irq_submit\n",
            b"    movq %r14,%rsi\n    COAL_CALL native_e1000_irq_submit,8\n")
    replace(b"    xorl %esi,%esi\n    call native_e1000_irq_submit\n",
            b"    xorl %esi,%esi\n    COAL_CALL native_e1000_irq_submit,8\n")
    replace(b"    call native_e1000_irq_complete\n", b"    COAL_CALL native_e1000_irq_complete,9\n")
    replace(b"/* No queue completion call or descriptor polling occurs between these labels. */",
            b"/* Native bounded service runs with IF clear; only WAIT executes STI/HLT. */")
    return source, changes


def build(directory, core, kernel):
    directory.mkdir()
    subjects = {name: compile_subject(core if name == "protocol" else kernel / "compiler-rebuilt-2",
        source.read_bytes(), directory / ("native-" + name), names)
        for name, (source, names) in SUBJECTS.items()}
    source, changes = fixture()
    derived = directory / "observer-input.S"; derived.write_bytes(source)
    (directory / "fixture-changes.json").write_text(json.dumps(changes, indent=2) + "\n")
    objects = []
    for name, path in (("observer", derived), ("worker-observer", OBSERVER),
                      ("owner-views", peer.device.ADAPTER), ("pci", peer.ndp.PCI_OBSERVER),
                      ("mcast", peer.ndp.MCAST_OBSERVER), ("burst-check", peer.BURST)):
        obj = directory / (name + ".o")
        flags = ["-DNET_FRAME_COUNT=255", "-DNET_BURST_RX", "-DNET_PROTOCOL_ENTRY=net_tcp6_entry",
                 "-DNET_TCP6_ISS=" + str(peer.device.ISS)]
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, path, "-o", obj])
        objects.append(obj)
        assert not re.search(r"\b(?:iretq?|iretl|sysretq?|lidt)\s", run(["objdump", "-d", obj]).decode())
    elf, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, *objects, *(s["path"] for s in subjects.values())])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    symbols = {name: symbol(elf, name) for name in ("native_kernel_rf_irq", "native_e1000_irq_dispatch",
        "native_e1000_service", "stack_top", "rx_wait_resume", "tx_wait_resume", "completion_fault",
        "worker_fault", "tcp_state", "coal_worker_op", "coal_wait_flags")}
    assert symbols["stack_top"] < irq.DMA and symbols["tcp_state"] + 656 < irq.DMA
    return image, dict(image_sha256=sha(image.read_bytes()), elf_sha256=sha(elf.read_bytes()),
        native_text=bind_text(elf, list(subjects.values()), directory), symbols=symbols,
        observer_sha256={p.name: sha(p.read_bytes()) for p in objects},
        observer_source_sha256=sha(source), exact_fixture_transformations=changes)


def worker_records(path):
    data = path.read_bytes(); at = 0; workers = []; waits = []; order = []
    while at < len(data):
        magic = data[at:at+8]
        assert magic in (b"COALW001", b"COALH001"), (at, magic)
        size = 1696 if magic == b"COALW001" else 160
        assert at + size <= len(data), (at, size, len(data))
        record = data[at:at+size]; at += size
        words = list(struct.unpack("<" + "Q" * (size // 8), record))
        if size == 160:
            waits.append(dict(generation=words[1], phase=words[2], flags=words[3], gprs=words[4:]))
            order.append(["wait", len(waits)-1])
        else:
            def snapshot(offset):
                return dict(header=words[offset:offset+32], rx=words[offset+32:offset+64],
                    tx=words[offset+64:offset+96], mmio=words[offset+96:offset+102])
            workers.append(dict(operation=words[1], result=words[2], arg0=words[3], arg1=words[4],
                flags_before=words[5], flags_after=words[6], sequence=words[7],
                before=snapshot(8), after=snapshot(110)))
            order.append(["worker", len(workers)-1])
    return workers, waits, order, sha(data)


def admit_snapshot(snapshot):
    h = snapshot["header"]; ims, ics, rdh, rdt, tdh, tdt = snapshot["mmio"]
    assert h[2:4] == [0xF0000000, irq.DMA] and 8 <= h[1] <= 15
    rx, tx, phase, count, received, transmitted, released = h[4], h[5], h[6], h[8], h[9], h[10], h[11]
    assert 0 <= count <= 512 and 0 <= released <= h[16] <= 255 and h[16] >= 1
    assert (rx, tx) == (released % 16, h[17] % 16) and h[17] + h[18] == released
    assert all(0 <= n < 16 for n in (rdh, rdt, tdh, tdt)) and rdt == (rx - 1) % 16
    assert ims == h[29]
    phases = {0: {(129, 0), (0, 128)}, 1: {(0, 128)},
              2: {(1, 128), (0, 129)}, 3: {(0, 128)}}
    assert (h[29], h[30]) in phases[phase]
    assert received == released + int(phase != 0)
    assert transmitted == h[17] + int(phase == 3)
    assert h[31] <= 32
    for i in range(16):
        assert snapshot["rx"][i*2] == irq.DMA + 0x2000 + 2048*i
        assert snapshot["tx"][i*2] == irq.DMA + 0xA000 + 2048*i
    return h


def inspect_workers(workers, waits, order, statuses, incoming):
    counts = dict(wait=0, rx=0, tx=0, submit=0, drop=0, release=0)
    maximum_dd = 0
    for index, row in enumerate(workers, 1):
        assert row["sequence"] == index and row["arg0"] == irq.STATE
        assert row["flags_before"] & 0x200 == row["flags_after"] & 0x200 == 0
        before, after = row["before"], row["after"]
        b, a = admit_snapshot(before), admit_snapshot(after)
        maximum_dd = max(maximum_dd, sum(bool(before["rx"][i*2+1] & (1 << 32)) for i in range(16)),
                         sum(bool(after["rx"][i*2+1] & (1 << 32)) for i in range(16)))
        assert a[8] == b[8], "worker fabricated a hardware IRQ record"
        changed = {i for i, (x,y) in enumerate(zip(b,a)) if x != y}
        op, value = row["operation"], row["result"]
        if op == 10:
            assert value in (0,1,3)
            for word, (old, new) in enumerate(zip(before["tx"], after["tx"])):
                # Device DMA may publish DD while a TX-only WAIT call executes.
                # The one outstanding status bit is the only permitted change.
                if b[6] == 2 and word == b[5]*2+1:
                    assert new == old or old >> 32 == 0 and new == old | (1 << 32)
                else:
                    assert old == new, "service changed an unowned TX descriptor"
            if value == 0:
                counts["wait"] += 1
                assert a[6] == b[6] in (0,2)
                assert changed <= {12,29,30,31}
                assert (a[29],a[30]) == ((129,0) if a[6] == 0 else (1,128))
            elif value == 1:
                counts["rx"] += 1
                assert b[6] == 0 and a[6] == 1 and a[9] == b[9]+1
                assert changed <= {6,7,9,12,31}
                assert a[7] == len(incoming[b[11]])
                desc = after["rx"][b[4]*2+1]
                assert desc & 65535 == a[7] and (desc >> 32) & 0xFF03 == 3
            else:
                counts["tx"] += 1
                assert (b[6],b[29],b[30]) == (2,0,129) and a[6] == 3
                assert a[10] == b[10]+1 and changed == {6,10,30}
                assert after["tx"][b[5]*2+1] >> 32 == 1
        elif op == 8 and row["arg1"] != 0:
            counts["submit"] += 1
            assert value == 1 and b[6] == 1 and a[6] == 2
            assert changed == {6,29} and a[29:] == [1,128,b[31]]
            assert row["arg1"] == statuses[b[11]] and 60 <= row["arg1"] <= 1518
            desc = after["tx"][b[5]*2+1]
            assert desc & 65535 == row["arg1"] and desc >> 32 in (0,1)
            assert after["mmio"][5] == (b[5]+1) % 16
            assert before["rx"][b[4]*2:b[4]*2+2] == after["rx"][b[4]*2:b[4]*2+2]
        else:
            assert op == 9 or op == 8 and row["arg1"] == 0
            replied = int(op == 9); counts["release" if replied else "drop"] += 1
            assert value == 1 and b[6] == (3 if replied else 1) and a[6] == 0
            assert changed <= {4,5,6,11,17,18}
            assert a[11] == b[11]+1 and a[17] == b[17]+replied and a[18] == b[18]+1-replied
            assert a[4:6] == [(b[4]+1)%16,(b[5]+replied)%16]
            assert after["rx"][b[4]*2+1] == 0 and after["mmio"][3] == b[4]
            assert before["tx"] == after["tx"]
            assert (statuses[b[11]] not in (0,BAD)) == bool(replied)
        # Every completed RX descriptor stays unchanged unless this exact call releases it.
        released_slot = b[4] if op == 9 or op == 8 and row["arg1"] == 0 else None
        for slot in range(16):
            if slot != released_slot and before["rx"][slot*2+1] & (1 << 32):
                assert before["rx"][slot*2:slot*2+2] == after["rx"][slot*2:slot*2+2]
    replies = sum(s not in (0,BAD) for s in statuses)
    assert counts["rx"] == counts["submit"]+counts["drop"] == len(incoming)
    assert counts["tx"] == counts["submit"] == counts["release"] == replies
    assert counts["wait"] == len(waits)
    for i, (kind, index) in enumerate(order):
        if kind == "wait":
            assert i > 0 and order[i-1][0] == "worker"
            preceding = workers[order[i-1][1]]
            assert (preceding["operation"],preceding["result"]) == (10,0)
            assert preceding["after"]["header"][6] == waits[index]["phase"]
    return dict(operations=len(workers), counts=counts, maximum_completed_rx_descriptors=maximum_dd)


def inspect_linux(observations):
    calls = [v for v in observations if v.get("kind") == "syscall"]
    summary = [v for v in observations if v.get("kind") == "summary"]
    assert summary == [dict(kind="summary",status="PASS",rounds=5,echoed_bytes=sum(peer.SIZES),
        eof=True,close=0,socket_implementation="upstream-linux")]
    echoes = [v for v in observations if v.get("kind") == "echo"]
    assert echoes == [dict(kind="echo",round=i,bytes=n,all_bytes_match=True) for i,n in enumerate(peer.SIZES)]
    for name in ("connect","shutdown-write","recvfrom-eof","close-tcp6"):
        matched = [v for v in calls if v["name"] == name]
        assert len(matched) == 1 and matched[0]["result"] == 0, (name, matched)
    assert next(v for v in calls if v["name"] == "recvfrom-eof")["requested"] == 512
    for round, length in enumerate(peer.SIZES):
        for name in ("sendto","recvfrom"):
            total = 0
            for call in (v for v in calls if v["name"] == name and v["round"] == round):
                assert call["requested"] == length-total and 0 < call["result"] <= length-total
                total += call["result"]
            assert total == length
    ids = [v for v in observations if v.get("kind") == "identity"]
    assert len(ids) == 1 and ids[0]["pid"] == 1 and ids[0]["kernel"].startswith("7.3.4")


def inspect(directory, row, binding):
    incoming, partial_in = peer.frames(directory / "linux-to-peer.stream")
    outgoing, partial_out = peer.frames(directory / "hepta-to-peer.stream")
    row["wire"] = [dict(direction=name,index=i,hex=f.hex()) for name,frames in
        (("linux-to-hepta",incoming),("hepta-to-linux",outgoing)) for i,f in enumerate(frames)]
    row["partial_wire_bytes"] = [partial_in,partial_out]
    raw = (directory / "owner.bin").read_bytes()
    row["owner_records"] = [dict(result=struct.unpack_from("<I",raw,i)[0],state_hex=raw[i+20:i+660].hex())
                           for i in range(0,len(raw)-675,676)]
    row["linux_observations"] = [json.loads(line.split(peer.MARKER,1)[1])
        for line in (directory / "linux.stdout").read_bytes().splitlines() if peer.MARKER in line]
    data, diagnostic, extra, snapshot, cpu_raw, state, dma = irq.parse_diagnostic(directory / "diag.bin")
    h = state[:32]
    row.update(diagnostic=diagnostic,extra=extra,irq_header=h,diagnostic_sha256=sha(data),
        irq_records=[list(state[32+i*16:48+i*16]) for i in range(h[8])],
        dma_sha256=sha(dma),last_wait_gprs=snapshot,raw_cpu_frame=cpu_raw)
    trace = (directory / "hepta.trace.log").read_text(); events = irq.hardware_events(trace)
    row["hardware_events"] = events; row["trace_sha256"] = sha(trace.encode())
    workers, waits, order, digest = worker_records(directory / "completion.bin")
    row.update(worker_records=workers,wait_records=waits,observer_order=order,worker_raw_sha256=digest)
    row["pci"] = irq.observe_pci(directory / "pci.bin",0)
    row["multicast"] = irq.observe_mcast(directory / "mcast.bin")
    assert not row["timed_out"] and row["exits"] == {"hepta":33,"linux":33}, ("VM exits",row["exits"],row["serial"])
    assert not partial_in and not partial_out and not row["forward_errors"] and not any(row["pending_bytes"].values())
    assert events[-1]["rip"] == binding["symbols"]["completion_fault"] and diagnostic[20] == 6
    irq.compare_frame(diagnostic[:20],events[-1],"coalesced/final")
    inspect_linux(row["linux_observations"])
    selected = [f for f in incoming if f[:6] in (peer.tcp.MAC,bytes.fromhex("3333ff000002"),b"\xff"*6)]
    owner = peer.tcp.model(b"",2048,peer.tcp.fresh(peer.device.ISS))[2]
    expected = [(0,owner)]; replies = []
    for frame in selected:
        status, wire, owner = peer.endpoint.model(frame,2048,owner)
        expected.append((status,owner))
        if wire: replies.append(wire)
    assert len(raw) == 676*len(expected) and len(row["owner_records"]) == len(expected)
    statuses = [status for status,owner in expected[1:]]
    for i, ((status,owner), observed) in enumerate(zip(expected,row["owner_records"])):
        assert observed == dict(result=status,state_hex=owner.hex())
        assert raw[i*676+4:i*676+20] == b"\x96"*16 and raw[i*676+660:i*676+676] == b"\x69"*16
    assert outgoing == replies and owner[4] == peer.tcp.CLOSED and peer.tcp.valid_state(owner)
    assert row["serial"][9:] == "R"+"".join("d" if s in (0,BAD) else "." for s in statuses)+"P"
    assert h[0] == binding["symbols"]["native_e1000_irq_dispatch"]
    assert h[9] == h[11] == len(selected) and h[10] == h[17] == len(replies)
    assert h[18] == len(selected)-len(replies) and h[4:7] == (len(selected)%16,len(replies)%16,0)
    assert h[16] == 255 and h[29:31] == (0,128)
    assert diagnostic[21:23] == (0,0) and diagnostic[25] & 0x80000 == 0 and diagnostic[27] == 0
    assert diagnostic[29:32] == ((len(selected)-1)%16,len(replies)%16,len(replies)%16)
    assert row["pci"]["mismatches"] == 0 and len(row["pci"]["calls"]) == 10
    assert row["multicast"]["all_match"] and row["multicast"]["calls"] == 6
    interrupts = events[:-1]; line = h[1]; vector = 32+line
    assert h[8] == len(interrupts) and trace.count(f"Servicing hardware INT=0x{vector:02x}") == len(interrupts)
    assert state[32+16*h[8]:] == (irq.SENTINEL,)*(8192-16*h[8])
    assert extra[:2] == (len(waits),len(waits))
    assert [w["generation"] for w in waits] == list(range(1,len(waits)+1))
    by_wait = {w["generation"]:w for w in waits}; seen = set()
    tx_irqs = rx_irqs = 0
    for log,event in zip(row["irq_records"],interrupts):
        assert event["vector"] == vector and not event["software"] and event["cpl"] == 0 and event["cs"] == 0x18
        wait = by_wait[event["registers"]["r10"]]; seen.add(wait["generation"])
        assert [event["registers"][r] for r in irq.REGISTERS] + [event["registers"]["rsp"]] == wait["gprs"]
        assert (event["rflags"] ^ (wait["flags"]|0x200)) & ~0x10000 == 0
        assert event["registers"]["rsp"] == binding["symbols"]["stack_top"]
        cause,phase,rx,tx,before,after,pci,reads,rdh,rdt,tdh,tdt,rxdesc,txdesc,rip,flags = log
        assert phase == wait["phase"] in (0,2) and (rx,tx) == (event["registers"]["r13"],event["registers"]["r15"])
        assert rip == event["rip"] == binding["symbols"]["rx_wait_resume" if phase == 0 else "tx_wait_resume"]
        assert (flags ^ event["rflags"]) & ~0x10000 == 0 and 1 <= reads <= 32
        assert before == 4|((1 << (line-8)) << 8) and after == 0 and pci & 0x80000 == 0
        assert cause & 64 == 0 and cause & (128 if phase == 0 else 1)
        assert rdt == (rx-1)%16 and 0 <= rdh < 16
        index = event["registers"]["r12"]
        assert rxdesc & 65535 == len(selected[index]) and (rxdesc >> 32) & 0xFF03 == 3
        if phase == 0:
            rx_irqs += 1; assert cause & 1 == 0 and tdh == tdt == tx
        else:
            tx_irqs += 1; assert tdh == tdt == (tx+1)%16
            assert txdesc >> 32 == 1 and txdesc & 65535 == statuses[index]
    assert seen == set(by_wait) and tx_irqs == len(replies)
    row["worker_checks"] = inspect_workers(workers,waits,order,statuses,selected)
    assert workers[-1]["after"]["header"] == list(h)
    row.update(status="PASS",protocol_oracle_exact=True,linux_socket_success=True,
        native_closed_after_descriptor_release=True,hardware_irqs=len(interrupts),
        rx_irq_notifications=rx_irqs,tx_irq_notifications=tx_irqs,
        rx_completions=len(selected),tx_completions=len(replies),
        irq_count_separate_from_completions=True)


def dependencies():
    return composed.dependencies() | {IRQ, WORKER, OBSERVER, peer.INIT, peer.BURST, peer.COMPLETION,
        Path(__file__).resolve(), ROOT / "docs/net-e1000-coalesced-native.md"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-build",type=Path,required=True); ap.add_argument("--qemu",type=Path,required=True)
    ap.add_argument("--qemu-binary",type=Path,required=True); ap.add_argument("--core-compiler",type=Path,required=True)
    ap.add_argument("--kernel-rf-compiler-dir",type=Path,required=True); ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--board",action="append",choices=("pc","q35")); ap.add_argument("--timeout",type=int,default=30)
    args = ap.parse_args(); out = args.output.resolve(); out.mkdir(parents=True,exist_ok=False)
    report = dict(schema="heptakernel.actual-linux-tcp-coalesced.v1",status="FAIL",full_linux_acceptance="HOLD",
        host_packet_synthesis=False,host_packet_throttling=False,hepta_socket_syscall_abi=False,
        automatic_retransmission=False,single_connection=True,bounded_frames=255,runs=[])
    def save(): (out / "report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    frozen = composed.tcp_host.frozen_inputs(dependencies()); report["source_inputs"] = frozen
    for relative,digest in frozen.items():
        dst = out / "inputs" / relative; dst.parent.mkdir(parents=True,exist_ok=True)
        data = (ROOT/relative).read_bytes(); assert sha(data) == digest; dst.write_bytes(data)
    try:
        assert sha(args.qemu_binary.read_bytes()) == peer.linux.QEMU_SHA256
        assert sha(args.core_compiler.read_bytes()) == CORE_SHA
        report["compiler"] = irq.validate_compiler(args.kernel_rf_compiler_dir)
        kernel = args.kernel_build / "arch/x86/boot/bzImage"
        assert sha(kernel.read_bytes()) == LINUX_IMAGE_SHA
        report["executables"] = {str(p):sha(p.read_bytes()) for p in
            (args.qemu,args.qemu_binary,args.core_compiler,kernel,args.kernel_build/".config")}
        initrd, report["linux_init"] = peer.build_init(out)
        image, binding = build(out/"hepta-image",args.core_compiler,args.kernel_rf_compiler_dir)
        report["hepta_image"] = binding; save()
        for board in args.board or ("pc","q35"):
            row = dict(status="FAIL",board=board); report["runs"].append(row); save()
            try:
                directory = out / board
                row.update(peer.capture_pair(args.qemu,image,kernel,initrd,board,directory,args.timeout,irq_trace=True))
                inspect(directory,row,binding)
            except Exception as exc:
                row["error"] = repr(exc)
                import traceback
                row["traceback"] = traceback.format_exc()
            save(); print(board,row["status"],row.get("exits"),row.get("hardware_irqs"),row.get("error"),flush=True)
        assert composed.tcp_host.frozen_inputs(dependencies()) == frozen
        assert all(sha(Path(p).read_bytes()) == digest for p,digest in report["executables"].items())
        report["inputs_reread_unchanged"] = True
        if all(r["status"] == "PASS" for r in report["runs"]): report["status"] = "PASS"
    except Exception as exc:
        report["error"] = repr(exc)
        import traceback
        report["traceback"] = traceback.format_exc()
    finally: save()
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__": raise SystemExit(main())

