#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native subject and original-byte relay for the actual Linux loss campaign."""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import selectors
import socket
import struct
import subprocess
import sys
import time

import test_net_tcp6_retransmit_qemu as device
import test_net_tcp6_linux_peer as peer
import test_net_tcp6_retransmit_tx_select as selector
from net_ipv6_support import ROOT, LINKER, sha, run, section, symbol, compile_subject, bind_text

BOOT = ROOT / "tests/fixtures/net_tcp6_retransmit_linux_peer.S"
OBSERVER = ROOT / "tests/fixtures/tcp6_retransmit_linux_observer.inc.S"
CHANGES = ROOT / "tests/net_tcp6_retransmit_linux_fixture_changes.json"
SUBJECTS = {**device.SUBJECTS,
            "protocol": (peer.endpoint.SOURCE, {"f0": "net_tcp6_owner"}),
            "selector": (selector.SOURCE, {"f0": "native_tcp6_tx_select"})}
PREFIX = ("/* NON-HIA boot, ABI views and immutable observations for a real Linux peer.\n"
          " * New native TX selector owns timer-vs-stateless classification. Original\n"
          " * HIA endpoint, PIT, retransmitter, descriptor functions and RF entry are linked\n"
          " * without changes. Exact fixture edits are checked by the Python builder. */\n")
SCENARIOS = ("syn-loss", "data-fin-loss")
SYN_DROP_LIMIT = 8
SERVER_IP = "fd000000000000000000000000000002"
CLIENT_IP = "fd000000000000000000000000000001"


def inherited():
    source = device.BOOT.read_text()
    edits = json.loads(CHANGES.read_text())
    for old, new in edits:
        assert source.count(old) == 1
        source = source.replace(old, new)
    assert BOOT.read_text() == PREFIX + source + '\n#include "tcp6_retransmit_linux_observer.inc.S"\n'
    return dict(fixture_changes=len(edits), original_fixture_sha256=sha(device.BOOT.read_bytes()),
                selector_helpers=selector.inherited_helpers(), endpoint=peer.endpoint.inherited(),
                frozen_timer_sha256=sha(device.host.SOURCE.read_bytes()),
                frozen_clock_sha256=sha(device.CLOCK.read_bytes()))


def build(directory, core, kernel):
    directory.mkdir(parents=True, exist_ok=False)
    subjects = {name: compile_subject(core if name in ("protocol", "timer", "selector") else kernel / "compiler-rebuilt-2",
                source.read_bytes(), directory / ("native-" + name), names)
                for name, (source, names) in SUBJECTS.items()}
    objects = []
    for name, source in (("boot", BOOT), ("owner", peer.device.ADAPTER),
                         ("pci", peer.ndp.PCI_OBSERVER), ("mcast", peer.ndp.MCAST_OBSERVER)):
        obj = directory / (name + ".o")
        flags = ["-DNET_FRAME_COUNT=255", "-DNET_TCP6_ISS=" + str(device.ISS)]
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, source, "-o", obj])
        objects.append(obj)
    assert not re.search(r"\b(?:iretq?|iretl|sysretq?|lidt)\s", run(["objdump", "-d", objects[0]]).decode())
    elf, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, *objects, *(item["path"] for item in subjects.values())])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    symbols = {name: symbol(elf, name) for name in ("native_kernel_rf_irq", "native_e1000_irq_dispatch",
        "native_tcp6_tx_select", "stack_top", "rt_wait_resume", "completion_fault", "worker_fault",
        "tcp_state", "rt_timer", "linux_tx_record", "linux_tx_tracked")}
    assert symbols["stack_top"] < 0x400000
    return image, dict(elf_sha256=sha(elf.read_bytes()), image_sha256=sha(image.read_bytes()), symbols=symbols,
                      native_text=bind_text(elf, list(subjects.values()), directory),
                      assembly_objects={path.name: sha(path.read_bytes()) for path in objects})


def tcp_fields(frame):
    if len(frame) < 74 or frame[12:14] != b"\x86\xdd" or frame[14] >> 4 != 6 or frame[20] != 6:
        return None
    length = int.from_bytes(frame[18:20], "big")
    header = (frame[66] >> 4) * 4
    if len(frame) != 54 + length or not 20 <= header <= length:
        return None
    sport, dport, seq, ack = struct.unpack_from("!HHII", frame, 54)
    return dict(sport=sport, dport=dport, seq=seq, ack=ack, flags=frame[67],
                flow_label=int.from_bytes(frame[14:18], "big") & 0xfffff,
                payload_bytes=length-header, source_ip=frame[22:38].hex(), destination_ip=frame[38:54].hex())


class DropPolicy:
    """Packet-count/field policy only. No guest state, oracle or host time input."""
    def __init__(self, scenario):
        assert scenario in SCENARIOS
        self.scenario = scenario
        self.client_port = None
        self.client_syn = None
        self.server_synack = None
        self.counts = dict(synack=0, data=0, fin=0)

    def receipt(self):
        return dict(scenario=self.scenario, client_syn=self.client_syn, server_synack=self.server_synack,
                    syn_drop_limit=SYN_DROP_LIMIT, syn_filter="connection-synack-nonzero-ipv6-flow-label",
                    zero_flow_linux_syn_is_failure=True, excess_syn_drop_is_failure=True,
                    decision_uses_guest_state=False, decision_uses_host_time=False)

    def action(self, direction, frame):
        fields = tcp_fields(frame)
        if direction == "linux" and fields and fields["flags"] & 0x12 == 2:
            assert fields["dport"] == 7 and fields["source_ip"] == CLIENT_IP and fields["destination_ip"] == SERVER_IP
            identity = {key:fields[key] for key in ("sport", "dport", "seq", "source_ip", "destination_ip")}
            if self.client_port is None:
                self.client_port = fields["sport"]
                self.client_syn = identity
            assert self.client_syn == identity, "a different Linux SYN is outside this one-connection loss profile"
            if self.scenario == "syn-loss":
                assert fields["flow_label"] != 0, "zero-flow Linux SYN is outside the selective SYN loss profile"
        if direction != "hepta" or not fields:
            return "forward", [], fields
        connection = (fields["sport"] == 7 and fields["dport"] == self.client_port
                      and fields["source_ip"] == SERVER_IP and fields["destination_ip"] == CLIENT_IP)
        if not connection:
            return "forward", [], fields
        reasons = []
        if self.scenario == "syn-loss" and fields["flags"] == 18 and not fields["payload_bytes"]:
            identity = {key:fields[key] for key in ("sport", "dport", "seq", "ack", "source_ip", "destination_ip")}
            assert fields["ack"] == (self.client_syn["seq"] + 1) & 0xffffffff
            if self.server_synack is None:self.server_synack = identity
            assert self.server_synack == identity, "changed SYN-ACK interval is outside this loss profile"
            if fields["flow_label"] != 0:
                assert self.counts["synack"] < SYN_DROP_LIMIT, "selective SYN loss exceeded eight discarded original frames"
                self.counts["synack"] += 1
                reasons.append("connection-synack-nonzero-ipv6-flow-label")
        if self.scenario == "data-fin-loss":
            if fields["payload_bytes"] and self.counts["data"] == 0:
                self.counts["data"] += 1
                reasons.append("first-data")
            if fields["flags"] & 1 and self.counts["fin"] == 0:
                self.counts["fin"] += 1
                reasons.append("first-fin")
        return ("drop" if reasons else "forward"), reasons, fields


def capture_pair(qemu, image, kernel, initrd, board, scenario, directory, timeout=35):
    directory.mkdir(parents=True, exist_ok=False)
    ends, pending, raw, forwarded, incoming, streams, commands, processes, errors = ({ } for _ in range(9))
    policy, actions, forwarding_errors = DropPolicy(scenario), [], []
    delivered = {name: bytearray() for name in ("hepta", "linux")}
    relay_lifecycle = []
    counts = dict(hepta=0, linux=0)
    for name in ("hepta", "linux"):
        host, guest = socket.socketpair(); host.setblocking(False)
        ends[name] = (host, guest)
        pending[name] = bytearray(); raw[name] = bytearray(); forwarded[name] = bytearray()
        incoming[name] = bytearray(); streams[name] = bytearray()
    common = [str(qemu), "-machine", board, "-cpu", "qemu64", "-smp", "1", "-accel", "tcg",
              "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
              "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
    ports = []
    for name, port in (("all-tx",0xe4),("samples",0xe7),("owner",0xe8),("pci",0xea),("mcast",0xeb),
                       ("diag",0xec),("clock",0xed),("waits",0xee),("timer",0xef)):
        ports += ["-chardev",f"file,id={name},path={directory/(name+'.bin')}",
                  "-device",f"isa-debugcon,iobase={port},chardev={name}"]
    commands["hepta"] = common + ["-m","64M","-serial","none","-debugcon","stdio","-global","isa-debugcon.iobase=0xe9",
        "-netdev",f'socket,id=n0,fd={ends["hepta"][1].fileno()}',"-device","e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=",
        "-kernel",str(image),"-d","int","-D",str(directory/"hepta.trace.log"),*ports]
    commands["linux"] = common + ["-m","128M","-serial","stdio",
        "-netdev",f'socket,id=n0,fd={ends["linux"][1].fileno()}',"-device","e1000,netdev=n0,mac=52:54:00:12:34:57,addr=3,romfile=",
        "-kernel",str(kernel),"-initrd",str(initrd),"-append","console=ttyS0 panic=-1 rdinit=/init"]
    start=time.monotonic(); timed_out=False; aborted_after_hepta_failure=False
    startup=[]
    multiplexer=selectors.DefaultSelector(); wire_open=set()
    def launch(name):
        (directory/(name+".command.json")).write_text(json.dumps(commands[name],indent=2)+"\n")
        errors[name]=(directory/(name+".stderr")).open("wb")
        processes[name]=subprocess.Popen(commands[name],stdout=subprocess.PIPE,stderr=errors[name],pass_fds=(ends[name][1].fileno(),))
        ends[name][1].close()
        multiplexer.register(processes[name].stdout,selectors.EVENT_READ,("stdout",name))
        multiplexer.register(ends[name][0],selectors.EVENT_READ,("wire",name))
        wire_open.add(name)
        startup.append(dict(vm=name,seconds=time.monotonic()-start,
                            target_ready_prefix=bytes(streams["hepta"][:10]).hex()))
    try:
        launch("hepta")
        while multiplexer.get_map():
            if "linux" in processes and processes["hepta"].poll() not in (None,33) and processes["linux"].poll() is None:
                processes["linux"].kill();aborted_after_hepta_failure=True
            remaining=timeout-(time.monotonic()-start)
            if remaining<=0:timed_out=True;break
            for key,events in multiplexer.select(min(.1,remaining)):
                kind,name=key.data
                if kind=="stdout":
                    data=os.read(key.fileobj.fileno(),65536)
                    if data:streams[name].extend(data)
                    else:multiplexer.unregister(key.fileobj)
                    if name=="hepta" and "linux" not in processes and len(streams[name])>=10:
                        assert streams[name][:1]==b"I" and streams[name][9:10]==b"R"
                        assert not pending["linux"] and not actions
                        # This is VM startup ordering. Once Linux is running,
                        # every complete non-dropped frame is forwarded at once.
                        launch("linux")
                    continue
                other="linux" if name=="hepta" else "hepta"
                if events&selectors.EVENT_WRITE and pending[name]:
                    try:sent=key.fileobj.send(pending[name])
                    except (BrokenPipeError,ConnectionResetError) as error:
                        forwarding_errors.append(dict(destination=name,error=repr(error),pending_bytes=len(pending[name])))
                        sent=0
                        if name in wire_open:wire_open.remove(name);multiplexer.unregister(key.fileobj)
                    if sent:
                        payload = bytes(pending[name][:sent])
                        delivered[name].extend(payload)
                        relay_lifecycle.append(dict(event="sent", destination=name, bytes=sent,
                            sha256=sha(payload), seconds=time.monotonic()-start))
                        del pending[name][:sent]
                    if name in wire_open and not pending[name]:multiplexer.modify(key.fileobj,selectors.EVENT_READ,("wire",name))
                if events&selectors.EVENT_READ and name in wire_open:
                    close_reason = "eof"
                    try:data=key.fileobj.recv(65536)
                    except ConnectionResetError as error:
                        data=b"";close_reason=repr(error)
                    if not data:
                        relay_lifecycle.append(dict(event="wire-read-closed", vm=name,
                            reason=close_reason, seconds=time.monotonic()-start,
                            process_returncode=processes[name].poll(),
                            pending_bytes=len(pending[name]),
                            delivered_bytes=len(delivered[name]), received_bytes=len(raw[name])))
                        wire_open.remove(name);multiplexer.unregister(key.fileobj);continue
                    raw[name].extend(data);incoming[name].extend(data)
                    while len(incoming[name])>=4:
                        length=struct.unpack_from("!I",incoming[name])[0]
                        assert 14<=length<=65536
                        if len(incoming[name])<4+length:break
                        original=bytes(incoming[name][:4+length]);del incoming[name][:4+length]
                        frame=original[4:];action,reasons,fields=policy.action(name,frame)
                        actions.append(dict(order=len(actions),direction=name,index=counts[name],action=action,reasons=reasons,
                            frame_hex=frame.hex(),sha256=sha(frame),fields=fields,seconds=time.monotonic()-start))
                        counts[name]+=1
                        if action=="forward":
                            pending[other].extend(original);forwarded[other].extend(original)
                            if other in wire_open:multiplexer.modify(ends[other][0],selectors.EVENT_READ|selectors.EVENT_WRITE,("wire",other))
        if timed_out:
            for process in processes.values():
                if process.poll() is None:process.kill()
        exits={name:process.wait(timeout=3) for name,process in processes.items()}
    finally:
        for process in processes.values():
            if process.poll() is None:process.kill();process.wait(timeout=3)
            process.stdout.close()
        multiplexer.close()
        for pair in ends.values():
            for sock in pair:sock.close()
        for stream in errors.values():stream.close()
        for name in ends:
            (directory/(name+".stdout")).write_bytes(streams[name])
            (directory/(name+"-original.stream")).write_bytes(raw[name])
            (directory/(name+"-received.stream")).write_bytes(forwarded[name])
            (directory/(name+"-delivered.stream")).write_bytes(delivered[name])
        (directory/"relay-actions.json").write_text(json.dumps(actions,indent=2,sort_keys=True)+"\n")
        (directory/"relay-lifecycle.json").write_text(json.dumps(relay_lifecycle,indent=2,sort_keys=True)+"\n")
    return dict(board=board,scenario=scenario,exits=exits,timed_out=timed_out,
                aborted_after_hepta_failure=aborted_after_hepta_failure,seconds=time.monotonic()-start,
                forwarding_errors=forwarding_errors,pending_bytes={k:len(v) for k,v in pending.items()},
                partial_frame_bytes={k:len(v) for k,v in incoming.items()},drop_counts=policy.counts,
                drop_rule=policy.receipt(),
                commands=commands,startup=startup,linux_started_after_native_ready=True,
                delivered_bytes={k:len(v) for k,v in delivered.items()},relay_lifecycle=relay_lifecycle,
                serial=streams["hepta"].decode(errors="replace"),relay_actions=actions)
