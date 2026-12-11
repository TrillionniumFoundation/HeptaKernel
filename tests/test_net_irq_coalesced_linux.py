#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute an unpaced, real Linux TCP peer against native phase-masked INTx."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_irq_coalesced_support as subject
import test_net_tcp6_linux_irq as boundary
from net_irq_coalesced_support import peer, irq
from net_ipv6_support import ROOT, CORE_SHA, LINKER, sha
from test_x86_syscall_capture import tools_identity

KERNEL_SHA = "501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b"
CONFIG_SHA = "97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449"


def check_linux(observations):
    peer.check_link_ready(observations)
    summaries = [v for v in observations if v.get("kind") == "summary"]
    assert summaries == [dict(kind="summary", status="PASS", rounds=5, echoed_bytes=sum(peer.SIZES),
        eof=True, close=0, socket_implementation="upstream-linux")]
    echoes = [v for v in observations if v.get("kind") == "echo"]
    assert echoes == [dict(kind="echo", round=i, bytes=n, all_bytes_match=True)
                       for i, n in enumerate(peer.SIZES)]
    calls = [v for v in observations if v.get("kind") == "syscall"]
    for name in ("connect", "shutdown-write", "recvfrom-eof", "close-tcp6"):
        selected = [v for v in calls if v["name"] == name]
        assert len(selected) == 1 and selected[0]["result"] == 0, (name, selected)
    assert next(v for v in calls if v["name"] == "recvfrom-eof")["requested"] == 512
    for index, length in enumerate(peer.SIZES):
        for name in ("sendto", "recvfrom"):
            completed = 0
            for call in (v for v in calls if v["name"] == name and v["round"] == index):
                assert call["requested"] == length - completed
                assert 0 < call["result"] <= length - completed
                completed += call["result"]
            assert completed == length
    identity = [v for v in observations if v.get("kind") == "identity"]
    assert len(identity) == 1 and identity[0]["pid"] == 1
    assert identity[0]["kernel"].startswith("7.3.4")


def dependencies():
    paths = {Path(__file__).resolve(), Path(subject.__file__).resolve(), peer.INIT, irq.BOOT,
             peer.BURST, peer.device.ADAPTER, peer.ndp.PCI_OBSERVER, peer.ndp.MCAST_OBSERVER,
             LINKER, ROOT / "compatibility/hia-kernel-rf-toolchain-lock.json",
             ROOT / "tools/net_irq_coalesced.mk"}
    paths.update(p for p, _ in subject.SUBJECTS.values())
    for module in tuple(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path:
            path = Path(path).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return paths


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-build", type=Path, required=True)
    ap.add_argument("--qemu", type=Path, required=True)
    ap.add_argument("--qemu-binary", type=Path, required=True)
    ap.add_argument("--core-compiler", type=Path, required=True)
    ap.add_argument("--kernel-rf-compiler-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-coalesced-intx-linux.v1", status="FAIL",
        full_linux_acceptance="HOLD", host_packet_synthesis=False, host_packet_throttling=False,
        kernel_build_reused=True, hepta_socket_syscall_abi=False, generic_irq_concurrency_qualified=False,
        automatic_hepta_retransmission=False, runs=[])
    paths = dependencies()
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    report["source_inputs"] = frozen
    def save():
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        assert sha(args.qemu_binary.read_bytes()) == peer.linux.QEMU_SHA256
        assert sha(args.core_compiler.read_bytes()) == CORE_SHA
        kernel, config = args.kernel_build / "arch/x86/boot/bzImage", args.kernel_build / ".config"
        assert sha(kernel.read_bytes()) == KERNEL_SHA
        assert sha(config.read_bytes()) == CONFIG_SHA
        report["compiler"] = irq.validate_compiler(args.kernel_rf_compiler_dir)
        report["execution_tools"] = tools_identity(args.qemu, args.qemu_binary)
        report["executables"] = {str(p): sha(p.read_bytes()) for p in
            (args.qemu, args.qemu_binary, args.core_compiler, kernel, config)}
        initrd, report["linux_init"] = peer.build_init(out)
        image, binding = subject.build(out / "hepta-image", args.core_compiler,
            args.kernel_rf_compiler_dir, linux_peer=True)
        report["hepta_image"] = binding
        for board in ("pc", "q35"):
            row = dict(status="FAIL", board=board)
            report["runs"].append(row)
            save()
            directory = out / board
            try:
                row.update(peer.capture_pair(args.qemu, image, kernel, initrd, board, directory, 30,
                                             irq_trace=True))
                boundary.inspect(directory, row, binding)
                check_linux(row["linux_observations"])
                subject.inspect_irq_records(row, binding)
                assert not row["forward_errors"] and not any(row["pending_bytes"].values())
                row["native_phase_masked_intx"] = True
            except Exception as exc:
                row.update(status="FAIL", error=repr(exc))
            save()
            print(board, row["status"], row.get("exits"), row.get("error"), flush=True)
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)} == frozen
        assert all(sha(Path(p).read_bytes()) == digest for p, digest in report["executables"].items())
        assert report["execution_tools"] == tools_identity(args.qemu, args.qemu_binary)
        report["inputs_reread_unchanged"] = True
        assert all(r["status"] == "PASS" for r in report["runs"])
        report["status"] = "PASS"
    except Exception as exc:
        report["error"] = repr(exc)
    finally:
        save()
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
