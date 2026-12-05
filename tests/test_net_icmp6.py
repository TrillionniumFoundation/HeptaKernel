#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Remove the foreign IPv6 view adapter and retain independent packet oracles."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (ROOT, CORE_SHA, BAD, MAC, IP, BOOT, LINKER, QUEUE,
    QUEUE_NAMES, sha, run, section, compile_subject, bind_text, validate_compiler,
    packet, oracle, corrupt)
from test_net_ipv6_native import campaign, guard_campaign
from test_net_ipv6_qemu import run_peer, traffic, PAIRS, FRAMES

SOURCE = ROOT / "src/net_ethernet_icmp6.hepta"


def load_subject(core, directory, source):
    subject = compile_subject(core, source, directory, {"f0": "net_icmp6_reply"})
    shared = directory / "icmp6.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_icmp6_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    replacements = {
        "ignore-owned-ip": (b"compare.eq(d_byte,d_want)", b"compare.eq(d_byte,d_byte)"),
        "ignore-checksum": (b"compare.eq(uv_value,uv_mask)", b"compare.eq(uv_value,uv_value)"),
        "ignore-request-type": (b"compare.eq(r_type,r_req)", b"compare.eq(r_type,r_type)"),
        "wrong-reply-checksum": (b'k_delta:u64 = const() {"value":256}', b'k_delta:u64 = const() {"value":0}'),
        "wrong-ethernet-reply": (b"buffer.store(b_output,b_index,b_source)", b"buffer.store(b_output,b_index,b_destination)"),
        "corrupt-payload": (b'  _ = call(cb_reply,cb_i,cb_value) {"function":"icmp6_frame_store"}',
            b'  mutation_one:u8 = const() {"value":1}\n'
            b'  mutation_wrong:u8 = bit.xor(cb_value,mutation_one)\n'
            b'  _ = call(cb_reply,cb_i,mutation_wrong) {"function":"icmp6_frame_store"}'),
        "wrong-read-origin": (b'value:u8 = buffer.load(frame,at)', b'value:u8 = buffer.load(frame,index)'),
        "wrong-write-origin": (b'buffer.store(frame,at,value)', b'buffer.store(frame,index,value)'),
    }
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1, name
        result[name] = source.replace(old, new)
    return result


def readonly_pages(fn):
    pid = os.fork()
    if pid == 0:
        try:
            page = mmap.PAGESIZE
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            maps = []
            def region():
                area = mmap.mmap(-1, 3 * page, prot=3)
                address = C.addressof(C.c_char.from_buffer(area))
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                maps.append(area)
                return address + page, address + 2 * page
            rng = random.Random(0x1C6)
            for length in (0, 1, 1456):
                for valid in (True, False):
                    frame = packet(rng, length, length)
                    if not valid: frame = corrupt(frame, "checksum")
                    expected, wanted = oracle(frame, len(frame))
                    begin, end = region()
                    dest, dend = region()
                    C.memmove(end - len(frame), frame, len(frame))
                    C.memset(dest, 0xA5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    got = fn(end - len(frame), len(frame), dend - len(frame), len(frame), dend, 0)
                    assert got == expected
                    want = b"\xa5" * page if wanted is None else b"\xa5" * (page - len(wanted)) + wanted
                    assert C.string_at(dest, page) == want
                    assert C.string_at(end - len(frame), len(frame)) == frame
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("readonly-pages", status)
    return 6


def build_image(directory, queue, protocol):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ("observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_PROTOCOL_ENTRY=net_icmp6_reply",
         "-DNET_MIN_REPLY=62", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, queue["path"], protocol["path"]])
    assert not run(["nm", "-u", elf]).strip()
    symbols = run(["nm", elf]).decode()
    assert "net_ipv6_echo" not in symbols and "eth_finish" not in symbols and "ipv6_reply" not in symbols
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()),
                   "native_text": bind_text(elf, [queue, protocol], directory)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", type=Path)
    p.add_argument("--qemu")
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (SOURCE, BOOT, LINKER, QUEUE, ROOT / "tests/net_ipv6_support.py",
             ROOT / "tests/test_net_ipv6_native.py", ROOT / "tests/test_net_ipv6_qemu.py", Path(__file__))
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-icmp6-native.v1", "status": "FAIL", "source_sha256": identities,
              "compiler_sha256": CORE_SHA, "owned_mac": MAC.hex(), "owned_ipv6": IP.hex(),
              "full_linux_acceptance": "HOLD", "native_protocol_without_foreign_adapter": True}
    try:
        fn, report["native"] = load_subject(core, out / "native", SOURCE.read_bytes())
        report["host_cases"] = campaign(fn)
        report["original_protected_page_calls"] = guard_campaign(fn)
        report["readonly_page_calls"] = readonly_pages(fn)
        report["mutants"] = {}
        sources = {"native": SOURCE.read_bytes(), **mutations()}
        for name, source in sources.items():
            if name == "native": continue
            mutant, identity = load_subject(core, out / name, source)
            try:
                campaign(mutant)
            except AssertionError as error:
                report["mutants"][name] = {**identity, "rejected": str(error)}
            else:
                raise AssertionError("undetected mutant: " + name)
        if args.qemu:
            assert args.compiler_dir is not None
            report["kernel_compiler"] = validate_compiler(args.compiler_dir)
            queue = compile_subject(args.compiler_dir / "compiler-rebuilt-2", QUEUE.read_bytes(),
                                    out / "queue", QUEUE_NAMES)
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            report["device_cases"] = []
            for name, source in sources.items():
                protocol = compile_subject(core, source, out / (name + "-device"), {"f0": "net_icmp6_reply"})
                image, binding = build_image(out / (name + "-image"), queue, protocol)
                for machine in ("pc", "q35"):
                    row = {"case": name, **binding, "status": "FAIL"}
                    report["device_cases"].append(row)
                    row.update(run_peer(args.qemu, image, machine, image.parent,
                                        traffic_factory=traffic, response_oracle=oracle))
                    assert not row["timed_out"], "a timeout is a failure"
                    assert row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["truncated_wire_bytes"] == 0
                    if name == "native":
                        assert row["received_frames"] == row["matching_frames"] == PAIRS + 1
                        assert row["serial"][9:] == "R." + "d." * PAIRS + "P"
                        row["drop_then_recovery_pairs"] = PAIRS
                    else:
                        assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                    row["status"] = "PASS"
                    print(name, machine, "PASS", flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest
        assert sha(core.read_bytes()) == CORE_SHA
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "host_cases": report["host_cases"],
                      "mutants": len(report["mutants"]), "device_cases": len(report.get("device_cases", []))}))


if __name__ == "__main__":
    main()
