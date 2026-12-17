#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe Linux ARCH_GET_FS/GS copyout against complete saved user pages.

Runs a separate freestanding host child and two pinned Linux reference guests.
This gate does not execute or qualify a HeptaKernel TLS implementation.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/linux_reference/arch_prctl_get_copyout_init.c"
LOCK = ROOT / "compatibility/linux-shmem-reference-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE_SHA256 = "ef338b8af28f5dad13944a2fb7649abdb7e59284c243a0d3369a844e6ed6fa46"
QEMU_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
U64 = (1 << 64) - 1
PAGE = 4096
MEMORY = 3 * PAGE
META = 80
HEADER = 8 + 64 + 390
ROW = META + MEMORY
TRAILER = 32
FS, GS = 0x123456789, 0x7FFFFFFFEFFF

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    return {"path": str(path), "bytes": path.stat().st_size,
            "sha256": digest(path.read_bytes())}

def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def inventory():
    out = []
    for op, base in ((0x1003, FS), (0x1004, GS)):
        definitions = [(0, x) for x in (0, 1, 4088, 8184)]
        definitions += [(0, PAGE - i) for i in range(1, 8)]
        definitions += [(1, 0)]
        definitions += [(mode, PAGE - i) for mode in (1, 2, 3, 4) for i in range(1, 8)]
        definitions += [(5, x) for x in (0, 1, U64, U64 - 7, 0x800000000000,
                                          0x8000000000000000, 0xFFFF800000000000)]
        assert len(definitions) == 47
        for mode, offset in definitions:
            out.append({"index": len(out), "operation": op, "mode": mode,
                        "offset": offset, "base": base,
                        "expected_errno": 0 if mode == 0 else -14})
    assert len(out) == 94
    assert sum(row["mode"] == 0 for row in out) == 22
    return out

def initial_bytes(index):
    return bytes((61 + 29 * i + 37 * index) & 255 for i in range(MEMORY))

def decode(raw, expected_port_mode):
    assert len(raw) == HEADER + 94 * ROW + TRAILER, ("record size", len(raw))
    assert raw[:8] == b"TLSGET99"
    version, count, page, memory, metadata, initial_fs, initial_gs, port_mode = struct.unpack_from("<8Q", raw, 8)
    assert (version, count, page, memory, metadata, port_mode) == (1, 94, PAGE, MEMORY, META, expected_port_mode)
    uts = raw[72:HEADER]
    fields = [uts[i:i+65].split(b"\0", 1)[0].decode("utf-8", errors="strict")
              for i in range(0, 390, 65)]
    assert fields[0] == "Linux" and fields[4] == "x86_64"
    rows, violations = [], []
    total_original = total_missing = total_success = total_failed = 0
    for expected in inventory():
        index = expected["index"]
        block = raw[HEADER + index * ROW:HEADER + (index + 1) * ROW]
        meta = struct.unpack_from("<10Q", block)
        observed_index, op, mode, offset, mapping, destination, result_u64, before_base, after_base, changed = meta
        assert (observed_index, op, mode, offset) == (index, expected["operation"], expected["mode"], expected["offset"]), ("case metadata", index, meta)
        assert mapping % PAGE == 0 and 0 < mapping < (1 << 63) - MEMORY, ("mapping", index, mapping)
        assert destination == (offset if mode == 5 else mapping + offset), ("destination", index)
        assert before_base == expected["base"], ("prepared base", index)
        result = result_u64 if result_u64 < (1 << 63) else result_u64 - (1 << 64)
        before = initial_bytes(index)
        after = block[META:]
        expected_after = bytearray(before)
        if mode == 0:
            expected_after[offset:offset+8] = struct.pack("<Q", expected["base"])
        if mode == 4:
            expected_after[PAGE:2*PAGE] = b"\0" * PAGE
            present_ranges = ((0, PAGE), (2*PAGE, MEMORY))
            missing = PAGE
        else:
            present_ranges = ((0, MEMORY),)
            missing = 0
        present = sum(end-start for start, end in present_ranges)
        actual_changed = sum(after[i] != before[i] for start, end in present_ranges for i in range(start, end))
        mismatches = [i for i in range(MEMORY) if after[i] != expected_after[i]]
        original_mismatches = [i for start, end in present_ranges for i in range(start, end)
                               if after[i] != expected_after[i]]
        failures = []
        if result != expected["expected_errno"]:
            failures.append("errno")
        if after_base != expected["base"]:
            failures.append("FS/GS base changed")
        if changed != actual_changed:
            failures.append("reported changed-byte count")
        if original_mismatches:
            failures.append("originally present user bytes")
        if mode == 4 and any(after[PAGE:2*PAGE]):
            failures.append("newly remapped page not zero")
        row = {"index": index, "operation": op, "mode": mode, "offset": offset,
               "mapping": mapping, "destination": destination, "linux_result": result,
               "expected_result": expected["expected_errno"], "base_before": before_base,
               "base_after": after_base, "reported_changed_original_bytes": changed,
               "measured_changed_original_bytes": actual_changed,
               "originally_present_bytes_compared": present,
               "newly_remapped_bytes_compared_separately": missing,
               "complete_before_sha256": digest(before),
               "complete_after_sha256": digest(after),
               "expected_after_sha256": digest(bytes(expected_after)),
               "complete_record_sha256": digest(block),
               "mismatched_original_byte_count": len(original_mismatches),
               "mismatched_byte_count": len(mismatches),
               "first_mismatched_byte_offsets": mismatches[:64],
               "status": "PASS" if not failures else "FAIL", "failures": failures}
        rows.append(row)
        if failures:
            violations.append({"index": index, "failures": failures})
        total_original += present
        total_missing += missing
        total_success += int(mode == 0)
        total_failed += int(mode != 0)
    final_fs, final_gs, final_count = struct.unpack_from("<3Q", raw, HEADER + 94 * ROW)
    assert raw[-8:] == b"TLSGETOK"
    assert (final_fs, final_gs, final_count) == (initial_fs, initial_gs, 94), "original bases not restored"
    assert total_original == 94 * MEMORY - 14 * PAGE
    assert total_missing == 14 * PAGE and (total_success, total_failed) == (22, 72)
    return {"status": "FAIL" if violations else "PASS", "uname": dict(zip(
                ("sysname", "nodename", "release", "version", "machine", "domainname"), fields)),
            "kernel_release": fields[2], "port_mode": port_mode, "cases": 94,
            "success_cases": total_success, "efault_cases": total_failed,
            "originally_present_bytes_compared": total_original,
            "newly_remapped_bytes_compared_separately": total_missing,
            "complete_after_bytes_compared": 94 * MEMORY,
            "linux_arch_prctl_calls": 198, "linux_get_calls": 194, "linux_set_calls": 4,
            "initial_bases": [initial_fs, initial_gs], "final_bases": [final_fs, final_gs],
            "rows": rows, "violations": violations,
            "all_failed_original_backing_unchanged": not any(
                r["measured_changed_original_bytes"] for r in rows if r["mode"] != 0)}

def decode_rejection_controls(raw, port_mode):
    """Mutate retained observations only; no machine-code or guest mutations."""
    controls = [
        ("header-magic", 0), ("header-count", 16),
        ("case-index", HEADER), ("operation", HEADER+8),
        ("mode", HEADER+16), ("offset", HEADER+24),
        ("destination", HEADER+40), ("result", HEADER+48),
        ("prepared-base", HEADER+56), ("after-base", HEADER+64),
        ("changed-count", HEADER+72), ("successful-copy-word", HEADER+META),
        ("unchanged-tail", HEADER+META+MEMORY-1),
        ("failed-original-first-page", HEADER+11*ROW+META+123),
        ("unmapped-new-page", HEADER+33*ROW+META+PAGE+321),
        ("final-restored-base", len(raw)-32), ("trailer-magic", len(raw)-1)]
    results = []
    for name, offset in controls:
        modified = bytearray(raw); modified[offset] ^= 1
        try:
            observed = decode(bytes(modified), port_mode)
            rejected = observed["status"] == "FAIL"
        except (AssertionError, UnicodeError, ValueError, struct.error):
            rejected = True
        assert rejected, ("observation decoder admitted mutation", name)
        results.append({"name": name, "byte_offset": offset, "status": "REJECTED"})
    assert len(results) == 17
    return {"status": "PASS", "rejected": len(results), "controls": results,
            "native_or_guest_executions": 0}

def newc(entries):
    out = bytearray()
    for inode, (name, mode, data, major, minor) in enumerate([*entries, ("TRAILER!!!", 0, b"", 0, 0)], 1):
        name = name.encode() + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0)
        out.extend(b"070701" + "".join(f"{x:08x}" for x in fields).encode() + name)
        out.extend(b"\0" * (-len(out) % 4)); out.extend(data); out.extend(b"\0" * (-len(out) % 4))
    return bytes(out)

def run_command(argv, out, label, *, timeout=55):
    argv = list(map(str, argv))
    record = {"argv": argv, "started_unix_ns": time.time_ns(), "timeout_seconds": timeout,
              "cwd": str(ROOT), "environment": {"PATH": os.environ.get("PATH"),
                  "TMPDIR": os.environ.get("TMPDIR"), "LC_ALL": os.environ.get("LC_ALL")}}
    try:
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=timeout)
        stdout, stderr = result.stdout, result.stderr
        record.update(returncode=result.returncode, timed_out=False)
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        record.update(returncode=124, timed_out=True, error=repr(error))
        result = subprocess.CompletedProcess(argv, 124, stdout, stderr)
    (out/(label+".stdout")).write_bytes(stdout)
    (out/(label+".stderr")).write_bytes(stderr)
    record.update(finished_unix_ns=time.time_ns(), stdout=identity(out/(label+".stdout")),
                  stderr=identity(out/(label+".stderr")))
    save(out/(label+".command.json"), record)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel-build", "qemu", "qemu-binary", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    out = args.output; out.mkdir(parents=True, exist_ok=False)
    report = {"schema": "heptakernel.linux-arch-prctl-get-copyout-reference.v1",
              "status": "FAIL", "campaigns": {}, "linux_baseline": LINUX_COMMIT,
              "linux_reference_only": True, "runtime_qualified": False,
              "heptakernel_guest_executions": 0, "hia_native_calls": 0,
              "host_parent_tls_changes": 0, "full_linux_acceptance": "HOLD",
              "claim": "Observed ARCH_GET_FS/GS success and EFAULT copyout bytes on the named Linux kernels"}
    def checkpoint():
        save(out/"report.json", report)
    try:
        checkpoint()
        assert digest(SOURCE.read_bytes()) == SOURCE_SHA256
        lock = json.loads(LOCK.read_bytes())
        assert lock["linux"]["commit"] == LINUX_COMMIT
        assert lock["reference_only"] is True and lock["runtime_qualification"] is False
        kernel = args.kernel_build/"arch/x86/boot/bzImage"
        config = args.kernel_build/".config"
        build_path = args.kernel_build/"reference-build-report.json"
        built = json.loads(build_path.read_bytes())
        assert built["status"] == "PASS" and built["linux_source"]["commit"] == LINUX_COMMIT
        assert built["kernel_release"] == lock["kernel_release"] == "7.3.4"
        assert identity(kernel)["sha256"] == lock["bzImage_sha256"] == built["bzImage"]["sha256"]
        assert identity(kernel)["bytes"] == lock["bzImage_bytes"]
        assert identity(config)["sha256"] == lock["configuration_sha256"] == built["resolved_config_sha256"]
        retained = {}
        for name, expected in built["retained_artifacts"].items():
            value = identity(args.kernel_build/name)
            assert (value["bytes"], value["sha256"]) == (expected["bytes"], expected["sha256"]), name
            retained[name] = value
        assert len(retained) == 15
        names = ("gcc", "as", "ld", "nm", "readelf")
        tools = {}
        for name in names:
            path = shutil.which(name); assert path, name
            tools[name] = identity(path)
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary))
        assert tools["qemu_binary"]["sha256"] == QEMU_SHA256
        cc1 = run_command([tools["gcc"]["path"], "-print-prog-name=cc1"], out, "gcc-cc1")
        assert cc1.returncode == 0
        tools["gcc_cc1"] = identity(cc1.stdout.decode().strip())
        sources = {}
        for path in (Path(__file__).resolve(), SOURCE, LOCK):
            target = out/"sources"/path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            sources[str(path.relative_to(ROOT))] = {"original": identity(path), "snapshot": identity(target)}
        report.update(source_inputs=sources, tools=tools, reference_kernel=identity(kernel),
                      reference_configuration=identity(config), reference_build_report=identity(build_path),
                      retained_reference_artifacts=retained, cases_per_execution=94)
        save(out/"case-inventory.json", inventory())
        init = out/"init"
        argv = [tools["gcc"]["path"], "-std=c11", "-Os", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-fno-tree-loop-distribute-patterns", "-fno-strict-aliasing",
                "-fno-pie", "-no-pie", "-nostdlib", "-static", "-Wl,--build-id=none",
                "-Wl,-z,noexecstack", "-Wl,-e,_start", SOURCE, "-o", init]
        result = run_command(argv, out, "compile")
        assert result.returncode == 0, result.stderr
        undefined = run_command([tools["nm"]["path"], "-u", init], out, "undefined")
        assert undefined.returncode == 0 and not undefined.stdout.strip()
        headers = run_command([tools["readelf"]["path"], "-l", init], out, "program-headers")
        assert headers.returncode == 0 and b"INTERP" not in headers.stdout
        entries = [("dev", stat.S_IFDIR|0o755, b"", 0, 0),
                   ("dev/console", stat.S_IFCHR|0o600, b"", 5, 1),
                   ("init", stat.S_IFREG|0o755, init.read_bytes(), 0, 0)]
        initrd = out/"initramfs.cpio.gz"
        initrd.write_bytes(gzip.compress(newc(entries), mtime=0))
        report.update(init=identity(init), initramfs=identity(initrd))
        checkpoint()
        executions = [("host", [init], out/"host.stdout", 0, False)]
        version = run_command([args.qemu, "--version"], out, "qemu-version")
        assert version.returncode == 0 and b"10.0.13" in version.stdout
        for board in ("pc", "q35"):
            records = out/(board+"-records.bin")
            argv = [args.qemu, "-machine", board, "-cpu", "qemu64,la57=off", "-m", "128M",
                    "-smp", "1", "-accel", "tcg", "-nodefaults", "-display", "none",
                    "-serial", "stdio", "-monitor", "none", "-no-reboot",
                    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
                    "-chardev", "file,id=records,path="+str(records),
                    "-device", "isa-debugcon,iobase=0xe8,chardev=records",
                    "-kernel", kernel, "-initrd", initrd,
                    "-append", "console=ttyS0 panic=-1 rdinit=/init no5lvl"]
            executions.append((board, argv, records, 1, True))
        for name, argv, raw_path, port_mode, pinned in executions:
            label = "host" if name == "host" else "linux-"+name
            result = run_command(argv, out, label)
            campaign = {"status": "FAIL", "pinned_linux_execution": pinned,
                        "scope": "Linux reference; separate freestanding process",
                        "returncode": result.returncode}
            report["campaigns"][name] = campaign
            try:
                expected_exit = 33 if pinned else 0
                console = result.stdout if pinned else result.stderr
                assert result.returncode == expected_exit, (name, result.returncode)
                assert b"HEPTAKERNEL_TLS_GET_COPYOUT_REFERENCE COMPLETE" in console, name
                raw = raw_path.read_bytes(); campaign["raw"] = identity(raw_path)
                campaign.update(decode(raw, port_mode))
                if pinned:
                    assert campaign["kernel_release"] == "7.3.4"
                assert campaign["status"] == "PASS", campaign.get("violations")
                campaign["observation_decoder_negative_controls"] = decode_rejection_controls(raw, port_mode)
                campaign["complete_original_backing_oracle"] = True
            except BaseException as error:
                campaign.update(status="FAIL", error=repr(error))
            checkpoint()
            print(json.dumps({"execution": name, "status": campaign["status"],
                              "kernel_release": campaign.get("kernel_release"),
                              "error": campaign.get("error")}, sort_keys=True), flush=True)
        for value in sources.values():
            assert identity(value["original"]["path"]) == value["original"]
            assert identity(value["snapshot"]["path"]) == value["snapshot"]
        for value in (*retained.values(), *tools.values()):
            assert identity(value["path"]) == value
        for name in ("reference_kernel", "reference_configuration", "reference_build_report", "init", "initramfs"):
            assert identity(report[name]["path"]) == report[name]
        assert all(x["status"] == "PASS" for x in report["campaigns"].values()), {
            name: row.get("error") for name, row in report["campaigns"].items() if row["status"] != "PASS"}
        for name, campaign in report["campaigns"].items():
            assert identity(campaign["raw"]["path"]) == campaign["raw"]
            replay = decode(Path(campaign["raw"]["path"]).read_bytes(), campaign["port_mode"])
            assert all(campaign[key] == value for key, value in replay.items())
        def normalized(campaign):
            return [{key: row[key] for key in ("index", "operation", "mode", "offset", "linux_result",
                     "base_before", "base_after", "measured_changed_original_bytes", "complete_after_sha256",
                     "originally_present_bytes_compared", "newly_remapped_bytes_compared_separately", "status")}
                    for row in campaign["rows"]]
        assert normalized(report["campaigns"]["pc"]) == normalized(report["campaigns"]["q35"])
        assert normalized(report["campaigns"]["host"]) == normalized(report["campaigns"]["pc"])
        report.update(status="PASS", pinned_linux_boots=2, actual_cases=282,
                      pinned_linux_cases=188, host_linux_cases=94,
                      pinned_linux_arch_prctl_calls=396, host_linux_arch_prctl_calls=198,
                      successful_copyout_cases=66, failed_copyout_cases=216,
                      originally_present_bytes_compared=3*(94*MEMORY-14*PAGE),
                      newly_remapped_bytes_compared_separately=3*14*PAGE,
                      original_retained_reference_files_reread=15,
                      complete_saved_observation_readback=True, decoder_rejected_controls=51,
                      pc_q35_and_host_semantic_rows_identical=True,
                      readback_added_native_or_guest_executions=0)
        artifacts = {str(path.relative_to(out)): identity(path) for path in sorted(out.rglob("*"))
                     if path.is_file() and path != out/"report.json"}
        save(out/"artifacts.json", artifacts)
        for name, value in artifacts.items():
            assert identity(out/name) == value
        report.update(artifact_manifest=identity(out/"artifacts.json"), artifact_files_reread=len(artifacts))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        checkpoint()
    print(json.dumps({key: report[key] for key in ("schema", "status", "actual_cases",
        "pinned_linux_boots", "originally_present_bytes_compared", "failed_copyout_cases",
        "decoder_rejected_controls", "runtime_qualified", "heptakernel_guest_executions")}, sort_keys=True))

if __name__ == "__main__":
    main()
