#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPU-mode refusal, unchanged canonical state, and CPL3 execve retry.

The historical publisher is reconstructed byte-for-byte, not replaced by an
assembly stub. Both native objects execute the complete file-backed transaction.
The existing regression also checks Linux execution and four semantic controls.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
import build_guest_file_exec as builder
import guest_file_exec_scenario as scenario
import test_guest_file_exec as regression
from build_guest_open import compile_object, run, sha, symbols
from native_guest_entry import check_boot
from test_pinned_linux_open_order import QEMU_SHA256
from tools.bootstrap_hia_kernel import validate_compiler

SOURCE = Path("src/vfs_exec_image.hepta")
HISTORICAL_SHA256 = "1e8eb25fcadabadb3388dbae19b99842e13fe2391dcfd4c92b58ff08f5dff098"
RECORD_SIZE = 26400
CASES = {
    "four-level": None,
    "write-protection-off": "HEPTAKERNEL_EXEC_MODE_NO_WP",
    "pcid-zero": "HEPTAKERNEL_EXEC_MODE_PCID",
    "global-pages-enabled": "HEPTAKERNEL_EXEC_MODE_PGE",
}
REFUSALS = {"write-protection-off", "pcid-zero"}
HEADER = (
    "attempt", "status", "reply_status", "reply_errno", "original_cr0",
    "original_cr4", "live_cr0", "live_cr4", "live_cr3", "live_efer",
    "live_rflags", "restored_cr0", "restored_cr4", "after_cr3",
    "parent_before", "parent_after", "expected_parent", "new_directory",
    "old_directory",
)


def historical_source(source):
    text = source.decode()
    old = "  branch start_quiet mode(start_q,start_r,start_s) bad()\n"
    assert text.count(old) == 1
    text = text.replace(old, "  branch start_quiet geometry(start_q,start_r,start_s) bad()\n")
    text, blocks = re.subn(r"^block mode\(mode_q:.*?(?=^block geometry\()", "", text,
                          flags=re.M | re.S)
    text, helpers = re.subn(r"^fn exec_paging_mode\(\).*?^end\n", "", text,
                           flags=re.M | re.S)
    assert blocks == helpers == 1
    result = text.encode()
    assert sha(result) == HISTORICAL_SHA256, "Historical source bytes changed"
    return result


def observe(raw, case, subject, payload, table):
    refused = case in REFUSALS and subject == "current"
    statuses = [2, 0] if refused else [0]
    assert len(raw) == len(statuses) * RECORD_SIZE, (case, subject, len(raw))
    before_model = scenario.before_exec(payload)
    before_expected = scenario.encode(before_model)
    after_model = copy.deepcopy(before_model)
    scenario.close_exec(after_model)
    published_expected = scenario.encode(after_model, generation=2, active=1)
    rows = []
    for index, expected_status in enumerate(statuses):
        record = raw[index * RECORD_SIZE:(index + 1) * RECORD_SIZE]
        assert record[:8] == b"HKEXMODE"
        fields = dict(zip(HEADER, struct.unpack_from("<19Q", record, 8)))
        assert fields["attempt"] == index + 1
        assert fields["status"] == fields["reply_status"] == expected_status
        assert fields["reply_errno"] == ((1 << 64) - 5 if expected_status else 0)
        original0, original4 = fields["original_cr0"], fields["original_cr4"]
        assert original0 & 0x80010001 == 0x80010001
        assert original4 & 0x21020 == 0x20
        live0, live4 = original0, original4
        if case == "write-protection-off" and index == 0:
            live0 &= ~0x10000
        if case == "pcid-zero" and index == 0:
            live4 |= 0x20000
        if case == "global-pages-enabled":
            live4 |= 0x80
        assert (fields["live_cr0"], fields["live_cr4"]) == (live0, live4)
        assert fields["live_efer"] & 0xd00 == 0xd00
        assert fields["live_rflags"] & 0x600 == 0
        assert (fields["restored_cr0"], fields["restored_cr4"]) == (original0, original4)
        assert fields["live_cr3"] == fields["after_cr3"] == table["pml4"]
        assert fields["old_directory"] == table["page_directory"]
        assert fields["new_directory"] == table["gexec_tables_a"]
        assert fields["parent_before"] & ~0x60 == table["page_directory"] | 7
        assert fields["expected_parent"] & ~0x60 == fields["parent_before"] & ~0x60
        wanted_directory = table["page_directory"] if expected_status else table["gexec_tables_a"]
        assert fields["parent_after"] & ~0x60 == wanted_directory | 7
        before, after = record[160:9184], record[9184:18208]
        assert before == before_expected
        assert after == (before_expected if expected_status else published_expected)
        directory_before = struct.unpack_from("<512Q", record, 18208)
        directory_after = struct.unpack_from("<512Q", record, 22304)
        # The independent observer can set hardware A/D on identity mappings.
        # All other bits of every entry in the complete old directory are exact.
        assert all(a & ~0x60 == b & ~0x60 for a, b in zip(directory_before, directory_after))
        fields.update(
            canonical_bytes_compared=9024,
            canonical_before_sha256=sha(before), canonical_after_sha256=sha(after),
            canonical_unchanged=before == after,
            old_directory_bytes_compared=4096,
            old_directory_before_sha256=sha(record[18208:22304]),
            old_directory_after_sha256=sha(record[22304:]),
            old_directory_unchanged_except_hardware_ad=True,
            fd_ofd_inode_and_exec_pin_exact=True,
            actual_cloexec_publication=expected_status == 0,
            historical_wrong_mode_publication=subject == "historical" and case in REFUSALS,
        )
        rows.append(fields)
    return rows


def build_case(out, manifest, case, subject, object_meta):
    payload, table, sites = builder.program(False)
    old_rows, calls = builder.make_calls(payload, table, sites, case in REFUSALS)
    for suffix, data in (("initial-state.bin", scenario.encode(scenario.Model())),
                         ("expected-state.bin", scenario.expected_state(payload))):
        Path("build", builder.PREFIX + "-" + suffix).write_bytes(data)
    flags = ["HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN",
             "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO", "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK",
             "HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE", "HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC",
             "HEPTAKERNEL_EXEC_MODE_OBSERVER", *manifest["native_entry"]["flags"]]
    if CASES[case]:
        flags.append(CASES[case])
    directory = out / case / subject
    directory.mkdir(parents=True)
    boot, elf, image = (directory / name for name in ("boot.o", "guest.elf", "multiboot.elf"))
    run("cc", *["-D" + flag + "=1" for flag in flags], "-c", "-m64", "-nostdlib",
        "-fno-pie", "-o", boot, "arch/x86_64/boot.S")
    check_boot(boot)
    objects = copy.deepcopy(manifest["cases"]["ok"]["objects"])
    objects["gexec_image_f0"] = object_meta
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", "arch/x86_64/linker.ld", "-o", elf, boot,
        *[record["object"] for record in objects.values()])
    assert not subprocess.check_output(["nm", "-u", elf]).strip()
    run("objcopy", "-O", "elf32-i386", elf, image)
    binding = builder.verify_linked(elf, image, objects, payload, sites, len(old_rows))
    fixtures = {}
    for name in ("program.bin", "constants.inc.S", "user-calls.inc.S", "return-sites.inc.S",
                 "initial-state.bin", "expected-state.bin"):
        data = Path("build", builder.PREFIX + "-" + name).read_bytes()
        (directory / name).write_bytes(data)
        fixtures[name] = sha(data)
    return directory, payload, symbols(elf), dict(
        image=str(image), image_sha256=sha(image.read_bytes()), elf_sha256=sha(elf.read_bytes()),
        calls=calls, flags=flags, fixtures=fixtures, **binding)


def inputs(manifest):
    paths = set(manifest["inputs"])
    paths.update(meta["source"] for meta in manifest["cases"]["ok"]["objects"].values())
    paths.update(str(path) for path in Path("arch/x86_64").iterdir() if path.is_file())
    paths.update((str(SOURCE), "tests/fixtures/vfs_exec_paging_mode.inc.S",
                  "tools/vfs_exec_paging_mode.mk", "compatibility/hia-kernel-toolchain-lock.json"))
    for module in list(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path and Path(path).resolve().is_relative_to(ROOT):
            paths.add(str(Path(path).resolve().relative_to(ROOT)))
    return {path: sha(Path(path).read_bytes()) for path in sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "compiler-dir", "qemu", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qemu-binary", type=Path,
                        help="Pinned underlying ELF executable when --qemu is a launcher")
    parser.add_argument("--reuse-build", action="store_true",
                        help="Reuse and verify existing ordinary file-exec build artifacts")
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler, kernel_dir = args.compiler.resolve(), args.compiler_dir.resolve()
    qemu = Path(shutil.which(str(args.qemu)) or args.qemu).resolve()
    identity = validate_compiler(kernel_dir)
    qemu_identity = {str(qemu): sha(qemu.read_bytes())}
    if args.qemu_binary:
        binary = Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve()
        assert sha(binary.read_bytes()) == QEMU_SHA256
        qemu_identity[str(binary)] = QEMU_SHA256
    report = dict(schema="heptakernel.file-exec-paging-mode.v1", status="FAIL",
                  full_linux_acceptance="HOLD", compiler=identity, qemu_identity=qemu_identity,
                  pinned_qemu=bool(args.qemu_binary), cases=[])

    def save():
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    try:
        if not args.reuse_build:
            builder.main(compiler, kernel_dir)
        manifest_path = Path("build", builder.PREFIX + "-build-report.json")
        manifest = json.loads(manifest_path.read_text())
        assert manifest["core_compiler_sha256"] == sha(compiler.read_bytes()) == builder.LOCK
        assert manifest["native_entry"]["compiler"] == identity
        # This checks every input/object/image, runs the identical bytes under
        # Linux, and requires all ordinary cases and semantic controls to pass.
        regression.main(str(qemu))
        regression_path = Path("build", builder.PREFIX + "-validation.json")
        report["ordinary_regression"] = json.loads(regression_path.read_text())
        report["ordinary_regression_sha256"] = sha(regression_path.read_bytes())
        (out / "ordinary-build-report.json").write_bytes(manifest_path.read_bytes())
        (out / "ordinary-regression.json").write_bytes(regression_path.read_bytes())
        report["source_inputs"] = inputs(manifest)
        for path in report["source_inputs"]:
            target = out / "inputs" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(path).read_bytes())
        source = SOURCE.read_bytes()
        historical = historical_source(source)
        historical_path = out / "historical.hepta"
        historical_path.write_bytes(historical)
        historical_object, historical_meta = compile_object(
            str(kernel_dir / "compiler-rebuilt-2"), "historical", historical,
            "f0", "gexec_image_f0", "exec-paging-mode")
        historical_meta["source"] = str(historical_path)
        current_meta = manifest["cases"]["ok"]["objects"]["gexec_image_f0"]
        assert historical_meta["native_text_sha256"] != current_meta["native_text_sha256"]
        report["subjects"] = {"current": current_meta, "historical": historical_meta}
        save()
        for case in CASES:
            for subject, meta in report["subjects"].items():
                directory, payload, table, built = build_case(out, manifest, case, subject, meta)
                for machine in ("pc", "q35"):
                    raw_path, trace = directory / (machine + ".raw"), directory / (machine + ".trace")
                    command = [str(qemu), "-accel", "tcg", "-machine", machine, "-cpu", "max",
                               "-m", "128M", "-display", "none", "-monitor", "none", "-serial", "stdio",
                               "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                               "-debugcon", "file:" + str(raw_path), "-global", "isa-debugcon.iobase=0xe9",
                               "-kernel", built["image"], "-d", "int", "-D", str(trace)]
                    result = subprocess.run(command, capture_output=True, timeout=20)
                    (directory / (machine + ".log")).write_bytes(result.stdout)
                    (directory / (machine + ".stderr")).write_bytes(result.stderr)
                    assert not result.stderr, result.stderr
                    records = observe(raw_path.read_bytes(), case, subject, payload, table)
                    counterexample = subject == "historical" and case in REFUSALS
                    lines = result.stdout.splitlines()
                    assert result.returncode == (35 if counterexample else 45), (
                        case, subject, machine, result.returncode, result.stdout)
                    assert lines.count(b"HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED") == 1
                    assert lines.count(b"HIA CPL3 CANONICAL FILE EXECVE PASS") == int(not counterexample)
                    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == (
                        6 if case in REFUSALS and subject == "current" else 5)
                    if counterexample:
                        assert lines.count(b"HIA GUEST OPEN STATE MISMATCH") == 1
                        assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == 24
                    else:
                        assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == built["calls"]
                    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
                    row = dict(case=case, subject=subject, machine=machine, status="PASS",
                               exit_status=result.returncode, command=command, records=records,
                               historical_counterexample=counterexample, **built,
                               admitted_frames=lines.count(b"HIA GUEST OPEN FRAME ADMITTED"),
                               old_image_refusals_unchanged=lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED"),
                               raw_sha256=sha(raw_path.read_bytes()), log_sha256=sha(result.stdout),
                               trace_sha256=sha(trace.read_bytes()))
                    report["cases"].append(row)
                    save()
                    print(case, subject, machine, "PASS", [record["status"] for record in records], flush=True)
        assert inputs(manifest) == report["source_inputs"]
        assert validate_compiler(kernel_dir) == identity
        assert {path: sha(Path(path).read_bytes()) for path in qemu_identity} == qemu_identity
        assert sha(compiler.read_bytes()) == builder.LOCK
        # Retain complete source/native/image/raw inputs. The ordinary builder's
        # fixed-prefix outputs are copied only after all runtime checks finish.
        artifacts = out / "ordinary-artifacts"
        artifacts.mkdir(exist_ok=True)
        for path in sorted(Path("build").glob(builder.PREFIX + "-*")):
            if path.is_file():
                shutil.copyfile(path, artifacts / path.name)
        for path in sorted(Path("build").glob("exec-paging-mode-historical*.o")):
            shutil.copyfile(path, out / path.name)
        report.update(status="PASS", runs=len(report["cases"]),
                      historical_wrong_mode_publications=sum(row["historical_counterexample"] for row in report["cases"]),
                      refused_then_successful_retries=sum(row["subject"] == "current" and row["case"] in REFUSALS for row in report["cases"]),
                      all_target_code_hia=False,
                      remaining_assembly="bootstrap, syscall capture/return, fixture orchestration, independent mode observer")
    except BaseException as error:
        report["error"] = repr(error)
        save()
        raise
    save()


if __name__ == "__main__":
    main()
