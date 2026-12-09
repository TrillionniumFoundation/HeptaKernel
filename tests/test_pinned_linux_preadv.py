#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the original 134 positional-vector inputs on actual pinned Linux 7.3.4.

The reused kernel is unchanged. The independent PID1 transport uses ramfs,
receives inputs only, and records real syscall results, complete file/user bytes
and both shared-description cursors. This is reference evidence, not HIA code.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_pinned_linux_iovec as prior
import vfs_native_preadv_support as model

SOURCE = ROOT / "tests/linux_reference/preadv_init.c"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_TREE = "d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"
REFERENCE_SHA = "d39c0daeaf64c4fe236ee94c8c4197437a44b88d86c02486d2202534b39b720c"
NATIVE_SHA = "cbd80a49bc7cf12a6a3db14f994acc19263c0f04c3ede5f854826c1dcc83eaf1"
NATIVE_RECORD = struct.Struct("<QI6Q")
MARKER = b"HEPTAKERNEL_LINUX_PREADV "
META_SIZE = 168


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    return digest(Path(path).read_bytes())


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def checked(command, *, timeout=40):
    return subprocess.run([str(x) for x in command], capture_output=True, check=True, timeout=timeout)


def unpack_native(raw):
    stream = io.BytesIO(gzip.decompress(raw))
    assert stream.read(8) == b"HIAPVC01"
    rows = []
    while header := stream.read(NATIVE_RECORD.size):
        assert len(header) == NATIVE_RECORD.size
        index, result, *sizes = NATIVE_RECORD.unpack(header)
        assert index == len(rows) and sizes == [224, 33272, 9024] * 2
        roots = [stream.read(size) for size in sizes]
        assert [len(data) for data in roots] == sizes
        rows.append((model.signed(result), roots))
    assert len(rows) == 134
    return rows


def retained_native(path, out):
    assert sha(path) == NATIVE_SHA, "different retained native campaign"
    target = out / "retained-native"
    target.mkdir()
    with tarfile.open(path) as tar:
        report_raw = tar.extractfile("campaign/report.json").read()
        report = json.loads(report_raw)
        assert report["status"] == "PASS"
        files = {name: tar.extractfile("campaign/linux/" + name).read()
                 for name in ("linux-input.bin.gz", "linux-output.bin.gz",
                              "native-calls.bin.gz", "report.json")}
        for name, data in files.items():
            (target / name).write_bytes(data)
        (target / "campaign-report.json").write_bytes(report_raw)
        for name, expected in report["inputs"].items():
            assert sha(ROOT / name) == expected, ("retained source differs", name)
            data = tar.extractfile("campaign/inputs/" + name).read()
            assert digest(data) == expected
    linux = json.loads(files["report.json"])
    assert linux["status"] == "PASS" and linux["calls"] == 134
    return files, report["inputs"], dict(
        source_archive_sha256=sha(path), source_archive_bytes=path.stat().st_size,
        original_campaign_report_sha256=digest(report_raw),
        source_inputs=report["inputs"], original_host_kernel=linux["kernel"],
        original_loaded_subject=linux["loaded"],
        records=134, prior_records_reused_without_rerunning_native=True,
        retained_files={name: dict(bytes=len(data), sha256=digest(data))
                        for name, data in files.items()})


def export_inputs(out, files):
    all_cases = model.cases()
    selected = [(index, spec) for index, spec in enumerate(all_cases)
                if spec.get("oracle", True)]
    assert len(all_cases) == 174 and len(selected) == 134
    native = unpack_native(files["native-calls.bin.gz"])
    payload = bytearray(b"HIAPREQ1" + struct.pack("<Q", len(selected)))
    expected = []
    for index, ((source_index, spec), (native_result, roots)) in enumerate(zip(selected, native)):
        graph, request, arena, state = model.spec_case(spec, index)
        assert roots[:3] == [request, arena, state], ("native before", spec["name"])
        result, user = model.expected(graph, request, arena, state)
        after_state = graph.encode() + state[8992:]
        assert (native_result, roots[3], roots[4][:4096], roots[5]) == (
            result, request, user, after_state), ("native after/model", spec["name"])
        original = model.initial(spec)
        assert spec.get("inode", 1) == 1 and not spec.get("shared_graph")
        inode = original.inodes[0]
        arguments = [295 + spec["op"], spec.get("fd", 0) & model.U64,
                     model.get(request, 32), model.get(request, 40),
                     spec.get("mode", 3), spec.get("flags", 0),
                     spec.get("cursor", 3), inode[1],
                     model.get(request, 64), model.get(request, 48)]
        payload += struct.pack("<10Q", *arguments) + bytes(inode[2]) + arena[:4096]
        final_size = graph.inodes[0][1]
        expected.append(dict(index=index, original_case_index=source_index, name=spec["name"],
            arguments=arguments, result=result, cursor=graph.ofds[0][2],
            file_hex=bytes(graph.inodes[0][2][:final_size]).hex(), page_hex=user.hex(),
            native_after_state_sha256=digest(roots[5]), native_after_arena_sha256=digest(roots[4])))
    original_input = gzip.decompress(files["linux-input.bin.gz"])
    assert bytes(payload) == original_input, "input differs from original 134 raw cases"
    (out / "inputs.bin").write_bytes(payload)
    metadata = dict(total_cases=174, included=134,
                    exclusions=[dict(index=i, name=s["name"]) for i, s in enumerate(all_cases)
                                if not s.get("oracle", True)],
                    selection="unchanged pre-existing oracle=true cases; selected before execution",
                    base=model.BASE, expected=expected)
    (out / "expected.json.gz").write_bytes(gzip.compress(
        json.dumps(metadata, sort_keys=True).encode(), mtime=0))
    # Every prior Linux output is independently parsed against the Python graph,
    # rather than being used to generate the new reference's expected values.
    prior_check = check_records(gzip.decompress(files["linux-output.bin.gz"]), expected, footer=False)
    assert prior_check["complete"] and not prior_check["failures"]
    return metadata, prior_check


def check_records(raw, expected, *, footer=True):
    rows, failures = [], []
    if len(raw) < 16 or raw[:8] != b"HIAPRES1":
        return dict(complete=False, rows=[], failures=[dict(reason="header")])
    count = struct.unpack_from("<Q", raw, 8)[0]
    cursor = 16
    for index, wanted in enumerate(expected):
        if cursor + 40 > len(raw):
            break
        number, result, position, size, alias = struct.unpack_from("<QqQQQ", raw, cursor)
        cursor += 40
        if size > 8193 or cursor + size + 4096 > len(raw):
            failures.append(dict(index=index, reason="record-size"))
            break
        content, page = raw[cursor:cursor + size], raw[cursor + size:cursor + size + 4096]
        cursor += size + 4096
        mismatch = []
        if number != index: mismatch.append("index")
        if result != wanted["result"]: mismatch.append("result")
        if position != wanted["cursor"]: mismatch.append("cursor")
        if alias != wanted["cursor"]: mismatch.append("shared-alias-cursor")
        if content != bytes.fromhex(wanted["file_hex"]): mismatch.append("full-file")
        if page != bytes.fromhex(wanted["page_hex"]): mismatch.append("full-user-page")
        row = dict(index=index, original_case_index=wanted["original_case_index"],
                   name=wanted["name"], result=result, cursor=position, alias_cursor=alias,
                   file_bytes=size, file_sha256=digest(content), page_sha256=digest(page),
                   status="FAIL" if mismatch else "PASS", mismatches=mismatch)
        rows.append(row)
        if mismatch: failures.append(row)
    final = b"LPV734OK" + struct.pack("<Q", len(expected)) if footer else b""
    complete = count == len(expected) == len(rows) and raw[cursor:] == final
    return dict(complete=complete, rows=rows, failures=failures,
                matching_records=sum(row["status"] == "PASS" for row in rows),
                raw_bytes=len(raw), raw_sha256=digest(raw))


def check_metadata(raw, expected):
    assert raw[:8] == b"LPVMETA1"
    assert struct.unpack_from("<2Q", raw, 8) == (134, META_SIZE)
    assert len(raw) == 24 + 134 * META_SIZE + 16
    assert raw[-16:] == b"LPVMETAD" + struct.pack("<Q", 134)
    rows = []
    for index, wanted in enumerate(expected):
        values = struct.unpack_from("<21Q", raw, 24 + META_SIZE * index)
        assert values[:11] == (index, *wanted["arguments"]), (index, "original ABI")
        actual, fd, alias, write, close, seek, fdflag, aliasflag, status, aliasstatus = values[11:]
        logical = wanted["arguments"][1]
        mapped = fd | (logical & 0xffffffff00000000) if logical & 0xffffffff == 0 else model.U64
        assert actual == mapped and 0 <= fd < 1024 and 0 <= alias < 1024 and fd != alias
        assert (write, close, seek) == (wanted["arguments"][7], 0, wanted["arguments"][6])
        assert fdflag == aliasflag == 0
        expected_flags = wanted["arguments"][4] - 1 | wanted["arguments"][5]
        assert status & 1027 == aliasstatus & 1027 == expected_flags
        rows.append(dict(index=index, actual_fd=actual, opened_fd=fd, alias_fd=alias,
                         initial_write=write, initial_seek=seek, flags=status, alias_flags=aliasstatus))
    return dict(records=len(rows), rows=rows, all_original_abi_words_preserved=True,
                only_valid_logical_fd_translated=True, complete=True,
                raw_sha256=digest(raw), raw_bytes=len(raw))


def reference_kernel(archive, out):
    assert sha(archive) == REFERENCE_SHA
    reference = out / "reference"
    reference.mkdir()
    members = []
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            path = Path(member.name)
            assert path.parts[0] == "network-build" and ".." not in path.parts
            data = tar.extractfile(member).read()
            destination = reference / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            members.append(dict(path=member.name, bytes=len(data), sha256=digest(data)))
    build = reference / "network-build"
    kernel, config = build / "arch/x86/boot/bzImage", build / ".config"
    assert sha(kernel) == prior.KERNEL_SHA and sha(config) == prior.CONFIG_SHA
    assert (build / "include/config/kernel.release").read_text().strip() == "7.3.4"
    text = config.read_text()
    for line in ("# CONFIG_SHMEM is not set", "# CONFIG_MEMFD_CREATE is not set",
                 "CONFIG_MMU=y", "CONFIG_PROC_FS=y", "CONFIG_BINFMT_ELF=y"):
        assert line in text.splitlines()
    fixed = ROOT / "tests/linux_reference/preadv_locked"
    identity = json.loads((fixed / "identity.json").read_text())
    assert (identity["commit"], identity["tree"], identity["version"]) == (LINUX_COMMIT, LINUX_TREE, "7.3.4")
    for row in identity["files"]:
        assert sha(fixed / row["path"]) == row["sha256"]
    table_raw = (fixed / "arch/x86/entry/syscalls/syscall_64.tbl").read_bytes()
    table = {fields[2]: int(fields[0]) for line in table_raw.decode().splitlines()
             if len(fields := line.split()) >= 3 and fields[0].isdigit() and fields[1] in ("common", "64")}
    numbers = dict(read=0, write=1, close=3, lseek=8, mmap=9, mprotect=10, munmap=11,
                   dup=32, dup2=33, pause=34, getpid=39, exit=60, uname=63, fcntl=72,
                   statfs=137, ioperm=173, openat=257, preadv=295, pwritev=296, memfd_create=319)
    assert all(table[name] == value for name, value in numbers.items())
    return kernel, dict(linux_commit=LINUX_COMMIT, linux_tree=LINUX_TREE,
        reused_unmodified_image=True, rebuilt=False, reference_archive_sha256=sha(archive),
        kernel_sha256=sha(kernel), config_sha256=sha(config), archive_members=members,
        fixed_source_identity=identity, syscall_numbers=numbers,
        config=dict(CONFIG_SHMEM=False, CONFIG_MEMFD_CREATE=False, CONFIG_PROC_FS=True))


def build_init(out):
    compiler = Path(shutil.which("gcc")).resolve()
    with tempfile.TemporaryDirectory(prefix="hk-pinned-preadv-compile-") as directory:
        binary = Path(directory) / "init"
        command = [compiler, "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-tree-loop-distribute-patterns", "-fno-strict-aliasing",
            "-fno-pie", "-no-pie", "-nostdlib", "-static",
            "-Wl,--build-id=none", "-Wl,-e,_start", SOURCE, "-o", binary]
        process = subprocess.run([str(x) for x in command], capture_output=True, timeout=40)
        (out / "compile.stdout").write_bytes(process.stdout)
        (out / "compile.stderr").write_bytes(process.stderr)
        write_json(out / "compile-command.json", [str(x) for x in command])
        assert process.returncode == 0, process.stderr
        assert not checked(["nm", "-u", binary]).stdout.strip()
        elf = checked(["readelf", "-h", "-l", binary]).stdout
        assert b"INTERP" not in elf
        (out / "init.readelf").write_bytes(elf)
        guard = subprocess.run([str(binary)], capture_output=True, timeout=10)
        (out / "host-guard.stdout").write_bytes(guard.stdout)
        (out / "host-guard.stderr").write_bytes(guard.stderr)
        assert guard.returncode == 78 and not guard.stdout and not guard.stderr
        (out / "init").write_bytes(binary.read_bytes())
    entries = [("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("init", stat.S_IFREG | 0o755, (out / "init").read_bytes(), 0, 0),
        ("inputs.bin", stat.S_IFREG | 0o400, (out / "inputs.bin").read_bytes(), 0, 0)]
    initrd = out / "initramfs.cpio.gz"
    initrd.write_bytes(gzip.compress(prior.newc(entries), mtime=0))
    return initrd, dict(compiler=str(compiler), compiler_sha256=sha(compiler),
        compiler_version=checked([compiler, "--version"]).stdout.decode(),
        init_sha256=sha(out / "init"), initramfs_sha256=sha(initrd),
        expected_values_present_in_initramfs=False, host_guard_exit=78,
        initramfs_members=[row[0] for row in entries])


def checker_controls(raw, meta, expected):
    rows = {}
    # Mutate copies of retained output only. They are parser/oracle controls,
    # never substituted kernel results or inputs supplied to an execution.
    first_file_length = struct.unpack_from("<Q", raw, 16 + 24)[0]
    offsets = {"result": 16 + 8, "cursor": 16 + 16, "alias-cursor": 16 + 32,
               "file-byte": 16 + 40, "user-page": 16 + 40 + first_file_length + 768}
    for name, position in offsets.items():
        changed = bytearray(raw)
        changed[position] ^= 1
        result = check_records(changed, expected)
        assert result["failures"], name
        rows[name] = result["failures"][0]["mismatches"]
    for name, changed in (("missing-footer", raw[:-8]), ("trailing-data", raw + b"x")):
        assert not check_records(changed, expected)["complete"]
        rows[name] = "structurally rejected"
    changed = bytearray(meta)
    changed[24 + 8 * 10] ^= 1  # Original pos_h register witness.
    try:
        check_metadata(changed, expected)
    except AssertionError:
        rows["original-r8-register"] = "rejected"
    else:
        raise AssertionError("metadata mutation escaped checker")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-archive", required=True, type=Path)
    parser.add_argument("--native-archive", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--qemu-binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.pinned-linux-preadv.v1", status="FAIL",
                  reference_only=True, full_linux_acceptance="HOLD",
                  backend="initramfs-ramfs", memfd_or_tmpfs_equivalence=False,
                  bounded_capacity_cases_not_reinterpreted=True, runs=[])
    dependencies = {SOURCE, Path(__file__).resolve(), ROOT / "compatibility/linux-source-lock.json"}
    dependencies.update((ROOT / "tests/linux_reference/preadv_locked").rglob("*"))
    dependencies = {p for p in dependencies if p.is_file()}
    try:
        files, native_inputs, report["retained_native"] = retained_native(args.native_archive, out)
        dependencies.update(ROOT / name for name in native_inputs)
        metadata, report["prior_host_output_independent_comparison"] = export_inputs(out, files)
        report["input_export"] = {key: value for key, value in metadata.items() if key != "expected"}
        report["input_sha256"] = sha(out / "inputs.bin")
        report["expected_sha256"] = sha(out / "expected.json.gz")
        kernel, report["reference"] = reference_kernel(args.reference_archive, out)
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    dependencies.add(path)
        frozen = {str(p.relative_to(ROOT)): sha(p) for p in sorted(dependencies)}
        report["frozen_sources"] = frozen
        for name in frozen:
            destination = out / "frozen-sources" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
        assert sha(args.qemu_binary) == prior.QEMU_SHA
        report["execution_tools"] = dict(qemu=str(args.qemu.resolve()), qemu_sha256=sha(args.qemu),
            qemu_binary=str(args.qemu_binary.resolve()), qemu_binary_sha256=sha(args.qemu_binary),
            version=checked([args.qemu.resolve(), "--version"]).stdout.decode(),
            host_kernel=" ".join(os.uname()), python=sys.version)
        initrd, report["init"] = build_init(out)
        original_host_output = gzip.decompress(files["linux-output.bin.gz"])
        for board in ("pc", "q35"):
            raw, meta = out / (board + ".records.bin"), out / (board + ".metadata.bin")
            command = [str(args.qemu.resolve()), "-machine", board, "-cpu", "qemu64", "-m", "128M",
                "-smp", "1", "-accel", "tcg", "-nodefaults", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-no-reboot",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
                "-chardev", "file,id=records,path=" + str(raw),
                "-device", "isa-debugcon,iobase=0xe8,chardev=records",
                "-chardev", "file,id=metadata,path=" + str(meta),
                "-device", "isa-debugcon,iobase=0xe7,chardev=metadata",
                "-kernel", str(kernel), "-initrd", str(initrd),
                "-append", "console=ttyS0 panic=-1 rdinit=/init"]
            row = dict(board=board, status="FAIL", command=command)
            report["runs"].append(row)
            write_json(out / (board + ".command.json"), command)
            write_json(out / "report.json", report)
            started = time.monotonic()
            try:
                process = subprocess.run(command, capture_output=True, timeout=55)
                (out / (board + ".stdout")).write_bytes(process.stdout)
                (out / (board + ".stderr")).write_bytes(process.stderr)
                row["exit"] = process.returncode
                guest = [json.loads(line.split(MARKER, 1)[1]) for line in process.stdout.splitlines() if MARKER in line]
                row["guest_observations"] = guest
                observation = raw.read_bytes()
                row["comparison"] = check_records(observation, metadata["expected"])
                row["abi_metadata"] = check_metadata(meta.read_bytes(), metadata["expected"])
                setup = {x["name"]: x["result"] for x in guest if x.get("kind") == "setup"}
                assert setup["memfd_create-feature"] == -38 and setup["statfs-root-f_type"] == 0x858458f6
                assert setup["mmap-private-anonymous"] == model.BASE - 4096
                assert setup["mprotect-user-RW"] == setup["input-eof"] == setup["munmap-user-and-guards"] == 0
                assert process.returncode == 33
                assert row["comparison"]["complete"] and not row["comparison"]["failures"]
                assert guest[-1] == dict(kind="summary", status="COMPLETE", records=134)
                assert observation[:-16] == original_host_output
                row["complete_output_identical_to_prior_host_bytes"] = True
                row["retained_copy_checker_controls"] = checker_controls(observation, meta.read_bytes(), metadata["expected"])
                row["status"] = "PASS"
            except subprocess.TimeoutExpired as error:
                (out / (board + ".stdout")).write_bytes(error.stdout or b"")
                (out / (board + ".stderr")).write_bytes(error.stderr or b"")
                row["error"] = "QEMU timeout is failure"
            except Exception as error:
                row["error"] = repr(error)
            row["seconds"] = time.monotonic() - started
            write_json(out / "report.json", report)
            print(board, row["status"], row.get("exit"), row.get("error", ""), flush=True)
        assert all(row["status"] == "PASS" for row in report["runs"])
        assert {name: sha(ROOT / name) for name in frozen} == frozen
        assert sha(args.reference_archive) == REFERENCE_SHA and sha(args.native_archive) == NATIVE_SHA
        assert sha(args.qemu_binary) == prior.QEMU_SHA
        assert sha(args.qemu) == report["execution_tools"]["qemu_sha256"]
        report.update(status="PASS", inputs_reread_unchanged=True, actual_pinned_calls=268,
                      matched_native_records=134, no_additional_native_execution_claimed=True)
    except Exception as error:
        report["error"] = repr(error)
    finally:
        write_json(out / "report.json", report)
        args.archive.parent.mkdir(parents=True, exist_ok=True)
        assert not args.archive.exists()
        with tarfile.open(args.archive, "w:xz", preset=6) as tar:
            tar.add(out, arcname="campaign")
        print("archived", str(args.archive), args.archive.stat().st_size, sha(args.archive), flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

