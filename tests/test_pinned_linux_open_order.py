#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute a real pinned-Linux openat ordering oracle, not a HIA kernel."""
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

ROOT = Path(__file__).resolve().parents[1]
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
QEMU_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
INIT = ROOT / "tests/linux_reference/open_order_init.c"
MARKER = b"HEPTAKERNEL_OPEN_ORDER "

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs)

def git(root, *args):
    return run(["git", "-C", str(root), *args], text=True, timeout=30).stdout.strip()

def present_source_identity(root):
    """Check all materialized files, including modes, against the full Git tree."""
    tree = run(["git", "-C", str(root), "ls-tree", "-rz", "--full-tree", "HEAD"], timeout=30).stdout
    expected = {}
    for record in tree.split(b"\0"):
        if not record:
            continue
        fields, name = record.split(b"\t", 1)
        mode, kind, identity = fields.split()
        if kind == b"blob":
            expected[os.fsdecode(name)] = (mode.decode(), identity.decode())
    actual = {}
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        if name == ".git" or name.startswith(".git/"):
            continue
        if path.is_symlink():
            body, mode = os.fsencode(os.readlink(path)), "120000"
        elif path.is_file():
            body = path.read_bytes()
            mode = "100755" if path.stat().st_mode & 0o111 else "100644"
        else:
            continue
        identity = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        assert expected.get(name) == (mode, identity), name
        actual[name] = identity
    assert "fs/open.c" in actual and "include/linux/file.h" in actual
    return dict(tracked_tree_blobs=len(expected), materialized_files=len(actual),
                files=actual, unexpected_files=[], all_present_files_match=True)

def newc(entries):
    result = bytearray()
    for inode, (name, mode, data, major, minor) in enumerate(entries + [("TRAILER!!!", 0, b"", 0, 0)], 1):
        name = name.encode("ascii") + b"\0"
        fields = [inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1,
                  0, len(data), 0, 0, major, minor, len(name), 0]
        result += b"070701" + b"".join(f"{v:08x}".encode() for v in fields) + name
        result += b"\0" * (-len(result) % 4)
        result += data
        result += b"\0" * (-len(result) % 4)
    result += b"\0" * (-len(result) % 512)
    return bytes(result)

def check_guest(value):
    assert value["schema"] == "heptakernel.linux-open-order-init.v1"
    assert value["status"] == "PASS" and value["pid"] == 1 and value["limit"] == 72
    release = value["kernel"]
    assert release == "7.3.4" or release.startswith(("7.3.4+", "7.3.4-"))
    expected = {("full", key): -24 for key in
                ("existing", "missing", "access-mode-three", "empty", "null", "minus-one", "long")}
    expected.update({("free-slot", "empty"): -2, ("free-slot", "null"): -14,
                     ("free-slot", "minus-one"): -14, ("free-slot", "long"): -36})
    assert len(value["records"]) == len(expected)
    observed = {}
    for row in value["records"]:
        key = (row["phase"], row["case"])
        assert key not in observed and key in expected
        assert row["result"] == row["expected"] == expected[key]
        assert row["cursor"] == 2 and row["data_unchanged"] is True
        observed[key] = row["result"]
    assert observed == expected
    assert value["truncation"] == dict(fd=71, old_cursor=2, new_cursor=0, read_bytes=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux-root", type=Path, required=True)
    parser.add_argument("--kernel-build", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--qemu-binary", type=Path, required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source, build, output = (p.resolve() for p in (args.linux_root, args.kernel_build, args.output))
    qemu, binary = args.qemu.resolve(), args.qemu_binary.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.pinned-linux-open-order.v1", status="FAIL",
                  reference_only=True, full_linux_acceptance="HOLD", runs=[])
    try:
        assert git(source, "rev-parse", "HEAD") == LINUX_COMMIT
        identity = present_source_identity(source)
        table = {}
        for line in (source / "arch/x86/entry/syscalls/syscall_64.tbl").read_text().splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0].isdigit() and fields[1] in ("64", "common"):
                table[fields[2]] = int(fields[0])
        calls = dict(write=1, close=3, lseek=8, pread64=17, dup=32, dup2=33, pause=34,
                     getpid=39, exit=60, uname=63, ioperm=173, openat=257, prlimit64=302)
        assert all(table[name] == number for name, number in calls.items())
        config = (build / ".config").read_text().splitlines()
        for name in ("64BIT", "X86_64", "BLK_DEV_INITRD", "RD_GZIP", "BINFMT_ELF",
                     "SERIAL_8250_CONSOLE", "X86_IOPL_IOPERM"):
            assert "CONFIG_" + name + "=y" in config, name
        kernel = build / "arch/x86/boot/bzImage"
        assert sha(binary) == QEMU_SHA256
        cc = Path(shutil.which(args.cc) or args.cc).resolve()
        inputs = {str(p): sha(p) for p in (INIT, Path(__file__).resolve(), kernel,
                                          build / ".config", qemu, binary, cc)}
        report.update(linux_commit=LINUX_COMMIT, linux_tree=git(source, "rev-parse", "HEAD^{tree}"),
                      source_identity=identity, source_inputs_sha256=inputs, syscall_numbers=calls,
                      qemu_version=run([str(qemu), "--version"], text=True).stdout.splitlines()[0],
                      compiler_version=run([str(cc), "--version"], text=True).stdout.splitlines()[0])
        init = output / "init"
        command = [str(cc), "-std=c11", "-Os", "-ffreestanding", "-fno-builtin",
                   "-fno-stack-protector", "-fno-tree-loop-distribute-patterns", "-fno-pie",
                   "-no-pie", "-nostdlib", "-static", "-Wl,--build-id=none", "-Wl,-e,_start",
                   str(INIT), "-o", str(init)]
        built = run(command)
        (output / "compile.stdout").write_bytes(built.stdout)
        (output / "compile.stderr").write_bytes(built.stderr)
        header = init.read_bytes()[:64]
        assert header[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", header, 16) == (2, 62)
        assert not run(["nm", "-u", str(init)]).stdout.strip()
        assert b"INTERP" not in run(["readelf", "-l", str(init)]).stdout
        guard = subprocess.run([str(init)], capture_output=True)
        assert guard.returncode == 78 and not guard.stdout and not guard.stderr
        initrd = output / "initramfs.cpio.gz"
        entries = [("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
                   ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
                   ("init", stat.S_IFREG | 0o755, init.read_bytes(), 0, 0)]
        initrd.write_bytes(gzip.compress(newc(entries), mtime=0))
        report.update(compile_command=command, init_sha256=sha(init), initramfs_sha256=sha(initrd),
                      host_execution_guard_exit=78)
        for board in ("pc", "q35"):
            command = [str(qemu), "-machine", board, "-cpu", "qemu64", "-m", "128M", "-smp", "1",
                       "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4", "-kernel", str(kernel),
                       "-initrd", str(initrd), "-append", "console=ttyS0 panic=-1 rdinit=/init"]
            (output / (board + ".command.json")).write_text(json.dumps(command, indent=2) + "\n")
            try:
                process = subprocess.run(command, capture_output=True, timeout=45)
            except subprocess.TimeoutExpired as exc:
                (output / (board + ".stdout")).write_bytes(exc.stdout or b"")
                (output / (board + ".stderr")).write_bytes(exc.stderr or b"")
                raise RuntimeError(board + ": timeout is not accepted as evidence") from exc
            (output / (board + ".stdout")).write_bytes(process.stdout)
            (output / (board + ".stderr")).write_bytes(process.stderr)
            assert process.returncode == 33, (board, process.returncode)
            lines = [line.split(MARKER, 1)[1].strip() for line in process.stdout.splitlines() if MARKER in line]
            assert len(lines) == 1
            value = json.loads(lines[0])
            check_guest(value)
            report["runs"].append(dict(board=board, exit_code=process.returncode, observed=value,
                stdout_sha256=sha(output / (board + ".stdout")),
                stderr_sha256=sha(output / (board + ".stderr"))))
            (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        assert all(sha(Path(path)) == digest for path, digest in inputs.items())
        assert sha(init) == report["init_sha256"] and sha(initrd) == report["initramfs_sha256"]
        assert present_source_identity(source) == identity
        report.update(status="PASS", inputs_reread_unchanged=True, qemu_runs=len(report["runs"]),
                      open_observations_per_run=12,
                      previous_host_differences_confirmed=["empty", "null", "minus-one"],
                      additional_long_name_capacity_order_confirmed=True)
    except Exception as exc:
        report["error"] = repr(exc)
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key:report.get(key) for key in ("status", "qemu_runs", "error")}))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
