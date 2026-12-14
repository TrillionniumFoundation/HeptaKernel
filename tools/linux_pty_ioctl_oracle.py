#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile pinned x86-64 PTY ioctl definitions; exercise them on native Linux."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PINNED_HEADERS = (
    "include/uapi/asm-generic/ioctl.h",
    "include/uapi/asm-generic/ioctls.h",
    "include/uapi/linux/ioctl.h",
)
X86_OVERRIDES = ("arch/x86/include/uapi/asm/ioctl.h",
                 "arch/x86/include/uapi/asm/ioctls.h")
EXPECTED = b"PASS: 64 isolated PTY pairs; four requests plus wrong-direction refusal\n"


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args], timeout=20)


def object_oid(kind, raw):
    return hashlib.sha1(f"{kind} {len(raw)}\0".encode("ascii") + raw).hexdigest()


def pinned_root(repo, lock):
    commit = json.loads(lock.read_text(encoding="utf-8"))["linux"]["commit"]
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        raise ValueError("expected a full pinned Linux Git commit OID")
    if git(repo, "rev-parse", "HEAD") != (commit + "\n").encode("ascii"):
        raise ValueError("upstream HEAD is not the locked commit")
    raw = git(repo, "cat-file", "commit", commit)
    if object_oid("commit", raw) != commit:
        raise ValueError("raw upstream commit does not match its locked OID")
    m = re.match(rb"tree ([0-9a-f]{40})\n", raw)
    if m is None:
        raise ValueError("locked commit has no canonical root tree OID")
    tree = m[1].decode("ascii")
    if object_oid("tree", git(repo, "cat-file", "tree", tree)) != tree:
        raise ValueError("raw upstream root tree does not match its OID")
    return commit, tree


def exact_header(repo, commit, path):
    row = git(repo, "ls-tree", "--full-tree", "-z", commit, "--", path)
    match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t" + re.escape(path.encode()) + rb"\0", row)
    if not match:
        raise ValueError(f"missing or nonregular exact header: {path}")
    oid = match[1].decode()
    raw = git(repo, "cat-file", "blob", oid)
    if object_oid("blob", raw) != oid:
        raise ValueError(f"incorrect pinned Git blob bytes: {path}")
    return oid, raw


def run(repo, lock, cc):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ValueError("the Linux x86-64 LP64 runtime is required")
    commit, tree = pinned_root(repo, lock)
    if git(repo, "ls-tree", "-z", commit, "--", *X86_OVERRIDES):
        raise ValueError("pinned x86 tree has a tracked ioctl header override")
    fixture = (ROOT / "tests" / "linux_pty_ioctl_oracle.c").read_bytes()
    headers = []
    with tempfile.TemporaryDirectory(prefix="heptakernel-linux-pty-oracle-") as tmp:
        root = Path(tmp)
        for path in PINNED_HEADERS:
            oid, raw = exact_header(repo, commit, path)
            target = root / path.removeprefix("include/uapi/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            headers.append({"path": path, "blob_oid": oid})
        # Model the UAPI export for these unoverridden asm-generic headers
        # only. No dependency on the host's own ioctl macro bodies.
        (root / "asm").mkdir()
        (root / "asm" / "ioctl.h").write_text("#include <asm-generic/ioctl.h>\n",
                                             encoding="ascii")
        binary = root / "pty-ioctl"
        build_cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", tmp,
                     "-x", "c", "-", "-o", str(binary)]
        subprocess.run(build_cmd, input=fixture, check=True, timeout=20)
        output = subprocess.check_output([str(binary)], timeout=10)
        if output != EXPECTED:
            raise ValueError(f"unexpected Linux PTY oracle report: {output!r}")

        # The independent literal gate must reject a changed encoding even
        # before runtime. This negative is not a mutation of local Linux.
        tty_header = root / "asm-generic" / "ioctls.h"
        original = tty_header.read_bytes()
        wrong, count = re.subn(rb"(#define TIOCGPTLCK\s+)_IOR\(", rb"\1_IOW(", original)
        if count != 1:
            raise ValueError("unable to construct isolated direction control")
        tty_header.write_bytes(wrong)
        negative = subprocess.run(build_cmd, input=fixture, capture_output=True, timeout=20)
        if negative.returncode == 0 or b"TIOCGPTLCK number" not in negative.stderr:
            raise ValueError("wrong pin direction did not fail the expected assertion")

    return {"schema": "heptakernel.linux-x86-64-pty-ioctl-oracle.v1",
            "status": "SCOPED_HOST_LINUX_ORACLE_PASS",
            "linux_source_commit": commit, "linux_source_root": tree,
            "pinned_source_headers": headers,
            "host_kernel_release": platform.release(), "host_machine": platform.machine(),
            "fixture_sha256": hashlib.sha256(fixture).hexdigest(),
            "histories": 64, "independent_ptys_per_history": 2,
            "direction_negative_runtime_errno": "ENOTTY",
            "direction_negative_compile_assertion": "TIOCGPTLCK number",
            "command_numbers": {"TIOCGPTN": "0x80045430", "TIOCSPTLCK": "0x40045431",
                                "TIOCGPTLCK": "0x80045439", "TIOCGPTPEER": "0x00005441"},
            "heptakernel_guest_executed": False, "compat_abi_exercised": False,
            "full_rewrite_complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock", type=Path, default=ROOT / "compatibility/linux-source-lock.json")
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    print(json.dumps(run(args.repo, args.lock, args.cc), sort_keys=True))


if __name__ == "__main__":
    main()
