#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare deterministic sequences on Linux files and the same two files in two real guests."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import json
import os
from pathlib import Path
import random
import shutil
import struct
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_compat as compat
import test_disk_init_compat_matrix as matrix
from build_disk_init_credential_queries import digest, require
from test_disk_init_credential_guest import check
from test_disk_init_integrated_queries import verify_images

BASE = 0x600000
INITIAL = (b"Alpha\n" * 37, b"Beta\n" * 41)
NAMES = (b"alpha", b"beta")
ACTIONS = ("truncate", "allocate", "seek", "read", "write", "pread", "pwrite", "sendfile", "copy")


def workload(seed, volume):
    rng = random.Random(seed)
    page = bytearray(b"\xa5" * 4096)
    code = ["cld", "movl $4096,%ecx", "movl $0x600000,%edi", "movb $0xa5,%al", "rep stosb"]
    payload = rng.randbytes(64)
    source = NAMES[0].ljust(8, b"\0") + NAMES[1].ljust(8, b"\0") + payload
    page[:len(source)] = source
    for i in range(0, len(source), 8):
        value = int.from_bytes(source[i:i+8], "little")
        code.extend([f"movabs ${value:#x},%rax", f"movq %rax,{BASE+i:#x}"])
    calls = []

    def issue(result, nr, *args):
        address = 864 + 8*len(calls)
        require(address < 1280, "result table full")
        for reg, value in zip(("rax","rdi","rsi","rdx","r10","r8","r9"), (nr,*args)):
            code.append(f"movabs ${value:#x},%{reg}")
        code.extend(["syscall", f"movq %rax,{BASE+address:#x}"])
        struct.pack_into("<q", page, address, result)
        calls.append((nr, list(args), result))

    libc = C.CDLL(None, use_errno=True)
    with tempfile.TemporaryDirectory(dir=volume) as tmp:
        files = [Path(tmp) / name.decode() for name in NAMES]
        for path, data in zip(files, INITIAL, strict=True):
            path.write_bytes(data)
        fds = []
        try:
            for i, path in enumerate(files):
                fds.append(os.open(path, os.O_RDWR))
                issue(i, 2, BASE + 8*i, 2, 0)
            for i in range(2):
                fds.append(os.dup(fds[i]))
                issue(i+2, 32, i)
            # Guarantee all families in each sequence, then vary order and aliases.
            actions = list(ACTIONS) * 2 + [rng.choice(ACTIONS) for _ in range(6)]
            rng.shuffle(actions)
            for step, action in enumerate(actions):
                fd = rng.randrange(4)
                original = fd % 2
                peer = 1-original + 2*rng.randrange(2)
                pos = rng.choice((0,1,7,31,204,205,222,400,rng.randrange(416)))
                length = rng.randint(1, 32)
                ptr = 96 + step * 32
                if action == "truncate":
                    os.truncate(files[original], pos)
                    issue(0, 76, BASE+8*original, pos)
                elif action == "allocate":
                    mode = rng.choice((0,1,16,17))
                    rc = libc.fallocate(fds[fd], mode, C.c_long(pos), C.c_long(length))
                    require(rc == 0, f"Linux fallocate({mode}) errno {C.get_errno()}, choose a ZERO_RANGE volume")
                    issue(rc, 285, fd, mode, pos, length)
                elif action == "seek":
                    issue(os.lseek(fds[fd], pos, os.SEEK_SET), 8, fd, pos, 0)
                elif action in ("read", "pread"):
                    positional = action == "pread"
                    data = os.pread(fds[fd], length, pos) if positional else os.read(fds[fd], length)
                    page[ptr:ptr+len(data)] = data
                    issue(len(data), 17 if positional else 0, fd, BASE+ptr, length, pos)
                elif action in ("write", "pwrite"):
                    offset = rng.randint(0, 64-length)
                    data = payload[offset:offset+length]
                    positional = action == "pwrite"
                    rc = os.pwrite(fds[fd], data, pos) if positional else os.write(fds[fd], data)
                    issue(rc, 18 if positional else 1, fd, BASE+16+offset, length, pos)
                elif action == "sendfile":
                    issue(os.sendfile(fds[peer], fds[fd], None, length), 40, peer, fd, 0, length)
                elif action == "copy":
                    issue(os.copy_file_range(fds[fd], fds[peer], length), 326, fd, 0, peer, 0, length, 0)
            for fd in range(4):
                issue(os.lseek(fds[fd], 0, os.SEEK_CUR), 8, fd, 0, 1)
            for i in range(2):
                data = os.pread(fds[i], 1024, 0)
                require(len(data) == os.fstat(fds[i]).st_size, "fixture outgrew readback")
                start = 2048 + i*1024
                page[start:start+len(data)] = data
                issue(len(data), 17, i+2, BASE+start, 1024, 0)
                address = 1280+i*256
                page[address:address+256] = compat.statx(i+1, len(data))
                issue(0, 332, i, 0, 4096, 2047, BASE+address)
            for fd in (2, 0, 3, 1):
                issue(0, 3, fd)
        finally:
            for fd in fds:
                os.close(fd)
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, calls


def pair(build, link, wrapper, volume, folder, seed):
    code, expected, calls = workload(seed, volume)
    (folder / "expected.bin").write_bytes(expected)
    (folder / "calls.json").write_text(json.dumps(calls) + "\n")
    for filename in ("guest.elf", "guest32.elf"):
        shutil.copyfile(build / "image" / filename, folder / filename)
    verify_images(folder, link)
    with tempfile.TemporaryDirectory() as tmp:
        disk = guest.assemble(Path(tmp), code)

    def boot(board):
        snapshot = guest.boot(folder, board, wrapper, code)
        require(snapshot == guest.observe(folder, board, wrapper), "replay differs")
        require(disk == (folder / board / "disk.img").read_bytes(), "disk changed")
        return check(snapshot, expected, len(calls))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(boot, ("pc", "q35")))
    verify_images(folder, link)
    require(results[0]["page_sha256"] == results[1]["page_sha256"], "board mismatch")
    return dict(seed=seed, disk_sha256=digest(disk), page_sha256=digest(expected),
                calls_per_board=len(calls)+1, qmp_requests=[r["qmp_requests"] for r in results])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--linux-volume", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=0)
    run = parser.add_mutually_exclusive_group(required=True)
    run.add_argument("--pairs", type=int)
    run.add_argument("--seconds", type=int)
    args = parser.parse_args()
    require((args.pairs or args.seconds or 0) > 0, "positive duration or pair count required")
    build, wrapper = args.build.resolve(strict=True), args.qemu.resolve(strict=True)
    output = args.output.resolve()
    manifest = matrix.verify(build)
    link = manifest["link"]
    require(link["task_controls"].get("profile") == "truncate", "need the full truncate profile")
    output.mkdir(parents=True, exist_ok=False)
    config = dict(python=sys.version, kernel=os.uname().release, seed=args.seed, seconds=args.seconds,
                  pairs=args.pairs, image_sha256=link["image_sha256"], source_sha256=digest(Path(__file__).read_bytes()))
    (output / "config.json").write_text(json.dumps(config, sort_keys=True) + "\n")
    start, completed = time.monotonic(), 0
    with (output / "pairs.jsonl").open("x", buffering=1) as receipts:
        while completed == 0 or (completed < args.pairs if args.pairs else time.monotonic()-start < args.seconds):
            seed = args.seed + completed
            directory = output / f"seed-{seed}"
            directory.mkdir()
            try:
                row = pair(build, link, wrapper, args.linux_volume, directory, seed)
            except Exception as error:
                (directory / "error.txt").write_text(str(error) + "\n")
                raise
            completed += 1
            row["elapsed_seconds"] = round(time.monotonic()-start, 3)
            row["image_sha256"] = link["image_sha256"]
            receipts.write(json.dumps(row, sort_keys=True) + "\n")
            receipts.flush()
            os.fsync(receipts.fileno())
            if completed == 1 or completed % 100 == 0:
                print(json.dumps(row), flush=True)
            if completed > 1:
                shutil.rmtree(directory)
    require(matrix.verify(build) == manifest, "build drift")
    print(json.dumps(dict(board_pairs=completed, boots=2*completed, elapsed_seconds=time.monotonic()-start)))


if __name__ == "__main__":
    main()
