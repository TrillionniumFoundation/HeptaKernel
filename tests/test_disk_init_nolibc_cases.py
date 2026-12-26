#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare selected Linux nolibc case expressions with byte-identical guest/host ELFs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import disk_init_boot_observe_fixture as fixture
from build_disk_init_credential_queries import require, run, digest
from runtime103_qmp_binding import strict_json

SOURCE = ROOT / "tests/linux_reference/nolibc_disk_init"
UPSTREAM = "2fb61a6e72678aa591db00944019fda6516379d910bfeac943509580cf2b036b"
EXCERPT = "c046fac16f231468e9a66b37cd9db243740108cab65d2931e38f496657af76f8"
LINES = (1615,1616,1617,1618,1619,1636,1639,1641,1643,1646,
         1663,1679,1680,1683,1695,1702,1709,1710,1711,1712)
IO_LINES = (1620,1621,1622,1637,1638,1645,1676,1677,1678,1684,1685,1686,1688,1703,1705,1707)
IO_EXCERPT = "7b373a1afcf61b5619baa4340f8d4076e0e0eaa096e7c47308c1f230047c7242"
STATES = ("PASS", "FAIL", "SKIP", "UNSUPPORTED")


def cases(source, io=False):
    excerpt, lines_wanted = (IO_EXCERPT, IO_LINES) if io else (EXCERPT, LINES)
    selected = b"".join((SOURCE / ("io.inc" if io else "cases.inc")).read_bytes().splitlines(keepends=True)[2:])
    require(digest(selected) == excerpt, "case expressions changed")
    if source:
        raw = source.read_bytes()
        require(digest(raw) == UPSTREAM, "wrong nolibc-test.c")
        lines = raw.splitlines(keepends=True)
        require(b"".join(lines[i-1] for i in lines_wanted) == selected, "source line mismatch")
    ids = re.findall(r"CASE_TEST\((\w+)\)", selected.decode("ascii"))
    require(len(set(ids)) == len(ids) == len(lines_wanted), "case inventory")
    return ids


def program(folder, ids, start, io=False):
    (folder / "ids.h").write_text("enum { " + ", ".join("id_" + v for v in ids) + " };\n")
    code = run("cc", "-S", "-Os", "-m64", "-ffreestanding", "-nostdinc", "-fno-stack-protector",
               "-fno-pie", "-fno-jump-tables", "-fno-asynchronous-unwind-tables", "-mgeneral-regs-only",
               "-mno-red-zone", "-fcf-protection=none", "-Wall", "-Wextra", "-Werror",
               *(["-DIO_CASES"] if io else []), "-DSTART=" + str(start), "-I", folder, SOURCE / "runner.c", "-o", "-").decode()
    disk = guest.assemble(folder, code)
    binary = fixture.init_elf((folder / "init.bin").read_bytes())
    require(binary == disk[13*4096:13*4096+len(binary)], "disk ELF differs")
    target = folder / "init"
    target.write_bytes(binary)
    target.chmod(0o700)
    return code, disk, target


def decode(value):
    require(0 <= value <= 255, "exit status outside eight bits")
    return [STATES[(value >> shift) & 3] for shift in range(0, 8, 2)]


def exercise(build, output, wrapper, source, replay, io=False):
    ids = cases(source, io)
    lines = IO_LINES if io else LINES
    report = strict_json((build / "report.json").read_bytes())
    require(report["status"] == "PASS", "unverified kernel build")
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    groups, images = [], []
    for start in range(0, len(ids), 4):
        folder = output / f"group-{start:02}"
        if not replay:
            folder.mkdir()
        for filename, key in (("guest.elf", "linked_sha256"), ("guest32.elf", "image_sha256")):
            if not replay:
                shutil.copyfile(build / filename, folder / filename)
            require(digest((folder / filename).read_bytes()) == report[key], "kernel identity")
        with TemporaryDirectory(dir=output.parent) as stage:
            code, disk, target = program(Path(stage), ids, start, io)
            before = digest(target.read_bytes())
            retained = folder / "init"
            if not replay:
                retained.write_bytes(target.read_bytes())
            require(retained.read_bytes() == target.read_bytes(), "changed workload")
            if io:
                for name in ("alpha", "beta"):
                    (Path(stage) / name).touch(exist_ok=False)
            proc = subprocess.run([target], cwd=stage, capture_output=True, timeout=10)
            require(not proc.stderr and not proc.stdout and before == digest(target.read_bytes()),
                    "host output or ELF drift")
        images.append(before)
        groups.append((folder, code, disk, decode(proc.returncode)))

    def one(job):
        (folder, code, disk, _), board = job
        first = None if replay else guest.boot(folder, board, wrapper, code)
        observed = guest.observe(folder, board, wrapper)
        require(replay or observed == first, "terminal observations changed")
        require((folder / board / "disk.img").read_bytes() == disk, "program bytes differ")
        state, task, _, _ = observed
        require(task[0] == 1 and task[2:] == [60, 0] and state[27:29] == [task[1], 60]
                and state[4] == state[5]+1 and state[5] >= 4, "exit or syscall counts")
        return decode(task[1])

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(one, [(g, board) for g in groups for board in ("pc", "q35")]))
    rows = []
    for i, name in enumerate(ids):
        group, pos = divmod(i, 4)
        rows.append(dict(id=name, line=lines[i], linux=groups[group][3][pos],
                         pc=results[group*2][pos], q35=results[group*2+1][pos]))
    result = dict(kernel_sha256=report["image_sha256"], upstream_sha256=UPSTREAM,
                  host_release=platform.release(), elf_sha256=images, cases=rows,
                  scope="selected nolibc expressions, freestanding adapter", full_linux_acceptance="HOLD")
    path = output / "report.json"
    if replay:
        require(strict_json(path.read_bytes()) == result, "report mismatch")
    else:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True, help="image directory containing guest32.elf")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--linux-source", type=Path, help="compare against pinned upstream nolibc-test.c")
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--io", action="store_true", help="use the separate descriptor and signal probes")
    opts = parser.parse_args()
    rows = exercise(opts.build.resolve(strict=True), opts.output.resolve(),
                    opts.qemu.resolve(strict=True), opts.linux_source, opts.replay, opts.io)
    failures = [row for row in rows if not (row["linux"] == row["pc"] == row["q35"] == "PASS")]
    print(json.dumps(dict(fresh_boots=0 if opts.replay else len(rows)//2, cases=len(rows), differences=failures)))
    sys.exit(2 if failures else 0)
