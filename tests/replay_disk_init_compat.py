#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay 12 initialization, 20 workload and 10 selected nolibc boots from one capture."""
import argparse
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_credential_queries import digest, require
from runtime103_qmp_binding import strict_json
import replay_disk_init_integrated as base
import test_disk_init_compat_matrix as matrix
import test_disk_init_nolibc_cases as nolibc

CASES = tuple(base.boot.EXPECTED) + tuple(base.boot.LOW_MEMORY)
GROUPS = tuple(range(0, 20, 4))
EVIDENCE = ROOT / "validation/disk-init-compat-20261226"


class Program:
    def __init__(self, start):
        self.start = start

    def restore_disk(self, folder):
        with TemporaryDirectory() as tmp:
            _, disk, exe = nolibc.program(Path(tmp), nolibc.cases(None), self.start)
            shutil.copyfile(exe, folder / "init")
        return disk


FAMILIES = {**matrix.FAMILIES, **{f"nolibc/group-{i:02}": Program(i) for i in GROUPS}}


def capture(build, wrapper, boots, queries, programs, query_qemu):
    packed = base.capture(build, wrapper, boots, queries, families=matrix.FAMILIES, cases=CASES)
    entries = strict_json(lzma.decompress(packed))
    require(base.matrix.hash_file(wrapper) == base.matrix.hash_file(query_qemu), "QEMU wrapper differs")
    for name in base.layout(FAMILIES, CASES):
        if name in entries and name.endswith("/run.json"):
            entries[name] = base.translate(entries[name], [(str(query_qemu), "@QEMU@")])
        if name.startswith("query/nolibc/"):
            text = (programs / name.removeprefix("query/nolibc/")).read_bytes().decode()
            if name.endswith("/run.json"):
                text = base.translate(text, [(str(query_qemu), "@QEMU@"), (str(programs), "@QUERY@/nolibc")])
            entries[name] = text
    return lzma.compress(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())


def selected(build, folder, wrapper):
    names = nolibc.cases(None)
    results, hashes = [], []
    for i in GROUPS:
        directory = folder / f"group-{i:02}"
        base.matrix.verify_images(directory, build["link"])
        # Execute only a local rebuild of the fixture, never captured machine code.
        with TemporaryDirectory(dir=folder) as tmp:
            _, disk, exe = nolibc.program(Path(tmp), names, i)
            require(exe.read_bytes() == (directory / "init").read_bytes(), "generated executable differs")
            hashes.append(digest(exe.read_bytes()))
            proc = subprocess.run([exe], capture_output=True, timeout=10)
            require(not proc.stdout and not proc.stderr, "unexpected program output")
            observed = {"linux": nolibc.decode(proc.returncode)}
        for board in base.BOARDS:
            require((directory / board / "disk.img").read_bytes() == disk, "selected disk changed")
            state, task, _, _ = base.guest.observe(directory, board, wrapper)
            require(task[0] == 1 and task[2:] == [60, 0] and state[27:29] == [task[1], 60]
                    and state[4] == state[5] + 1 and state[5] >= 4, "incomplete program")
            observed[board] = nolibc.decode(task[1])
        for j in range(4):
            results.append(dict(id=names[i+j], line=nolibc.LINES[i+j],
                                **{name: values[j] for name, values in observed.items()}))
    require(all(row["linux"] == row["pc"] == row["q35"] == "PASS" for row in results),
            "selected expression mismatch")
    return dict(boots=10, cases=results, elf_sha256=hashes, upstream_sha256=nolibc.UPSTREAM,
                scope="20 extracted nolibc expressions in a freestanding adapter")


def verify(raw, build, wrapper):
    report = matrix.verify(build)
    image = report["link"]["image_sha256"]
    with TemporaryDirectory() as temp:
        boots, queries = base.restore(raw, build, wrapper, Path(temp), families=FAMILIES, cases=CASES)
        process = subprocess.run([sys.executable, "-I", "-S", "-B", base.boot.__file__,
                                  "--build", build / "image", "--qemu", wrapper, "--output", boots,
                                  "--resource-refusals", "--replay"], stdout=subprocess.PIPE,
                                 check=True, timeout=120)
        init = strict_json(process.stdout)
        data = matrix.campaign(build, queries, wrapper, True)
        tests = selected(report, queries / "nolibc", wrapper)
        require(init["image_sha256"] == data["image_sha256"] == image and
                init["qemu_sha256"] == data["qemu_sha256"] == base.matrix.hash_file(wrapper),
                "input identity")
        require(init["boots"] == 12 and init["native_calls"] == 84 and init["fresh_boots"] == 0
                and data["guest"]["boots"] == 20 and data["guest"]["syscalls"] == 462,
                "incomplete campaigns")
    return dict(schema="heptakernel.disk-init-compat-104.v1", full_linux_acceptance="HOLD",
                scope="PC and Q35 TCG with one BSP and bounded RAM files",
                observations=dict(sha256=digest(raw), file=base.CAPTURE, files=len(tuple(base.layout(FAMILIES, CASES)))),
                build_sha256=data["build_sha256"], qemu_sha256=data["qemu_sha256"], image_sha256=image,
                stack_proofs=report["link"]["stacks"], native_objects=report["link"]["native_objects"],
                assembly_calls=report["link"]["assembly_calls"], host=data["host"],
                boot=dict(boots=init["boots"], native_calls=init["native_calls"], cases=CASES),
                programs=data["guest"], selected=tests)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--query-qemu", type=Path, help="original alternate path of the same query wrapper")
    p.add_argument("--pack", type=Path, nargs=3, metavar=("BOOT","QUERY","SELECTED"))
    p.add_argument("--evidence", type=Path, default=EVIDENCE)
    args = p.parse_args()
    build, wrapper = args.build.resolve(strict=True), args.qemu.resolve(strict=True)
    archive, summary = args.evidence / base.CAPTURE, args.evidence / "summary.json"
    if args.pack:
        require(not args.evidence.exists(), "choose a fresh evidence directory")
        inputs = [item.resolve(strict=True) for item in args.pack]
        raw = capture(build, wrapper, *inputs, (args.query_qemu or wrapper).resolve(strict=True))
        report = verify(raw, build, wrapper)
        original = strict_json((inputs[-1] / "report.json").read_bytes())
        require(original["kernel_sha256"] == report["image_sha256"] and
                all(original[k] == report["selected"][k] for k in ("cases","elf_sha256","upstream_sha256")),
                "selected report differs")
        args.evidence.mkdir(parents=True, exist_ok=False)
        archive.write_bytes(raw)
        summary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        raw, saved = archive.read_bytes(), strict_json(summary.read_bytes())
        require(saved["observations"]["sha256"] == digest(raw), "archive digest")
        report = verify(raw, build, wrapper)
        require(strict_json(json.dumps(report)) == saved, "campaign summary changed")
    print(json.dumps(dict(replayed_boots=42, fresh_boots=0, image=report["image_sha256"],
                          observations=report["observations"], host=report["host"])))


if __name__ == "__main__":
    main()
