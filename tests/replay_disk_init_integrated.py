#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack or replay the 105-object guest observations with a locally rebuilt image."""
import argparse
import base64
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import sys
import zlib
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_integrated_queries as matrix
import test_disk_init_task_controls as task
import test_guest_disk_init_boot_observe as boot
from build_disk_init_credential_queries import require, digest
from runtime103_qmp_binding import strict_json

LANE = "heptakernel.disk-init.integrated-105.v1"
FAMILIES = dict(matrix.FAMILIES, task=task)
BOARDS = ("pc", "q35")
CAPTURE = "observations.json.xz"
EVIDENCE = ROOT / "validation/disk-init-integrated-queries-20261226"


def layout(families=FAMILIES, cases=boot.EXPECTED, snapshots=False):
    yield "boot/report.json"
    yield "query/report.json"
    for board in BOARDS:
        for case in cases:
            for name in ("command.json", "result.json", "trace.log", "qemu.log", "qmp.jsonl", "qmp-wire.jsonl"):
                yield f"boot/{board}-{case}/{name}"
            if snapshots and case not in boot.LOW_MEMORY:
                yield f"boot/{board}-{case}/snapshot.bin"
        for family in families:
            for name in ("run.json", "journal.jsonl", "wire.jsonl", "qemu.stderr"):
                yield f"query/{family}/{board}/{name}"


def translate(text, paths):
    # Change only machine-specific path prefixes in the recorded command line.
    # The file-driver argument is nested JSON so paths may need two levels of quoting.
    row = strict_json(text.encode())
    args = row if isinstance(row, list) else row["argv"]

    def replace(value):
        for old, new in paths:
            if value == old or value.startswith(old + "/"):
                return new + value[len(old):]
        return value

    for i, arg in enumerate(args):
        if i and args[i-1] == "-blockdev":
            descriptor = strict_json(arg.encode())
            if "filename" in descriptor:
                descriptor["filename"] = replace(descriptor["filename"])
                args[i] = json.dumps(descriptor)
        else:
            args[i] = replace(arg)
    return json.dumps(row, indent=2) + "\n"


def paths(build, wrapper, bootdir, querydir):
    return [(str(wrapper), "@QEMU@"), (str(build / "image"), "@IMAGE@"),
            (str(bootdir), "@BOOT@"), (str(querydir), "@QUERY@")]


def encode_snapshot(data):
    require(len(data) == 4194304, "physical capture size")
    return base64.b64encode(zlib.compress(data)).decode("ascii")


def decode_snapshot(text):
    payload = base64.b64decode(text, validate=True)
    codec = zlib.decompressobj()
    data = codec.decompress(payload, 4194305)
    require(len(data) == 4194304 and codec.eof and not codec.unused_data
            and not codec.unconsumed_tail, "physical capture framing")
    return data


def snapshot_path(text, name, old, new):
    # Preserve the full QMP journal. Wire requests carry one extra JSON
    # escape layer around the request. Replace only the monitor destination.
    _, test, log = name.split("/")
    if test in {f"{board}-{case}" for board in BOARDS for case in boot.LOW_MEMORY}:
        require("pmemsave" not in text, "unexpected memory read on refusal")
        return text

    def quoted(root):
        value = f'"{root}/{test}/snapshot.bin"'
        for _ in range(2 if log == "qmp-wire.jsonl" else 1):
            value = json.dumps(value)[1:-1]
        return value

    source = quoted(old)
    require(text.count("pmemsave ") == text.count(source) == 1, "physical capture destination")
    return text.replace(source, quoted(new))


def capture(build, wrapper, bootdir, querydir, *, families=FAMILIES, cases=boot.EXPECTED, snapshots=False):
    raw = {}
    roots = dict(boot=bootdir, query=querydir)
    for name in layout(families, cases, snapshots):
        group, path = name.split("/", 1)
        data = (roots[group] / path).read_bytes()
        if name.endswith("/snapshot.bin"):
            raw[name] = encode_snapshot(data)
            continue
        text = data.decode("utf-8")
        if snapshots and name.endswith(("/qmp.jsonl", "/qmp-wire.jsonl")):
            text = snapshot_path(text, name, bootdir, "@BOOT@")
        if name.endswith(("/command.json", "/run.json")):
            text = translate(text, paths(build, wrapper, bootdir, querydir))
        raw[name] = text
    payload = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("ascii")
    return lzma.compress(payload, preset=6)


def decode_observations(raw, families):
    # Only the local workload inventory can increase the budget. Each added
    # family carries two boards of JSON, monitor traffic and a run receipt.
    # The block-memory workload has 130 families and 23,273,930 bytes,
    # including 5.4 MB of boot traces. Keep the absolute 32 MiB ceiling.
    limit = min(32 << 20, (16 << 20) + max(0, len(families) - 88) * (192 << 10))
    unpack = lzma.LZMADecompressor(memlimit=64 << 20)
    decoded = unpack.decompress(raw, max_length=limit + 1)
    require(len(decoded) <= limit, "observation inventory exceeds byte budget")
    require(unpack.eof and not unpack.unused_data, "observation archive shape")
    return decoded


def restore(raw, build, wrapper, output, *, families=FAMILIES, cases=boot.EXPECTED, snapshots=False):
    entries = strict_json(decode_observations(raw, families))
    require(set(entries) == set(layout(families, cases, snapshots)), "observation inventory")
    bootdir, querydir = output / "boot", output / "query"
    reverse = [(y, x) for x, y in paths(build, wrapper, bootdir, querydir)]
    for name in layout(families, cases, snapshots):
        path, text = output / name, entries[name]
        if name.endswith(("/command.json", "/run.json")):
            text = translate(text, reverse)
        path.parent.mkdir(parents=True, exist_ok=True)
        if snapshots and name.endswith(("/qmp.jsonl", "/qmp-wire.jsonl")):
            text = snapshot_path(text, name, "@BOOT@", bootdir)
        path.write_bytes(decode_snapshot(text) if name.endswith("/snapshot.bin") else text.encode("utf-8"))
    for board in BOARDS:
        for case in cases:
            (bootdir / f"{board}-{case}" / "ext2.img").write_bytes(boot.stimulus(case))
    for family, module in families.items():
        folder = querydir / family
        for image in matrix.ELFS:
            shutil.copyfile(build / "image" / image, folder / image)
        if hasattr(module, "restore_disk"):
            disk = module.restore_disk(folder)
        else:
            with TemporaryDirectory() as tmp:
                disk = guest.assemble(Path(tmp), module.workload()[0])
        for board in BOARDS:
            (folder / board / "disk.img").write_bytes(disk)
    return bootdir, querydir


def verify(raw, build, wrapper):
    data = matrix.verify_build(build)
    link = data["link"]
    require(link["native_objects"] == 105 and "task_controls" in link and
            "device_activation" in link, "expected the combined 105-object profile")
    with TemporaryDirectory() as tmp:
        bootdir, querydir = restore(raw, build, wrapper, Path(tmp))
        process = subprocess.run([sys.executable, "-I", "-S", "-B", boot.__file__, "--replay",
                                  "--build", build / "image", "--output", bootdir, "--qemu", wrapper],
                                 stdout=subprocess.PIPE, check=True, timeout=120)
        observed = strict_json(process.stdout)
        results = matrix.campaign(build, querydir, wrapper, True)
        require(observed["image_sha256"] == results["image_sha256"] == link["image_sha256"] and
                observed["qemu_sha256"] == results["qemu_sha256"] == matrix.hash_file(wrapper),
                "campaign inputs differ")
        require(observed["fresh_boots"] == 0 and observed["boots"] == 8 and
                observed["native_calls"] == 80 and results["guest"]["boots"] == 12 and
                results["guest"]["syscalls"] == 272, "expected campaign sizes")
    return dict(schema=LANE, scope="PC and Q35 TCG, 1 BSP, static init, bounded RAM files",
                full_linux_acceptance="HOLD", default_profile_changed=False,
                image_sha256=link["image_sha256"], linked_sha256=link["linked_sha256"],
                build_sha256=results["build_sha256"], qemu_sha256=results["qemu_sha256"],
                provider_count=link["native_objects"], stack_proofs=link["stacks"],
                observations=dict(file=CAPTURE, sha256=digest(raw), files=len(tuple(layout()))),
                boot=dict(boots=observed["boots"], native_calls=observed["native_calls"],
                          cases=list(boot.EXPECTED)), query=results["guest"], host=results["host"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--pack", type=Path, nargs=2, metavar=("BOOT", "QUERY"),
                   help="create evidence from two successful campaigns")
    p.add_argument("--evidence", type=Path, default=EVIDENCE)
    args = p.parse_args()
    build, wrapper = args.build.resolve(strict=True), args.qemu.resolve(strict=True)
    archive, summary = args.evidence / CAPTURE, args.evidence / "summary.json"
    if args.pack:
        require(not args.evidence.exists(), "use a new evidence directory")
        raw = capture(build, wrapper, *(v.resolve(strict=True) for v in args.pack))
        result = verify(raw, build, wrapper)
        args.evidence.mkdir(parents=True, exist_ok=False)
        archive.write_bytes(raw)
        summary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    else:
        raw, saved = archive.read_bytes(), strict_json(summary.read_bytes())
        require(saved["observations"]["sha256"] == digest(raw), "archive digest differs")
        result = verify(raw, build, wrapper)
        require(saved == result, "summary differs")
    print(json.dumps(dict(image=result["image_sha256"], observations=result["observations"],
                          replayed_boots=result["boot"]["boots"] + result["query"]["boots"],
                          fresh_boots=0, host=result["host"])))


if __name__ == "__main__":
    main()
