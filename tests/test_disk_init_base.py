#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check source generations and reproduce the three disk-init compiler executables."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_base as base
from rebuild_disk_init_base import require


def digest(data):
    return sha256(data).hexdigest()


def generations(folder, name):
    source = (folder / "candidate.hepta").read_bytes()
    program = base.HEADER.replace(b"selfhost\n", b"selfhost_exec\n") + source[len(base.HEADER):]
    initial = json.loads((folder / "B0.receipt.json").read_bytes())
    producer = digest((folder / "B0.so").read_bytes())
    require(initial["seed_only"] and initial["artifact_sha256"] == producer and
            initial["source_sha256"] == digest(source) and initial["toolchain"]["mode"] == "gnu-ld",
            "source seed differs")
    standalone = base.TOOLS[name].removesuffix("-rebuilt-2")
    for stage in ("B1", "B2", "B3", standalone):
        receipt = json.loads((folder / (stage + ".receipt.json")).read_bytes())
        data = program if stage == standalone else source
        raw = (folder / (stage if stage == standalone else stage + ".image.bin")).read_bytes()
        mode = "seed-shared" if stage == "B1" else "flat-x86-64"
        require(receipt["case"] == stage and receipt["status"] == "returned" and receipt["format"] == mode and
                receipt["artifact_sha256"] == producer and receipt["source_sha256"] == digest(data) and
                receipt["produced_sha256"] == digest(raw) and receipt["produced_bytes"] == len(raw),
                "compiler generation differs: " + name + "/" + stage)
        producer = digest(raw)
    return program


def exercise(output, reference):
    report = base.inventory(output)
    require(json.loads((output / "base-build.json").read_bytes()) == report, "base build receipt differs")
    with tempfile.TemporaryDirectory() as tmp:
        for name, spec in report["compilers"].items():
            initial = (output / spec["path"]).resolve(strict=True)
            if name == "disjoint":
                program = (output / name / base.lock(name)["compiler_source"]).read_bytes()
                candidate = (output / name / "candidate/candidate-seed.hepta").read_bytes()
                bootstrap = output / report["compilers"]["kernel"]["path"]
                base.isolated(Path(tmp), candidate, bootstrap.resolve(strict=True), spec["sha256"], "new-disjoint")
            else:
                program = generations(output / name, name)
            result = base.isolated(Path(tmp), program, initial, spec["sha256"], name)
            require(initial.read_bytes() == result.read_bytes(), "self-rebuild differs")
            if reference:
                require((reference / spec["path"]).read_bytes() == result.read_bytes(), "qualified compiler differs")
    return dict(status="PASS", compiler_bytes=sum(row["bytes"] for row in report["compilers"].values()),
                compilers=len(report["compilers"]), native_images=6, compared_reference=reference is not None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--reference", type=Path)
    args = parser.parse_args()
    print(json.dumps(exercise(args.build, args.reference), sort_keys=True))
