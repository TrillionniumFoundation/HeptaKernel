#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Losslessly encode saved fixture inputs; never execute a native subject.

Only exact matches to the independently specified guarded INPUT buffers may
use a recipe. Every other observed byte remains an ordinary archive payload.
The original report, journals, manifests and payload identities are unchanged.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import stat
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

MODEL_SHA = "e8b4022fb079ecb286b8f1d5f079a7dfe7781a4dbac983ab60872f2abb60b659"
SCHEMA = "heptakernel.task-pair-image-plan-input-codec.v1"
MODEL = "codec/task_pair_image_plan_v1_cases.py"
INDEX = "codec/input-recipes.json"

if sys.flags.optimize or not __debug__:
    raise SystemExit("Evidence decoding requires assertions")


def safe_member(name, mode):
    path = PurePosixPath(name)
    assert not path.is_absolute() and ".." not in path.parts
    assert str(path) == name and name not in ("", ".")
    assert isinstance(mode, int) and 0 <= mode <= 0o777


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def read_archive(path):
    entries = {}
    with tarfile.open(path, "r:xz") as archive:
        for item in archive:
            safe_member(item.name, item.mode)
            assert item.isfile() and item.name not in entries
            raw = archive.extractfile(item).read()
            assert len(raw) == item.size
            entries[item.name] = (raw, item.mode)
    return entries


def write_archive(path, entries):
    assert not path.exists(), path
    with tarfile.open(path, "w:xz", preset=6) as archive:
        for name, (raw, mode) in sorted(entries.items()):
            item = tarfile.TarInfo(name)
            item.size, item.mode, item.mtime = len(raw), mode, 0
            archive.addfile(item, io.BytesIO(raw))


def input_catalog(model_source):
    """Generate INPUT bytes only; no reference/expected-output function runs."""
    assert sha(model_source) == MODEL_SHA
    with tempfile.TemporaryDirectory(prefix="image-input-codec-") as directory:
        path = Path(directory) / "input_cases.py"
        path.write_bytes(model_source)
        spec = importlib.util.spec_from_file_location("image_input_codec_cases", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        catalog = {}
        count = 0
        for index, (label, old, pair, fresh, lengths) in enumerate(module.cases()):
            count += 1
            for root, raw in enumerate((old, pair, fresh)):
                guarded = bytes([0x41 + root]) * 64 + raw + bytes([0xb7 - root]) * 64
                digest = sha(guarded)
                recipe = dict(case=index, label=label, root=root)
                if digest in catalog:
                    assert catalog[digest][0] == guarded
                else:
                    catalog[digest] = (guarded, recipe)
        assert count == 2589
        return catalog


def original_payload_check(entries):
    manifest = json.loads(entries["archive-members.json"][0])
    originals = json.loads(entries["original-paths.json"][0])
    assert set(entries) == {row["member"] for row in manifest} | {
        "archive-members.json", "original-paths.json"
    }
    total = 0
    for row in manifest:
        raw, mode = entries[row["member"]]
        assert (len(raw), sha(raw), mode) == (row["bytes"], row["sha256"], row["mode"])
        total += len(raw)
    for row in originals:
        raw, mode = entries[row["member"]]
        assert (len(raw), sha(raw), mode) == (row["bytes"], row["sha256"], row["mode"])
    return dict(payloads=len(manifest), original_paths=len(originals), payload_bytes=total)


def decode_entries(encoded_entries):
    index = json.loads(encoded_entries[INDEX][0])
    assert index["schema"] == SCHEMA and index["model_sha256"] == MODEL_SHA
    catalog = input_catalog(encoded_entries[MODEL][0])
    entries = {name: value for name, value in encoded_entries.items() if name not in (MODEL, INDEX)}
    for name, row in index["recipes"].items():
        safe_member(name, row["mode"])
        assert name.startswith("payload/") and name not in entries
        raw, recipe = catalog[row["sha256"]]
        assert recipe == row["input_recipe"] and len(raw) == row["bytes"]
        entries[name] = (raw, row["mode"])
    counts = original_payload_check(entries)
    assert counts == index["original_counts"]
    return entries, index


def pack(args):
    original = read_archive(args.original)
    counts = original_payload_check(original)
    model_source = args.model.read_bytes()
    catalog = input_catalog(model_source)
    recipes, retained = {}, {}
    for name, (raw, mode) in original.items():
        digest = sha(raw)
        candidate = catalog.get(digest) if name.startswith("payload/") else None
        if candidate is not None and raw == candidate[0]:
            recipes[name] = dict(sha256=digest, bytes=len(raw), mode=mode, input_recipe=candidate[1])
        else:
            retained[name] = (raw, mode)
    index = dict(schema=SCHEMA, model_sha256=MODEL_SHA, original_counts=counts,
                 original_archive=dict(bytes=args.original.stat().st_size,
                                       sha256=sha(args.original.read_bytes())),
                 recipes=recipes, expected_outputs_generated=0, new_subject_calls=0)
    retained[MODEL], retained[INDEX] = (model_source, 0o644), (encoded(index), 0o644)
    write_archive(args.output, retained)
    decoded, _ = decode_entries(read_archive(args.output))
    assert set(decoded) == set(original)
    for name in original:
        assert decoded[name] == original[name], name
    receipt = dict(schema=SCHEMA, status="PASS", complete_original_byte_comparison=True,
                   original_counts=counts, recipe_payloads=len(recipes),
                   recipe_bytes=sum(row["bytes"] for row in recipes.values()),
                   original_archive=index["original_archive"],
                   archive=dict(bytes=args.output.stat().st_size, sha256=sha(args.output.read_bytes())),
                   model_sha256=MODEL_SHA, expected_outputs_generated=0,
                   new_compiler_calls=0, new_native_calls=0, new_guest_calls=0)
    receipt_path = args.output.with_suffix(args.output.suffix + ".receipt.json")
    assert not receipt_path.exists()
    receipt_path.write_bytes(encoded(receipt))
    print(json.dumps(receipt, sort_keys=True))


def verify(args):
    decoded, index = decode_entries(read_archive(args.archive))
    if args.original:
        original = read_archive(args.original)
        assert set(decoded) == set(original)
        for name in original:
            assert decoded[name] == original[name], name
        assert index["original_archive"] == dict(bytes=args.original.stat().st_size,
                                                  sha256=sha(args.original.read_bytes()))
    if args.directory:
        args.directory.mkdir(parents=True, exist_ok=False)
        for name, (raw, mode) in decoded.items():
            path = args.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(stat.S_IMODE(mode))
    print(json.dumps(dict(status="PASS", **index["original_counts"],
                          compared_original_archive=bool(args.original),
                          expected_outputs_generated=0, new_native_calls=0), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("pack")
    p.add_argument("--original", required=True, type=Path)
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.set_defaults(run=pack)
    p = commands.add_parser("verify")
    p.add_argument("--archive", required=True, type=Path)
    p.add_argument("--original", type=Path)
    p.add_argument("--directory", type=Path)
    p.set_defaults(run=verify)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
