#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the completed 22-object campaign without altering its original files."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import zlib

OUTPUT = Path(__file__).resolve().parent
ROOT = OUTPUT.parents[1]
BLOCK = 1 << 20
PART_BYTES = 4 << 20
EXPECTED_REPORT = "ab2623f6382f85438e293cf1a567f0a79f2601b017ed96c58924fd57c594bd94"
EXPECTED_RECORDING = "a24153ce7a1e93550363a1da72b55fcc234312865e0190dce70747abf042af06"
HEADER = struct.Struct("<QQ6Q")


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def identity(path):
    path = Path(path)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(BLOCK):
            size += len(block)
            digest.update(block)
    return dict(bytes=size, sha256=digest.hexdigest(),
                mode=oct(stat.S_IMODE(path.stat().st_mode)))


def retain_parts(source, name):
    """Small files remain complete; larger containers retain exact byte parts."""
    source = Path(source)
    info = identity(source)
    parts = []
    with source.open("rb") as stream:
        index = 0
        while block := stream.read(PART_BYTES):
            path = OUTPUT / (name if info["bytes"] <= PART_BYTES else f"{name}.part-{index:03d}")
            assert not path.exists(), path
            path.write_bytes(block)
            retained = identity(path)
            assert retained["bytes"] == len(block)
            assert retained["sha256"] == hashlib.sha256(block).hexdigest()
            parts.append(dict(path=path.name, bytes=len(block), sha256=retained["sha256"]))
            index += 1
    digest = hashlib.sha256()
    size = 0
    for part in parts:
        with (OUTPUT / part["path"]).open("rb") as stream:
            while block := stream.read(BLOCK):
                digest.update(block)
                size += len(block)
    assert (size, digest.hexdigest()) == (info["bytes"], info["sha256"])
    return dict(path=name, bytes=info["bytes"], sha256=info["sha256"], parts=parts,
                exact_part_concatenation_checked=True)


def pack_tar(files, work, name, manifest):
    destination = work / name
    with tarfile.open(destination, "w:xz", preset=6) as archive:
        for member, path in sorted(files.items()):
            assert not path.is_symlink(), path
            row = identity(path)
            manifest[member] = dict(row, retained_in=name, original_path=str(path.resolve()))
            item = tarfile.TarInfo(member)
            item.size, item.mode, item.mtime = row["bytes"], int(row["mode"], 8), 0
            with path.open("rb") as stream:
                archive.addfile(item, stream)
    seen = set()
    with tarfile.open(destination, "r:xz") as archive:
        for item in archive:
            assert item.isfile() and item.name in files and item.name not in seen
            digest, size = hashlib.sha256(), 0
            with archive.extractfile(item) as stream:
                while block := stream.read(BLOCK):
                    size += len(block)
                    digest.update(block)
            row = manifest[item.name]
            assert (size, digest.hexdigest(), item.mode) == (
                row["bytes"], row["sha256"], int(row["mode"], 8)), item.name
            assert identity(files[item.name]) == {key: row[key] for key in ("bytes", "sha256", "mode")}
            seen.add(item.name)
    assert seen == set(files)
    result = retain_parts(destination, name)
    result.update(files=len(files), original_bytes=sum(manifest[name]["bytes"] for name in files),
                  every_member_reopened_and_hash_checked=True)
    return result


def pack_recording(source, work, report, manifest):
    """Retain all decoded bytes, then attempt exact original gzip reconstruction."""
    original = identity(source)
    assert original["sha256"] == EXPECTED_RECORDING
    assert original["bytes"] == report["raw"]["compressed_bytes"]
    with source.open("rb") as stream:
        gzip_header = stream.read(10)
    assert gzip_header == bytes.fromhex("1f8b08000000000002ff")
    xz_path = work / "native-call-records.bin.xz"
    digest, size = hashlib.sha256(), 0
    with gzip.open(source, "rb") as raw, lzma.open(xz_path, "wb", preset=6,
                                                 check=lzma.CHECK_CRC64) as compressed:
        while block := raw.read(BLOCK):
            digest.update(block)
            size += len(block)
            compressed.write(block)
    payload_sha = digest.hexdigest()
    restored = work / "reconstructed-native-calls.bin.gz"
    observed, decoded_size = hashlib.sha256(), 0
    with lzma.open(xz_path, "rb") as raw, restored.open("xb") as container:
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, mtime=0,
                           fileobj=container) as original_format:
            def take(amount):
                nonlocal decoded_size
                value = raw.read(amount)
                assert len(value) == amount, (amount, len(value))
                observed.update(value)
                decoded_size += len(value)
                original_format.write(value)
                return value
            assert take(8) == b"HIAPUC01"
            for index in range(report["raw"]["records"]):
                observed_index, result, *lengths = HEADER.unpack(take(HEADER.size))
                assert observed_index == index and 0 <= result < 1 << 64
                for length in lengths:
                    remaining = length
                    while remaining:
                        block_size = min(remaining, BLOCK)
                        take(block_size)
                        remaining -= block_size
            assert raw.read(1) == b""
    assert (decoded_size, observed.hexdigest()) == (size, payload_sha)
    reconstruction = identity(restored)
    exact = (reconstruction["bytes"], reconstruction["sha256"]) == (
        original["bytes"], original["sha256"])
    retained = retain_parts(xz_path, "native-call-records.bin.xz")
    retained.update(records=report["raw"]["records"], payload_bytes=size,
                    payload_sha256=payload_sha, payload_format=report["raw"]["format"],
                    all_records_reparsed=True, decoded_payload_readback_hash_checked=True,
                    original_gzip_header_hex=gzip_header.hex(),
                    original_gzip=dict(bytes=original["bytes"], sha256=original["sha256"]),
                    reconstructed_gzip=dict(bytes=reconstruction["bytes"],
                                            sha256=reconstruction["sha256"]),
                    gzip_reconstruction=dict(filename="", mtime=0, compresslevel=9,
                                             zlib_version=zlib.ZLIB_VERSION,
                                             zlib_runtime_version=zlib.ZLIB_RUNTIME_VERSION),
                    original_gzip_byte_identical_reconstruction=exact)
    manifest["campaign/native-calls.bin.gz"] = dict(
        original, retained_in="native-call-records.bin.xz",
        original_path=str(source.resolve()), decoded_payload_bytes=size,
        decoded_payload_sha256=payload_sha,
        representation="decoded-gzip-payload-in-xz",
        original_gzip_byte_identical_reconstruction=exact)
    return retained


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--launch-log", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    campaign = args.campaign.resolve()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=False)
    report_path = campaign / "report.json"
    assert identity(report_path)["sha256"] == EXPECTED_REPORT
    report = json.loads(report_path.read_bytes())
    assert report["status"] == "PASS" and report["raw"]["records"] == 31650
    assert report["protected"]["calls"] == 52 and report["controls"]["calls"] == 17
    assert report["build"]["prelink"]["objects"] == 22
    assert report["build"]["prelink"]["records"] == 51
    assert report["build"]["prelink"]["relocations"] == 35
    assert report["full_linux_acceptance"] == "HOLD" and report["guest_executions"] == 0
    for name, digest in report["source_inputs"].items():
        assert identity(campaign / "inputs" / name)["sha256"] == digest, name
    manifest = {}
    recording = pack_recording(campaign / "native-calls.bin.gz", work, report, manifest)
    print(json.dumps(dict(stage="recording", retained=recording)), flush=True)
    files = {}
    campaign_files = sorted(path for path in campaign.rglob("*") if path.is_file())
    for path in campaign_files:
        assert not path.is_symlink()
        if path.name == "report.json" and path.parent == campaign:
            continue
        if path == campaign / "native-calls.bin.gz":
            continue
        files["campaign/" + str(path.relative_to(campaign))] = path
    tools = dict(report["build"]["tools"])
    tools["linux-c-compiler"] = dict(path=report["linux"]["command"][0],
                                     sha256=report["linux"]["compiler_sha256"])
    for name, row in tools.items():
        path = Path(row["path"]).resolve()
        assert identity(path)["sha256"] == row["sha256"], name
        files["toolchains/" + name] = path
    files["launch/combined-output.log"] = args.launch_log.resolve()
    command = [
        "python", "-I", "-S", "-B", "tests/test_hia_linux_vfs_preadv2_dispatch.py",
        "--compiler-dir", ".toolchain/link-subviews-compiler",
        "--views-compiler-dir", ".toolchain/link-views-compiler",
        "--disjoint-compiler-dir", ".toolchain/link-disjoint-compiler",
        "--core-compiler", ".toolchain/compiler/native-compiler",
        "--output", "build/native-linux-vfs-preadv2-host-r1",
    ]
    invocation = work / "invocation.json"
    invocation.write_bytes(wire(dict(
        command=command, working_directory=str(ROOT), observed_exit_code=0,
        output_log_original_path=str(args.launch_log.resolve()),
        metadata_written_after_execution=True,
        command_and_exit_source="retained exec_command and write_stdin results",
        campaign_report_sha256=EXPECTED_REPORT)))
    files["launch/invocation.json"] = invocation
    archives = [
        pack_tar({"campaign/report.json": report_path}, work, "report-original.tar.xz", manifest),
        pack_tar(files, work, "campaign-originals.tar.xz", manifest),
    ]
    assert len([name for name in manifest if name.startswith("campaign/")]) == len(campaign_files)
    assert all(identity(path)["sha256"] == manifest["campaign/" + str(path.relative_to(campaign))]["sha256"]
               for path in campaign_files)
    index = dict(schema="heptakernel.native-vfs-preadv2-dispatch-artifact-index.v1",
                 original_files=manifest)
    (OUTPUT / "artifact-index.json").write_bytes(wire(index))
    summary = dict(
        schema="heptakernel.native-vfs-preadv2-dispatch-evidence.v1",
        status="PASS", full_linux_acceptance="HOLD", guest_executions=0,
        campaign="native-linux-vfs-preadv2-host-r1",
        campaign_report_sha256=EXPECTED_REPORT,
        exact_historical_profile=dict(objects=22, abi_records=51, relocations=35,
                                      gate_limit=24),
        counts={key: report[key]["calls"] for key in (
            "rwf", "legacy_vectors", "legacy_scalar", "shapes", "mixed",
            "linux", "protected", "controls")},
        complete_primary_call_records=31650,
        linux_kernel=report["linux"]["actual_kernel"],
        pinned_linux_kernel_execution_claimed=False,
        complete_loaded_text_unchanged=report["full_loaded_text_unchanged"],
        frozen_source_inputs=report["source_inputs"],
        frozen_source_count=len(report["source_inputs"]),
        frozen_campaign_inputs_rehashed=True,
        current_worktree_identity_claimed=False,
        campaign_original_file_count=len(campaign_files),
        retained_original_file_count=len(manifest),
        retained_original_file_bytes=sum(row["bytes"] for row in manifest.values()),
        archives=archives, recording=recording,
        tools=tools,
        artifact_index_sha256=identity(OUTPUT / "artifact-index.json")["sha256"],
        part_limit_bytes=PART_BYTES,
        all_retained_parts_smaller_than_5_mib=True,
        original_campaign_deleted_or_modified=False,
        remote_ci_success_claimed=False)
    (OUTPUT / "summary.json").write_bytes(wire(summary))
    restore_output = work / "restored"
    process = subprocess.run([sys.executable, "-I", "-S", "-B",
                              str(OUTPUT / "restore-evidence.py"),
                              "--output", str(restore_output)],
                             capture_output=True, timeout=600)
    (OUTPUT / "restore.stdout").write_bytes(process.stdout)
    (OUTPUT / "restore.stderr").write_bytes(process.stderr)
    assert process.returncode == 0, (process.returncode, process.stderr)
    restored = json.loads(process.stdout)
    assert restored["status"] == "PASS" and restored["restored_original_files"] == len(manifest)
    for name, path in [("campaign/" + str(path.relative_to(campaign)), path)
                       for path in campaign_files]:
        assert identity(restore_output / name) == identity(path), name
    summary["independent_restore"] = dict(
        status="PASS", original_files_restored=len(manifest),
        all_original_campaign_files_matched_again=True,
        stdout_sha256=identity(OUTPUT / "restore.stdout")["sha256"],
        stderr_sha256=identity(OUTPUT / "restore.stderr")["sha256"])
    (OUTPUT / "summary.json").write_bytes(wire(summary))
    print(json.dumps(dict(status="PASS", archives=archives, recording=recording,
                          original_files=len(manifest),
                          restore=summary["independent_restore"])), flush=True)


if __name__ == "__main__":
    main()
