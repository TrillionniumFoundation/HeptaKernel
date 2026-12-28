#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the exact original kernel and VM-views compiler profiles without executing them."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PREFIX = ROOT / "validation/qualified-kernel-vmviews-compilers-20261227"
ARCHIVE_BYTES = 1408100
ARCHIVE_SHA256 = "036e9f85bc276cbdaeba65db0759bedef51bce4a2ddb936df605477f789584bd"
MANIFEST_BYTES = 1523527
MANIFEST_SHA256 = "fee0a7ca6734dd29fa4526ff934a7806711a97f511f653baacd0dc33c8e02f43"
PROFILE_FILES = {"kernel": 2491, "vmviews": 555}
PROFILE_BYTES = {"kernel": 40080310, "vmviews": 23246114}
SCHEMA = "heptakernel.qualified-kernel-vmviews-restoration.v1"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "canonical file path required")
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode), "regular file required")
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(st.st_mode))


def pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, ("duplicate JSON key", key))
        value[key] = item
    return value


def load_contract(archive, manifest):
    archive_id, manifest_id = identity(archive), identity(manifest)
    require((archive_id["bytes"], archive_id["sha256"]) ==
            (ARCHIVE_BYTES, ARCHIVE_SHA256), "pinned archive identity")
    require((manifest_id["bytes"], manifest_id["sha256"]) ==
            (MANIFEST_BYTES, MANIFEST_SHA256), "pinned manifest identity")
    row = json.loads(manifest.read_bytes(), object_pairs_hook=pairs)
    require(row["schema"] == "heptakernel.qualified-kernel-vmviews-capsule.v1"
            and row["status"] == "INTEGRITY_VERIFIED", "capsule schema/status")
    require(row["archive"] == dict(file="qualified-kernel-vmviews.tar.xz",
                bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256), "archive manifest binding")
    require(set(row["profiles"]) == set(PROFILE_FILES), "complete profile inventory")
    require(row["payload_files"] == 3046 and row["payload_bytes"] == 63326424,
            "complete payload totals")
    require(row["original_reports_unchanged"] is True
            and row["original_modes_preserved"] is True
            and row["candidate_lock_restored_from_original_archive"] is True
            and row["repository_lock_copies"] == [], "original report and lock provenance")
    require(row["default_runtime_installed"] is False
            and row["full_linux_acceptance"] == "HOLD", "restoration scope")
    counts = {name: 0 for name in PROFILE_FILES}
    sizes = {name: 0 for name in PROFILE_FILES}
    for name, item in row["files"].items():
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts
                and str(path) == name and len(path.parts) >= 2, ("safe member", name))
        profile = path.parts[0]
        require(profile in counts, ("unexpected profile", name))
        require(type(item["bytes"]) is int and item["bytes"] >= 0
                and type(item["mode"]) is int and 0 <= item["mode"] <= 0o777,
                ("member types/mode", name))
        prefix = row["profiles"][profile]["source_prefix"]
        require(item["source_archive_member"] == prefix + str(PurePosixPath(*path.parts[1:]))
                and item["source_path"] == "/" + item["source_archive_member"][len("payload/"):],
                ("original archive path binding", name))
        counts[profile] += 1
        sizes[profile] += item["bytes"]
    require(counts == PROFILE_FILES and sizes == PROFILE_BYTES, "fixed per-profile inventory")
    return row, archive_id, manifest_id


def members(archive, row):
    seen = set()
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            name = member.name
            require(name in row["files"] and name not in seen, ("exact member inventory", name))
            require(member.isfile() and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE),
                    ("regular archive member", name))
            expected = row["files"][name]
            require(member.size == expected["bytes"] and member.mode == expected["mode"],
                    ("archive bytes/mode", name))
            stream = tar.extractfile(member)
            require(stream is not None, ("member stream", name))
            raw = stream.read()
            require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
                    ("archive content", name))
            seen.add(name)
            yield name, raw, expected
    require(seen == set(row["files"]), "missing capsule members")


def verify_directory(output, row):
    actual = set()
    for profile in PROFILE_FILES:
        directory = output / profile
        require(directory.is_dir() and not directory.is_symlink(), ("profile directory", profile))
        for path in directory.rglob("*"):
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode),
                    ("regular restored tree", str(path)))
            if stat.S_ISREG(st.st_mode):
                actual.add(path.relative_to(output).as_posix())
    require(actual == set(row["files"]), "complete restored file inventory")
    for name, expected in row["files"].items():
        observed = identity(output / name)
        require({key: observed[key] for key in ("bytes", "mode", "sha256")} ==
                {key: expected[key] for key in ("bytes", "mode", "sha256")},
                ("restored bytes/mode/SHA", name))
    return {name: dict(files=PROFILE_FILES[name], bytes=PROFILE_BYTES[name],
                      directory=str(output / name)) for name in PROFILE_FILES}


def restore(archive, manifest, output):
    require(output.is_absolute() and output == output.resolve(), "canonical absolute output required")
    require(output != ROOT and ROOT not in output.parents,
            "restoration output must be outside the source checkout")
    require(not output.exists(), "fresh output directory required")
    row, archive_id, manifest_id = load_contract(archive, manifest)
    # Validate the complete archive before creating any restored profile.
    for _ in members(archive, row):
        pass
    require(identity(archive) == archive_id and identity(manifest) == manifest_id,
            "capsule changed during validation")
    output.mkdir(mode=0o700, parents=True)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  archive=archive_id, manifest=manifest_id, source_archive=row["source_archive"],
                  candidate_lock_source="original thirteen-profile archive",
                  original_reports_unchanged=True, original_modes_preserved=True,
                  qualification_validators_executed=False, new_subject_compiles=0,
                  new_subject_calls=0, new_guest_boots=0,
                  default_runtime_installed=False, full_linux_acceptance="HOLD")
    try:
        for name, raw, expected in members(archive, row):
            path = output / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(), expected["mode"])
        report["profiles"] = verify_directory(output, row)
        require(identity(archive) == archive_id and identity(manifest) == manifest_id,
                "capsule changed during restoration")
        report["restorer"] = identity(Path(__file__).resolve())
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        (output / "restoration-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=PREFIX / "qualified-kernel-vmviews.tar.xz")
    parser.add_argument("--manifest", type=Path, default=PREFIX / "manifest.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-only", type=Path)
    mode.add_argument("--check-capsule", action="store_true")
    args = parser.parse_args()
    archive, manifest = args.archive.resolve(strict=True), args.manifest.resolve(strict=True)
    if args.output is not None:
        result = restore(archive, manifest, args.output)
    else:
        row, archive_id, manifest_id = load_contract(archive, manifest)
        for _ in members(archive, row):
            pass
        result = dict(schema=SCHEMA, status="INTEGRITY_PASS", archive=archive_id, manifest=manifest_id,
                      payload_files=3046, payload_bytes=63326424,
                      new_subject_compiles=0, new_subject_calls=0, new_guest_boots=0,
                      default_runtime_installed=False, full_linux_acceptance="HOLD")
        if args.verify_only is not None:
            result["profiles"] = verify_directory(args.verify_only.resolve(strict=True), row)
            result["status"] = "RESTORED_READBACK_PASS"
        require(identity(archive) == archive_id and identity(manifest) == manifest_id,
                "capsule changed during readback")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
