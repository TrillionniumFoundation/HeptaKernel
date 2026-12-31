#!/usr/bin/env python3
"""Verify source-generated archive fragments with the exact published recipe."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import stat
import subprocess
import sys
import traceback

BASE = Path("/home/qq/heptakernel-a10c-runtime105-source-reassembly-check-v1")
MANIFEST = Path("/home/qq/heptakernel-a10c-runtime105-qualified-archive-publication-v1/publication-manifest.json")
MANIFEST_SHA256 = "d0fc743024c4575aa4fb5a9e5aae2bee2df60241d684332aa717026d8e3efd9b"
MANIFEST_VERSION = "66306:82619959:11629:1798717489622705454:1798717489622705454"
SOURCE_VERSION = "66306:47186025:95460968:1798715786717235093:1798715786717235093"
PREFIX = "validation/runtime105-restored-guest-complete-20261231-a10c/"
EVIDENCE = BASE / "evidence"
REPO = BASE / "repo"
OUTPUT = BASE / "output" / "work.tar.xz"

def version(st):
    return ":".join(str(x) for x in (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))

def git_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()

def identity_bytes(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "git_blob_sha1": git_sha(data)}

def write_new(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def write_json(path, value):
    write_new(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8"))

def open_pinned(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or version(st) != expected:
        os.close(fd)
        raise ValueError("source identity mismatch: " + str(path))
    return os.fdopen(fd, "rb")

def file_identity(path):
    return {"path": str(path), **identity_bytes(path.read_bytes())}

receipt = {
    "schema": "heptakernel.runtime105-source-fragment-reassembly-check.v1",
    "status": "RUNNING",
    "scope": "Source-generated fragments are checked against the exact identities of previously uploaded Git blobs, then reassembled with the unchanged publication-manifest recipe.",
    "git_download_performed": False,
    "original_archive_open_mode": "O_RDONLY | O_NOFOLLOW | O_CLOEXEC",
    "original_index_and_completion_opened_or_rewritten": False,
    "new_compiler_native_guest_invocations": 0,
    "new_execution_qualification_created": False,
    "git_ref_updated": False,
    "base": str(BASE),
    "part_checks": [],
}

try:
    EVIDENCE.mkdir(exist_ok=False)
    REPO.mkdir(exist_ok=False)
    OUTPUT.parent.mkdir(exist_ok=False)
    with open_pinned(MANIFEST, MANIFEST_VERSION) as source_manifest:
        manifest_raw = source_manifest.read()
        if version(os.fstat(source_manifest.fileno())) != MANIFEST_VERSION:
            raise ValueError("manifest changed while reading")
    if hashlib.sha256(manifest_raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError("manifest SHA256 mismatch")
    manifest = json.loads(manifest_raw)
    if manifest["prefix"] != PREFIX:
        raise ValueError("unexpected manifest prefix")
    write_new(REPO / PREFIX / "publication-manifest.json", manifest_raw)
    receipt["publication_manifest"] = {
        "source_path": str(MANIFEST),
        "source_version": MANIFEST_VERSION,
        **identity_bytes(manifest_raw),
    }
    archive = manifest["archive"]
    if archive["source_version"] != SOURCE_VERSION:
        raise ValueError("manifest source version mismatch")
    source_path = Path(archive["source_path"])
    parts = sorted((r for r in manifest["files"] if r["kind"] == "archive_part"), key=lambda r: r["offset"])
    if len(parts) != 16 or archive["part_count"] != 16:
        raise ValueError("unexpected part count")
    count = 0
    source_hash = hashlib.sha256()
    with open_pinned(source_path, SOURCE_VERSION) as source:
        receipt["source_version_before"] = version(os.fstat(source.fileno()))
        for row in parts:
            rel = PurePosixPath(row["path"])
            if rel.is_absolute() or ".." in rel.parts or not row["path"].startswith(PREFIX + "archive/"):
                raise ValueError("invalid archive member path")
            if row["offset"] != count:
                raise ValueError("noncontiguous source split")
            data = source.read(row["bytes"])
            actual = identity_bytes(data)
            if actual["bytes"] != row["bytes"] or actual["sha256"] != row["sha256"] or actual["git_blob_sha1"] != row["sha"]:
                raise ValueError("source part does not match uploaded blob identity: " + row["path"])
            write_new(REPO / row["path"], data)
            receipt["part_checks"].append({
                "path": row["path"],
                "offset": row["offset"],
                **actual,
                "matched_publication_manifest": True,
            })
            count += len(data)
            source_hash.update(data)
        if source.read(1):
            raise ValueError("unexpected trailing source byte")
        receipt["source_version_after_split"] = version(os.fstat(source.fileno()))
        if receipt["source_version_after_split"] != SOURCE_VERSION:
            raise ValueError("source changed while splitting")
    if count != archive["bytes"] or source_hash.hexdigest() != archive["sha256"]:
        raise ValueError("complete source archive identity mismatch")
    receipt["original_archive"] = {
        "source_path": str(source_path),
        "source_version": SOURCE_VERSION,
        "bytes": count,
        "sha256": source_hash.hexdigest(),
        "parts": len(parts),
    }
    recipe_raw = manifest["reassembly"]["python3_recipe"].encode("utf-8")
    recipe_path = EVIDENCE / "reassemble-from-publication-manifest.py"
    write_new(recipe_path, recipe_raw)
    if recipe_path.read_bytes() != recipe_raw:
        raise ValueError("recipe copy differs from manifest text")
    argv = ["/usr/bin/python3", str(recipe_path), str(REPO), str(OUTPUT)]
    invocation = {
        "argv": argv,
        "cwd": str(BASE),
        "environment_overrides": {"LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
        "timeout_seconds": 120,
    }
    write_json(EVIDENCE / "recipe.argv.json", invocation)
    env = dict(os.environ)
    env.update(invocation["environment_overrides"])
    result = subprocess.run(argv, cwd=BASE, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=120)
    write_new(EVIDENCE / "recipe.stdout.txt", result.stdout)
    write_new(EVIDENCE / "recipe.stderr.txt", result.stderr)
    write_json(EVIDENCE / "recipe.exit.json", {"exit_code": result.returncode})
    receipt["recipe"] = {
        "path": str(recipe_path),
        **identity_bytes(recipe_raw),
        "copied_exactly_from_manifest": True,
        "invocation": invocation,
        "exit_code": result.returncode,
        "stdout": identity_bytes(result.stdout),
        "stderr": identity_bytes(result.stderr),
    }
    if result.returncode != 0:
        raise ValueError("recipe exited nonzero")
    out_size = 0
    out_hash = hashlib.sha256()
    with OUTPUT.open("rb") as output:
        while True:
            block = output.read(1048576)
            if not block:
                break
            out_size += len(block)
            out_hash.update(block)
    if out_size != archive["bytes"] or out_hash.hexdigest() != archive["sha256"]:
        raise ValueError("independent reassembled archive identity mismatch")
    receipt["reassembled_archive"] = {
        "path": str(OUTPUT),
        "bytes": out_size,
        "sha256": out_hash.hexdigest(),
        "independent_full_file_verification": True,
    }
    receipt["source_version_after_reassembly"] = version(os.stat(source_path, follow_symlinks=False))
    if receipt["source_version_after_reassembly"] != SOURCE_VERSION:
        raise ValueError("source identity changed after reassembly")
    receipt["original_archive_unchanged"] = True
    receipt["part_count_verified"] = len(parts)
    artifact_paths = [
        BASE / "source_reassembly_check.py",
        recipe_path,
        EVIDENCE / "recipe.argv.json",
        EVIDENCE / "recipe.stdout.txt",
        EVIDENCE / "recipe.stderr.txt",
        EVIDENCE / "recipe.exit.json",
    ]
    receipt["artifacts"] = [file_identity(p) for p in artifact_paths]
    receipt["status"] = "PASS"
except BaseException as exc:
    receipt["status"] = "FAIL"
    receipt["failure_type"] = type(exc).__name__
    receipt["failure"] = str(exc)
    receipt["traceback"] = traceback.format_exc()

receipt_path = EVIDENCE / "source-reassembly-receipt.json"
write_json(receipt_path, receipt)
print(json.dumps({"status": receipt["status"], "receipt": file_identity(receipt_path)}, sort_keys=True))
sys.exit(0 if receipt["status"] == "PASS" else 1)
