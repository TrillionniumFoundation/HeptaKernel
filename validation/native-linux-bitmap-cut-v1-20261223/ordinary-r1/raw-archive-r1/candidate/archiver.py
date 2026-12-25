#!/usr/bin/env python3
"""Losslessly archive two fixed ordinary-HOST logs with standard-library I/O only."""
import gzip
import hashlib
import json
import os
import stat
import sys
import zlib

CHUNK = 1 << 20
FIELDS = ("version", "bytes", "mode", "nlink")

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def no_machine(event, args):
    if event.startswith(("subprocess.", "socket.", "ctypes.")) or event in (
        "os.system", "os.posix_spawn", "os.exec", "os.fork", "os.forkpty"):
        raise RuntimeError("data-only archival boundary: " + event)

def metadata(st):
    return {
        "version": ":".join(str(x) for x in (
            st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)),
        "bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode), "nlink": st.st_nlink,
    }

def hashes_for_size(size):
    sha = hashlib.sha256()
    git = hashlib.sha1(("blob " + str(size) + "\0").encode("ascii"))
    return sha, git

def stable_file_identity(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "archive is a regular single-link file")
        sha, git = hashes_for_size(before.st_size)
        total = 0
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            total += len(block)
            require(total <= before.st_size, "bounded archive read")
            sha.update(block)
            git.update(block)
        require(total == before.st_size and metadata(os.fstat(f.fileno())) == metadata(before),
                "complete stable archive bytes")
    require(metadata(os.stat(path, follow_symlinks=False)) == metadata(before),
            "archive path unchanged after full read")
    return {**metadata(before), "sha256": sha.hexdigest(),
            "git_blob_computed": git.hexdigest()}

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "isolated standard-library archival")
    sys.addaudithook(no_machine)
    manifest_text = sys.stdin.buffer.read((1 << 20) + 1)
    require(0 < len(manifest_text) <= (1 << 20), "bounded complete manifest")
    m = json.loads(manifest_text)
    require(m["schema"] == "heptakernel.ordinary-native-raw-archive-input.v1", "input schema")
    root, target = m["source_directory"], m["archive_directory"]
    require(os.path.isabs(root) and os.path.realpath(root) == os.path.normpath(root) == root,
            "exact canonical existing source directory")
    require(target == os.path.dirname(root) + "/raw-archive-r1"
            and os.path.realpath(os.path.dirname(target)) == os.path.dirname(target),
            "fixed sibling archive destination")
    require(not os.path.lexists(target), "new archive directory only")
    require([x["name"] for x in m["files"]] == ["journal.jsonl", "observations.jsonl"],
            "exact two original raw filenames")
    require(sum(x["bytes"] for x in m["files"]) == m["total_raw_bytes"]
            and 0 < m["total_raw_bytes"] <= 300000000, "bounded total raw extent")
    patterns = [x.encode("utf-8") for x in m["private_literals"]]
    require(patterns and all(patterns), "explicit nonempty private-literal exclusion")
    overlap = max(map(len, patterns)) - 1
    os.mkdir(target, 0o700)
    require(stat.S_IMODE(os.stat(target).st_mode) == 0o700, "private archive directory mode")
    results = []
    for entry in m["files"]:
        name = entry["name"]
        path = root + "/" + name
        require(entry["path"] == path and os.path.realpath(path) == path, "exact source path")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as original:
            before = os.fstat(original.fileno())
            pinned = {k: entry[k] for k in FIELDS}
            require(stat.S_ISREG(before.st_mode) and metadata(before) == pinned
                    and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600,
                    "full original metadata pin")
            sha, git = hashes_for_size(before.st_size)
            destination = target + "/" + name + ".gz"
            outfd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            total = newlines = crc = 0
            tail = last = b""
            with os.fdopen(outfd, "wb") as sink:
                with gzip.GzipFile(filename="", mode="wb", fileobj=sink,
                                   compresslevel=6, mtime=0) as compressed:
                    while True:
                        block = original.read(CHUNK)
                        if not block:
                            break
                        total += len(block)
                        require(total <= before.st_size, "bounded original stream")
                        scan = tail + block
                        require(not any(pattern in scan for pattern in patterns),
                                "raw contains a private literal; archive remains private")
                        tail = scan[-overlap:] if overlap else b""
                        sha.update(block)
                        git.update(block)
                        crc = zlib.crc32(block, crc)
                        newlines += block.count(b"\n")
                        last = block[-1:]
                        compressed.write(block)
                sink.flush()
                os.fsync(sink.fileno())
            require(metadata(os.fstat(original.fileno())) == pinned
                    and total == before.st_size and sha.hexdigest() == entry["sha256"],
                    "complete original source identity remains exact")
            require(last == b"\n" and newlines == entry["expected_newlines"],
                    "independently enumerated complete original JSONL line count")
            raw_git = git.hexdigest()
            archived_before_inverse = stable_file_identity(destination)
            restored_sha, restored_git = hashes_for_size(total)
            restored_bytes = restored_lines = restored_crc = 0
            require(original.seek(0) == 0, "rewind exact original descriptor for bytewise inverse")
            with gzip.open(destination, "rb") as inverse:
                while True:
                    block = inverse.read(CHUNK)
                    if not block:
                        break
                    restored_bytes += len(block)
                    require(restored_bytes <= total, "bounded gzip inverse")
                    require(original.read(len(block)) == block,
                            "every decompressed byte equals the exact original descriptor")
                    restored_sha.update(block)
                    restored_git.update(block)
                    restored_crc = zlib.crc32(block, restored_crc)
                    restored_lines += block.count(b"\n")
            require(original.read(1) == b"", "bytewise original inverse reaches complete EOF")
            require((restored_bytes, restored_lines, restored_crc,
                     restored_sha.hexdigest(), restored_git.hexdigest())
                    == (total, newlines, crc, sha.hexdigest(), raw_git),
                    "complete decompressed byte identity equals original")
            require(metadata(os.fstat(original.fileno())) == pinned,
                    "original descriptor unchanged after inverse")
        require(metadata(os.stat(path, follow_symlinks=False)) == pinned,
                "original path unchanged after archive and inverse")
        archived = stable_file_identity(destination)
        require(archived == archived_before_inverse,
                "exact compressed bytes and version unchanged across complete inverse")
        require(archived["mode"] == 0o600 and archived["nlink"] == 1,
                "complete private archive permissions and linkage")
        results.append({
            "name": name,
            "original": {"path": path, **pinned, "sha256": sha.hexdigest(),
                         "git_blob_computed": raw_git, "newlines": newlines, "crc32": crc},
            "archive": {"path": destination, **archived},
            "complete_original_read": True,
            "complete_gzip_inverse_verified": True,
            "complete_bytewise_inverse_verified": True,
            "private_literals_found": 0,
            "raw_git_object_created": False,
        })
    report = {
        "schema": "heptakernel.ordinary-native-lossless-raw-archive.v1",
        "status": "ARCHIVED", "codec": "gzip", "compression_level": 6,
        "gzip_mtime": 0, "zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
        "input_manifest_sha256": hashlib.sha256(manifest_text).hexdigest(),
        "files": results,
        "total_original_bytes": sum(x["original"]["bytes"] for x in results),
        "total_archive_bytes": sum(x["archive"]["bytes"] for x in results),
        "new_project_imports": 0, "new_compilers": 0, "new_decoders": 0,
        "new_subject_loads": 0, "new_subject_calls": 0, "new_guests": 0,
        "independent_raw_mathematical_reanalysis": False,
        "full_archive_Git_publication":
            "pending complete original archive-body readback and actual Git ACK",
    }
    output = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd = os.open(target + "/report.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(output)
        f.flush()
        os.fsync(f.fileno())
    print(json.dumps({"status": report["status"], "files": len(results),
                      "original_bytes": report["total_original_bytes"],
                      "archive_bytes": report["total_archive_bytes"]}, sort_keys=True))

if __name__ == "__main__":
    main()
