"""Private transport and bounded ordinary CI artifact byte readback; no project execution."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import urllib.parse
import urllib.request
import zipfile
import encodings.cp437

assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
HEAD = "f87658708f2ee368b5d2b6bfb87e1f5c5ebc69f9"
RUN = 51436368234
JOB = 158942097035
COMPONENT = "jiffies64_to_units_hz"
BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-jiffies64-to-units-hz-ci-f8765870-r1")
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_MEMBER = 512 * 1024 * 1024
MAX_PAYLOAD = 1024 * 1024 * 1024
MAX_MEMBERS = 4096
CHUNK = 1024 * 1024
SELECTED = frozenset({
    COMPONENT + "-build/report.json",
    COMPONENT + "-build/admission/static-link-report.json",
    COMPONENT + "-host/report.json",
    COMPONENT + "-replay/report.json",
    "static-admission-source/report.json",
    "jiffies64-to-units-hz-source/report.json",
    COMPONENT + "-build/objects/compile-0.json",
    COMPONENT + "-build/objects/compile-0.stdin",
    COMPONENT + "-build/objects/compile-0.stdout",
    COMPONENT + "-build/objects/compile-0.stderr",
    COMPONENT + "-build/inputs/src/linux_jiffies64_to_units_hz_v1.hepta",
    COMPONENT + "-build/inputs/tools/author_linux_jiffies64_to_units_hz_v1.py",
    COMPONENT + "-build/inputs/compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json",
    COMPONENT + "-build/inputs/compatibility/hia-link-disjoint-toolchain-lock.json",
    "restored-tools/report.json",
})
PATTERNS = {
    "signed-AWS-query": rb"(?i)X-Amz-Signature=[0-9a-f]{32,}",
    "signed-Azure-query": rb"(?i)(?:[?&]sig=)[A-Za-z0-9%+/=]{16,}",
    "signed-Google-query": rb"(?i)X-Goog-Signature=[0-9a-f]{32,}",
    "bearer-credential": rb"(?i)Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}",
    "github-credential": rb"(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,})",
}
class Refusal(Exception):
    pass
def require(condition, message):
    if not condition:
        raise Refusal(message)
def raw_identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }
def digest_file(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and path.resolve() == path,
            "original artifact must be a canonical single-link regular file")
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    length = 0
    with path.open("rb") as stream:
        while True:
            block = stream.read(CHUNK)
            if not block:
                break
            sha.update(block)
            git.update(block)
            length += len(block)
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns", "st_nlink")
    require(tuple(getattr(before, k) for k in fields) == tuple(getattr(after, k) for k in fields),
            "original artifact changed during read")
    require(length == before.st_size, "original artifact read length mismatch")
    return {"bytes": length, "sha256": sha.hexdigest(), "git_blob": git.hexdigest(),
            "mode": stat.S_IMODE(after.st_mode)}
def emit(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o644)
    require(path.read_bytes() == raw, "new evidence file readback mismatch")
    return raw_identity(raw)
def main():
    # stdin includes a temporary transport URL and remains private. It is never
    # copied to public metadata, stderr, reports, or the original archive.
    config = json.loads(sys.stdin.buffer.read())
    require(type(config) is dict and set(config) == {"public", "download_url"}, "exact transport envelope")
    public = config["public"]
    required = {"head", "run_id", "run_attempt", "job_id", "artifact_id", "artifact_name",
                "archive_bytes", "archive_sha256"}
    require(type(public) is dict and set(public) == required, "exact public artifact binding fields")
    require(public["head"] == HEAD and public["run_id"] == RUN and public["job_id"] == JOB
            and public["run_attempt"] == 1, "fixed original CI cohort")
    require(type(public["artifact_id"]) is int and public["artifact_id"] > 0, "actual artifact id")
    require(public["artifact_name"] == "linux-time64-jiffies64_to_units_hz-v1-51436368234-1",
            "fixed original component artifact name")
    require(type(public["archive_bytes"]) is int and 0 < public["archive_bytes"] <= MAX_ARCHIVE,
            "bounded original archive size")
    require(type(public["archive_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", public["archive_sha256"]), "exact original archive SHA256")
    url = config["download_url"]
    require(type(url) is str, "private transport URL")
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password,
            "HTTPS materialized artifact reference")
    require(BASE.resolve() == BASE and not BASE.exists(), "fresh canonical evidence root")
    BASE.mkdir(mode=0o700)
    original = BASE / "original-artifact.zip"
    report = {
        "schema": "heptakernel.jiffies64-to-units-hz-ci-original-zip-readback.v1",
        "status": "FAIL", "binding": public,
        "scope": "Original ZIP bytes and standard-library data readback only",
        "new_project_imports": 0, "new_project_function_calls": 0,
        "new_compilers": 0, "new_decoders": 0, "new_gates": 0,
        "new_library_loads": 0, "new_native_calls": 0, "new_guests": 0,
        "private_transport_request_excluded_from_publication": True,
        "resource_bounds": {"archive_bytes": MAX_ARCHIVE, "member_bytes": MAX_MEMBER,
                            "payload_bytes": MAX_PAYLOAD, "members": MAX_MEMBERS},
    }
    exit_code = 1
    try:
        sha = hashlib.sha256()
        downloaded = 0
        with urllib.request.urlopen(url, timeout=180) as response, original.open("xb") as stream:
            require(response.status == 200, "artifact download HTTP status")
            while True:
                block = response.read(CHUNK)
                if not block:
                    break
                downloaded += len(block)
                require(downloaded <= public["archive_bytes"], "download exceeds exact original archive size")
                sha.update(block)
                stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        original.chmod(0o600)
        require(downloaded == public["archive_bytes"], "download does not match exact original archive size")
        require(sha.hexdigest() == public["archive_sha256"], "download does not match original archive digest")
        original_before = digest_file(original)
        require(original_before["bytes"] == public["archive_bytes"]
                and original_before["sha256"] == public["archive_sha256"], "full original ZIP reread")
        files = {}
        selected = {}
        privacy = []
        total = 0
        with zipfile.ZipFile(original, "r") as archive:
            infos = archive.infolist()
            sizes = [info.file_size for info in infos]
            report["declared_zip_structure"] = {"members": len(infos), "payload_bytes": sum(sizes),
                                               "maximum_member_bytes": max(sizes, default=0),
                                               "scope": "Original ZIP central-directory declarations, before full CRC/data readback"}
            require(0 < len(infos) <= MAX_MEMBERS, "bounded member count")
            require(all(type(n) is int and 0 <= n <= MAX_MEMBER for n in sizes), "bounded member sizes")
            require(sum(sizes) <= MAX_PAYLOAD, "bounded complete payload size")
            for info in infos:
                name = info.filename
                posix = PurePosixPath(name)
                require(name and name == info.orig_filename and posix.as_posix() == name
                        and not posix.is_absolute() and not info.is_dir(), "canonical ordinary ZIP member")
                require("\\" not in name and "\0" not in name
                        and not any(part in ("", ".", "..", ".git") for part in name.split("/")),
                        "unsafe ZIP member path")
                require(name not in files and not info.flag_bits & 1, "duplicate or encrypted ZIP member")
                mode = info.external_attr >> 16
                require(stat.S_IFMT(mode) in (0, stat.S_IFREG), "link or special ZIP member")
                item_sha = hashlib.sha256()
                item_git = hashlib.sha1(b"blob " + str(info.file_size).encode() + b"\0")
                length = 0
                tail = b""
                retained = bytearray() if name in SELECTED else None
                kinds = set()
                with archive.open(info, "r") as stream:
                    while True:
                        block = stream.read(CHUNK)
                        if not block:
                            break
                        length += len(block)
                        require(length <= info.file_size, "expanded member exceeds declared size")
                        item_sha.update(block)
                        item_git.update(block)
                        window = tail + block
                        for kind, pattern in PATTERNS.items():
                            if re.search(pattern, window):
                                kinds.add(kind)
                        tail = window[-4096:]
                        if retained is not None:
                            require(length <= 4 * 1024 * 1024, "bounded selected original JSON")
                            retained.extend(block)
                require(length == info.file_size, "complete ZIP member read length")
                files[name] = {"bytes": length, "sha256": item_sha.hexdigest(),
                               "git_blob": item_git.hexdigest(), "zip_mode_observed": mode,
                               "crc32": info.CRC, "compressed_bytes": info.compress_size,
                               "compression_type": info.compress_type}
                privacy.extend({"path": name, "kind": kind} for kind in sorted(kinds))
                total += length
                if retained is not None:
                    # Retain exact original bytes only; json.loads is a validation
                    # read and never used to reserialize these original reports.
                    if name.endswith(".json"):
                        json.loads(retained)
                    target = BASE / "selected-originals" / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as stream:
                        stream.write(retained)
                    target.chmod(0o644)
                    require(target.read_bytes() == retained, "selected original full readback")
                    selected[name] = {"path": str(target), **raw_identity(retained)}
        require(total == sum(sizes), "complete payload accounting")
        report["selected_original_members_absent"] = sorted(SELECTED - set(selected))
        report["original_ci_job_conclusion"] = "failure"
        report["acceptance_scope"] = "Complete original ZIP byte readback only; no successful build, host calls, or saved verification inferred"
        report["privacy_matches_path_and_type_only"] = privacy
        require(not privacy, "transport or credential pattern found; keep private and do not publish payload")
        require(digest_file(original) == original_before, "original ZIP changed during member readback")
        index = {"schema": "heptakernel.original-units-ci-archive-index.v1",
                 "head": HEAD, "run_id": RUN, "run_attempt": 1, "job_id": JOB,
                 "artifact_id": public["artifact_id"], "archive": original_before,
                 "members": len(files), "payload_bytes": total,
                 "maximum_member_bytes": max(sizes), "files": files,
                 "permissions_scope": "ZIP mode observations only, not original filesystem modes"}
        index_identity = emit(BASE / "archive-index.json", index)
        report.update(status="PASS_ORIGINAL_BYTES_READBACK", archive=original_before,
                      index=index_identity, members=len(files), payload_bytes=total,
                      maximum_member_bytes=max(sizes), selected_originals=selected,
                      every_member_crc_sha_git_checked=True)
        exit_code = 0
    except BaseException as error:
        # Temporary credential URLs must not leak through exception messages.
        report["error_type"] = type(error).__name__
        report["error"] = str(error) if isinstance(error, Refusal) else "Private transport/data error; inspect private original job record"
    emit(BASE / "report.json", report)
    print(json.dumps({key: report.get(key) for key in
                      ("status", "members", "payload_bytes", "maximum_member_bytes", "error_type", "error")},
                     sort_keys=True))
    return exit_code
if __name__ == "__main__":
    raise SystemExit(main())
