#!/usr/bin/env python3
"""Recover selected original objects from three already completed CI artifacts.

SOURCE_ONLY .py.in template. The parent integrator owns activation after peer
review. A matrix job selects exactly one fixed READ, ADD or SUM artifact. This
program downloads saved bytes; it never calls a compiler, model, interpreter,
linker, Analyzer, author, provider, native library, or emitted target.
The complete downloaded ZIP is hash checked. Only the original objects nested
archive is fully decoded and checked; the other nested archives remain unread.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import signal
import ssl
import stat
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/recover_existing_percpu_objects_ci.py"
WORKFLOW = ".github/workflows/existing-percpu-objects-recovery.yml"
CATALOG = "validation/existing-percpu-objects-recovery-source-8180/source-inputs.json"
CATALOG_ID = {
    "bytes": 15608,
    "sha256": "d2bb7598d2bbcf55e407f3a864152797bcf1b1cb2f36b8df54d31161ca60c513",
    "git_blob": "7964dc6a9db0273e10b76c2ea014c709be2fafcc"
}
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
# Directory metadata is not a new extracted archive or a physical file tree.
# The 2 GiB declared ZIP payload ceiling comes from original data helper 6f211.
MAX_ZIP_ENTRIES = 4096
MAX_ZIP_DECLARED_BYTES = 2 * 1024 * 1024 * 1024
MAX_API_BYTES = 1024 * 1024
NETWORK_SECONDS = 60
PROCESS_SECONDS = 600
MEMORY_BYTES = 512 * 1024 * 1024
CI_SCHEMA = "heptakernel.existing-percpu-objects-data-recovery-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_OBJECTS_RECOVERY_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_OBJECTS_RECOVERY_PART_V1"
ORIGINAL_COMPILER = {
    "bytes": 810457,
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f"
}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw

def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current

def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise

def inventory(root):
    need(root.is_dir() and not root.is_symlink(), "regular output root")
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        raw = read(path)
        relative = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < MAX_ARCHIVE_FILES and total <= MAX_ARCHIVE_BYTES, "bounded complete archive inventory")
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(inventory(run) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.existing-percpu-objects-recovery-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def export_plan(named_raw):
    result, total = [], 0
    for name, raw in named_raw:
        encoded = base64.b64encode(raw).decode("ascii")
        need(base64.b64decode(encoded, validate=True) == raw, "complete export base64 roundtrip")
        total += len(encoded)
        result.append((name, raw, encoded))
    need(total <= MAX_LOG_BASE64_CHARS, "whole log export would exceed fixed bound; complete artifact retained")
    return result

def publish_original_bytes(name, raw, encoded):
    count = (len(encoded) + 4095) // 4096
    print(FILE_MARKER + " " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print(PART_MARKER + " " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)

def exact_id(value):
    need(isinstance(value, dict), "identity object")
    result = {k: value[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(result["bytes"]) is int and 0 <= result["bytes"] <= MAX_MEMBER_BYTES,
         "bounded identity length")
    need(re.fullmatch(r"[0-9a-f]{64}", result["sha256"]) is not None and
         re.fullmatch(r"[0-9a-f]{40}", result["git_blob"]) is not None, "full hash identities")
    return result

def safe_name(name, directory=False):
    need(isinstance(name, str) and bool(name) and "\x00" not in name and "\\" not in name and ":" not in name,
         "safe archive name")
    value = name[:-1] if directory and name.endswith("/") else name
    parts = value.split("/")
    need(all(part not in ("", ".", "..") for part in parts) and
         not any(ord(char) < 32 for char in value), "canonical relative archive name")
    return value

def source_inputs(case_key):
    need(Path(__file__).resolve() == ROOT / OWN_PATH, "inactive .in must first be installed by the integrator")
    need(os.environ.get("GITHUB_EVENT_NAME") == "push" and
         os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and
         os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "exact repository, branch and push")
    commit = os.environ.get("GITHUB_SHA", "")
    need(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "exact active source commit")
    catalog_raw = read(safe_path(ROOT, CATALOG))
    need(identity(catalog_raw) == CATALOG_ID, "fixed complete source catalogue")
    catalog = json.loads(catalog_raw)
    need(catalog["schema"] == "heptakernel.existing-percpu-objects-recovery-source-inputs.v1" and
         set(catalog["cases"]) == {"read", "add", "sum"} and case_key in catalog["cases"],
         "three fixed original artifacts, one selected")
    case = catalog["cases"][case_key]
    need(case["key"] == case_key and len(case["inputs"]) == 7 and len(catalog["ancestors"]) == 3,
         "seven original receipts and three inert ancestors")
    fixed = {row["path"]: exact_id(row) for row in case["inputs"].values()}
    fixed.update({path: exact_id(row) for path, row in catalog["ancestors"].items()})
    fixed[CATALOG] = CATALOG_ID
    need(len(fixed) == 11, "unique fixed runtime data inputs")
    raw, modes = {}, {}
    for relative, expected in fixed.items():
        path = safe_path(ROOT, relative)
        value = read(path)
        need(identity(value) == expected, "exact original input: " + relative)
        raw[relative], modes[relative] = value, stat.S_IMODE(path.stat().st_mode)
    for relative, env_key in ((OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                              (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        path = safe_path(ROOT, relative)
        value = read(path)
        expected_blob = os.environ.get(env_key, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected_blob) is not None and
             identity(value)["git_blob"] == expected_blob, "exact HEAD entry/workflow bytes")
        raw[relative], modes[relative] = value, stat.S_IMODE(path.stat().st_mode)
    need(len(raw) == 13, "exact per-job 13 source inputs")
    evidence = {role: raw[row["path"]] for role, row in case["inputs"].items()}
    return case, raw, modes, evidence, commit

def verify_saved_inputs(case, evidence):
    original_run = json.loads(evidence["api-run"])
    original_jobs = json.loads(evidence["api-jobs"])
    original_artifacts = json.loads(evidence["api-artifacts"])
    parent = json.loads(evidence["parent"])
    observer = json.loads(evidence["observer"])
    outer = json.loads(evidence["outer-manifest"])
    restoration = json.loads(evidence["restoration"])
    need(original_run["id"] == case["run_id"] and original_run["head_sha"] == case["source_head"] and
         original_run["head_branch"] == BRANCH and original_run["status"] == "completed" and
         original_run["conclusion"] == "success" and
         original_run["repository"]["full_name"] == REPOSITORY, "original successful official run")
    jobs = original_jobs["jobs"]
    need(original_jobs["total_count"] == 1 and len(jobs) == 1, "one complete original job response")
    job = jobs[0]
    need(job["id"] == case["job_id"] and job["run_id"] == case["run_id"] and
         job["head_sha"] == case["source_head"] and job["status"] == "completed" and
         job["conclusion"] == "success" and len(job["steps"]) == 11 and
         all(step["status"] == "completed" and step["conclusion"] == "success" for step in job["steps"]),
         "exact successful original job and eleven steps")
    need(original_artifacts["total_count"] == 1 and len(original_artifacts["artifacts"]) == 1,
         "complete original artifact response")
    verify_artifact_api(case, original_artifacts["artifacts"][0])
    need(parent["schema"] == case["parent_schema"] and parent["status"] == "LOCAL_COMPILER_CHECKS_PASS" and
         parent["repository"] == REPOSITORY and parent["source_commit"] == case["source_head"] and
         parent["source_ref"] == "refs/heads/" + BRANCH, "original parent source and status")
    need(parent["actual_original_compiler_calls"] == 2 and
         parent["exactly_two_original_compiler_invocations_verified"] is True and
         parent["two_complete_original_outputs_identical"] is True and
         parent["original_reports_preserved_without_reserialization"] is True and
         parent["original_source_profile_allowlist_or_compiler_modified"] is False, "original two-call evidence")
    need(observer["schema"] == case["observer_schema"] and observer["status"] == "PASS" and
         observer["actual_original_compiler_calls"] == 2 and len(observer["commands"]) == 2 and
         set(observer["profiles"]) == {"ordinary"}, "original ordinary observer result")
    need(parent["original_observer_report"] == identity(evidence["observer"]) and
         parent["original_restoration_report"] == identity(evidence["restoration"]), "parent raw report identities")
    need(restoration["schema"] == case["restoration_schema"] and restoration["status"] == "PASS" and
         restoration["selected_restored_file_count"] == 44 and
         restoration["all_262_tar_members_byte_bound"] is True and
         restoration["all_698_logical_identities_byte_bound"] is True, "historical original restoration receipt")
    need(observer["all_inputs_reread"] is True and observer["all_saved_input_copies_reread"] is True and
         observer["original_command_streams_reread_unchanged"] is True, "original observer input/stream readback")
    profile = observer["profiles"]["ordinary"]
    need(profile["object"] == case["original_object"] == parent["original_object"] and
         profile["source"] == case["original_source"] and profile["source_abi"] == case["original_abi"] and
         profile["original_compiler"] == ORIGINAL_COMPILER and
         profile["complete_outputs_identical"] is True and profile["VM_compiler_used"] is False and
         profile["source_or_compiler_rewritten"] is False and
         profile["unchanged_original_profile_and_allowlist"] is True, "fixed original source/compiler/object")
    empty = identity(b"")
    for index, command in enumerate(observer["commands"], 1):
        need(command["label"] == "ordinary-compile-" + str(index) and command["started"] is True and
             command["exit_code"] == 0 and command["timeout_seconds"] == 120 and
             command["stdin"] == case["original_source"] and command["stdout"] == case["original_object"] and
             command["stderr"] == empty and command["environment"] == {"LC_ALL": "C", "PATH": ""} and
             command["argv"] == [command["cwd"] + "/inputs/original-compiler"], "exact historical compiler command")
    expected = parent["original_object_artifacts"]
    need(isinstance(expected, dict) and len(expected) == case["objects_count"] <= MAX_ARCHIVE_FILES,
         "complete original objects inventory count")
    need(sum(row["bytes"] for row in expected.values()) == case["objects_payload_bytes"] <= MAX_ARCHIVE_BYTES,
         "complete original objects inventory bytes")
    for path, row in expected.items():
        safe_name(path)
        exact_id(row)
        need(type(row["mode"]) is int and row["mode"] in (0o500, 0o600), "original member modes")
    need(exact_id(expected["report.json"]) == identity(evidence["observer"]) and
         exact_id(expected["ordinary/inputs/original-compiler"]) == ORIGINAL_COMPILER and
         expected["ordinary/inputs/original-compiler"]["mode"] == 0o500, "original opaque executable bytes")
    need(outer["schema"] == case["outer_schema"] and len(outer["members"]) == 18 and
         outer["all_regular_members_whole_byte_readback"] is True, "original outer manifest")
    nested = parent["nested_data_archives"]["objects"]
    need(nested == case["objects_archive"] and nested["regular_members"] == len(expected),
         "selected original archive provenance")
    for relative, key in (("objects/evidence.tar.gz", "archive"),
                          ("objects/archive-manifest.json", "manifest")):
        need(exact_id(outer["members"][relative]) == nested[key] and
             outer["members"][relative]["mode"] == 0o600, "fixed original selected ZIP payload")
    need(exact_id(outer["members"]["report.json"]) == identity(evidence["parent"]), "original parent manifest row")
    return parent, observer, outer

def verify_artifact_api(case, artifact):
    need(artifact["id"] == case["artifact_id"] and artifact["name"] == case["artifact_name"] and
         artifact["size_in_bytes"] == case["zip_bytes"] and
         artifact["digest"] == "sha256:" + case["zip_sha256"] and artifact["expired"] is False,
         "exact original artifact metadata")
    workflow_run = artifact["workflow_run"]
    need(workflow_run["id"] == case["run_id"] and workflow_run["head_sha"] == case["source_head"] and
         workflow_run["head_branch"] == BRANCH and workflow_run["repository_id"] == 1459035565 and
         workflow_run["head_repository_id"] == 1459035565, "artifact belongs to original successful run")
    expected = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(case["artifact_id"])
    need(artifact["url"] == expected and artifact["archive_download_url"] == expected + "/zip",
         "official fixed API artifact endpoints")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None

def timeout_signal(signum, frame):
    raise TimeoutError("fixed data recovery deadline")

def set_network_deadline(deadline):
    remaining = deadline - time.monotonic()
    need(remaining > 0, "overall data recovery deadline")
    signal.setitimer(signal.ITIMER_REAL, min(NETWORK_SECONDS, remaining))

def restore_process_deadline(deadline):
    signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))

def official_request(opener, api_url, token, deadline):
    need(api_url.startswith("https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/") and
         urllib.parse.urlsplit(api_url).netloc == "api.github.com", "token only sent to official fixed API")
    request = urllib.request.Request(api_url, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "HeptaKernel-saved-artifact-byte-recovery",
        "Accept-Encoding": "identity"})
    set_network_deadline(deadline)
    try:
        return opener.open(request, timeout=NETWORK_SECONDS)
    except urllib.error.HTTPError as response:
        return response
    except BaseException:
        restore_process_deadline(deadline)
        raise

def download_original_zip(case, token, output, run, deadline):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    api = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(case["artifact_id"])
    response = official_request(opener, api, token, deadline)
    try:
        need(response.code == 200, "official metadata HTTP status")
        live_raw = response.read(MAX_API_BYTES + 1)
        need(len(live_raw) <= MAX_API_BYTES, "bounded complete metadata response")
        need(response.read(1) == b"", "metadata EOF")
        live = json.loads(live_raw)
        verify_artifact_api(case, live)
    finally:
        response.close()
        restore_process_deadline(deadline)
    save(run / "live-artifact-api.json", live_raw)
    response = official_request(opener, api + "/zip", token, deadline)
    try:
        need(response.code == 302, "official archive API must return exactly one redirect")
        locations = response.headers.get_all("Location") or []
        need(len(locations) == 1, "one official archive Location")
        signed_url = locations[0]
        parsed = urllib.parse.urlsplit(signed_url)
        need(parsed.scheme == "https" and parsed.username is None and parsed.password is None and
             parsed.port in (None, 443) and parsed.hostname is not None and not parsed.fragment,
             "official archive redirect is HTTPS without userinfo or fragment")
        host = parsed.hostname.lower()
        need(host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com") or
             host.endswith(".githubusercontent.com") or host.endswith(".s3.amazonaws.com") or
             (".s3." in host and host.endswith(".amazonaws.com")), "official archive storage host")
    finally:
        response.close()
        restore_process_deadline(deadline)
    # This second Request has no token, cookies, proxy, redirect following, or API headers.
    request = urllib.request.Request(signed_url, headers={
        "User-Agent": "HeptaKernel-saved-artifact-byte-recovery", "Accept-Encoding": "identity"})
    descriptor = {
        "schema": "heptakernel.fixed-existing-artifact-download.v1",
        "run_id": case["run_id"], "job_id": case["job_id"], "artifact_id": case["artifact_id"],
        "artifact_name": case["artifact_name"], "expected_zip_bytes": case["zip_bytes"],
        "expected_zip_sha256": case["zip_sha256"], "official_API_status": 302,
        "redirect_hostname": host, "redirect_requests_allowed": 0,
        "Authorization_sent_only_to_api_github_com": True,
        "signed_URL_or_token_recorded": False, "network_timeout_seconds": NETWORK_SECONDS
    }
    save(run / "download-descriptor.json", serialized(descriptor))
    partial = output / "original.zip.partial"
    total, sha = 0, hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(case["zip_bytes"]).encode("ascii") + b"\0")
    set_network_deadline(deadline)
    try:
        with opener.open(request, timeout=NETWORK_SECONDS) as stream:
            need(stream.code == 200 and stream.headers.get("Content-Encoding", "identity") == "identity",
                 "one unredirected archive body response")
            declared = stream.headers.get("Content-Length")
            need(declared is not None and declared.isdecimal() and int(declared) == case["zip_bytes"],
                 "exact original ZIP response length")
            with partial.open("xb") as target:
                partial.chmod(0o600)
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    need(total <= case["zip_bytes"] <= MAX_MEMBER_BYTES, "exact bounded original ZIP body")
                    need(target.write(chunk) == len(chunk), "complete original ZIP write")
                    sha.update(chunk)
                    git.update(chunk)
                target.flush()
                os.fsync(target.fileno())
    finally:
        restore_process_deadline(deadline)
        signed_url = None
        token = None
    need(total == case["zip_bytes"] and sha.hexdigest() == case["zip_sha256"], "whole original ZIP API identity")
    observed = {"bytes": total, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}
    need(identity(read(partial)) == observed, "complete independently reread original ZIP")
    final = output / "original.zip"
    os.link(partial, final, follow_symlinks=False)
    partial.unlink()
    need(identity(read(final)) == observed, "complete final original ZIP readback")
    return final, observed, identity(live_raw)

def inspect_zip_selected(path, case, outer):
    metadata, names, total = [], set(), 0
    with zipfile.ZipFile(path, "r") as source:
        infos = source.infolist()
        need(len(infos) <= MAX_ZIP_ENTRIES, "bounded original ZIP directory metadata")
        selected = {}
        for info in infos:
            canonical = safe_name(info.filename, info.is_dir())
            need(canonical not in names, "no duplicate or directory/file alias ZIP names")
            names.add(canonical)
            mode = (info.external_attr >> 16) & 0xffff
            need(not info.flag_bits & 1, "encrypted ZIP refused")
            if info.is_dir():
                need(stat.S_IFMT(mode) in (0, stat.S_IFDIR) and info.file_size == 0, "regular ZIP directory")
            else:
                need(stat.S_IFMT(mode) in (0, stat.S_IFREG) and
                     0 <= info.file_size <= MAX_MEMBER_BYTES and 0 <= info.compress_size <= MAX_MEMBER_BYTES,
                     "bounded regular ZIP entry")
                total += info.file_size
                need(total <= MAX_ZIP_DECLARED_BYTES, "original 6f declared ZIP payload bound")
                for suffix in ("objects/evidence.tar.gz", "objects/archive-manifest.json"):
                    if canonical == suffix or canonical.endswith("/" + suffix):
                        need(suffix not in selected, "exact suffix uniquely identifies original archive member")
                        selected[suffix] = info
            metadata.append({"path": info.filename, "directory": info.is_dir(), "bytes": info.file_size,
                             "compressed_bytes": info.compress_size, "original_external_mode": mode,
                             "zip_crc32": format(info.CRC, "08x"), "compression": info.compress_type})
        need(set(selected) == {"objects/evidence.tar.gz", "objects/archive-manifest.json"},
             "both selected original archive payloads present")
        prefixes = {info.filename[:-len(suffix)] for suffix, info in selected.items()}
        need(len(prefixes) == 1, "one actual ZIP prefix for selected archive pair")
        recovered, payloads = {}, {}
        for suffix, info in selected.items():
            expected = outer["members"][suffix]
            need(info.file_size == expected["bytes"] and
                 stat.S_IMODE((info.external_attr >> 16) & 0xffff) == expected["mode"],
                 "selected ZIP original length and mode")
            with source.open(info, "r") as stream:
                raw = stream.read(MAX_MEMBER_BYTES + 1)
                need(len(raw) <= MAX_MEMBER_BYTES and stream.read(1) == b"", "selected ZIP complete EOF")
            need(len(raw) == info.file_size and (zlib.crc32(raw) & 0xffffffff) == info.CRC and
                 identity(raw) == exact_id(expected), "selected ZIP full CRC/hash/readback")
            recovered[suffix] = {**identity(raw), "mode": expected["mode"], "actual_zip_path": info.filename,
                                 "zip_crc32": format(info.CRC, "08x")}
            payloads[suffix] = raw
    return payloads, {"directory_entry_count": len(metadata), "directory_metadata": metadata,
                      "declared_regular_bytes": total, "selected_payloads": recovered,
                      "actual_selected_prefix": next(iter(prefixes)),
                      "all_ZIP_regular_payload_CRCs_checked": False,
                      "only_selected_two_ZIP_payloads_read_to_EOF": True}

def inspect_original_objects(payloads, case, parent, evidence, run):
    packed, manifest_raw = payloads["objects/evidence.tar.gz"], payloads["objects/archive-manifest.json"]
    manifest = json.loads(manifest_raw)
    need(manifest["schema"] == case["outer_schema"] and manifest["all_regular_members_whole_byte_readback"] is True,
         "original nested archive schema")
    need(manifest["archive"] == identity(packed) == case["objects_archive"]["archive"] and
         identity(manifest_raw) == case["objects_archive"]["manifest"], "whole nested original compressed archive")
    expected = parent["original_object_artifacts"]
    need(manifest["members"] == expected, "full original objects inventory equals original parent")
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(len(plain) <= MAX_ARCHIVE_BYTES and source.read(1) == b"", "complete bounded gzip CRC and ISIZE")
    selected_names = set(case["selected_original_members"])
    need(len(selected_names) == 8 and selected_names <= set(expected), "fixed eight small original outputs")
    observed, selected = {}, {}
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
        for member in source:
            name = safe_name(member.name)
            need(member.isreg() and not member.issym() and not member.islnk() and not member.pax_headers and
                 name in expected and name not in observed and len(observed) < MAX_ARCHIVE_FILES,
                 "exact bounded regular original tar member")
            need(member.size == expected[name]["bytes"] <= MAX_MEMBER_BYTES and member.mode == expected[name]["mode"],
                 "original tar length and exact original mode")
            stream = source.extractfile(member)
            need(stream is not None, "original tar stream")
            with stream:
                raw = stream.read(MAX_MEMBER_BYTES + 1)
                need(len(raw) == member.size and stream.read(1) == b"", "whole original tar member")
            ident = identity(raw)
            need(ident == exact_id(expected[name]), "whole original tar bytes")
            observed[name] = {**ident, "mode": member.mode}
            if name in selected_names:
                selected[name] = raw
    need(observed == expected and len(observed) == case["objects_count"] and
         sum(row["bytes"] for row in observed.values()) == case["objects_payload_bytes"],
         "all original objects archive bytes and modes")
    need(selected["report.json"] == evidence["observer"], "original embedded observer bytes equal original log export")
    object_raw = selected["ordinary/original.o"]
    need(identity(object_raw) == case["original_object"] and
         selected["ordinary/ordinary-compile-1.stdout"] == object_raw ==
         selected["ordinary/ordinary-compile-2.stdout"] and
         selected["ordinary/ordinary-compile-1.stderr"] == b"" ==
         selected["ordinary/ordinary-compile-2.stderr"], "two whole original outputs and empty errors")
    need(identity(selected["ordinary/inputs/source.hepta"]) == case["original_source"] and
         identity(selected["ordinary/inputs/source-abi.json"]) == case["original_abi"], "actual embedded source and ABI")
    save(run / "original-objects-archive" / "evidence.tar.gz", packed)
    save(run / "original-objects-archive" / "archive-manifest.json", manifest_raw)
    for name, raw in selected.items():
        need(expected[name]["mode"] == 0o600, "selected public copies retain original nonexecuting modes")
        save(run / "objects" / name, raw)
    receipt = {
        "schema": "heptakernel.original-objects-archive-data-readback.v1",
        "status": "COMPLETE_SELECTED_ORIGINAL_OBJECTS_ARCHIVE_BYTE_READBACK_PASS",
        "archive": identity(packed), "original_manifest": identity(manifest_raw),
        "complete_gzip_CRC_ISIZE_checked": True, "expanded_tar": identity(plain),
        "regular_members": len(observed), "regular_member_bytes": case["objects_payload_bytes"],
        "members": observed, "selected_original_files": {
            name: {**identity(raw), "mode": expected[name]["mode"]} for name, raw in selected.items()},
        "all_original_nested_members_whole_bytes_and_modes_checked": True,
        "opaque_original_compiler_only_hashed_not_saved_as_executable_or_invoked": True,
        "original_reports_reserialized": False,
        "new_compiler_calls": 0, "new_model_calls": 0, "new_Analyzer_calls": 0, "new_subject_calls": 0
    }
    save(run / "objects-archive-readback.json", serialized(receipt))
    return receipt

def reread_inputs(raw_inputs, original_modes, run):
    result = {}
    for relative, original in raw_inputs.items():
        source, saved = safe_path(ROOT, relative), safe_path(run / "inputs", relative)
        need(read(source) == original == read(saved) and
             stat.S_IMODE(source.stat().st_mode) == original_modes[relative] and
             stat.S_IMODE(saved.stat().st_mode) == 0o600, "all original inputs and saved copies unchanged")
        result[relative] = {**identity(original), "checkout_mode": original_modes[relative], "saved_mode": 0o600}
    need(len(result) == 13, "complete original per-job inputs reread")
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True, choices=("read", "add", "sum"))
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    deadline = time.monotonic() + PROCESS_SECONDS
    signal.signal(signal.SIGALRM, timeout_signal)
    signal.signal(signal.SIGTERM, timeout_signal)
    signal.setitimer(signal.ITIMER_REAL, PROCESS_SECONDS)
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (PROCESS_SECONDS, PROCESS_SECONDS))
    output, run, created = None, None, False
    progress = {"stage": "fixed_input_gate", "case": args.case, "new_project_executions": 0}
    try:
        case, raw_inputs, original_modes, evidence, commit = source_inputs(args.case)
        parent, observer, outer = verify_saved_inputs(case, evidence)
        token = os.environ.pop("GITHUB_TOKEN", "")
        need(isinstance(token, str) and bool(token) and "\r" not in token and "\n" not in token,
             "one job-scoped actions:read token")
        runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        output = runner_temp / ("heptakernel-existing-percpu-objects-" + args.case)
        need(Path(args.output).absolute() == output and not output.exists() and not output.is_symlink() and
             not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output), "fresh task-specific runner root")
        output.mkdir(mode=0o700)
        created = True
        run = output / "run"
        run.mkdir(mode=0o700)
        for relative, raw in raw_inputs.items():
            save(run / "inputs" / relative, raw)
        progress["stage"] = "original_artifact_download"
        zip_path, zip_id, live_api_id = download_original_zip(case, token, output, run, deadline)
        token = None
        progress["stage"] = "whole_ZIP_verified_selected_archive_readback"
        payloads, zip_checks = inspect_zip_selected(zip_path, case, outer)
        zip_checks.update({"schema": "heptakernel.selected-original-ZIP-payloads.v1", "whole_zip": zip_id,
                           "whole_ZIP_matches_original_API_size_and_digest": True,
                           "full_other_nested_archive_custody": "PENDING_NOT_READ"})
        save(run / "zip-readback.json", serialized(zip_checks))
        nested = inspect_original_objects(payloads, case, parent, evidence, run)
        source_readback = reread_inputs(raw_inputs, original_modes, run)
        need(identity(read(zip_path)) == zip_id, "whole original ZIP reread after selected validation")
        before = inventory(run)
        need(len(before) == 27, "13 inputs + live API + descriptor + ZIP receipt + two compressed + eight files + inner receipt")
        task_before = inventory(output)
        need(len(task_before) == 28, "27 evidence files and the original whole ZIP")
        report = {
            "schema": CI_SCHEMA, "status": "EXISTING_ARTIFACT_SELECTED_OBJECTS_DATA_READBACK_PASS",
            "case": args.case, "repository": REPOSITORY, "source_ref": "refs/heads/" + BRANCH,
            "source_commit": commit, "original_run_id": case["run_id"], "original_job_id": case["job_id"],
            "original_head_sha": case["source_head"], "original_artifact_id": case["artifact_id"],
            "original_CI_conclusion": "success", "fresh_official_artifact_API": live_api_id,
            "original_zip": zip_id, "complete_original_ZIP_saved_and_SHA256_reread": True,
            "complete_original_ZIP_members_CRC_readback": False,
            "selected_original_objects_archive": nested["archive"],
            "selected_original_objects_manifest": nested["original_manifest"],
            "selected_original_objects_members": nested["regular_members"],
            "all_selected_nested_original_member_bytes_and_modes_checked": True,
            "other_original_sources_toolchains_model_archives": "PENDING_NOT_READ",
            "original_parent_receipt": identity(evidence["parent"]),
            "original_observer_receipt": identity(evidence["observer"]),
            "original_restoration_receipt": identity(evidence["restoration"]),
            "original_historical_compiler_invocations_confirmed": 2,
            "original_object": case["original_object"], "original_source": case["original_source"],
            "original_source_abi": case["original_abi"],
            "two_original_stdout_files_equal_whole_original_object": True,
            "two_original_stderr_files_empty": True, "original_receipt_bytes_reserialized": False,
            "original_reports_source": "fixed exact Git bytes; embedded observer independently equals selected tar bytes",
            "inputs": source_readback, "source_input_count": 13,
            "artifacts_excluding_report": before, "artifacts_excluding_report_count": 27,
            "archive_regular_files_including_report": 28, "task_regular_files_after_archive": 31,
            "task_before_report": task_before, "all_original_source_and_selected_payload_bytes_reread": True,
            "network": {"metadata_requests": 1, "download_API_requests": 1, "unauthenticated_body_requests": 1,
                        "automatic_retries": 0, "body_redirects_followed": 0,
                        "authorization_sent_only_to_api_github_com": True,
                        "signed_URL_or_token_persisted": False, "per_request_seconds": NETWORK_SECONDS},
            "limits": {"member_bytes": MAX_MEMBER_BYTES, "archive_and_physical_tree_bytes": MAX_ARCHIVE_BYTES,
                       "regular_files": MAX_ARCHIVE_FILES, "log_base64_chars": MAX_LOG_BASE64_CHARS,
                       "total_process_seconds": PROCESS_SECONDS, "memory_bytes": MEMORY_BYTES},
            "new_compiler_calls": 0, "new_VM_compiler_calls": 0, "new_linker_calls": 0,
            "new_HIA_parser_or_model_calls": 0, "new_Analyzer_calls": 0, "new_author_calls": 0,
            "new_numeric_reviewer_calls": 0, "new_native_library_loads": 0,
            "new_native_subject_entries": 0, "new_provider_entries": 0, "new_guest_entries": 0,
            "ELF_semantic_or_stack_qualification_performed": False, "runtime_activation": False,
            "original_failed_or_unknown_recovery_attempts_changed": False,
            "successful_upload_and_independent_remote_readback_required": True
        }
        report_raw = serialized(report)
        save(run / "report.json", report_raw)
        need(identity(read(run / "report.json")) == identity(report_raw), "new report complete saved readback")
        progress["stage"] = "recovery_packet_archive"
        packed, archive_manifest, manifest_raw = archive(run, output)
        need(len(archive_manifest["members"]) == 28, "complete 28-member recovery evidence packet")
        packet_expected = {**before, "report.json": {**identity(report_raw), "mode": 0o600}}
        need(archive_manifest["members"] == packet_expected, "packet matches initial evidence baseline plus report")
        expected_final = dict(task_before)
        expected_final["run/report.json"] = {**identity(report_raw), "mode": 0o600}
        expected_final["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        expected_final["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        need(inventory(output) == expected_final and len(expected_final) == 31,
             "complete physical task tree original96/128MiB gate and whole-byte final baseline")
        plan = export_plan((
            ("evidence.tar.gz", packed), ("archive-manifest.json", manifest_raw),
            ("run/report.json", report_raw), ("run/objects/report.json", evidence["observer"]),
            ("run/objects/ordinary/original.o", read(run / "objects/ordinary/original.o"))))
        reread_inputs(raw_inputs, original_modes, run)
        need(inventory(output) == expected_final, "complete final tree reread immediately before bounded log export")
        progress["stage"] = "complete_byte_log_export"
        for name, raw, encoded in plan:
            publish_original_bytes(name, raw, encoded)
        need(inventory(output) == expected_final, "complete final tree reread after bounded log export")
        print(json.dumps({"schema": CI_SCHEMA, "status": report["status"], "case": args.case,
                          "report": identity(read(run / "report.json")), "archive": identity(read(output / "evidence.tar.gz")),
                          "new_project_executions": 0}, sort_keys=True), flush=True)
        signal.setitimer(signal.ITIMER_REAL, 0)
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        cleanup = []
        # Never remove original ZIP/partial, original reports, or selected original archive bytes.
        if created and output is not None:
            for path in (output / "run" / "report.json", output / "evidence.tar.gz",
                         output / "archive-manifest.json"):
                detail = remove_created(path, error, "remove unverified new recovery PASS/archive")
                if detail is not None:
                    cleanup.append({"operation": detail["operation"], "type": detail["type"]})
            failure = {"schema": CI_SCHEMA, "status": "FAILED", "case": args.case, "progress": progress,
                       "error_type": type(error).__name__, "http_status": getattr(error, "code", None),
                       "exception_text_and_traceback_omitted_to_protect_URL_and_token": True,
                       "cleanup_errors_without_exception_text": cleanup, "new_project_executions": 0,
                       "original_failed_or_unknown_attempts_changed": False}
            try:
                save(output / "FAILED.json", serialized(failure))
            except BaseException:
                pass
        print(json.dumps({"schema": CI_SCHEMA, "status": "FAILED", "case": args.case,
                          "stage": progress["stage"], "error_type": type(error).__name__,
                          "new_project_executions": 0}, sort_keys=True), flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
