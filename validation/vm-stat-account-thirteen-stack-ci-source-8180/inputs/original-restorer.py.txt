#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE_ONLY: restore exact126 original inputs without executing any original tool.

This data entry reuses the complete original d4a8 archive and inspector receipt
checks and original ed345 token-isolated single ZIP downloader. It retains the
whole original ZIP, verifies all58 ZIP copies and all56 USTAR members, restores
only the original eight inspection files plus113 graph files and five fixed
review/source files, and records every original byte/mode. No source module,
Inspector, objdump, Analyzer, compiler, linker, HIA model or target is executed.

The independent original-custody and bound-source reviews are frozen inputs.
This new entry and its workflow still require source review and root activation.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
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
OWN_PATH = "tools/restore_original98_stack_inputs.py"
COLLECTOR_PATH = "tools/check_disk_init_combined_outline_stack_ci.py"
WORKFLOW = ".github/workflows/disk-init-combined-outline-stack.yml"
CATALOG = "compatibility/combined-outline-original98-stack-restoration-inputs.json"
CATALOG_ID = {"bytes":27434,"sha256":"22817c837802e54588808baf4ca13c720d2f5a2122ff33a50cc1ad5688853eb4","git_blob":"d1df13da2fe1d640208764c62c11e4a2af45f7a8"}
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
MAX_ZIP_ENTRIES = 4096
MAX_ZIP_DECLARED_BYTES = 2 * 1024 * 1024 * 1024
MAX_API_BYTES = 1024 * 1024
NETWORK_SECONDS = 60
PROCESS_SECONDS = 600
MEMORY_BYTES = 512 * 1024 * 1024
ORIGINAL_DIRECTORY = "heptakernel-combined-outline-original98-inspector"
ORIGINAL_SETUP_DIRECTORY = "heptakernel-combined-outline-inspector-environment"
ORIGINAL_ARCHIVE_SCHEMA = "heptakernel.combined-outline-original98-inspector-ci-archive.v1"
ORIGINAL_PARENT_SCHEMA = "heptakernel.combined-outline-original98-inspector-ci.v1"
ORIGINAL_INSPECTOR_SCHEMA = "heptakernel.combined-outline-vm-account-objdump-observation.v1"
ORIGINAL_ENVIRONMENT_SCHEMA = "heptakernel.original98-inspector-environment-observation.v1"
TOOL_PATH = "/usr/bin/x86_64-linux-gnu-objdump"
TOOL_ID = {"bytes": 396336, "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
           "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"}
SETUP_NAMES = ("update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
               "install.stdout", "install.stderr", "step.exit")
PACKAGE_VERSIONS = json.loads(r'''{
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1"
}''')
ORIGINAL_EXPORT_NAMES = ("evidence.tar.gz", "archive-manifest.json", "run/report.json",
                         "run/inspection/report.json", "run/environment/observation.json")
RESTORATION_SCHEMA = "heptakernel.original98-stack-original-input-restoration.v1"
RESTORATION_STATUS = "COMPLETE_ORIGINAL126_INPUT_RESTORATION_NO_ANALYZER"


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


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('nonfinite JSON token: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)



def package_inventory(raw):
    packages = {}
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        if name:
            need(name not in packages, "unique installed package")
            packages[name] = {"version": fields.get("Version"), "architecture": fields.get("Architecture")}
    for name, expected in PACKAGE_VERSIONS.items():
        need(name in packages and packages[name]["version"] == expected,
             "explicit installed package version: " + name)
    return packages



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


def verify_saved_api(case, evidence):
    run = exact_json(evidence["api-run"])
    jobs = exact_json(evidence["api-jobs"])
    artifacts = exact_json(evidence["api-artifacts"])
    need(run["id"] == case["run_id"] and run["head_sha"] == case["source_head"] and
         run["head_branch"] == BRANCH and run["status"] == "completed" and
         run["conclusion"] == "success" and run["repository"]["full_name"] == REPOSITORY,
         "original official successful run and exact source")
    need(jobs["total_count"] == len(jobs["jobs"]) == 1, "complete original one-job response")
    job = jobs["jobs"][0]
    need(job["id"] == case["job_id"] and job["run_id"] == case["run_id"] and
         job["head_sha"] == case["source_head"] and job["status"] == "completed" and
         job["conclusion"] == "success" and len(job["steps"]) == 11 and
         all(row["status"] == "completed" and row["conclusion"] == "success" for row in job["steps"]),
         "original successful eleven steps")
    need(artifacts["total_count"] == len(artifacts["artifacts"]) == 1, "one complete original artifact response")
    verify_artifact_api(case, artifacts["artifacts"][0])
    old = exact_json(evidence["original-source-catalog"])
    need(old["schema"] == "heptakernel.combined-outline-original98-inspector-ci-inputs.v1" and
         old["source_input_count"] == len(old["runtime_sources"]) == 18 and
         old["fixed_input_count"] == 16 and old["source_input_bytes"] == 4334757,
         "original reviewed eighteen-source closure")
    expected = {}
    for row in old["runtime_sources"]:
        name = safe_name(row["path"])
        need(name not in expected, "unique original source path")
        expected[name] = exact_id(row)
    need(sum(row["bytes"] for row in expected.values()) == 4334757 and
         old["candidate"]["declared_active_path"] in expected and
         old["workflow"]["declared_active_path"] in expected and
         identity(evidence["original-collector"]) == exact_id(old["candidate"]) and
         identity(evidence["original-workflow"]) == exact_id(old["workflow"]),
         "whole original collector/workflow identity and source inventory")
    return expected


def zip_index_and_original_pair(path):
    entries, metadata, canonical_names, declared = {}, [], set(), 0
    with zipfile.ZipFile(path, "r") as source:
        infos = source.infolist()
        need(len(infos) <= MAX_ZIP_ENTRIES, "bounded original ZIP directory")
        for info in infos:
            name = safe_name(info.filename, info.is_dir())
            need(name not in canonical_names, "no duplicate ZIP names or directory/file aliases")
            canonical_names.add(name)
            mode = (info.external_attr >> 16) & 0xffff
            need(not info.flag_bits & 1, "encrypted ZIP refused")
            if info.is_dir():
                need(stat.S_IFMT(mode) in (0, stat.S_IFDIR) and info.file_size == 0,
                     "ordinary empty ZIP directory")
            else:
                need(stat.S_IFMT(mode) in (0, stat.S_IFREG) and
                     0 <= info.file_size <= MAX_MEMBER_BYTES and
                     0 <= info.compress_size <= MAX_MEMBER_BYTES, "bounded regular original ZIP entry")
                declared += info.file_size
                need(declared <= MAX_ZIP_DECLARED_BYTES, "unchanged original ZIP declared-payload cap")
                entries[name] = info
            metadata.append({"path": info.filename, "directory": info.is_dir(),
                             "bytes": info.file_size, "compressed_bytes": info.compress_size,
                             "original_external_mode": mode, "zip_crc32": format(info.CRC, "08x"),
                             "compression": info.compress_type})
        selected = [name for name in entries if name == "evidence.tar.gz" or name.endswith("/evidence.tar.gz")]
        need(len(selected) == 1, "one complete original top-level evidence gzip")
        gzip_name = selected[0]
        prefix = gzip_name[:-len("evidence.tar.gz")]
        need(prefix.endswith(ORIGINAL_DIRECTORY + "/"), "actual ZIP prefix names the original fixed task")
        manifest_name = prefix + "archive-manifest.json"
        need(manifest_name in entries, "same-prefix original archive manifest")
        packed = read_zip_payload(source, entries[gzip_name])
        manifest_raw = read_zip_payload(source, entries[manifest_name])
        need(stat.S_IMODE((entries[gzip_name].external_attr >> 16) & 0xffff) ==
             stat.S_IMODE((entries[manifest_name].external_attr >> 16) & 0xffff) == 0o600,
             "original inert gzip/manifest modes")
    manifest = exact_json(manifest_raw)
    need(manifest["schema"] == ORIGINAL_ARCHIVE_SCHEMA and
         manifest["all_regular_members_whole_byte_readback"] is True and
         exact_id(manifest["archive"]) == identity(packed) and
         isinstance(manifest["members"], dict) and len(manifest["members"]) == 56,
         "whole original gzip and exact original manifest")
    for name, row in manifest["members"].items():
        safe_name(name)
        exact_id(row)
        need(type(row["mode"]) is int and row["mode"] == 0o600, "original inert member mode")
    need(sum(row["bytes"] for row in manifest["members"].values()) <= MAX_ARCHIVE_BYTES,
         "unchanged original full-archive payload bound")
    return packed, manifest_raw, manifest, entries, {
        "directory_metadata": metadata, "directory_entry_count": len(metadata),
        "declared_regular_bytes": declared, "actual_original_prefix": prefix,
        "selected_original_gzip": {"path": gzip_name, **identity(packed)},
        "selected_original_manifest": {"path": manifest_name, **identity(manifest_raw)},
        "all_regular_ZIP_CRCs_checked": False, "selected_pair_complete_CRC_EOF": True}


def read_zip_payload(source, info):
    with source.open(info, "r") as stream:
        raw = stream.read(MAX_MEMBER_BYTES + 1)
        need(len(raw) <= MAX_MEMBER_BYTES and stream.read(1) == b"", "whole bounded ZIP payload EOF")
    need(len(raw) == info.file_size and (zlib.crc32(raw) & 0xffffffff) == info.CRC,
         "complete original ZIP payload CRC and length")
    return raw


def read_original_members(path, packed, manifest, entries, zip_checks):
    expected = manifest["members"]
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(len(plain) <= MAX_ARCHIVE_BYTES and source.read(1) == b"",
             "complete bounded original gzip CRC and ISIZE")
    raw_members, actual, last_end = {}, {}, 0
    prefix = zip_checks["actual_original_prefix"]
    checked_zip = {zip_checks["selected_original_gzip"]["path"]: identity(packed),
                   zip_checks["selected_original_manifest"]["path"]: exact_id(zip_checks["selected_original_manifest"])}
    with zipfile.ZipFile(path, "r") as original_zip:
        checked_zip[prefix + "archive-manifest.json"] = identity(
            read_zip_payload(original_zip, entries[prefix + "archive-manifest.json"]))
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
            for member in source:
                name = safe_name(member.name)
                need(member.isreg() and not member.issym() and not member.islnk() and
                     not member.pax_headers and name in expected and name not in actual and
                     len(actual) < MAX_ARCHIVE_FILES, "exact original regular USTAR member")
                need(member.size == expected[name]["bytes"] <= MAX_MEMBER_BYTES and
                     member.mode == expected[name]["mode"] == 0o600, "original member length and mode")
                stream = source.extractfile(member)
                need(stream is not None, "original tar payload")
                with stream:
                    raw = stream.read(MAX_MEMBER_BYTES + 1)
                    need(len(raw) == member.size and stream.read(1) == b"", "whole original tar member EOF")
                need(identity(raw) == exact_id(expected[name]), "whole original tar member identity")
                zip_name = prefix + "run/" + name
                need(zip_name in entries and
                     stat.S_IMODE((entries[zip_name].external_attr >> 16) & 0xffff) == member.mode,
                     "complete original raw ZIP copy path and mode")
                zip_raw = read_zip_payload(original_zip, entries[zip_name])
                need(zip_raw == raw, "original raw ZIP copy equals every byte of the original tar member")
                checked_zip[zip_name] = identity(zip_raw)
                raw_members[name] = raw
                actual[name] = {**identity(raw), "mode": member.mode}
                last_end = max(last_end, member.offset_data + ((member.size + 511) // 512) * 512)
        need(actual == expected and len(actual) == 56 and len(plain) % 512 == 0 and
             len(plain) - last_end >= 1024 and not any(plain[last_end:]),
             "all56 original members and complete zero TAR trailer")
        for name in SETUP_NAMES:
            need("environment/setup/" + name in raw_members,
                 "all seven original setup files remain inside the complete56-member archive")
        need(set(checked_zip) == set(entries) and len(entries) == 58,
             "exactly56 original run files plus original gzip and manifest, no omitted regular ZIP member")
    zip_checks.update(all_regular_ZIP_CRCs_checked=True,
                      complete_original_regular_ZIP_member_count=58,
                      complete_regular_ZIP_identities=checked_zip,
                      all56_original_raw_copies_equal_tar_bytes=True,
                      all_seven_archived_setup_files_have_complete_raw_ZIP_copies=True,
                      original_outside_setup_ZIP_copy_count=0,
                      reason_for_absent_outside_setup_copies_observed=False)
    return raw_members, {"archive": identity(packed), "expanded_tar": identity(plain),
                         "members": actual, "regular_members": 56,
                         "regular_member_bytes": sum(row["bytes"] for row in actual.values()),
                         "complete_gzip_CRC_ISIZE": True, "all_original_modes": 0o600,
                         "complete_USTAR_trailer_checked": True}

def verify_original_inspection(case, evidence, expected_sources, members, manifest, packed, manifest_raw):
    parent_raw = members["report.json"]
    child_raw = members["inspection/report.json"]
    environment_raw = members["environment/observation.json"]
    parent, child, environment = map(exact_json, (parent_raw, child_raw, environment_raw))
    need(parent["schema"] == ORIGINAL_PARENT_SCHEMA and parent["status"] == "PASS" and
         parent["repository"] == REPOSITORY and parent["source_commit"] == case["source_head"] and
         parent["source_ref"] == "refs/heads/" + BRANCH and
         parent["transport_mode"] == "whole-original-archive-log-and-artifact-v1" and
         parent["python_version"].startswith("3.13.5 "), "exact original successful inspector parent")
    need(parent["source_input_count"] == 18 and parent["inputs"] == expected_sources and
         parent["actual_original_inspector_children"] == 1 and
         parent["actual_readonly_objdump_process_starts"] == 1 and
         parent["raw_original_inspection_verified"] is True and
         parent["original_inspector_regular_files"] == 8 and
         parent["raw_pre_parent_regular_files"] == 55 and
         parent["all_original_input_and_output_bytes_reread"] is True and
         parent["all_original_modes_preserved_in_inert_copies"] is True and
         parent["complete_unmodified_original_objdump_stdout_preserved"] is True,
         "one actual original inspector and all complete raw outputs")
    for name in ("compiler_invocations", "linker_invocations", "HIA_model_invocations",
                 "Analyzer_invocations", "subject_entries", "provider_entries",
                 "native_prelink_entries", "guest_entries"):
        need(type(parent[name]) is int and parent[name] == 0, "original parent zero scope: " + name)
    for name in ("target_image_or_object_executed", "runtime_activation",
                 "source_graph_inspector_or_tool_modified", "actual_dynamic_loader_resolution_observed",
                 "native_symbol_bindings_observed", "preflight_loads_or_executes_examined_dependencies",
                 "source_or_original_report_bytes_reserialized"):
        need(parent[name] is False, "original parent bounded observation: " + name)
    need(parent["future_component_stack_result"] is None and parent["full_linux_acceptance"] == "HOLD",
         "original parent did not claim Analyzer or full Linux acceptance")
    rows = manifest["members"]
    before_parent = {name: row for name, row in rows.items() if name != "report.json"}
    need(len(before_parent) == 55 and parent["artifacts_excluding_ci_report"] == before_parent,
         "complete original parent baseline equals all55 original raw members")
    source_raw = {}
    for name, ident in expected_sources.items():
        raw = members["inputs/" + name]
        need(identity(raw) == ident and rows["inputs/" + name]["mode"] == 0o600,
             "whole original eighteen-source copy")
        source_raw[name] = raw
    expected_environment = {name[len("environment/"):]: row for name, row in rows.items()
                            if name.startswith("environment/")}
    expected_inspection = {name[len("inspection/"):]: row for name, row in rows.items()
                           if name.startswith("inspection/")}
    expected_invocations = {name[len("invocations/"):]: row for name, row in rows.items()
                            if name.startswith("invocations/")}
    need(len(expected_environment) == 25 and parent["environment_artifacts"] == expected_environment and
         len(expected_inspection) == 8 and parent["original_inspection_files"] == expected_inspection and
         set(expected_invocations) == {"inspect.start.json", "inspect.result.json", "inspect.stdout", "inspect.stderr"},
         "exact25 environment,8 inspector,4 invocation member groups")
    need(set(rows) == {"inputs/" + name for name in expected_sources} |
         {"environment/" + name for name in expected_environment} |
         {"inspection/" + name for name in expected_inspection} |
         {"invocations/" + name for name in expected_invocations} | {"report.json"},
         "complete original56 member partition")
    need(parent["original_inspection_report"] == identity(child_raw) and
         parent["original_environment_observation"] == identity(environment_raw),
         "original whole raw receipt lineage")

    need(child["schema"] == ORIGINAL_INSPECTOR_SCHEMA and child["status"] == "PASS" and
         child["readonly_objdump_process_starts"] == 1 and child["complete_observation_readback"] is True,
         "one original read-only objdump observation")
    for name in ("compiler_invocations", "linker_invocations", "subject_entries",
                 "native_libraries_loaded", "source_interpreter_entries", "provider_entries",
                 "prelink_entries", "guest_executions"):
        need(type(child[name]) is int and child[name] == 0, "original child zero scope: " + name)
    original_catalog = exact_json(evidence["original-source-catalog"])
    original_paths = {
        "observer": original_catalog["runtime_sources"][0]["path"],
        "graph": "validation/combined-outline-original98-link-ci-50078267297/original-graph-report.json",
        "graph_review": "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json",
        "image": "validation/combined-outline-original98-link-ci-50078267297/original-image/analysis.elf",
        "tool": "validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump"}
    targets = {"observer": "observer.py", "graph": "graph-report.json",
               "graph_review": "graph-independent-review.json", "image": "analysis.elf", "tool": "objdump"}
    expected_snapshots = {}
    for role, path in original_paths.items():
        value = source_raw[path]
        need(members["inspection/inputs/" + targets[role]] == value,
             "each complete original inspector snapshot equals its frozen source bytes")
        expected_snapshots[role] = identity(value)
    need(child["snapshots"] == expected_snapshots and sum(row["bytes"] for row in expected_snapshots.values()) == 3658600,
         "all five exact original inspector snapshots")
    need(child["image"] == expected_snapshots["image"] and child["objdump"] == TOOL_ID ==
         expected_snapshots["tool"] and child["observer"] == expected_snapshots["observer"] ==
         identity(evidence["original-inspector"]) and child["graph"] == expected_snapshots["graph"] and
         child["independent_graph_review"] == expected_snapshots["graph_review"] and
         child["outline_objects"] == exact_json(evidence["original-binding"])["binding"]["OUTLINE_OBJECT_IDS"],
         "qualified actual image, tool, observer, graph and outline objects")

    need(set(parent["phases"]) == {"inspect"}, "one historical parent phase")
    phase = parent["phases"]["inspect"]
    start_raw, result_raw = members["invocations/inspect.start.json"], members["invocations/inspect.result.json"]
    start, result = exact_json(start_raw), exact_json(result_raw)
    need(start["schema"] == "heptakernel.original98-inspector-invocation-start.v1" and
         result["schema"] == "heptakernel.original98-inspector-invocation-result.v1" and
         start["phase"] == result["phase"] == phase["phase"] == "inspect" and
         start["source"] == phase["source"] == expected_snapshots["observer"] and
         start["process_start_not_yet_observed"] is True and
         result["spawn_attempts"] == result["process_starts"] ==
         phase["spawn_attempts"] == phase["process_starts"] == 1 and
         result["exit_code"] == 0 and result["cleanup_errors"] == [] and "error" not in result,
         "original once-only parent start/result chain")
    command = start["command"]
    argv = command["argv"]
    need(len(argv) == 13 and argv[1:4] == ["-I", "-S", "-B"] and
         isinstance(argv[0], str) and argv[0].startswith("/") and
         argv[5::2] == ["--image", "--link-report", "--link-review", "--output"] and
         isinstance(command["cwd"], str) and command["cwd"].startswith("/") and
         command["environment"] == {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"} and
         command["timeout_seconds"] == 600 and command["start_new_session"] is True,
         "original isolated Python inspector command and unchanged600-second limit")
    suffix = "/inputs/" + original_paths["observer"]
    need(argv[4].endswith(suffix), "original observer source path")
    original_run = argv[4][:-len(suffix)]
    need(original_run.startswith("/") and original_run.endswith("/" + ORIGINAL_DIRECTORY + "/run"),
         "historical absolute original inspection task root")
    need(argv[6] == original_run + "/inputs/" + original_paths["image"] and
         argv[8] == original_run + "/inputs/" + original_paths["graph"] and
         argv[10] == original_run + "/inputs/" + original_paths["graph_review"] and
         argv[12] == original_run + "/inspection", "all original command input/output paths")
    need(result["command"] == command and
         phase["command"] == {**command, "exit_code": 0, "elapsed_seconds": result["elapsed_seconds"]} and
         phase["invocation_start"] == identity(start_raw) and
         phase["invocation_result"] == identity(result_raw), "complete original invocation identities")
    for stream in ("stdout", "stderr"):
        value = members["invocations/inspect." + stream]
        need(result[stream] == phase[stream] == identity(value), "whole original Python child stream")
    need(members["invocations/inspect.stderr"] == b"" and
         exact_json(members["invocations/inspect.stdout"]) ==
         {"status": "PASS", "report": identity(child_raw), "readonly_objdump_process_starts": 1, "subject_entries": 0},
         "unchanged original Python child summary and empty stderr")
    need(child["command"] == {
        "argv": [TOOL_PATH, "-d", "-z", "-w", "-M", "intel", "--insn-width=16", "--section=.text",
                 original_run + "/inspection/inputs/analysis.elf"],
        "environment": {"PATH": "", "LC_ALL": "C"}, "timeout_seconds": 60, "exit_code": 0},
        "unchanged actual original objdump command and strict absolute historical image path")
    stdout, stderr = members["inspection/objdump.stdout"], members["inspection/objdump.stderr"]
    need(len(stdout) > 0 and stderr == b"" and
         identity(stdout) == child["stdout"] == parent["original_objdump_stdout"] and
         identity(stderr) == child["stderr"] == parent["original_objdump_stderr"] and
         parent["all_eight_original_inspection_files_complete"] is True and
         parent["original_stdout_truncated_or_omitted"] is False and
         parent["original_inspector_or_tool_source_modified"] is False and
         parent["actual_Analyzer_result"] is None and parent["actual_component_stack_bounds"] is None,
         "complete original unmodified disassembly and absent Analyzer result")

    old_environment = exact_json(evidence["historical-environment"])
    need(environment["schema"] == ORIGINAL_ENVIRONMENT_SCHEMA and
         environment["status"] == "EXACT_TOOL_AND_DEPENDENCY_BYTES_OBSERVED_INSPECTOR_NOT_RUN" and
         environment["fixed_package_versions"] == PACKAGE_VERSIONS and
         environment["container"] == "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0" and
         environment["historical_environment_report"] == identity(evidence["historical-environment"]) and
         environment["actual_original_tool"] == TOOL_ID and environment["actual_system_tool_path"] == TOOL_PATH,
         "original measured environment receipt")
    for name in ("system_tool_replaced_or_copied_by_collector", "actual_dynamic_loader_resolution_observed",
                 "native_symbol_bindings_observed", "library_load_or_dependency_execution_in_preflight"):
        need(environment[name] is False, "historical byte observation not loader execution")
    need(environment["objdump_processes_in_preflight"] == environment["source_or_tool_execution_in_preflight"] == 0 and
         environment["system_preload_absent"] is True, "byte-only historical preflight")
    canonical = environment["canonical_files"]
    old_paths = {name: row for name, row in old_environment["canonical_files"].items()
                 if name != "/usr/bin/x86_64-linux-gnu-ld.bfd"}
    opcodes = "/usr/lib/x86_64-linux-gnu/libopcodes-2.44-system.so"
    need(len(old_paths) == 15 and set(canonical) == set(old_paths) | {TOOL_PATH, opcodes} and
         len(canonical) == 17, "complete original seventeen canonical environment files")
    saved_names = set()
    for path, row in canonical.items():
        name = safe_name(row["saved_relative_path"])
        raw = members["environment/" + name]
        need(identity(raw) == exact_id(row["identity"]) and rows["environment/" + name]["mode"] == 0o600,
             "whole original inert environment file")
        saved_names.add(name)
        if path in old_paths:
            need(row["original_mode"] == old_paths[path]["mode"], "original common environment mode")
            if path != "/var/lib/dpkg/status":
                need(identity(raw) == old_paths[path]["identity"], "exact historical common dependency/config bytes")
        elif path == TOOL_PATH:
            need(identity(raw) == TOOL_ID and row["original_mode"] == 0o755,
                 "actual original installed objdump bytes and mode")
        else:
            need(row["original_mode"] == 0o644 and
                 identity(raw) == environment["new_current_libopcodes_identity"], "actual newly observed opcodes bytes")
    need(len(saved_names) == 17 and
         {name for name in expected_environment if name.startswith("raw/")} == saved_names,
         "all seventeen original raw environment files represented")
    requested = environment["inputs"]
    need(isinstance(requested, dict) and bool(requested), "all original requested aliases")
    for path, row in requested.items():
        need(row["requested_path"] == path and row["resolved_path"] in canonical and
             row["identity"] == canonical[row["resolved_path"]]["identity"] and
             row["original_mode"] == canonical[row["resolved_path"]]["original_mode"] and
             row["saved_relative_path"] == canonical[row["resolved_path"]]["saved_relative_path"],
             "each complete original path alias identity/mode")
    dpkg_raw = members["environment/" + canonical["/var/lib/dpkg/status"]["saved_relative_path"]]
    need(package_inventory(dpkg_raw) == environment["installed_packages"] and
         all(environment["installed_packages"][name] == old_environment["installed_packages"][name]
             for name in PACKAGE_VERSIONS) and
         environment["ld_configuration_files"] == old_environment["ld_configuration_files"],
         "actual saved package status and complete original configuration set")
    need(set(environment["all_seven_setup_original_files"]) == set(SETUP_NAMES), "seven original setup records")
    for name in SETUP_NAMES:
        need(identity(members["environment/setup/" + name]) == environment["all_seven_setup_original_files"][name],
             "whole original setup stream")
    install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(members["environment/setup/update.argv.txt"] == b"apt-get update\n" and
         members["environment/setup/install.argv.txt"] == ("\n".join(install) + "\n").encode("ascii") and
         members["environment/setup/step.exit"] == b"0\n", "original successful package argv/status")
    aliases = sum(row["identity"]["bytes"] for row in requested.values()) - sum(
        row["identity"]["bytes"] for row in canonical.values())
    setup_bytes = sum(len(members["environment/setup/" + name]) for name in SETUP_NAMES)
    need(aliases >= 0, "nonnegative original full alias charge")

    def original_budget(selected):
        payload = sum(row["bytes"] for row in selected.values())
        charged = payload + aliases + setup_bytes
        need(charged <= MAX_ARCHIVE_BYTES, "original unchanged128MiB budget")
        return {"logical_or_physical_file_payload_bytes": payload,
                "additional_complete_old_tar_charge_bytes": 0,
                "additional_environment_alias_charge_bytes": aliases,
                "additional_original_setup_file_charge_bytes": setup_bytes,
                "charged_total_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
                "unused_bytes": MAX_ARCHIVE_BYTES - charged}
    before_child = {name: row for name, row in rows.items()
                    if name.startswith("inputs/") or name.startswith("environment/")}
    need(len(before_child) == 43 and parent["before_child_payload_budget"] == original_budget(before_child) and
         parent["pre_receipt_raw_payload_budget"] == original_budget(before_parent),
         "both complete original reported budgets independently recomputed")
    physical = {"run/" + name: row for name, row in rows.items()}
    physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
    physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
    need(len(physical) == 58, "original58 task files")
    final_budget = original_budget(physical)
    originals = {"evidence.tar.gz": packed, "archive-manifest.json": manifest_raw,
                 "run/report.json": parent_raw, "run/inspection/report.json": child_raw,
                 "run/environment/observation.json": environment_raw}
    need(tuple(originals) == ORIGINAL_EXPORT_NAMES and sum(
        4 * ((len(raw) + 2) // 3) for raw in originals.values()) <= MAX_LOG_BASE64_CHARS,
        "the original five complete exports satisfy their unchanged original24MiB aggregate gate")
    return originals, {
        "original_source_count": 18, "original_environment_count": 25,
        "original_inspection_count": 8, "original_invocation_count": 4,
        "original_archive_member_count": 56, "original_physical_task_count": 58,
        "original_regular_ZIP_payload_count": 58,
        "original_parent_report": identity(parent_raw), "original_inspection_report": identity(child_raw),
        "original_environment_report": identity(environment_raw),
        "original_objdump_stdout": identity(stdout), "original_objdump_stderr": identity(stderr),
        "original_inspection_directory": original_run + "/inspection",
        "historical_objdump_argv": child["command"]["argv"],
        "original_final_physical_budget_recomputed": final_budget,
        "original_five_complete_exports": {name: identity(raw) for name, raw in originals.items()},
        "source_reports_and_disassembly_reserialized_or_changed": False,
        "actual_new_Analyzer_result": None, "actual_new_stack_bounds": None,
        "original_job_log_recovered": False}


def exact_required_fields(value, required, label):
    need(type(required) is dict and required, "explicit actual receipt fields")
    for dotted, wanted in required.items():
        need(type(dotted) is str and dotted and all(dotted.split(".")),
             "explicit object field path")
        observed = value
        for key in dotted.split("."):
            need(type(observed) is dict and key in observed,
                 "actual receipt field exists: " + label + ":" + dotted)
            observed = observed[key]
        need(observed == wanted, "exact actual receipt field: " + label + ":" + dotted)


def source_inputs():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__ and sys.version_info[:3] == (3, 13, 5),
         "fixed original Python3.13.5 -I -S -B")
    need(Path(__file__).resolve() == ROOT / OWN_PATH
         and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
         and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "exact checked-out development-branch source")
    config_raw = read(safe_path(ROOT, CATALOG))
    need(identity(config_raw) == CATALOG_ID, "whole fixed preparation contract")
    config = exact_json(config_raw)
    need(config["schema"] == "heptakernel.combined-outline-original98-stack-connected-restoration-inputs.v1"
         and config["fixed_source_count"] == len(config["fixed_sources"]) == 32
         and config["fixed_source_bytes"] == 3077411,
         "complete fixed source contract")
    sources, modes = {}, {}
    for path, expected in config["fixed_sources"].items():
        raw = read(safe_path(ROOT, path))
        need(identity(raw) == expected, "whole exact fixed source: " + path)
        sources[path], modes[path] = raw, stat.S_IMODE(safe_path(ROOT, path).lstat().st_mode)
    need(sum(map(len, sources.values())) == config["fixed_source_bytes"],
         "all fixed source payload bytes")
    sources[CATALOG] = config_raw
    modes[CATALOG] = stat.S_IMODE(safe_path(ROOT, CATALOG).lstat().st_mode)
    for path, key in ((OWN_PATH, "EXPECTED_RESTORER_GIT_BLOB"),
                      (COLLECTOR_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                      (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, path))
        expected = os.environ.get(key, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected) is not None
             and identity(raw)["git_blob"] == expected, "exact HEAD connected source: " + path)
        need(path not in sources, "unique connected source path")
        sources[path], modes[path] = raw, stat.S_IMODE(safe_path(ROOT, path).lstat().st_mode)
    need(len(sources) == 36 and all(mode & 0o111 == 0 for mode in modes.values()),
         "complete nonexecutable36-file source closure")
    for descriptor in [*config["source_review_binding"].values(),
                       config["restoration_binding"]["original_inspection_custody"]]:
        raw = sources[descriptor["path"]]
        need(identity(raw) == descriptor["identity"], "whole source/custody prerequisite")
        exact_required_fields(exact_json(raw), descriptor["required_fields"], descriptor["path"])
    old_raw = sources[config["original_recovery_catalog_path"]]
    need(identity(old_raw) == config["original_recovery_catalog_identity"], "unchanged original recovery catalog")
    old = exact_json(old_raw)
    need(old["original"] == config["original_case"]
         and old["roles"] == config["original_evidence_roles"], "same single original artifact and evidence")
    evidence = {role: sources[path] for role, path in old["roles"].items()}
    expected_original_sources = verify_saved_api(config["original_case"], evidence)
    table = exact_json(sources[config["original_input_table_path"]])
    need(table["input_role_count"] == 126 and table["planned_input_payload_bytes"] == 47577279
         and table["candidate"] == config["actual_binding"]["bound_stack_source"]
         and table["exact_original_inspection_directory"] ==
             config["runtime_paths"]["original_inspection_directory"],
         "exact reviewed126 original input table")
    need(identity(sources[config["bound_stack_source_path"]]) ==
         config["actual_binding"]["bound_stack_source"], "exact literal-bound original stack driver")
    return config, sources, modes, evidence, expected_original_sources, table


def task_tree(root):
    if not root.exists():
        need(not root.is_symlink(), "absent task root is not a symlink")
        return {}
    need(root.is_dir() and not root.is_symlink()
         and root.resolve(strict=True) == root, "canonical task root")
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "only ordinary task files and directories")
        if stat.S_ISDIR(info.st_mode):
            continue
        name = safe_name(path.relative_to(root).as_posix())
        raw = read(path)
        need(stat.S_IMODE(info.st_mode) == 0o600, "inert task data mode600")
        result[name] = {**identity(raw), "mode": 0o600}
    return result


def global_physical_budget(config, sources, modes, roots, reserved_bytes=0):
    checkout = {}
    for name, expected_raw in sources.items():
        path = safe_path(ROOT, name)
        raw = read(path)
        need(raw == expected_raw and stat.S_IMODE(path.lstat().st_mode) == modes[name],
             "complete original checkout bytes/modes remain unchanged")
        checkout[name] = {**identity(raw), "mode": modes[name]}
    groups = {name: task_tree(root) for name, root in roots.items()}
    physical = {str(ROOT / name): row for name, row in checkout.items()}
    for label, rows in groups.items():
        for name, row in rows.items():
            path = str(roots[label] / name)
            need(path not in physical, "every physical task file is charged once")
            physical[path] = row
    total = sum(row["bytes"] for row in physical.values())
    need(type(reserved_bytes) is int and reserved_bytes >= 0
         and total + reserved_bytes <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB includes ZIP, setup, checkout, all restored data and all output copies")
    return {"schema": "heptakernel.original98-stack-complete-workflow-budget.v1",
            "checkout": checkout, "task_groups": groups,
            "physical_file_count": len(physical), "physical_payload_bytes": total,
            "reserved_additional_bytes": reserved_bytes, "charged_total_bytes": total + reserved_bytes,
            "global_cap_bytes": MAX_ARCHIVE_BYTES, "unused_bytes": MAX_ARCHIVE_BYTES - total - reserved_bytes,
            "system_package_installation_and_Git_internal_storage_are_infrastructure_not_task_payload": True}


def current_setup(config, roots):
    rows = task_tree(roots["setup"])
    need(set(rows) == set(SETUP_NAMES), "exact seven actual current setup files")
    need(read(roots["setup"] / "update.argv.txt") == b"apt-get update\n"
         and read(roots["setup"] / "step.exit") == b"0\n", "actual current setup succeeded")
    expected = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(read(roots["setup"] / "install.argv.txt") == ("\n".join(expected) + "\n").encode("ascii"),
         "same explicit observed package versions and original order")
    status_path = Path("/var/lib/dpkg/status")
    status_raw = read(status_path)
    packages = package_inventory(status_raw)
    need(all(packages[name]["version"] == version
             for name, version in PACKAGE_VERSIONS.items()),
         "current package installation read from the actual whole status file")
    return rows, status_raw, packages


def restore_graph_transport(spec, encoded, expected):
    need(encoded.endswith(b"\n") and not encoded.endswith(b"\n\n"), "one canonical base64 terminal LF")
    packed = base64.b64decode(encoded[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == encoded
         and identity(packed) == spec["compressed"], "whole original graph transport")
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(len(plain) <= MAX_ARCHIVE_BYTES and source.read(1) == b"", "whole graph gzip CRC/ISIZE")
    need(identity(plain) == spec["decompressed"], "complete original graph TAR bytes")
    members, actual, last_end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
        for member in source:
            name = safe_name(member.name)
            need(name.startswith("graph/") and member.isreg() and not member.pax_headers
                 and not member.issym() and not member.islnk(), "ordinary fixed graph USTAR member")
            relative = safe_name(name[len("graph/"):])
            need(relative in expected and relative not in members and len(members) < MAX_ARCHIVE_FILES,
                 "exact unique reviewed original graph member")
            row = expected[relative]
            need(member.size == row["identity"]["bytes"] <= MAX_MEMBER_BYTES
                 and member.mode == row["mode"] == 0o600, "original graph size and mode")
            handle = source.extractfile(member)
            need(handle is not None, "original graph payload")
            with handle:
                raw = handle.read(MAX_MEMBER_BYTES + 1)
                need(len(raw) == member.size and handle.read(1) == b"", "whole original graph payload EOF")
            need(identity(raw) == row["identity"], "whole original graph identity")
            members[relative], actual[relative] = raw, {**identity(raw), "mode": member.mode}
            last_end = max(last_end, member.offset_data + ((member.size + 511) // 512) * 512)
    need(len(members) == spec["regular_member_count"]
         and sum(map(len, members.values())) == spec["regular_member_bytes"]
         and len(plain) % 512 == 0 and len(plain) - last_end >= 1024 and not any(plain[last_end:]),
         "complete original graph group/trailer")
    return members, {"compressed": identity(packed), "expanded": identity(plain),
                     "members": actual, "complete_gzip_CRC_ISIZE": True, "complete_USTAR_trailer": True}


def planned_original_inputs(config, sources, table, original_members):
    groups = {"LINK_DIRECTORY": {}, "REVIEW_INPUT_ROOT": {}, "EXACT_RECORDED_INSPECTION_DIRECTORY": {}}
    expected = {row["path"]: row for row in table["required_input_roles"] if row["relative_to"] == "LINK_DIRECTORY"}
    graph_checks = {}
    for spec in config["graph_transports"]:
        encoded = sources[spec["canonical_base64"]["path"]]
        need(identity(encoded) == spec["canonical_base64"]["identity"], "fixed complete graph base64 file")
        members, checked = restore_graph_transport(spec, encoded, expected)
        need(not set(groups["LINK_DIRECTORY"]) & set(members), "disjoint original graph groups")
        groups["LINK_DIRECTORY"].update(members)
        graph_checks[spec["label"]] = checked
    need(set(groups["LINK_DIRECTORY"]) == set(expected) and len(expected) == 113, "all113 original graph files")
    for name, source in config["review_source_paths"].items():
        groups["REVIEW_INPUT_ROOT"][name] = sources[source]
    for name, raw in original_members.items():
        if name.startswith("inspection/"):
            groups["EXACT_RECORDED_INSPECTION_DIRECTORY"][name[len("inspection/"):]] = raw
    rows = {}
    for row in table["required_input_roles"]:
        group, name, role = row["relative_to"], safe_name(row["path"]), row["role"]
        need(role not in rows and group in groups and name in groups[group], "unique complete original input role")
        raw = groups[group][name]
        need(identity(raw) == row["identity"] and row["mode"] == 0o600, "all126 exact original bytes and mode")
        rows[role] = {**row, "identity": identity(raw)}
    need([len(groups[k]) for k in groups] == [113, 5, 8]
         and len(rows) == 126 and sum(len(raw) for g in groups.values() for raw in g.values()) == 47577279,
         "all126 original payload files and fixed total")
    need(groups["LINK_DIRECTORY"]["analysis.elf"] ==
         groups["EXACT_RECORDED_INSPECTION_DIRECTORY"]["inputs/analysis.elf"],
         "complete original graph image and original observed image agree")
    return groups, rows, graph_checks


def write_and_check_inputs(groups, role_rows, roots):
    targets = {"LINK_DIRECTORY": roots["inputs"] / "link",
               "REVIEW_INPUT_ROOT": roots["inputs"] / "original-inputs",
               "EXACT_RECORDED_INSPECTION_DIRECTORY": roots["inspection_task"] / "run" / "inspection"}
    for group, members in groups.items():
        for name, raw in sorted(members.items()):
            relative = PurePosixPath(safe_name(name))
            save(targets[group].joinpath(*relative.parts), raw)
    result = {}
    for role, row in role_rows.items():
        path = targets[row["relative_to"]] / row["path"]
        raw = read(path)
        need(identity(raw) == row["identity"] and stat.S_IMODE(path.lstat().st_mode) == row["mode"],
             "whole restored original byte/mode readback")
        result[role] = {"role": role, "group": row["relative_to"], "name": row["path"],
                        "path": str(path), **identity(raw), "mode": row["mode"]}
    exact_inputs = {"link/" + name for name in groups["LINK_DIRECTORY"]} | {
        "original-inputs/" + name for name in groups["REVIEW_INPUT_ROOT"]}
    exact_inspection = {"run/inspection/" + name for name in groups["EXACT_RECORDED_INSPECTION_DIRECTORY"]}
    need(set(task_tree(roots["inputs"])) == exact_inputs
         and set(task_tree(roots["inspection_task"])) == exact_inspection,
         "no added or omitted original restored file")
    return result


def main():
    deadline = time.monotonic() + PROCESS_SECONDS
    signal.signal(signal.SIGALRM, timeout_signal)
    signal.signal(signal.SIGTERM, timeout_signal)
    signal.setitimer(signal.ITIMER_REAL, PROCESS_SECONDS)
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (PROCESS_SECONDS, PROCESS_SECONDS))
    output, run, created = None, None, False
    progress = {"stage": "fixed_source_and_actual_custody_gates", "new_project_executions": 0}
    token = None
    try:
        config, sources, modes, evidence, expected_original_sources, table = source_inputs()
        temporary = Path(os.environ["RUNNER_TEMP"])
        need(temporary.as_posix() == config["runtime_paths"]["RUNNER_TEMP"] == "/__w/_temp"
             and temporary.is_dir() and not temporary.is_symlink()
             and temporary.resolve(strict=True) == temporary, "same actual original absolute temporary root")
        paths = config["runtime_paths"]
        roots = {
            "setup": temporary / paths["current_setup_basename"],
            "restoration": temporary / paths["restoration_basename"],
            "inputs": temporary / paths["restored_inputs_basename"],
            "inspection_task": temporary / ORIGINAL_DIRECTORY,
            "stack_output": temporary / paths["stack_output_basename"]}
        need(config["actual_binding"]["inspection_directory"] ==
             str(roots["inspection_task"] / "run/inspection"),
             "unchanged original absolute inspection path")
        for name, root in roots.items():
            need(root.is_absolute() and root.parent == temporary and not root.is_symlink()
                 and not root.is_relative_to(ROOT) and not ROOT.is_relative_to(root),
                 "separate canonical task root: " + name)
            if name != "setup":
                need(not root.exists(), "fresh task root; never overwrite an existing attempt: " + name)
        need(len(set(roots.values())) == len(roots), "all task roots distinct")
        setup_rows, package_raw, packages = current_setup(config, roots)
        output = roots["restoration"]
        output.mkdir(mode=0o700)
        created = True
        run = output / "run"
        run.mkdir(mode=0o700)
        initial = global_physical_budget(
            config, sources, modes, roots,
            config["original_case"]["zip_bytes"] * 2 + config["restoration_binding"]["read_only_input_payload"])
        # The two-ZIP reservation also covers the downloader's transient hardlink aliases.
        save(run / "current-dpkg-status.txt", package_raw)
        need(identity(read(run / "current-dpkg-status.txt")) == identity(package_raw),
             "whole current setup package status retained")
        token = os.environ.pop("GITHUB_TOKEN", "")
        need(type(token) is str and bool(token) and "\n" not in token and "\r" not in token,
             "one actions:read credential held only in memory")
        progress["stage"] = "one_original_artifact_download"
        zip_path, zip_id, api_id = download_original_zip(config["original_case"], token, output, run, deadline)
        token = None
        need(zip_id == config["original_inspector"]["ZIP"], "same complete qualified original ZIP")
        progress["stage"] = "original58_ZIP_and56_archive_complete_readback"
        packed, manifest_raw, manifest, entries, zip_checks = zip_index_and_original_pair(zip_path)
        need(identity(packed) == config["original_inspector"]["archive"]
             and identity(manifest_raw) == config["original_inspector"]["manifest"],
             "exact qualified original compressed packet and unchanged original manifest")
        members, archive_checks = read_original_members(zip_path, packed, manifest, entries, zip_checks)
        originals, original_checks = verify_original_inspection(
            config["original_case"], evidence, expected_original_sources,
            members, manifest, packed, manifest_raw)
        expected_originals = {
            "run/report.json": config["original_inspector"]["parent"],
            "run/inspection/report.json": config["original_inspector"]["child"],
            "run/environment/observation.json": config["original_inspector"]["environment"]}
        for name, ident in expected_originals.items():
            need(identity(originals[name]) == ident, "whole qualified original report: " + name)
        need(original_checks["original_inspection_directory"] ==
             config["actual_binding"]["inspection_directory"]
             and original_checks["original_objdump_stdout"] ==
                 config["actual_binding"]["inspection_stdout"]
             and original_checks["original_objdump_stderr"] ==
                 config["actual_binding"]["inspection_stderr"],
             "all actual original inspection roles agree with source bindings")
        for name, target in (
                ("run/report.json", "parent-report.json"),
                ("run/inspection/report.json", "inspection-report.json"),
                ("run/environment/observation.json", "environment-observation.json"),
                ("archive-manifest.json", "archive-manifest.json")):
            save(run / "original" / target, originals[name])
        archive_checks.update(original_checks)
        save(run / "original-archive-readback.json", serialized(archive_checks))
        zip_checks["whole_zip"] = zip_id
        zip_checks["whole_ZIP_matches_fixed_API_size_and_SHA256"] = True
        save(run / "original-zip-readback.json", serialized(zip_checks))
        progress["stage"] = "three_original_graph_transports_and126_exact_roles"
        groups, role_rows, graph_checks = planned_original_inputs(config, sources, table, members)
        reserved = global_physical_budget(config, sources, modes, roots, 47577279)
        save(run / "original-graph-readback.json", serialized(graph_checks))
        roots["inputs"].mkdir(mode=0o700)
        roots["inspection_task"].mkdir(mode=0o700)
        restored = write_and_check_inputs(groups, role_rows, roots)
        restored_raw = serialized({
            "schema": "heptakernel.original98-stack-restored126-inputs.v1",
            "status": "COMPLETE_ORIGINAL_INPUT_BYTES_AND_MODES_READ_BACK",
            "input_count": 126, "input_payload_bytes": 47577279, "inputs": restored,
            "original_inspection_directory": config["actual_binding"]["inspection_directory"],
            "old_absolute_path_check_changed": False, "original_Analyzer_calls": 0})
        save(run / "restored-inputs.json", restored_raw)
        # All other audit originals remain in the complete retained ZIP; no second
        # persistent copy of its full gzip or all56 raw member copies is created.
        del groups, role_rows, members, packed, originals
        need(identity(read(zip_path)) == zip_id, "whole original ZIP finally unchanged")
        expected_data_names = {
            "live-artifact-api.json", "download-descriptor.json", "current-dpkg-status.txt",
            "original/parent-report.json", "original/inspection-report.json",
            "original/environment-observation.json", "original/archive-manifest.json",
            "original-archive-readback.json", "original-zip-readback.json",
            "original-graph-readback.json", "restored-inputs.json"}
        need(set(inventory(run)) == expected_data_names, "exact eleven raw/preparation records")
        before = global_physical_budget(config, sources, modes, roots)
        checkout = before["checkout"]
        source_raw = serialized({
            "schema": "heptakernel.original98-stack-restoration-source-readback.v1",
            "sources": checkout, "complete_source_count": 36,
            "source_commit": os.environ["GITHUB_SHA"], "complete_source_bytes_unchanged": True})
        save(run / "source-readback.json", source_raw)
        expected_data_names.add("source-readback.json")
        need(set(inventory(run)) == expected_data_names, "exact twelve pre-report preparation records")
        before_report = global_physical_budget(config, sources, modes, roots)
        report = {
            "schema": RESTORATION_SCHEMA, "status": RESTORATION_STATUS,
            "repository": REPOSITORY, "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": "refs/heads/" + BRANCH, "python_version": sys.version,
            "restorer_source": identity(sources[OWN_PATH]),
            "collector_source": identity(sources[COLLECTOR_PATH]),
            "workflow_source": identity(sources[WORKFLOW]), "contract": CATALOG_ID,
            "source_count": len(sources), "sources": checkout,
            "original_custody": config["restoration_binding"]["original_inspection_custody"]["identity"],
            "source_reviews": {name: row["identity"] for name, row in config["source_review_binding"].items()},
            "actual_binding": config["actual_binding"],
            "original_ZIP": zip_id, "fresh_original_artifact_API": api_id,
            "original_archive": config["original_inspector"]["archive"],
            "original_manifest": config["original_inspector"]["manifest"],
            "all_original58_regular_ZIP_CRCs_checked": True,
            "all_original56_tar_members_and_modes_checked": True,
            "all_original_ZIP_raw_copies_equal_tar_bytes": True,
            "all_original_report_bytes_preserved": True,
            "original_inspection_report": config["actual_binding"]["inspection_report"],
            "original_objdump_stdout": config["actual_binding"]["inspection_stdout"],
            "original_objdump_stderr": config["actual_binding"]["inspection_stderr"],
            "original_inspection_directory": config["actual_binding"]["inspection_directory"],
            "original_126_file_count": 126, "original_126_payload_bytes": 47577279,
            "original_126_complete_readback": identity(restored_raw),
            "original_graph_group_count": 3, "original_graph_files": 113,
            "original_review_and_source_files": 5, "original_inspection_files": 8,
            "source_readback": identity(source_raw),
            "current_setup_files": setup_rows, "current_package_status": identity(package_raw),
            "current_installed_packages": packages,
            "original_ZIP_preserves_all56_audit_originals_and_the_original_gzip_and_manifest": True,
            "separate_original_gzip_or_full56_raw_duplicate_tree_written": False,
            "all_original_restored_modes": 0o600,
            "initial_two_ZIP_and_all_input_reservation": initial,
            "before_original126_write_reservation": reserved,
            "complete_workflow_physical_budget_before_report": before_report,
            "artifacts_excluding_report": inventory(run),
            "network": {"metadata_requests": 1, "archive_API_requests": 1,
                        "unauthenticated_body_requests": 1, "automatic_retries": 0,
                        "token_sent_only_to_api_github_com": True,
                        "signed_URL_or_token_persisted": False},
            "new_project_module_imports": 0, "new_Inspector_calls": 0, "new_objdump_calls": 0,
            "new_Analyzer_calls": 0, "new_compiler_calls": 0, "new_linker_calls": 0,
            "new_HIA_model_or_fixture_calls": 0, "new_native_subject_calls": 0,
            "runtime_activation": False, "actual_new_Analyzer_result": None,
            "elapsed_seconds": round(time.monotonic() - (deadline - PROCESS_SECONDS), 6)}
        report_raw = serialized(report)
        need(before_report["charged_total_bytes"] + len(report_raw) <= MAX_ARCHIVE_BYTES,
             "same whole workflow cap including this full report")
        save(run / "report.json", report_raw)
        expected_data_names.add("report.json")
        need(set(inventory(run)) == expected_data_names and len(expected_data_names) == 13
             and set(task_tree(output)) == {"run/" + name for name in expected_data_names} | {"original.zip"},
             "exact fourteen complete restoration task files")
        final_budget = global_physical_budget(config, sources, modes, roots)
        need(read(run / "report.json") == report_raw
             and identity(read(output / "original.zip")) == zip_id
             and read(run / "restored-inputs.json") == restored_raw,
             "whole final restoration original bytes remain unchanged")
        print(json.dumps({"schema": RESTORATION_SCHEMA, "status": RESTORATION_STATUS,
                          "report": identity(report_raw), "original_ZIP": zip_id,
                          "original_input_count": 126, "original_input_bytes": 47577279,
                          "complete_workflow_budget": final_budget,
                          "new_Analyzer_calls": 0, "new_project_executions": 0},
                         sort_keys=True), flush=True)
        signal.setitimer(signal.ITIMER_REAL, 0)
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        token = None
        cleanup = None
        if created and run is not None:
            detail = remove_created(run / "report.json", error, "remove unverified new restoration PASS")
            if detail is not None:
                cleanup = {"operation": detail["operation"], "type": detail["type"]}
            failure = {"schema": RESTORATION_SCHEMA, "status": "FAILED", "progress": progress,
                       "error_type": type(error).__name__, "http_status": getattr(error, "code", None),
                       "exception_text_and_traceback_omitted_to_protect_URL_and_token": True,
                       "cleanup_without_exception_text": cleanup,
                       "original_ZIP_or_partial_originals_and_raw_reports_retained": True,
                       "original_reports_not_reserialized": True,
                       "new_Analyzer_calls": 0, "new_project_executions": 0}
            try:
                save(output / "FAILED.json", serialized(failure))
            except BaseException:
                pass
        print(json.dumps({"schema": RESTORATION_SCHEMA, "status": "FAILED",
                          "data_phase": progress["stage"], "error_type": type(error).__name__,
                          "new_project_executions": 0}, sort_keys=True), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
