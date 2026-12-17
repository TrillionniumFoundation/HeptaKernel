#!/usr/bin/env python3
"""SOURCE_ONLY: recover one successful original inspector archive as saved data.

No original inspector, objdump, Analyzer, compiler, model or project module is
executed. The recover stage validates the complete immutable ZIP and original
56-member gzip; separate transport jobs emit <=1MiB original gzip slices.
The parent integrator owns activation. All original reports remain raw bytes.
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
OWN_PATH = "tools/recover_existing_original98_inspector_ci.py"
WORKFLOW = ".github/workflows/original98-inspector-data-recovery.yml"
CATALOG = "validation/combined-outline-original98-inspector-data-recovery-source-8180/source-inputs.json"
CATALOG_ID = {
    "bytes": 6173,
    "sha256": "271098fa8a3a3722e563abca208c71017433db62943f03a5f4fbed5b7f9274a4",
    "git_blob": "3826909bcdb433cf19e19544c5b20138a176d326"
}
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
PART_BYTES = 1024 * 1024
MAX_PARTS = 18
MAX_JOB_EXPORTED_RAW_BYTES = 1280 * 1024
MAX_PLAN_BYTES = 64 * 1024
CI_SCHEMA = "heptakernel.original98-inspector-split-data-recovery-ci.v1"
PLAN_SCHEMA = "heptakernel.original98-inspector-original-gzip-split-plan.v1"
FILE_MARKER = "HEPTAKERNEL_ORIGINAL98_INSPECTION_RECOVERY_FILE_V1"
PART_MARKER = "HEPTAKERNEL_ORIGINAL98_INSPECTION_RECOVERY_PART_V1"
ORIGINAL_DIRECTORY = "heptakernel-combined-outline-original98-inspector"
ORIGINAL_SETUP_DIRECTORY = "heptakernel-combined-outline-inspector-environment"
OUTPUT_BASENAME = "heptakernel-original98-inspector-data-recovery"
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
    manifest = {"schema": "heptakernel.original98-inspector-data-recovery-packet.v1",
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


def source_inputs():
    need(Path(__file__).resolve() == ROOT / OWN_PATH, "inactive source must be installed at its exact reviewed path")
    need(os.environ.get("GITHUB_EVENT_NAME") == "push" and
         os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and
         os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "fixed repository, branch and push")
    commit = os.environ.get("GITHUB_SHA", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    need(re.fullmatch(r"[0-9a-f]{40}", commit) is not None and run_id.isdecimal(),
         "exact recovery source commit and workflow run")
    catalog_raw = read(safe_path(ROOT, CATALOG))
    need(identity(catalog_raw) == CATALOG_ID, "fixed recovery catalogue")
    catalog = exact_json(catalog_raw)
    need(catalog["schema"] == "heptakernel.original98-inspector-split-recovery-source-inputs.v1" and
         catalog["status"] == "SOURCE_ONLY_NOT_EXECUTED" and
         catalog["fixed_input_count"] == len(catalog["fixed_inputs"]) == 11,
         "exact fixed recovery data inputs")
    inputs, modes = {}, {}
    for row in catalog["fixed_inputs"]:
        relative = safe_name(row["path"])
        need(relative not in inputs, "unique fixed source role")
        path = safe_path(ROOT, relative)
        raw = read(path)
        need(identity(raw) == exact_id(row), "complete exact source: " + relative)
        inputs[relative], modes[relative] = raw, stat.S_IMODE(path.stat().st_mode)
    need(sum(len(raw) for raw in inputs.values()) == catalog["fixed_input_bytes"] == 229404,
         "all eleven fixed source bytes")
    inputs[CATALOG] = catalog_raw
    modes[CATALOG] = stat.S_IMODE(safe_path(ROOT, CATALOG).stat().st_mode)
    for relative, env_key in ((OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                              (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        value = read(safe_path(ROOT, relative))
        expected = os.environ.get(env_key, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected) is not None and
             identity(value)["git_blob"] == expected, "exact HEAD source/workflow bytes")
        inputs[relative], modes[relative] = value, stat.S_IMODE(safe_path(ROOT, relative).stat().st_mode)
    need(len(inputs) == 14, "complete fourteen recovery inputs")
    evidence = {role: inputs[path] for role, path in catalog["roles"].items()}
    need(set(evidence) == {"api-run", "api-jobs", "api-artifacts", "original-source-catalog",
         "original-collector", "original-workflow", "original-inspector", "historical-environment",
         "original-binding", "baseline-collector", "baseline-workflow"}, "fixed evidence roles")
    case = catalog["original"]
    need(case == {
        "run_id": 50114185774, "job_id": 154518857503,
        "source_head": "5d441b605562175ee8875494fb6f2fa2314abe30",
        "artifact_id": 17146271727,
        "artifact_name": "combined-outline-original98-inspector-5d441b605562175ee8875494fb6f2fa2314abe30",
        "zip_bytes": 14087950, "zip_sha256": "1e2ea91fcb43b2637dc1ca8b6b89b3d7cf381674f18d64871219bceb84e4cb95",
        "original_source_input_count": 18, "original_archive_member_count": 56,
        "original_inspection_file_count": 8, "original_environment_file_count": 25,
        "original_invocation_file_count": 4}, "single original inspector artifact")
    return case, inputs, modes, evidence, commit, int(run_id)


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
        base = prefix[:-len(ORIGINAL_DIRECTORY + "/")]
        setup_prefix = base + ORIGINAL_SETUP_DIRECTORY + "/"
        for name in SETUP_NAMES:
            zip_name = setup_prefix + name
            need(zip_name in entries and
                 stat.S_IMODE((entries[zip_name].external_attr >> 16) & 0xffff) == 0o600,
                 "complete original outside setup copy")
            value = read_zip_payload(original_zip, entries[zip_name])
            need(value == raw_members["environment/setup/" + name], "outside setup and archived setup bytes agree")
            checked_zip[zip_name] = identity(value)
        need(set(checked_zip) == set(entries) and len(entries) == 65,
             "all58 original task files and seven original setup files, no omitted regular ZIP member")
    zip_checks.update(all_regular_ZIP_CRCs_checked=True,
                      complete_original_regular_ZIP_member_count=65,
                      complete_regular_ZIP_identities=checked_zip,
                      all56_original_raw_copies_equal_tar_bytes=True,
                      all_seven_outside_setup_copies_equal_archived_bytes=True)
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
        "original_regular_ZIP_payload_count": 65,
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


def split_plan(case, commit, recovery_run_id, originals):
    packed = originals["evidence.tar.gz"]
    count = (len(packed) + PART_BYTES - 1) // PART_BYTES
    need(0 < count <= MAX_PARTS, "original full-log bound allows at most eighteen1MiB slices")
    parts = []
    for index in range(count):
        offset = index * PART_BYTES
        raw = packed[offset:offset + PART_BYTES]
        parts.append({"index": index, "offset": offset, **identity(raw)})
    plan = {
        "schema": PLAN_SCHEMA, "repository": REPOSITORY, "source_commit": commit,
        "recovery_workflow_run_id": recovery_run_id,
        "original_run_id": case["run_id"], "original_job_id": case["job_id"],
        "original_head_sha": case["source_head"], "original_artifact_id": case["artifact_id"],
        "original_zip_bytes": case["zip_bytes"], "original_zip_sha256": case["zip_sha256"],
        "original_gzip": identity(packed),
        "original_manifest": identity(originals["archive-manifest.json"]),
        "original_exports": {name: identity(raw) for name, raw in originals.items()},
        "part_bytes": PART_BYTES, "part_count": count, "parts": parts,
        "original_gzip_recompressed": False, "original_reports_reserialized": False,
        "independent_complete_remote_reassembly_pending": True}
    raw = serialized(plan)
    need(len(raw) <= MAX_PLAN_BYTES, "bounded complete transport plan")
    validate_plan(raw, case, commit, recovery_run_id)
    return raw, plan


def validate_plan(raw, case, commit, recovery_run_id):
    need(len(raw) <= MAX_PLAN_BYTES, "bounded raw complete split plan")
    value = exact_json(raw)
    need(value["schema"] == PLAN_SCHEMA and value["repository"] == REPOSITORY and
         value["source_commit"] == commit and value["recovery_workflow_run_id"] == recovery_run_id and
         value["original_run_id"] == case["run_id"] and value["original_job_id"] == case["job_id"] and
         value["original_head_sha"] == case["source_head"] and value["original_artifact_id"] == case["artifact_id"] and
         value["original_zip_bytes"] == case["zip_bytes"] and value["original_zip_sha256"] == case["zip_sha256"],
         "same exact recovery run/source and immutable original artifact")
    gzip_id, manifest_id = exact_id(value["original_gzip"]), exact_id(value["original_manifest"])
    count = value["part_count"]
    need(type(count) is int and 0 < count <= MAX_PARTS and value["part_bytes"] == PART_BYTES and
         count == (gzip_id["bytes"] + PART_BYTES - 1) // PART_BYTES and
         isinstance(value["parts"], list) and len(value["parts"]) == count,
         "bounded complete contiguous gzip plan")
    need(set(value["original_exports"]) == set(ORIGINAL_EXPORT_NAMES) and
         exact_id(value["original_exports"]["evidence.tar.gz"]) == gzip_id and
         exact_id(value["original_exports"]["archive-manifest.json"]) == manifest_id and
         sum(4 * ((exact_id(row)["bytes"] + 2) // 3) for row in value["original_exports"].values()) <= MAX_LOG_BASE64_CHARS,
         "whole original five-export identities and unchanged total bound")
    offset = 0
    for index, part in enumerate(value["parts"]):
        ident = exact_id(part)
        wanted = min(PART_BYTES, gzip_id["bytes"] - offset)
        need(type(part["index"]) is int and part["index"] == index and
             type(part["offset"]) is int and part["offset"] == offset and
             ident["bytes"] == wanted and 0 < wanted <= PART_BYTES,
             "each exact one-time slice, including the full final tail")
        offset += ident["bytes"]
    need(offset == gzip_id["bytes"] and value["original_gzip_recompressed"] is False and
         value["original_reports_reserialized"] is False and
         value["independent_complete_remote_reassembly_pending"] is True, "whole coverage without false remote custody")
    return value

def reread_sources(raw_inputs, modes, run):
    result = {}
    for name, original in raw_inputs.items():
        path, saved = safe_path(ROOT, name), safe_path(run / "inputs", name)
        need(read(path) == original == read(saved) and
             stat.S_IMODE(path.stat().st_mode) == modes[name] and
             stat.S_IMODE(saved.stat().st_mode) == 0o600, "all complete recovery inputs and copies unchanged")
        result[name] = {**identity(original), "checkout_mode": modes[name], "saved_mode": 0o600}
    need(len(result) == 14, "complete fourteen recovery inputs reread")
    return result


def workflow_outputs_bytes(plan_raw, plan):
    encoded = base64.b64encode(plan_raw).decode("ascii")
    need(base64.b64decode(encoded, validate=True) == plan_raw, "complete workflow plan base64 roundtrip")
    matrix = json.dumps({"part": list(range(plan["part_count"]))}, separators=(",", ":"))
    raw = ("matrix=" + matrix + "\nplan_b64=" + encoded + "\nplan_sha256=" +
           identity(plan_raw)["sha256"] + "\n").encode("ascii")
    need(len(raw) <= 2 * MAX_PLAN_BYTES, "bounded nonsecret workflow outputs")
    return raw


def publish_workflow_outputs(raw, runner_temp):
    value = os.environ.get("GITHUB_OUTPUT", "")
    path = Path(value)
    need(value and path.is_absolute() and not path.is_symlink() and path.is_file() and
         path.resolve(strict=True).is_relative_to(runner_temp) and
         path.parent.name == "_runner_file_commands" and path.name.startswith("set_output_") and
         read(path) == b"", "fresh empty runner-owned workflow output command file")
    with path.open("ab") as stream:
        need(stream.write(raw) == len(raw), "complete bounded workflow outputs")
        stream.flush()
        os.fsync(stream.fileno())
    need(read(path) == raw, "complete nonsecret workflow outputs reread")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("recover", "part"), required=True)
    parser.add_argument("--part-index", type=int)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    deadline = time.monotonic() + PROCESS_SECONDS
    signal.signal(signal.SIGALRM, timeout_signal)
    signal.signal(signal.SIGTERM, timeout_signal)
    signal.setitimer(signal.ITIMER_REAL, PROCESS_SECONDS)
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (PROCESS_SECONDS, PROCESS_SECONDS))
    output, run, created = None, None, False
    progress = {"stage": "fixed_input_gate", "role": args.stage, "new_project_executions": 0}
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
             not sys.flags.optimize and __debug__ and sys.version_info[:2] == (3, 12),
             "original isolated Python3.12 data-recovery invocation")
        case, raw_inputs, modes, evidence, commit, recovery_run_id = source_inputs()
        expected_sources = verify_saved_api(case, evidence)
        incoming_plan_raw, incoming_plan = None, None
        if args.stage == "recover":
            need(args.part_index is None and not os.environ.get("RECOVERY_PLAN_B64") and
                 not os.environ.get("EXPECTED_RECOVERY_PLAN_SHA256"),
                 "the first data job has no assumed actual gzip plan")
            label = "recover"
        else:
            encoded = os.environ.get("RECOVERY_PLAN_B64", "")
            digest = os.environ.get("EXPECTED_RECOVERY_PLAN_SHA256", "")
            need(encoded and len(encoded) <= 4 * ((MAX_PLAN_BYTES + 2) // 3) and
                 re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "bounded actual previous-job plan")
            incoming_plan_raw = base64.b64decode(encoded, validate=True)
            need(base64.b64encode(incoming_plan_raw).decode("ascii") == encoded and
                 identity(incoming_plan_raw)["sha256"] == digest, "exact preceding-job complete plan bytes")
            incoming_plan = validate_plan(incoming_plan_raw, case, commit, recovery_run_id)
            need(type(args.part_index) is int and 0 <= args.part_index < incoming_plan["part_count"],
                 "one assigned actual gzip slice index")
            label = "part-" + str(args.part_index)
        token = os.environ.pop("GITHUB_TOKEN", "")
        need(isinstance(token, str) and bool(token) and "\r" not in token and "\n" not in token,
             "one actions:read token kept only in memory")
        runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        output = runner_temp / (OUTPUT_BASENAME + "-" + label)
        need(Path(args.output).absolute() == output and not output.exists() and not output.is_symlink() and
             not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output), "fresh task-specific data root")
        output.mkdir(mode=0o700)
        created = True
        run = output / "run"
        run.mkdir(mode=0o700)
        for name, raw in raw_inputs.items():
            save(run / "inputs" / name, raw)
        progress["stage"] = "one_fixed_original_ZIP_download"
        zip_path, zip_id, live_api_id = download_original_zip(case, token, output, run, deadline)
        token = None
        progress["stage"] = "original_ZIP_pair_CRC_readback"
        packed, manifest_raw, manifest, entries, zip_checks = zip_index_and_original_pair(zip_path)
        save(output / "original-evidence.tar.gz", packed)
        save(output / "original-archive-manifest.json", manifest_raw)
        workflow_raw = None
        if args.stage == "recover":
            progress["stage"] = "all_original56_members_and65_ZIP_CRCs"
            members, archive_checks = read_original_members(zip_path, packed, manifest, entries, zip_checks)
            originals, original_checks = verify_original_inspection(
                case, evidence, expected_sources, members, manifest, packed, manifest_raw)
            for source_name, target in (
                    ("run/report.json", "parent-report.json"),
                    ("run/inspection/report.json", "inspection-report.json"),
                    ("run/environment/observation.json", "environment-observation.json")):
                save(run / "original" / target, originals[source_name])
            archive_checks.update(original_checks)
            save(run / "original-archive-readback.json", serialized(archive_checks))
            plan_raw, plan = split_plan(case, commit, recovery_run_id, originals)
            save(run / "transport-plan.json", plan_raw)
            workflow_raw = workflow_outputs_bytes(plan_raw, plan)
            save(run / "workflow-outputs.txt", workflow_raw)
            planned_named = [(name, originals[name]) for name in ORIGINAL_EXPORT_NAMES if name != "evidence.tar.gz"]
            status = "ORIGINAL_INSPECTION_ARCHIVE_DATA_READBACK_PASS"
            stage_detail = {
                "complete_original_56_member_custody": True,
                "all_original_65_regular_ZIP_CRCs_checked": True,
                "original_checks": original_checks,
                "original_archive_readback": identity(read(run / "original-archive-readback.json")),
                "original_inspection_report": identity(originals["run/inspection/report.json"]),
                "original_full_disassembly": original_checks["original_objdump_stdout"],
                "actual_part_count": plan["part_count"],
                "complete_remote_transport": False}
            expected_before_report_count, expected_packet_count, expected_physical_count = 23, 24, 29
            del members
        else:
            progress["stage"] = "assigned_original_gzip_slice"
            plan_raw, plan = incoming_plan_raw, incoming_plan
            need(identity(packed) == exact_id(plan["original_gzip"]) and
                 identity(manifest_raw) == exact_id(plan["original_manifest"]),
                 "whole actual gzip and manifest equal the successful preceding-job plan")
            part = plan["parts"][args.part_index]
            part_raw = packed[part["offset"]:part["offset"] + part["bytes"]]
            need(identity(part_raw) == exact_id(part), "entire assigned original gzip slice identity")
            save(run / "transport-plan.json", plan_raw)
            save(run / "original-gzip.part", part_raw)
            planned_named = [("original-gzip.part-" + format(args.part_index, "04d"), part_raw)]
            status = "ORIGINAL_GZIP_SLICE_DATA_READBACK_PASS"
            stage_detail = {
                "complete_original_56_member_custody_repeated": False,
                "all_original_65_regular_ZIP_CRCs_checked": False,
                "selected_original_pair_complete_CRCs_checked": True,
                "previous_successful_job_plan": identity(plan_raw),
                "part": part, "part_count": plan["part_count"],
                "gzip_or_slice_recompressed": False,
                "complete_remote_transport": False}
            expected_before_report_count, expected_packet_count, expected_physical_count = 19, 20, 25
        zip_checks.update(whole_zip=zip_id, whole_ZIP_matches_API_size_and_SHA256=True,
                          original_gzip=identity(packed), original_manifest=identity(manifest_raw))
        save(run / "zip-readback.json", serialized(zip_checks))
        source_readback = reread_sources(raw_inputs, modes, run)
        need(identity(read(zip_path)) == zip_id and read(output / "original-evidence.tar.gz") == packed and
             read(output / "original-archive-manifest.json") == manifest_raw,
             "all complete original compressed payloads finally unchanged")
        before = inventory(run)
        need(len(before) == expected_before_report_count, "complete stage-specific new evidence inventory")
        physical_before = inventory(output)
        need(len(physical_before) == expected_before_report_count + 3,
             "complete fresh task files plus original ZIP/gzip/manifest")
        report = {
            "schema": CI_SCHEMA, "status": status, "stage": args.stage, "part_index": args.part_index,
            "repository": REPOSITORY, "source_ref": "refs/heads/" + BRANCH, "source_commit": commit,
            "recovery_workflow_run_id": recovery_run_id,
            "original_run_id": case["run_id"], "original_job_id": case["job_id"],
            "original_head_sha": case["source_head"], "original_artifact_id": case["artifact_id"],
            "original_API_CI_conclusion": "success", "original_zip": zip_id,
            "complete_original_ZIP_saved_and_SHA256_reread": True,
            "fresh_official_artifact_API": live_api_id,
            "original_gzip": identity(packed), "original_manifest": identity(manifest_raw),
            "original_gzip_manifest_or_child_reports_reserialized": False,
            "original_job_log_recovered": False,
            "original_job_log_retrieval_error_not_promoted_to_success": True,
            "original_failed_or_unknown_prior_attempts_changed": False,
            "transport_plan": identity(plan_raw), "transport": stage_detail,
            "input_count": 14, "inputs": source_readback,
            "artifacts_excluding_report": before, "artifacts_excluding_report_count": len(before),
            "recovery_packet_regular_files": expected_packet_count,
            "physical_task_files_after_packet": expected_physical_count,
            "network": {"metadata_requests": 1, "download_API_requests": 1, "unauthenticated_body_requests": 1,
                        "automatic_retries": 0, "body_redirects_followed": 0,
                        "Authorization_sent_only_to_api_github_com": True,
                        "token_or_signed_URL_persisted": False, "per_request_seconds": NETWORK_SECONDS},
            "limits": {"member_bytes": MAX_MEMBER_BYTES, "archive_and_physical_tree_bytes": MAX_ARCHIVE_BYTES,
                       "regular_files": MAX_ARCHIVE_FILES, "log_base64_chars": MAX_LOG_BASE64_CHARS,
                       "additional_exported_original_data_bytes_cap": MAX_JOB_EXPORTED_RAW_BYTES,
                       "total_process_seconds": PROCESS_SECONDS, "memory_bytes": MEMORY_BYTES},
            "new_inspector_calls": 0, "new_objdump_calls": 0, "new_Analyzer_calls": 0,
            "new_compiler_calls": 0, "new_linker_calls": 0, "new_HIA_parser_or_model_calls": 0,
            "new_numeric_fixture_or_reviewer_calls": 0, "new_subject_entries": 0,
            "new_project_module_imports": 0, "runtime_activation": False,
            "actual_new_Analyzer_result": None, "actual_new_stack_bounds": None,
            "original_inspection_absolute_path_unchanged": True,
            "complete_remote_reassembly_required": True}
        report_raw = serialized(report)
        save(run / "report.json", report_raw)
        progress["stage"] = "bounded_new_data_custody_packet"
        packet, packet_manifest, packet_manifest_raw = archive(run, output)
        expected_packet = {**before, "report.json": {**identity(report_raw), "mode": 0o600}}
        need(packet_manifest["members"] == expected_packet and
             len(expected_packet) == expected_packet_count and inventory(run) == expected_packet,
             "complete new stage packet and all original bytes unchanged")
        final = dict(physical_before)
        final["run/report.json"] = {**identity(report_raw), "mode": 0o600}
        final["evidence.tar.gz"] = {**identity(packet), "mode": 0o600}
        final["archive-manifest.json"] = {**identity(packet_manifest_raw), "mode": 0o600}
        need(inventory(output) == final and len(final) == expected_physical_count,
             "complete final physical tree within unchanged96/128MiB gate")
        additional_command_bytes = len(workflow_raw) if workflow_raw is not None else 0
        need(sum(row["bytes"] for row in final.values()) + additional_command_bytes <= MAX_ARCHIVE_BYTES,
             "physical task plus our complete workflow-output command bytes stay within original global cap")
        planned_named.extend((("transport-plan.json", plan_raw), ("run/recovery-report.json", report_raw)))
        need(sum(len(raw) for name, raw in planned_named) <= MAX_JOB_EXPORTED_RAW_BYTES,
             "narrow1.25MiB per-job transport budget; no large original joblog")
        exports = export_plan(planned_named)
        reread_sources(raw_inputs, modes, run)
        need(inventory(output) == final, "complete final tree reread before bounded byte export")
        progress["stage"] = "bounded_original_byte_export"
        for name, raw, encoded in exports:
            publish_original_bytes(name, raw, encoded)
        need(inventory(output) == final, "complete final tree reread after bounded byte export")
        if workflow_raw is not None:
            progress["stage"] = "publish_exact_successful_transport_plan"
            publish_workflow_outputs(workflow_raw, runner_temp)
        print(json.dumps({"schema": CI_SCHEMA, "status": status, "stage": args.stage,
                          "part_index": args.part_index, "report": identity(report_raw),
                          "transport_plan": identity(plan_raw), "original_gzip": identity(packed),
                          "complete_remote_transport": False, "new_project_executions": 0},
                         sort_keys=True), flush=True)
        signal.setitimer(signal.ITIMER_REAL, 0)
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        cleanup = []
        if created and output is not None:
            # Only remove this attempt's unverified new PASS and derived packet.
            # Retain every original ZIP, partial, gzip, manifest, raw report and slice.
            for path in (output / "run/report.json", output / "evidence.tar.gz",
                         output / "archive-manifest.json"):
                detail = remove_created(path, error, "remove unverified new data recovery PASS/packet")
                if detail is not None:
                    cleanup.append({"operation": detail["operation"], "type": detail["type"]})
            failure = {"schema": CI_SCHEMA, "status": "FAILED", "stage": args.stage,
                       "part_index": args.part_index, "progress": progress,
                       "error_type": type(error).__name__, "http_status": getattr(error, "code", None),
                       "exception_text_and_traceback_omitted_to_protect_URL_and_token": True,
                       "cleanup_errors_without_exception_text": cleanup,
                       "original_files_and_reports_not_deleted_or_reserialized": True,
                       "original_failed_or_unknown_prior_attempts_changed": False,
                       "complete_remote_transport": False, "new_project_executions": 0}
            try:
                save(output / "FAILED.json", serialized(failure))
            except BaseException:
                pass
        print(json.dumps({"schema": CI_SCHEMA, "status": "FAILED", "stage": args.stage,
                          "part_index": args.part_index, "data_phase": progress["stage"],
                          "error_type": type(error).__name__, "new_project_executions": 0},
                         sort_keys=True), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
