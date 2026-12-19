#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Acquire one externally pinned original wait4 CI scene as nonexecutable data.

This is an acquisition controller, not a workflow dispatcher or subject runner.
A separately reviewed request must name the actual successful original run,
job, artifact ZIP digest/size and complete original report identity.  No such
request, result, artifact identity or success observation is supplied here.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import signal
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE_PATH = "tools/acquire_ordinary32_wait4_scene_once.py"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
REQUEST_SCHEMA = "heptakernel.ordinary32-original-scene-acquisition-request.v1"
RESULT_SCHEMA = "heptakernel.ordinary32-original-scene-acquisition-result.v1"
CONTRACT_PATH = "validation/ordinary32-wait4-tool-resolution-preparation-8180/receipt-contract.json"
CONTRACT_ID = {
    "bytes": 5150,
    "sha256": "591af7f0358eed30177dd4d6335eb50fa2765faed001fbdfe8af152bb52eb370",
    "git_blob": "d4979ac777fb88bf2af37fb3c2900eacd2542d65",
}
API_VERSION = "2022-11-28"
SERVER_FILES = ("original-run.json", "original-jobs.json", "full-job.log",
                "original-artifacts.json", "original-artifact.zip")
SCENE_FILE_LIMIT = 513
SCENE_TOTAL_LIMIT = 128 << 20
SCENE_MEMBER_LIMIT = 64 << 20
SERVER_JSON_LIMIT = 1 << 20
SERVER_LOG_LIMIT = 48 << 20
ZIP_LIMIT = 129 << 20
REPORT_LIMIT = 8 << 20
OBJECT_LIMIT = 1 << 20
REQUEST_LIMIT = 64 << 10
CHUNK = 64 << 10
LIMITS = {
    "wall_seconds": 180, "work_seconds": 165, "retention_seconds": 15,
    "address_space_bytes": 512 << 20, "CPU_seconds": 180,
    "scene_files": SCENE_FILE_LIMIT, "scene_total_bytes": SCENE_TOTAL_LIMIT,
    "scene_member_bytes": SCENE_MEMBER_LIMIT, "server_JSON_bytes_each": SERVER_JSON_LIMIT,
    "server_job_log_bytes": SERVER_LOG_LIMIT, "original_ZIP_bytes": ZIP_LIMIT,
    "report_bytes": REPORT_LIMIT, "request_bytes": REQUEST_LIMIT,
    "ZIP_entries": 2048, "output_files": 528, "output_total_bytes": 320 << 20,
    "HTTP_requests": 7, "HTTP_request_timeout_seconds": 30, "HTTP_retries": 0,
    "deadline_watchdog_threads": 1,
}
SCOPE = {
    "subject_calls": 0, "subprocesses": 0, "compiler_calls": 0,
    "linker_calls": 0, "gate_calls": 0, "native_calls": 0,
    "guest_calls": 0, "model_calls": 0, "workflow_dispatches": 0,
    "original_job_reruns": 0, "runtime_qualified": False,
    "real_VFS_32_objects_qualified": False, "default_bridge_replaced": False,
    "default_90_objects_qualified": False, "full_Linux_rewrite_complete": False,
}


class AcquisitionFailure(Exception):
    """Only locally chosen, secret-free diagnostic codes cross the boundary."""


def need(condition, code):
    if not condition:
        raise AcquisitionFailure(code)


def unsigned(value, limit=(1 << 64)):
    return type(value) is int and 0 <= value < limit


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def exact_id(row):
    need(type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0,
         "IDENTITY_BYTES")
    need(type(row.get("sha256")) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]) is not None,
         "IDENTITY_SHA256")
    need(type(row.get("git_blob")) is str and re.fullmatch("[0-9a-f]{40}", row["git_blob"]) is not None,
         "IDENTITY_GIT_BLOB")
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def encode_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def same_json(left, right):
    return encode_json(left) == encode_json(right)


def json_data(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def invalid(_value):
        raise AcquisitionFailure("NONFINITE_JSON_VALUE")

    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=invalid)
    pending, nodes = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        need(depth <= 64 and nodes <= 500000, "JSON_STRUCTURE_LIMIT")
        if type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    return value


def relative(name):
    need(type(name) is str and 0 < len(name) <= 512 and
         re.fullmatch(r"[A-Za-z0-9._/-]+", name) is not None, "RELATIVE_PATH_TEXT")
    parts = name.split("/")
    need(len(parts) <= 32 and all(part not in ("", ".", "..") for part in parts),
         "RELATIVE_PATH_COMPONENTS")
    path = PurePosixPath(name)
    need(not path.is_absolute() and path.as_posix() == name, "RELATIVE_PATH_CANONICAL")
    return path


def original_path(name):
    need(type(name) is str and name.startswith("/") and 0 < len(name) <= 4096,
         "ORIGINAL_ABSOLUTE_PATH")
    suffix = name[1:]
    need(re.fullmatch(r"[A-Za-z0-9._/-]+", suffix) is not None and
         all(part not in ("", ".", "..") for part in suffix.split("/")), "ORIGINAL_PATH_CANONICAL")
    return PurePosixPath(name)


def signature(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size,
            row.st_mtime_ns, row.st_ctime_ns)


def canonical_directory(value):
    path = Path(value).absolute()
    need(path.resolve(strict=True) == path and path.is_dir() and not path.is_symlink(),
         "CANONICAL_DIRECTORY")
    return path


def under(root, name):
    path = root
    for part in relative(name).parts:
        path = path / part
        need(not path.is_symlink(), "PATH_SYMLINK")
    need(path.resolve(strict=True) == path, "PATH_CANONICAL")
    return path


def read_whole(path, limit, mode=None, clock=None):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
         "READ_CANONICAL_PATH")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit,
         "READ_BOUNDED_SINGLE_REGULAR")
    if mode is not None:
        need(stat.S_IMODE(before.st_mode) == mode, "READ_COPY_MODE")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(signature(os.fstat(descriptor)) == signature(before), "READ_DESCRIPTOR_IDENTITY")
        chunks, remaining = [], before.st_size
        while remaining:
            if clock is not None:
                clock.work()
            chunk = os.read(descriptor, min(CHUNK, remaining))
            need(chunk, "READ_SHORT")
            chunks.append(chunk)
            remaining -= len(chunk)
        need(os.read(descriptor, 1) == b"", "READ_EOF")
        raw = b"".join(chunks)
        need(signature(os.fstat(descriptor)) == signature(before) and
             signature(path.lstat()) == signature(before), "READ_CHANGED")
    finally:
        os.close(descriptor)
    return raw, {**identity(raw), "mode": stat.S_IMODE(before.st_mode), "path": str(path),
                 "stat": list(signature(before))}


def stream_identity(path, limit, clock, mode=0o600):
    before = path.lstat()
    need(path.resolve(strict=True) == path and not path.is_symlink() and
         stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
         stat.S_IMODE(before.st_mode) == mode and 0 <= before.st_size <= limit,
         "STREAM_BOUNDED_REGULAR")
    digest, blob = hashlib.sha256(), hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(signature(os.fstat(descriptor)) == signature(before), "STREAM_DESCRIPTOR_IDENTITY")
        count = 0
        while count < before.st_size:
            clock.work()
            chunk = os.read(descriptor, min(CHUNK, before.st_size - count))
            need(chunk, "STREAM_SHORT")
            count += len(chunk)
            digest.update(chunk)
            blob.update(chunk)
        need(os.read(descriptor, 1) == b"", "STREAM_EOF")
        need(signature(os.fstat(descriptor)) == signature(before) and
             signature(path.lstat()) == signature(before), "STREAM_CHANGED")
    finally:
        os.close(descriptor)
    return {"bytes": count, "sha256": digest.hexdigest(), "git_blob": blob.hexdigest()}


def write_new(path, raw, limit):
    need(type(raw) is bytes and len(raw) <= limit, "WRITE_BOUND")
    need(path.parent.resolve(strict=True) == path.parent and not path.parent.is_symlink(),
         "WRITE_PARENT_CANONICAL")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        view, offset = memoryview(raw), 0
        while offset < len(view):
            count = os.write(descriptor, view[offset:])
            need(count > 0, "WRITE_SHORT")
            offset += count
        os.fsync(descriptor)
        need(stat.S_IMODE(os.fstat(descriptor).st_mode) == 0o600, "WRITE_MODE")
    finally:
        os.close(descriptor)
    return identity(raw)


def mkdir_new(path):
    need(path.parent.resolve(strict=True) == path.parent and not path.parent.is_symlink(),
         "MKDIR_PARENT_CANONICAL")
    os.mkdir(path, 0o700)
    need(stat.S_IMODE(path.lstat().st_mode) == 0o700 and not path.is_symlink(),
         "MKDIR_PRIVATE_MODE")


def make_parents(root, name):
    target = root
    for part in relative(name).parts[:-1]:
        target = target / part
        if not target.exists():
            mkdir_new(target)
        need(target.resolve(strict=True) == target and target.is_dir() and not target.is_symlink() and
             stat.S_IMODE(target.lstat().st_mode) == 0o700, "COPY_DIRECTORY_SHAPE")
    return target / relative(name).name


class Clock:
    def __init__(self):
        need(sys.implementation.name == "cpython" and sys.platform == "linux" and
             sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and
             sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and
             sys.flags.optimize == 0 and __debug__, "ISOLATED_CPYTHON_LINUX_I_S_B_REQUIRED")
        need(threading.current_thread() is threading.main_thread() and
             threading.active_count() == 1, "SINGLE_MAIN_THREAD_BEFORE_OWN_WATCHDOG")
        inherited_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        need(not ({signal.SIGALRM, signal.SIGUSR1} & inherited_mask),
             "DEADLINE_SIGNALS_MUST_BE_UNBLOCKED")
        self.started = time.monotonic()
        self.work_deadline = self.started + LIMITS["work_seconds"]
        self.hard_deadline = self.started + LIMITS["wall_seconds"]
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        remaining = self.hard_deadline - time.monotonic()
        need(remaining > 0, "HARD_DEADLINE_BEFORE_ARM")
        signal.setitimer(signal.ITIMER_REAL, remaining)
        for kind, ceiling in ((resource.RLIMIT_AS, LIMITS["address_space_bytes"]),
                              (resource.RLIMIT_CPU, LIMITS["CPU_seconds"]),
                              (resource.RLIMIT_FSIZE, ZIP_LIMIT),
                              (resource.RLIMIT_CORE, 0)):
            _soft, hard = resource.getrlimit(kind)
            value = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
            resource.setrlimit(kind, (value, value))
        os.umask(0o077)
        self._working = True
        self._stop = threading.Event()
        signal.signal(signal.SIGUSR1, self._work_alarm)
        # This sole daemon thread sends one signal to this process only.
        # It performs no network, filesystem, model or subject operation.
        self._watchdog = threading.Thread(target=self._watch_work, name="acquisition-work-deadline", daemon=True)
        self._watchdog.start()

    def _watch_work(self):
        remaining = max(0.0, self.work_deadline - time.monotonic())
        if not self._stop.wait(remaining) and self._working:
            os.kill(os.getpid(), signal.SIGUSR1)

    def _work_alarm(self, _number, _frame):
        if self._working:
            self._working = False
            self._stop.set()
            raise AcquisitionFailure("WORK_DEADLINE")

    def work(self):
        need(self._working and time.monotonic() < self.work_deadline, "WORK_DEADLINE")

    def retention(self):
        self._working = False
        self._stop.set()
        need(time.monotonic() < self.hard_deadline, "HARD_DEADLINE")

    def close(self):
        self._working = False
        self._stop.set()
        # Keep SIGALRM/SIG_DFL and its original absolute deadline armed through exit.

    def timeout(self):
        remaining = self.work_deadline - time.monotonic()
        need(remaining > 0, "WORK_DEADLINE")
        return min(float(LIMITS["HTTP_request_timeout_seconds"]), remaining)

    def elapsed(self):
        return time.monotonic() - self.started


def install_no_subject_guard():
    blocked = {"subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
               "os.posix_spawnp", "os.exec", "os.spawn", "ctypes.dlopen", "ctypes.dlsym"}
    def guard(event, _arguments):
        if event in blocked:
            raise AcquisitionFailure("SUBJECT_OPERATION_FORBIDDEN")
    sys.addaudithook(guard)


def checked_file_pin(row, expected_path=None):
    need(type(row) is dict and set(row) == {"path", "mode", "bytes", "sha256", "git_blob"} and
         row["mode"] == 0o644 and type(row["mode"]) is int and
         0 < exact_id(row)["bytes"] <= (1 << 20), "SOURCE_PIN_SHAPE")
    relative(row["path"])
    if expected_path is not None:
        need(row["path"] == expected_path, "SOURCE_PIN_PATH")
    return row


def load_inputs(repo, request_path, request_sha256, clock):
    need(type(request_sha256) is str and re.fullmatch("[0-9a-f]{64}", request_sha256) is not None,
         "EXTERNAL_REQUEST_SHA256")
    raw, request_row = read_whole(request_path, REQUEST_LIMIT, 0o644, clock)
    need(identity(raw)["sha256"] == request_sha256, "EXTERNAL_REQUEST_WHOLE_BYTES")
    request = json_data(raw)
    need(type(request) is dict and set(request) == {
        "schema", "repository", "branch", "files", "original", "artifact", "limits"
    } and request["schema"] == REQUEST_SCHEMA and request["repository"] == REPOSITORY and
         request["branch"] == BRANCH and same_json(request["limits"], LIMITS), "REQUEST_EXACT_SHAPE")
    files = request["files"]
    need(type(files) is dict and set(files) == {"collector", "receipt_contract", "campaign_request"},
         "REQUEST_SOURCE_SET")
    checked_file_pin(files["collector"], SOURCE_PATH)
    checked_file_pin(files["receipt_contract"], CONTRACT_PATH)
    need(exact_id(files["receipt_contract"]) == CONTRACT_ID, "FROZEN_RECEIPT_CONTRACT")
    checked_file_pin(files["campaign_request"])
    raws, rows = {"acquisition_request": raw}, {"acquisition_request": request_row}
    for role, pin in files.items():
        selected = under(repo, pin["path"])
        data, row = read_whole(selected, pin["bytes"], 0o644, clock)
        need(identity(data) == exact_id(pin), "WHOLE_SELECTED_SOURCE")
        raws[role], rows[role] = data, row
    need(Path(__file__).resolve(strict=True) == under(repo, SOURCE_PATH), "RUNNING_COLLECTOR_SOURCE_PATH")
    contract = json_data(raws["receipt_contract"])
    campaign_request = json_data(raws["campaign_request"])
    need(contract["schema"] == "heptakernel.wait4-tool-resolution-receipt-contract.v1" and
         contract["receipt_schema"] == "heptakernel.wait4-tool-resolution-original-result-receipt.v1" and
         identity(raws["campaign_request"]) == contract["source_pins"]["request"],
         "CONTRACT_AND_COMPLETE_CAMPAIGN_REQUEST")
    need(campaign_request["schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-request.v1" and
         exact_id(campaign_request["files"]["runner"]) == contract["source_pins"]["runner"] and
         same_json(campaign_request["prior_zero_subject_failure"]["original"], contract["prior_original"]),
         "UNALTERED_ORIGINAL_FAILURE_LINEAGE")
    original = request["original"]
    need(type(original) is dict and set(original) == {
        "run_id", "job_id", "head", "attempt", "workflow_path", "workflow_job",
        "workflow_steps", "scene_name", "campaign", "report_schema", "report"
    }, "ORIGINAL_REQUEST_FIELDS")
    for key in ("run_id", "job_id"):
        need(type(original[key]) is str and re.fullmatch(r"[1-9][0-9]{0,19}", original[key]) is not None,
             "ORIGINAL_NUMERIC_ID")
    need(type(original["head"]) is str and re.fullmatch("[0-9a-f]{40}", original["head"]) is not None and
         type(original["attempt"]) is int and original["attempt"] == 1, "ORIGINAL_HEAD_ATTEMPT")
    need(type(original["workflow_path"]) is str and re.fullmatch(
         r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml", original["workflow_path"]) is not None and
         type(original["workflow_job"]) is str and re.fullmatch(
         r"[A-Za-z0-9_-]{1,128}", original["workflow_job"]) is not None, "ORIGINAL_WORKFLOW")
    need(type(original["workflow_steps"]) is list and 1 <= len(original["workflow_steps"]) <= 32 and
         all(type(name) is str and 0 < len(name) <= 256 and
             re.fullmatch(r"[A-Za-z0-9 .,_()/-]+", name) is not None for name in original["workflow_steps"]) and
         len(set(original["workflow_steps"])) == len(original["workflow_steps"]), "ORIGINAL_ORDERED_STEPS")
    need(type(original["scene_name"]) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,160}", original["scene_name"]) is not None and
         original["scene_name"] not in (".", "..") and
         original["campaign"] == campaign_request["campaign"] and
         original["report_schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-result.v1",
         "ORIGINAL_SCENE_AND_REPORT_SCOPE")
    need(type(original["report"]) is dict and set(original["report"]) == {"bytes", "sha256", "git_blob"} and
         0 < exact_id(original["report"])["bytes"] <= REPORT_LIMIT, "OBSERVED_COMPLETE_ORIGINAL_REPORT_PIN")
    github = {
        "repository": REPOSITORY, "run_id": original["run_id"], "job_id": original["job_id"],
        "attempt": 1, "head": original["head"], "run_status": "completed", "run_conclusion": "success",
        "job_status": "completed", "job_conclusion": "success",
    }
    need(same_json(github, contract["required_github_for_future_receipt"]),
         "EXACT_CONTRACT_ORIGINAL_IDENTITY_NOT_A_SUCCESS_OBSERVATION")
    artifact = request["artifact"]
    need(type(artifact) is dict and set(artifact) == {"id", "name", "bytes", "sha256"} and
         unsigned(artifact["id"]) and artifact["id"] > 0 and
         artifact["name"] == contract["artifact_fields"]["name"] and
         type(artifact["bytes"]) is int and 0 < artifact["bytes"] <= ZIP_LIMIT and
         type(artifact["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", artifact["sha256"]) is not None,
         "OBSERVED_ORIGINAL_ARTIFACT_PIN_REQUIRED")
    caps = contract["proposed_caps"]
    need(caps == {key: LIMITS[key] for key in (
        "scene_files", "scene_total_bytes", "scene_member_bytes",
        "server_JSON_bytes_each", "server_job_log_bytes", "original_ZIP_bytes"
    )}, "UNCHANGED_CONTRACT_CAPS")
    return request, contract, campaign_request, rows, raws


def verify_inputs(rows, clock):
    observed = {}
    for role, old in rows.items():
        raw, current = read_whole(Path(old["path"]), old["bytes"], old["mode"], clock)
        need(same_json(current, old) and identity(raw) == exact_id(old), "SOURCE_INPUT_REREAD")
        observed[role] = current
    return {"status": "ALL_FOUR_WHOLE_INPUTS_UNCHANGED", "inputs": observed,
            "whole_identity_and_stat_checked": True, "subject_calls": 0}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, _request, _response, _code, _message, _headers, _url):
        return None


class OriginalGET:
    def __init__(self, token, staging, server, clock):
        need(type(token) is str and 1 <= len(token) <= 4096 and
             "\r" not in token and "\n" not in token and "\0" not in token, "ACTIONS_READ_TOKEN")
        self._token, self.staging, self.server, self.clock = token, staging, server, clock
        self.records = []
        self.used_roles = set()
        context = ssl.create_default_context()
        self.api_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())
        self.download_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())

    def close(self):
        self._token = ""
        self.api_opener.close()
        self.download_opener.close()

    def _open(self, role, url, api, expected_status):
        self.clock.work()
        need(role not in self.used_roles and len(self.records) < LIMITS["HTTP_requests"], "ONE_GET_PER_ROLE")
        self.used_roles.add(role)
        parsed = urllib.parse.urlsplit(url)
        if api:
            need(parsed.scheme == "https" and parsed.hostname == "api.github.com" and
                 parsed.netloc == "api.github.com" and parsed.path.startswith("/repos/" + REPOSITORY + "/actions/") and
                 not parsed.fragment and not parsed.username and not parsed.password, "API_TOKEN_ORIGIN")
            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION,
                       "Authorization": "Bearer " + self._token, "Accept-Encoding": "identity",
                       "User-Agent": "HeptaKernel-original-scene-data-acquirer-v1"}
            opener = self.api_opener
        else:
            headers = {"Accept": "application/octet-stream", "Accept-Encoding": "identity",
                       "User-Agent": "HeptaKernel-original-scene-data-acquirer-v1"}
            opener = self.download_opener
        row = {"ordinal": len(self.records) + 1, "role": role, "method": "GET",
               "host": parsed.hostname, "authorization_sent": api, "status": None,
               "complete_response": False, "retry": False}
        self.records.append(row)
        request = urllib.request.Request(url, data=None, headers=headers, method="GET")
        try:
            try:
                response = opener.open(request, timeout=self.clock.timeout())
            except urllib.error.HTTPError as error:
                if error.code != expected_status:
                    error.close()
                    raise AcquisitionFailure("HTTP_STATUS")
                response = error
            except (urllib.error.URLError, OSError, ValueError):
                raise AcquisitionFailure("HTTP_CONNECTION_FAILED") from None
            row["status"] = response.status
            need(response.status == expected_status, "HTTP_UNEXPECTED_STATUS")
            need(response.headers.get("Content-Encoding", "identity").lower() == "identity",
                 "HTTP_CONTENT_ENCODING")
            self.clock.work()
            return response, row
        except BaseException:
            if "response" in locals():
                response.close()
            raise

    def _save(self, response, row, name, limit):
        target = self.staging / (name + ".partial")
        digest, count = hashlib.sha256(), 0
        declared = response.headers.get("Content-Length")
        if declared is not None:
            need(re.fullmatch("[0-9]+", declared) is not None and int(declared) <= limit,
                 "HTTP_DECLARED_SIZE")
            declared = int(declared)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
            while True:
                self.clock.work()
                try:
                    chunk = response.read1(min(CHUNK, limit - count + 1))
                except (OSError, ValueError):
                    raise AcquisitionFailure("HTTP_BODY_READ_FAILED") from None
                if not chunk:
                    break
                count += len(chunk)
                row["received_bytes"] = count
                need(count <= limit, "HTTP_BODY_LIMIT")
                digest.update(chunk)
                view, offset = memoryview(chunk), 0
                while offset < len(view):
                    written = os.write(descriptor, view[offset:])
                    need(written > 0, "HTTP_FILE_SHORT_WRITE")
                    offset += written
            need(declared is None or declared == count, "HTTP_COMPLETE_CONTENT_LENGTH")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
            response.close()
        observed = stream_identity(target, limit, self.clock)
        need(observed["bytes"] == count and observed["sha256"] == digest.hexdigest(),
             "HTTP_SAVED_WHOLE_READBACK")
        final = self.server / name
        need(not final.exists() and not final.is_symlink(), "HTTP_SERVER_FILE_FRESH")
        os.rename(target, final)
        need(stream_identity(final, limit, self.clock) == observed, "HTTP_FINAL_WHOLE_READBACK")
        row.update({"complete_response": True, "saved_file": name, "identity": observed})
        return observed

    def json(self, role, suffix, name):
        url = "https://api.github.com/repos/" + REPOSITORY + "/actions/" + suffix
        response, row = self._open(role, url, True, 200)
        try:
            need(not response.headers.get("Link"), "COMPLETE_UNPAGINATED_ORIGINAL_RESPONSE")
            self._save(response, row, name, SERVER_JSON_LIMIT)
        finally:
            response.close()
        raw, _readback = read_whole(self.server / name, SERVER_JSON_LIMIT, 0o600, self.clock)
        return json_data(raw)

    def download(self, role, suffix, name, limit):
        url = "https://api.github.com/repos/" + REPOSITORY + "/actions/" + suffix
        response, row = self._open(role + "-redirect", url, True, 302)
        try:
            locations = response.headers.get_all("Location", [])
            need(len(locations) == 1, "SINGLE_DOWNLOAD_LOCATION")
            location = locations[0]
            need(type(location) is str and 0 < len(location) <= 16384 and
                 all(32 < ord(char) < 127 for char in location), "DOWNLOAD_LOCATION_TEXT")
            parsed = urllib.parse.urlsplit(location)
            host = parsed.hostname
            need(parsed.scheme == "https" and type(host) is str and host == host.lower() and
                 re.fullmatch("[a-z0-9.-]+", host) is not None and
                 not parsed.username and not parsed.password and parsed.port in (None, 443) and
                 not parsed.fragment and
                 any(host.endswith(suffix) and len(host) > len(suffix) for suffix in
                     (".blob.core.windows.net", ".githubusercontent.com", ".amazonaws.com")),
                 "SIGNED_DOWNLOAD_HOST")
            row.update({"complete_response": True, "download_host": host,
                        "redirect_followed_automatically": False,
                        "authorization_forwarded": False})
        finally:
            response.close()
        downloaded, download_row = self._open(role + "-body", location, False, 200)
        try:
            return self._save(downloaded, download_row, name, limit)
        finally:
            downloaded.close()


def verify_server_terminal(request, run, jobs, artifacts):
    original, fixed = request["original"], request["artifact"]
    need(type(run) is dict and type(run["id"]) is int and run["id"] == int(original["run_id"]) and
         run["head_sha"] == original["head"] and run["head_commit"]["id"] == original["head"] and
         run["head_branch"] == BRANCH and type(run["run_attempt"]) is int and run["run_attempt"] == 1 and
         run["event"] == "push" and run["path"] == original["workflow_path"] and
         run["status"] == "completed" and run["conclusion"] == "success" and
         run["repository"]["full_name"] == REPOSITORY and run["head_repository"]["full_name"] == REPOSITORY,
         "ORIGINAL_RUN_SUCCESS_REQUIRED")
    need(type(jobs) is dict and type(jobs["total_count"]) is int and jobs["total_count"] == 1 and
         type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1, "COMPLETE_SINGLE_ORIGINAL_JOB")
    job = jobs["jobs"][0]
    need(type(job["id"]) is int and job["id"] == int(original["job_id"]) and
         type(job["run_id"]) is int and job["run_id"] == int(original["run_id"]) and
         type(job["run_attempt"]) is int and job["run_attempt"] == 1 and
         job["head_sha"] == original["head"] and job["head_branch"] == BRANCH and
         job["name"] == original["workflow_job"] and
         job["status"] == "completed" and job["conclusion"] == "success" and
         unsigned(job["runner_id"]) and job["runner_id"] > 0 and
         type(job["started_at"]) is str and job["started_at"] and
         type(job["completed_at"]) is str and job["completed_at"], "ORIGINAL_JOB_SUCCESS_REQUIRED")
    need(type(job["steps"]) is list and 1 <= len(job["steps"]) <= 64, "COMPLETE_ORIGINAL_STEPS")
    numbers, names = set(), set()
    for step in job["steps"]:
        need(type(step) is dict and unsigned(step["number"]) and step["number"] > 0 and
             step["number"] not in numbers and type(step["name"]) is str and step["name"] not in names and
             step["status"] == "completed" and step["conclusion"] == "success",
             "ALL_ORIGINAL_STEPS_SUCCESSFUL_UNIQUE")
        numbers.add(step["number"])
        names.add(step["name"])
    previous = 0
    for name in original["workflow_steps"]:
        selected = [step for step in job["steps"] if step["name"] == name]
        need(len(selected) == 1 and selected[0]["number"] > previous, "ORIGINAL_REQUIRED_STEP_ORDER")
        previous = selected[0]["number"]
    need(type(artifacts) is dict and type(artifacts["total_count"]) is int and artifacts["total_count"] == 1 and
         type(artifacts["artifacts"]) is list and len(artifacts["artifacts"]) == 1,
         "COMPLETE_SINGLE_ORIGINAL_ARTIFACT")
    artifact = artifacts["artifacts"][0]
    need(type(artifact["id"]) is int and artifact["id"] == fixed["id"] and
         artifact["name"] == fixed["name"] and artifact["expired"] is False and
         type(artifact["size_in_bytes"]) is int and artifact["size_in_bytes"] == fixed["bytes"] and
         artifact["digest"] == "sha256:" + fixed["sha256"] and
         type(artifact["workflow_run"]["id"]) is int and
         artifact["workflow_run"]["id"] == int(original["run_id"]) and
         artifact["workflow_run"]["head_sha"] == original["head"] and
         artifact["workflow_run"]["head_branch"] == BRANCH, "FROZEN_ORIGINAL_ARTIFACT_FROM_API")
    need(artifact["archive_download_url"] == "https://api.github.com/repos/" + REPOSITORY +
         "/actions/artifacts/" + str(fixed["id"]) + "/zip", "ORIGINAL_ARTIFACT_API_URL")
    return {"run_id": original["run_id"], "job_id": original["job_id"], "attempt": 1,
            "head": original["head"], "run_conclusion": "success", "job_conclusion": "success",
            "required_steps": original["workflow_steps"], "all_step_count": len(job["steps"]),
            "single_original_artifact_id": fixed["id"], "original_job_rerun": False}


def expected_scene(request, contract, campaign_request, report_raw):
    original = request["original"]
    need(identity(report_raw) == original["report"], "FULL_ORIGINAL_REPORT_EXTERNAL_PIN")
    report = json_data(report_raw)
    expected_github = {
        "GITHUB_RUN_ID": original["run_id"], "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": original["head"],
        "GITHUB_JOB": original["workflow_job"], "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/" + BRANCH, "GITHUB_EVENT_NAME": "push",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + original["workflow_path"] + "@refs/heads/" + BRANCH,
        "GITHUB_WORKFLOW_SHA": original["head"],
    }
    need(type(report) is dict and report["schema"] == original["report_schema"] and
         report["campaign"] == original["campaign"] and report["component"] == "wait4" and
         report["status"] == "PASS" and report["error"] is None and
         same_json(report["github"], expected_github), "ORIGINAL_REPORT_FULL_IDENTITY")
    need(exact_id(report["request"]) == contract["source_pins"]["request"] and
         exact_id(report["selected_inputs"]["runner"]) == contract["source_pins"]["runner"] and
         same_json(report["limits"], campaign_request["limits"]) and
         same_json(report["prior_zero_subject_failure"]["original"], contract["prior_original"]),
         "REPORT_SOURCE_AND_ORIGINAL_FAILURE_BINDINGS")
    need(same_json(report["subject_attempts"], {"compiler": 2, "GCC": 1, "native": 1}) and
         same_json(report["subject_launches"], {"compiler": 2, "GCC": 1, "native": 1}) and
         type(report["tool_discovery_subprocesses"]) is int and report["tool_discovery_subprocesses"] == 0 and
         report["standalone_finite_C_sentinel_scope_only"] is True and
         all(report[key] is False for key in ("default_bridge_replaced", "real_VFS_32_objects_qualified",
             "default_90_objects_qualified", "new_default_kernel_stack_proof", "real_Linux_task_wait_executed",
             "complete_runner_SDK_claim", "old_host_identity_or_scene_continuity_claim")),
         "ORIGINAL_STANDALONE_RESULT_NOT_ORDINARY32_QUALIFICATION")
    object_path = original_path(report["object"]["path"])
    need(object_path.name == "subject.o" and object_path.parent.name == original["scene_name"],
         "DEDICATED_ORIGINAL_SCENE_NAME")
    origin = object_path.parent
    inventory = report["output_inventory_before_report"]
    need(type(inventory) is dict and 3 <= len(inventory) < SCENE_FILE_LIMIT and
         report["inventory_full_hashes"] is True, "ORIGINAL_FULL_INVENTORY")
    fixed = {}
    for spelling, item in inventory.items():
        absolute = original_path(spelling)
        need(origin in absolute.parents, "ORIGINAL_INVENTORY_CONTAINMENT")
        name = absolute.relative_to(origin).as_posix()
        relative(name)
        need(type(item) is dict and set(item) == {"path", "canonical_path", "mode", "bytes", "sha256", "git_blob"} and
             item["path"] == item["canonical_path"] == spelling and
             type(item["mode"]) is int and item["mode"] in (0o600, 0o500) and
             exact_id(item)["bytes"] <= SCENE_MEMBER_LIMIT and
             name != "report.json" and name not in fixed, "ORIGINAL_WHOLE_INVENTORY_ROW")
        fixed[name] = {"original_mode": item["mode"], "copy_mode": 0o600, **exact_id(item)}
    fixed["report.json"] = {"original_mode": 0o600, "copy_mode": 0o600, **identity(report_raw)}
    need(not ({"runner-failure.txt", "report-overflow.json"} & set(fixed)), "NO_ORIGINAL_FAILURE_MARKERS")
    need({"subject.o", "native", "inputs/request.json", "inputs/runner.py"} <= set(fixed),
         "COMPLETE_ORIGINAL_CORE_FILES")
    need(fixed["subject.o"]["bytes"] <= OBJECT_LIMIT and fixed["native"]["bytes"] <= REPORT_LIMIT and
         fixed["native"]["original_mode"] == 0o500 and
         exact_id(fixed["subject.o"]) == exact_id(report["object"]) and
         exact_id(fixed["native"]) == exact_id(report["native"]) and
         exact_id(fixed["inputs/request.json"]) == contract["source_pins"]["request"] and
         exact_id(fixed["inputs/runner.py"]) == contract["source_pins"]["runner"],
         "COMPLETE_ORIGINAL_OBJECT_NATIVE_AND_SOURCE_IDENTITIES")
    need(len(fixed) <= SCENE_FILE_LIMIT and sum(row["bytes"] for row in fixed.values()) <= SCENE_TOTAL_LIMIT,
         "ORIGINAL_SCENE_AGGREGATE_LIMIT")
    directories = {".", "tmp"}
    for name in fixed:
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents)
    need(not (set(fixed) & directories), "ORIGINAL_FILE_DIRECTORY_COLLISION")
    return report, fixed, directories


def zip_inventory(archive, clock):
    infos = archive.infolist()
    need(1 <= len(infos) <= LIMITS["ZIP_entries"], "ZIP_ENTRY_LIMIT")
    files, directories, seen, total = {}, {}, set(), 0
    for item in infos:
        clock.work()
        spelling = item.orig_filename
        need(type(spelling) is str and spelling == item.filename and
             "\0" not in spelling and "\\" not in spelling, "ZIP_ORIGINAL_NAME")
        is_directory = spelling.endswith("/")
        name = spelling[:-1] if is_directory else spelling
        relative(name)
        need(name not in seen, "ZIP_DUPLICATE_OR_ALIAS")
        seen.add(name)
        need(item.flag_bits & 1 == 0 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             "ZIP_NO_ENCRYPTION_SUPPORTED_COMPRESSION")
        need(unsigned(item.file_size) and unsigned(item.compress_size) and
             item.file_size <= SCENE_MEMBER_LIMIT and item.compress_size <= ZIP_LIMIT and
             unsigned(item.CRC, 1 << 32) and item.header_offset >= 0, "ZIP_MEMBER_SIZE")
        attributes = item.external_attr >> 16
        file_type = stat.S_IFMT(attributes)
        need(not (attributes & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)), "ZIP_SPECIAL_MODE")
        if is_directory:
            need(file_type in (0, stat.S_IFDIR) and item.file_size == 0 and item.CRC == 0,
                 "ZIP_ORDINARY_EMPTY_DIRECTORY")
            directories[name] = item
        else:
            need(file_type in (0, stat.S_IFREG) and not (item.external_attr & 0x10),
                 "ZIP_ORDINARY_REGULAR_FILE")
            need(len(files) < SCENE_FILE_LIMIT and (item.file_size == 0 or item.compress_size > 0),
                 "ZIP_REGULAR_FILE_COUNT")
            files[name] = item
            total += item.file_size
            need(total <= SCENE_TOTAL_LIMIT, "ZIP_TOTAL_UNCOMPRESSED_BOUND")
    ancestors = set(directories)
    for name in files:
        ancestors.update(parent.as_posix() for parent in PurePosixPath(name).parents)
    need(not (set(files) & ancestors), "ZIP_FILE_DIRECTORY_COLLISION")
    need("report.json" in files and 0 < files["report.json"].file_size <= REPORT_LIMIT,
         "ZIP_COMPLETE_ORIGINAL_REPORT")
    return files, directories, total


def read_zip_member(archive, item, limit, clock, target=None, keep=False):
    need(item.file_size <= limit and (target is None or not keep), "ZIP_MEMBER_READ_BOUND")
    digest = hashlib.sha256()
    blob = hashlib.sha1(b"blob " + str(item.file_size).encode("ascii") + b"\0")
    chunks, descriptor, count = ([] if keep else None), None, 0
    if target is not None:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if descriptor is not None:
            os.fchmod(descriptor, 0o600)
        with archive.open(item, "r") as member:
            while True:
                clock.work()
                chunk = member.read(min(CHUNK, item.file_size - count + 1))
                if not chunk:
                    break
                count += len(chunk)
                need(count <= item.file_size and count <= limit, "ZIP_MEMBER_EXPANDED_SIZE")
                digest.update(chunk)
                blob.update(chunk)
                if chunks is not None:
                    chunks.append(chunk)
                if descriptor is not None:
                    view, offset = memoryview(chunk), 0
                    while offset < len(view):
                        written = os.write(descriptor, view[offset:])
                        need(written > 0, "ZIP_COPY_SHORT_WRITE")
                        offset += written
        need(count == item.file_size, "ZIP_MEMBER_COMPLETE_EOF")
        if descriptor is not None:
            os.fsync(descriptor)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    result = {"bytes": count, "sha256": digest.hexdigest(), "git_blob": blob.hexdigest()}
    # ZipExtFile verifies the central-directory CRC while reading to EOF.
    # Whole SHA256/Git identities independently bind every retained member.
    if target is not None:
        need(stream_identity(target, limit, clock) == result, "ZIP_COPY_COMPLETE_READBACK")
    return result, (b"".join(chunks) if chunks is not None else None)


def acquire_scene(request, contract, campaign_request, zip_path, scene, clock):
    wanted_zip = request["artifact"]
    before = stream_identity(zip_path, ZIP_LIMIT, clock)
    need(before["bytes"] == wanted_zip["bytes"] and before["sha256"] == wanted_zip["sha256"],
         "FULL_ZIP_FIXED_BEFORE_MEMBER_ACCESS")
    archive_stat = signature(zip_path.lstat())
    descriptor = os.open(zip_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(signature(os.fstat(descriptor)) == archive_stat, "ZIP_OPENED_DESCRIPTOR_BINDING")
        with os.fdopen(descriptor, "rb", closefd=False) as binary:
            with zipfile.ZipFile(binary, "r") as archive:
                files, directories, total = zip_inventory(archive, clock)
                report_identity, report_raw = read_zip_member(
                    archive, files["report.json"], REPORT_LIMIT, clock, keep=True)
                need(report_identity == request["original"]["report"], "ZIP_REPORT_EXTERNAL_IDENTITY")
                report, fixed, allowed_directories = expected_scene(
                    request, contract, campaign_request, report_raw)
                need(set(files) == set(fixed) and set(directories) <= allowed_directories,
                     "ZIP_EXACT_COMPLETE_ORIGINAL_FILE_SET")
                for name in sorted(directories):
                    whole, _raw = read_zip_member(archive, directories[name], 0, clock)
                    need(whole == identity(b""), "ZIP_DIRECTORY_HEADER_AND_CRC")
                verified = {}
                for name in sorted(files):
                    item = files[name]
                    need(item.file_size == fixed[name]["bytes"], "ZIP_DECLARED_ORIGINAL_MEMBER_SIZE")
                    whole, _raw = read_zip_member(archive, item, SCENE_MEMBER_LIMIT, clock)
                    need(whole == exact_id(fixed[name]), "ZIP_WHOLE_ORIGINAL_MEMBER_IDENTITY")
                    verified[name] = whole
                need(len(verified) == len(fixed) and sum(row["bytes"] for row in verified.values()) == total,
                     "ALL_MEMBERS_VERIFIED_BEFORE_FIRST_SCENE_WRITE")
                # All original member bytes have passed before creating any scene file.
                for name in sorted(directories):
                    target = scene
                    for part in relative(name).parts:
                        target = target / part
                        if not target.exists():
                            mkdir_new(target)
                        need(target.resolve(strict=True) == target and target.is_dir() and
                             not target.is_symlink() and stat.S_IMODE(target.lstat().st_mode) == 0o700,
                             "ZIP_DECLARED_DIRECTORY_COPY")
                for name in sorted(files):
                    path = make_parents(scene, name)
                    whole, _raw = read_zip_member(archive, files[name], SCENE_MEMBER_LIMIT, clock, target=path)
                    need(whole == verified[name], "ZIP_COPY_MATCHES_FIRST_FULL_PASS")
        need(signature(os.fstat(descriptor)) == archive_stat and signature(zip_path.lstat()) == archive_stat,
             "ZIP_UNCHANGED_DURING_BOTH_PASSES")
    finally:
        os.close(descriptor)
    need(stream_identity(zip_path, ZIP_LIMIT, clock) == before, "FULL_ZIP_POST_COPY_REREAD")
    return report, fixed, {
        "whole_ZIP": before, "ZIP_regular_files": len(files), "ZIP_directory_entries": len(directories),
        "complete_scene_bytes": total, "all_members_CRC_and_whole_identity_verified": True,
        "all_members_verified_before_first_scene_file_write": True,
        "second_member_read_copy_and_full_readback_checked": True,
        "all_copies_mode": 0o600, "original_modes_from_full_report_inventory": True,
        "archive_member_execution": False, "subject_calls": 0,
    }


def verify_saved_log(log_raw, expected, clock):
    """Read only complete three-file original BEGIN/PART/END data; no code execution."""
    clock.work()
    text = log_raw.decode("utf-8", "strict")
    if text.startswith("\ufeff"):
        text = text[1:]
    need("\0" not in text, "ordinary complete original UTF-8 job log")
    names, current, offset, ordinal, total = ("report.json", "subject.o", "native"), None, 0, 0, 0
    completed, frames = [], 0
    for raw_line in text.splitlines():
        clock.work()
        line = re.sub(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z ", "", raw_line)
        if not line.startswith("HEPTAKERNEL_READBACK_"):
            continue
        match = re.fullmatch(r"HEPTAKERNEL_READBACK_(BEGIN|PART|END) (.+)", line)
        need(match is not None, "complete known original readback frame; MISSING is not admissible")
        tag, payload = match.groups()
        value = json_data(payload.encode("utf-8"))
        need(json.dumps(value, sort_keys=True, allow_nan=False) == payload and value["component"] == "wait4",
             "canonical unique original readback JSON")
        frames += 1
        need(frames <= 3 * (REPORT_LIMIT // 12288 + 3), "bounded whole original log readback")
        if tag == "BEGIN":
            need(current is None and len(completed) < 3 and
                 set(value) == {"component", "name", "identity", "chunks"} and
                 value["name"] == names[len(completed)] and
                 exact_id(value["identity"]) == identity(expected[value["name"]]) and
                 set(value["identity"]) == {"bytes", "sha256", "git_blob"} and
                 unsigned(value["chunks"]) and value["chunks"] == (len(expected[value["name"]]) + 12287) // 12288,
                 "ordered whole original log file")
            current, offset, ordinal = value, 0, 0
        elif tag == "PART":
            need(current is not None and set(value) == {"component", "name", "index", "offset", "sha256", "base64"} and
                 value["name"] == current["name"] and type(value["index"]) is int and value["index"] == ordinal and
                 type(value["offset"]) is int and value["offset"] == offset and type(value["base64"]) is str,
                 "one contiguous original payload part")
            part = base64.b64decode(value["base64"], validate=True)
            need(base64.b64encode(part).decode("ascii") == value["base64"] and
                 0 < len(part) == min(12288, len(expected[current["name"]]) - offset) and
                 hashlib.sha256(part).hexdigest() == value["sha256"] and
                 part == expected[current["name"]][offset:offset + len(part)], "whole original part bytes and digest")
            offset += len(part)
            ordinal += 1
            total += len(part)
        else:
            need(current is not None and same_json(value, current) and offset == current["identity"]["bytes"] and
                 ordinal == current["chunks"], "whole matching original file terminal")
            completed.append(current["name"])
            current = None
    need(completed == list(names) and current is None and total == sum(len(raw) for raw in expected.values()),
         "all three complete original report/object/native transfers")
    return {"complete_files": list(names), "raw_bytes": total, "protocol_frames": frames,
            "whole_files_equal_local_data": True, "partial_or_missing_accepted": False,
            "original_log_source_custody_external": True, "subject_calls": 0}



def full_tree(root, clock):
    files, total = {}, 0
    def walk_error(error):
        raise error
    for directory, directories, names in os.walk(root, followlinks=False, onerror=walk_error):
        parent = Path(directory)
        need(parent.resolve(strict=True) == parent and not parent.is_symlink() and
             stat.S_IMODE(parent.lstat().st_mode) == 0o700, "OUTPUT_DIRECTORY_SHAPE")
        for name in directories:
            child = parent / name
            relative(child.relative_to(root).as_posix())
            need(child.is_dir() and not child.is_symlink(), "OUTPUT_NO_DIRECTORY_LINK")
        for name in names:
            path = parent / name
            spelling = path.relative_to(root).as_posix()
            relative(spelling)
            need(spelling not in files and len(files) < LIMITS["output_files"], "OUTPUT_FILE_COUNT")
            whole = stream_identity(path, ZIP_LIMIT, clock)
            files[spelling] = {"copy_mode": 0o600, **whole}
            total += whole["bytes"]
            need(total <= LIMITS["output_total_bytes"], "OUTPUT_TOTAL_BYTES")
    return files, total


def verify_candidate_tree(output, fixed, clock):
    root = output / "candidate"
    need({path.name for path in root.iterdir()} == {"scene", "server"}, "CANDIDATE_EXACT_CHILDREN")
    scene, total = full_tree(root / "scene", clock)
    need(set(scene) == set(fixed), "FINAL_SCENE_EXACT_FILE_SET")
    for name in fixed:
        need(scene[name] == {"copy_mode": 0o600, **exact_id(fixed[name])}, "FINAL_SCENE_WHOLE_READBACK")
    need(total == sum(row["bytes"] for row in fixed.values()), "FINAL_SCENE_TOTAL")
    allowed = {".", "tmp"}
    for name in fixed:
        allowed.update(parent.as_posix() for parent in PurePosixPath(name).parents)
    def walk_error(error):
        raise error
    for directory, directories, _names in os.walk(root / "scene", followlinks=False, onerror=walk_error):
        parent = Path(directory)
        for name in directories:
            need((parent / name).relative_to(root / "scene").as_posix() in allowed,
                 "FINAL_SCENE_DECLARED_DIRECTORIES_ONLY")
    server = root / "server"
    need({path.name for path in server.iterdir()} == set(SERVER_FILES), "FINAL_SERVER_EXACT_FILES")
    rows = {}
    for name in SERVER_FILES:
        limit = ZIP_LIMIT if name.endswith(".zip") else SERVER_LOG_LIMIT if name.endswith(".log") else SERVER_JSON_LIMIT
        rows[name] = stream_identity(server / name, limit, clock)
    return rows


def copy_inputs(inputs, raws, clock):
    copies = {}
    for role in sorted(raws):
        name = role + ".data"
        path = inputs / name
        whole = write_new(path, raws[role], 1 << 20)
        need(stream_identity(path, 1 << 20, clock) == whole, "INPUT_COPY_WHOLE_READBACK")
        copies[role] = {"relative_path": "inputs/" + name, "copy_mode": 0o600, **whole}
    return copies


def acquire(repo, request_path, request_sha256, output, clock, progress):
    """One original acquisition; zero subject execution, retries or implicit dispatch."""
    request, contract, campaign_request, input_rows, input_raws = load_inputs(
        repo, request_path, request_sha256, clock)
    progress.update({"phase": "INPUTS_VERIFIED", "request": exact_id(input_rows["acquisition_request"]),
                     "source": exact_id(input_rows["collector"]), "contract": CONTRACT_ID,
                     "requested_original": {key: request["original"][key] for key in ("run_id", "job_id", "head", "attempt")}})
    inputs, staging, candidate = output / "inputs", output / "staging", output / "candidate"
    for path in (inputs, staging, candidate):
        mkdir_new(path)
    scene, server = candidate / "scene", candidate / "server"
    mkdir_new(scene)
    mkdir_new(server)
    copies = copy_inputs(inputs, input_raws, clock)
    client = OriginalGET(os.environ.pop("GITHUB_TOKEN", ""), staging, server, clock)
    original = request["original"]
    progress["HTTP"] = client.records
    try:
        run = client.json("original-run", "runs/" + original["run_id"], "original-run.json")
        jobs = client.json("original-jobs",
            "runs/" + original["run_id"] + "/attempts/1/jobs?per_page=100&page=1", "original-jobs.json")
        artifacts = client.json("original-artifacts",
            "runs/" + original["run_id"] + "/artifacts?per_page=100&page=1", "original-artifacts.json")
        progress["phase"] = "SERVER_METADATA_DOWNLOADED"
        terminal = verify_server_terminal(request, run, jobs, artifacts)
        progress.update({"phase": "ORIGINAL_TERMINAL_VERIFIED", "original_server_terminal": terminal})
        log_identity = client.download("original-job-log", "jobs/" + original["job_id"] + "/logs",
                                       "full-job.log", SERVER_LOG_LIMIT)
        zip_identity = client.download("original-artifact", "artifacts/" + str(request["artifact"]["id"]) + "/zip",
                                       "original-artifact.zip", ZIP_LIMIT)
        need(zip_identity["bytes"] == request["artifact"]["bytes"] and
             zip_identity["sha256"] == request["artifact"]["sha256"], "COMPLETE_DOWNLOAD_FIXED_ZIP_IDENTITY")
        need(len(client.records) == LIMITS["HTTP_requests"] and
             all(row["complete_response"] for row in client.records), "EXACT_SEVEN_COMPLETE_GETS")
        network_rows = json_data(encode_json(client.records))
        progress["phase"] = "FIVE_ORIGINAL_SERVER_FILES_COMPLETE"
    finally:
        client.close()
    report, fixed, extraction = acquire_scene(
        request, contract, campaign_request, server / "original-artifact.zip", scene, clock)
    progress["phase"] = "ALL_ZIP_MEMBERS_VERIFIED_AND_COPIED"
    expected_log_files = {}
    for name, limit in (("report.json", REPORT_LIMIT), ("subject.o", OBJECT_LIMIT), ("native", REPORT_LIMIT)):
        raw, row = read_whole(scene / name, limit, 0o600, clock)
        need(identity(raw) == exact_id(fixed[name]), "LOG_EXPECTATION_FROM_COMPLETE_SCENE")
        expected_log_files[name] = raw
    log_raw, log_row = read_whole(server / "full-job.log", SERVER_LOG_LIMIT, 0o600, clock)
    need(exact_id(log_row) == log_identity, "ORIGINAL_JOB_LOG_UNCHANGED")
    log_transfer = verify_saved_log(log_raw, expected_log_files, clock)
    progress["phase"] = "COMPLETE_ORIGINAL_LOG_BOUND_TO_SCENE"
    del log_raw, expected_log_files
    server_rows = verify_candidate_tree(output, fixed, clock)
    need(server_rows["original-artifact.zip"] == zip_identity and
         server_rows["full-job.log"] == log_identity, "FINAL_SERVER_BINDINGS")
    for row in network_rows:
        if "saved_file" in row:
            need(server_rows[row["saved_file"]] == row["identity"], "ALL_DOWNLOADED_SERVER_BYTES_UNCHANGED")
    reread = verify_inputs(input_rows, clock)
    progress["phase"] = "ALL_FOUR_INPUTS_REREAD"
    need(not list(staging.iterdir()), "NO_PARTIAL_DOWNLOAD_ON_SUCCESS")
    receipt = {
        "schema": contract["receipt_schema"],
        "github": contract["required_github_for_future_receipt"],
        "source_pins": contract["source_pins"],
        "prior_original": contract["prior_original"],
        "server_files": server_rows,
        "scene_files": fixed,
        "artifact": {"id": request["artifact"]["id"], "name": request["artifact"]["name"], **zip_identity},
        "original_server_provenance": contract["original_server_provenance"],
    }
    need(set(receipt) == set(contract["top_level_exact_fields"]), "EXACT_EXTERNAL_RECEIPT_FIELDS")
    receipt_raw = encode_json(receipt)
    clock.work()
    receipt_identity = write_new(output / "receipt.json", receipt_raw, 1 << 20)
    need(stream_identity(output / "receipt.json", 1 << 20, clock) == receipt_identity,
         "COMPLETE_EXTERNAL_RECEIPT_READBACK")
    progress["phase"] = "RECEIPT_WRITTEN_FINALIZATION_PENDING"
    inventory, total = full_tree(output, clock)
    expected_paths = {"inputs/" + role + ".data" for role in input_raws}
    expected_paths |= {"candidate/scene/" + name for name in fixed}
    expected_paths |= {"candidate/server/" + name for name in SERVER_FILES}
    expected_paths.add("receipt.json")
    need(set(inventory) == expected_paths, "EXACT_FINAL_ACQUISITION_OUTPUT_SET")
    need(total + (2 << 20) <= LIMITS["output_total_bytes"] and len(inventory) + 2 <= LIMITS["output_files"],
         "BOUNDED_FINALIZATION_RESERVE")
    for name, row in server_rows.items():
        need(exact_id(inventory["candidate/server/" + name]) == row, "FINAL_INVENTORY_SERVER_EQUALITY")
    for name, row in fixed.items():
        need(exact_id(inventory["candidate/scene/" + name]) == exact_id(row), "FINAL_INVENTORY_SCENE_EQUALITY")
    need(exact_id(inventory["receipt.json"]) == receipt_identity, "FINAL_INVENTORY_RECEIPT_EQUALITY")
    for role, copy in copies.items():
        need(exact_id(inventory[copy["relative_path"]]) == exact_id(input_rows[role]), "FINAL_INPUT_COPY_EQUALITY")
    clock.work()
    progress["phase"] = "COMPLETE_ACQUISITION_READBACK"
    return {
        "schema": RESULT_SCHEMA, "status": "ORIGINAL_SCENE_DATA_ACQUIRED_NOT_ADMITTED",
        "request": exact_id(input_rows["acquisition_request"]), "source": exact_id(input_rows["collector"]),
        "receipt_contract": CONTRACT_ID, "limits": LIMITS, "scope": SCOPE,
        "original_server_terminal": terminal, "original_report": request["original"]["report"],
        "original_failure_lineage": contract["prior_original"],
        "original_artifact": receipt["artifact"], "HTTP": network_rows,
        "HTTP_methods": ["GET"], "HTTP_retries": 0,
        "token_sent_only_to_api_github_com": True, "token_forwarded_to_download_host": False,
        "environment_proxy_used": False, "complete_job_log_transfer": log_transfer,
        "ZIP_to_scene": extraction, "source_inputs": input_rows, "input_copies": copies,
        "final_input_reread": reread, "external_receipt": {"path": "receipt.json", **receipt_identity},
        "candidate_relative_path": "candidate", "output_inventory_before_report": inventory,
        "output_bytes_before_report": total, "elapsed_seconds": clock.elapsed(),
        "requires_successful_process_exit": True, "requires_complete_collector_stderr": True,
        "handoff_failure_marker": "acquisition-failure.json",
        "failure_marker_absence_alone_proves_success": False,
        "original_report_semantics_replaces_preparer": False,
        "whole_native_bytes_loaded_or_executed": False,
        "standalone_original_result_is_not_real_32_provider_admission": True,
        "error": None,
    }


def emit_failure(output, clock, code, progress):
    marker = {
        "schema": "heptakernel.ordinary32-original-scene-acquisition-failure.v1",
        "status": "ACQUISITION_FAILED_OR_FINALIZATION_INCOMPLETE",
        "error_code": code, "scope": SCOPE, "progress": progress,
        "success_receipt_if_present_is_not_admissible": True,
        "requires_successful_process_exit": True,
        "partial_downloads_and_all_existing_outputs_retained": True,
        "elapsed_seconds": None if clock is None else clock.elapsed(),
    }
    if output is not None:
        if clock is not None:
            clock.retention()
        raw = encode_json(marker)
        if len(raw) > 8192:
            marker["progress"] = {"phase": progress.get("phase"), "HTTP_attempts": len(progress.get("HTTP", [])),
                                  "detail_exceeded_marker_budget": True}
            raw = encode_json(marker)
        write_new(output / "acquisition-failure.json", raw, 8192)
    return marker


def main():
    clock, output = None, None
    progress, emergency_reserve = {"phase": "STARTUP", "HTTP": []}, bytearray(65536)
    try:
        clock = Clock()
        install_no_subject_guard()
        parser = argparse.ArgumentParser(description="Acquire one pinned original scene as data; no subject calls.")
        parser.add_argument("--repo", required=True)
        parser.add_argument("--request", required=True)
        parser.add_argument("--request-sha256", required=True)
        parser.add_argument("--output", required=True)
        arguments = parser.parse_args()
        repo = canonical_directory(arguments.repo)
        request_path = Path(arguments.request).absolute()
        proposed = Path(arguments.output).absolute()
        parent = canonical_directory(proposed.parent)
        need(proposed == parent / proposed.name and proposed.name not in ("", ".", "..") and
             not proposed.exists() and not proposed.is_symlink(), "FRESH_OUTPUT_REQUIRED")
        mkdir_new(proposed)
        output = proposed
        result = acquire(repo, request_path, arguments.request_sha256, output, clock, progress)
        clock.work()
        raw = encode_json(result)
        saved = write_new(output / "acquisition-report.json", raw, 1 << 20)
        observed, _row = read_whole(output / "acquisition-report.json", 1 << 20, 0o600, clock)
        need(identity(observed) == saved, "FINAL_REPORT_COMPLETE_READBACK")
        need(not (output / "acquisition-failure.json").exists(), "NO_FAILURE_MARKER")
        summary = {
            "schema": RESULT_SCHEMA, "status": result["status"], "report": saved,
            "receipt": exact_id(result["external_receipt"]), "subject_calls": 0,
            "runtime_qualified": False, "successful_process_exit_still_required": True,
        }
        clock.work()
        sys.stdout.write(json.dumps(summary, sort_keys=True, allow_nan=False) + "\n")
        sys.stdout.flush()
        return 0
    except BaseException as error:
        emergency_reserve = None
        code = str(error).upper() if isinstance(error, AcquisitionFailure) else "UNEXPECTED_" + type(error).__name__.upper()
        error.__traceback__ = None
        if not re.fullmatch(r"[A-Z0-9_ ]{1,180}", code):
            code = "ACQUISITION_VALIDATION_FAILED"
        # Do not print exception text, URLs, headers, the token or a traceback.
        # A finalization failure has its own marker even after a success-looking receipt.
        try:
            emit_failure(output, clock, code, progress)
        except BaseException:
            pass
        try:
            sys.stderr.write("ORIGINAL_SCENE_ACQUISITION_FAILED " + code + "\n")
            sys.stderr.flush()
        except BaseException:
            pass
        return 1
    finally:
        if clock is not None:
            clock.close()


if __name__ == "__main__":
    raise SystemExit(main())
