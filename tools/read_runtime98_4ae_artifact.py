#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the fixed failed 4ae runtime archive as data; execute no archived program."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
SCHEMA = "heptakernel.runtime98-original-artifact-readback.v1"
SELF = "tools/read_runtime98_4ae_artifact.py"
WORKFLOW = ".github/workflows/runtime98-original-artifact-readback.yml"
DOC = "docs/runtime98-original-artifact-readback.md"
ORIGINAL_ROOT = "/__w/HeptaKernel/HeptaKernel/"
ORIGINAL_OUTPUT = ORIGINAL_ROOT + "build/disk-init-runtime/revisions/20261214T232708Z-9a573bb2d2b9/build"
EVIDENCE_LOG = "validation/runtime98-4ae-aggregate-failure-20261215/job.log"
CASE = dict(
    head="4ae54efdf34ccb95401f1f1810d31331fe3efb00",
    tree="20c5b14ade80bad7a757142283020562c670b122",
    branch="codex/hia-ext2-main98-20261214",
    run=49393941323, attempt=1, job=152113473475, artifact=16834766119,
    archive_bytes=1778159362,
    archive_sha256="373ac8142b4a4ac8d372db8d4eba0376bbd7929e78c2df67a856de1686261172",
    report_bytes=35658974,
    report_sha256="5fdd8c62cb96e92f0149de12cc8f34dcad45dee5a5c3461864f0cb06e33f9e04",
    log_bytes=312300,
    log_sha256="2843ce7689ca49acfc075a8aaa71ab0713cbc7db63a4013e8a32d30a265e0cde",
    log_git_blob="1ea0cc44dbc18dd7c2bf44d7950d53bfd4ab386e",
)
IMAGES = dict(
    linked=dict(bytes=2503112, sha256="bd771f65505450d5d2bf0f2704dc4c388cab35a0df9fc80503e924d495d07e7f"),
    image=dict(bytes=2497828, sha256="aa3e1ca3b228cc827ce729087dba27f5111e058b51b562afc584280fef3de770"),
)
PROOFS = {
    "boot_stack_proof": ("boot", "heptakernel.disk-init-boot-stack-proof.v1", 20416, 65344, 65536),
    "fault_stack_proof": ("fault", "heptakernel.disk-init-fault-stack-proof.v2", 3984, 16048, 16384),
    "syscall_exit_stack_proof": ("syscall-exit", "heptakernel.disk-init-syscall-exit-stack-proof.v4", 55984, 172048, 262144),
}
CHUNK = 1024 * 1024
MAX_MEMBERS = 500000
MAX_EXPANDED_BYTES = 128 * 1024**3
MAX_MEMBER_BYTES = 4 * 1024**3
MAX_SELECTED_BYTES = 512 * 1024**2
MAX_SELECTED_MEMBER = 64 * 1024**2
RESERVE_BYTES = 256 * 1024**2

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def strict_json(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            assert key not in out, ("duplicate JSON key", key)
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=unique)

def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return dict(bytes=len(raw), sha256=sha(raw))

def file_identity(path):
    path = Path(path)
    assert not path.is_symlink() and path.is_file(), ("regular diagnostic file", str(path))
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as source:
        while True:
            chunk = source.read(CHUNK)
            if not chunk:
                break
            count += len(chunk)
            digest.update(chunk)
    assert count == path.stat().st_size
    return dict(bytes=count, sha256=digest.hexdigest())

def safe_relative(name):
    assert isinstance(name, str) and name
    path = PurePosixPath(name)
    assert not path.is_absolute() and ".." not in path.parts
    assert "\0" not in name and "\\" not in name
    assert name == path.as_posix(), ("noncanonical relative path", name)
    return name

def original_relative(path):
    assert isinstance(path, str) and path.startswith(ORIGINAL_ROOT), ("original checkout path", path)
    return safe_relative(path[len(ORIGINAL_ROOT):])

def forbid_execution(event, args):
    if event in (
        "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
        "os.fork", "os.forkpty", "ctypes.dlopen", "ctypes.dlsym",
    ):
        raise AssertionError(("readback executes no programs or subject libraries", event))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, newurl):
        return None

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        assert parsed.scheme == "https" and parsed.hostname
        assert parsed.username is parsed.password is None
        assert parsed.port in (None, 443) and not parsed.fragment
        assert "authorization" not in {name.lower() for name in request.headers}
        return super().redirect_request(request, file, code, message, headers, newurl)

def api_request(path, token):
    base = "/repos/" + REPOSITORY
    allowed = {
        base + "/actions/runs/" + str(CASE["run"]),
        base + "/actions/jobs/" + str(CASE["job"]),
        base + "/actions/artifacts/" + str(CASE["artifact"]),
        base + "/actions/artifacts/" + str(CASE["artifact"]) + "/zip",
        base + "/git/commits/" + CASE["head"],
        base + "/git/trees/" + CASE["tree"] + "?recursive=1",
    }
    assert path in allowed, ("fixed API route", path)
    return urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "HeptaKernel-fixed-runtime-archive-readback",
    })

def metadata(path, token, target):
    request = api_request(path, token)
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=60) as response:
        assert response.status == 200 and response.geturl() == request.full_url
        raw = response.read(16 * 1024**2 + 1)
    assert len(raw) <= 16 * 1024**2
    target.write_bytes(raw)
    target.chmod(0o600)
    return strict_json(raw)

def download(token, target, progress):
    request = api_request("/repos/" + REPOSITORY + "/actions/artifacts/" + str(CASE["artifact"]) + "/zip", token)
    try:
        response = urllib.request.build_opener(NoRedirect()).open(request, timeout=60)
    except urllib.error.HTTPError as error:
        assert error.code == 302, ("artifact API redirect", error.code)
        location = error.headers["Location"]
        error.close()
    else:
        response.close()
        raise AssertionError("Expected the GitHub artifact redirect")
    parsed = urllib.parse.urlsplit(location)
    assert parsed.scheme == "https" and parsed.hostname
    assert parsed.username is parsed.password is None
    assert parsed.port in (None, 443) and not parsed.fragment
    # A fresh request/opener carries no API Authorization to artifact storage.
    public = urllib.request.Request(location, headers={"User-Agent": "HeptaKernel-fixed-runtime-archive-readback"})
    partial = target.with_suffix(".zip.partial")
    count = 0
    digest = hashlib.sha256()
    last_saved = 0
    with urllib.request.build_opener(HTTPSOnly()).open(public, timeout=120) as response:
        assert response.status == 200 and urllib.parse.urlsplit(response.geturl()).scheme == "https"
        with partial.open("xb") as out:
            partial.chmod(0o600)
            while True:
                chunk = response.read(CHUNK)
                if not chunk:
                    break
                count += len(chunk)
                assert count <= CASE["archive_bytes"], ("archive exceeded fixed size", count)
                out.write(chunk)
                digest.update(chunk)
                if count - last_saved >= 64 * CHUNK:
                    out.flush()
                    assert shutil.disk_usage(target.parent).free >= RESERVE_BYTES
                    write_json(progress, dict(stage="download", bytes=count, expected_bytes=CASE["archive_bytes"],
                        prefix_sha256=digest.hexdigest(), completed=False))
                    last_saved = count
    observed = dict(bytes=count, sha256=digest.hexdigest())
    write_json(progress, dict(stage="download", observed=observed, completed=True))
    assert observed == dict(bytes=CASE["archive_bytes"], sha256=CASE["archive_sha256"])
    partial.rename(target)
    return dict(redirect_host=parsed.hostname, repository_token_forwarded=False,
        streamed=True, exact_archive_size_and_sha256_checked=True)

class ArchiveReader:
    def __init__(self, archive, output):
        self.archive = archive
        self.output = output
        self.infos = {}
        self.inventory = {}
        self.selected = {}
        self.selected_bytes = 0
        self.layout = None

    def scan(self):
        infos = self.archive.infolist()
        names = [entry.filename for entry in infos]
        assert 0 < len(names) <= MAX_MEMBERS and len(set(names)) == len(names)
        total = sum(entry.file_size for entry in infos)
        assert total <= MAX_EXPANDED_BYTES, ("expanded-byte data-read limit", total)
        write_json(self.output / "archive-scan-plan.json", dict(members=len(infos), expanded_bytes=total,
            maximum_members=MAX_MEMBERS, maximum_expanded_bytes=MAX_EXPANDED_BYTES,
            maximum_member_bytes=MAX_MEMBER_BYTES, extraction=False))
        checked_bytes = 0
        index_path = self.output / "original-member-inventory.jsonl"
        with index_path.open("x", encoding="utf-8", newline="\n") as index:
            index_path.chmod(0o600)
            for ordinal, entry in enumerate(infos):
                name = entry.filename
                safe_relative(name[:-1] if entry.is_dir() else name)
                mode = entry.external_attr >> 16
                assert stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR), ("special ZIP member", name)
                assert not entry.flag_bits & 1 and entry.file_size <= MAX_MEMBER_BYTES
                assert entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), ("ZIP compression", name)
                count = 0
                crc = 0
                digest = hashlib.sha256()
                with self.archive.open(entry, "r") as stream:
                    while True:
                        chunk = stream.read(CHUNK)
                        if not chunk:
                            break
                        count += len(chunk)
                        assert count <= entry.file_size
                        crc = zlib.crc32(chunk, crc)
                        digest.update(chunk)
                assert count == entry.file_size and (crc & 0xffffffff) == entry.CRC
                if entry.is_dir():
                    assert count == 0
                row = dict(name=name, bytes=count, sha256=digest.hexdigest(), CRC32=f"{entry.CRC:08x}",
                    compressed_bytes=entry.compress_size, compression=entry.compress_type,
                    external_attributes=entry.external_attr, zip_mode=mode, directory=entry.is_dir(),
                    header_offset=entry.header_offset, flag_bits=entry.flag_bits)
                self.infos[name] = entry
                self.inventory[name] = row
                index.write(json.dumps(row, sort_keys=True) + "\n")
                checked_bytes += count
                if ordinal % 128 == 0 or ordinal + 1 == len(infos):
                    index.flush()
                    write_json(self.output / "progress.json", dict(stage="member-read",
                        completed_members=ordinal + 1, total_members=len(infos),
                        verified_expanded_bytes=checked_bytes, completed=ordinal + 1 == len(infos)))
        assert checked_bytes == total
        return dict(member_count=len(infos), file_count=sum(not row["directory"] for row in self.inventory.values()),
            expanded_bytes=total, every_member_CRC32_and_SHA256_checked=True)

    def establish_layout(self):
        relative = original_relative(ORIGINAL_OUTPUT + "/report.json")
        candidates = [relative, relative.removeprefix("build/")]
        found = [name for name in candidates if name in self.inventory]
        assert found, ("fixed original revision report absent", candidates)
        for name in found:
            row = self.inventory[name]
            assert (row["bytes"], row["sha256"]) == (CASE["report_bytes"], CASE["report_sha256"])
        self.layout = "checkout-relative" if relative in found else "build-relative"
        return dict(layout=self.layout, original_report_aliases=found,
            reason="actions/upload-artifact common root may remove the leading build directory")

    def member_for(self, original_path):
        relative = original_relative(original_path)
        assert relative.startswith("build/"), ("retained build path", relative)
        if self.layout == "build-relative":
            return relative[len("build/"):]
        assert self.layout == "checkout-relative"
        return relative

    def row_for(self, original_path):
        name = self.member_for(original_path)
        assert name in self.inventory and not self.inventory[name]["directory"], ("missing retained file", name)
        return self.inventory[name]

    def check_identity(self, original_path, expected):
        row = self.row_for(original_path)
        assert row["sha256"] == expected["sha256"], ("original member SHA256", row["name"])
        if "bytes" in expected:
            assert row["bytes"] == expected["bytes"], ("original member size", row["name"])
        return row

    def select(self, name):
        assert name in self.infos and not self.infos[name].is_dir(), ("selected member", name)
        safe_relative(name)
        entry = self.infos[name]
        assert entry.file_size <= MAX_SELECTED_MEMBER, ("selected member data limit", name, entry.file_size)
        target = self.output / "selected-data" / name
        if name not in self.selected:
            assert self.selected_bytes + entry.file_size <= MAX_SELECTED_BYTES
            assert shutil.disk_usage(self.output).free >= entry.file_size + RESERVE_BYTES
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            count = 0
            with self.archive.open(entry, "r") as source, target.open("xb") as out:
                target.chmod(0o600)
                while True:
                    chunk = source.read(CHUNK)
                    if not chunk:
                        break
                    count += len(chunk)
                    assert count <= entry.file_size
                    out.write(chunk)
                    digest.update(chunk)
            assert dict(bytes=count, sha256=digest.hexdigest()) == {
                key:self.inventory[name][key] for key in ("bytes", "sha256")}
            self.selected[name] = dict(member=name, output=str(target.relative_to(self.output)),
                bytes=count, sha256=digest.hexdigest(), CRC32=self.inventory[name]["CRC32"],
                retained_mode=0o600, original_zip_mode=self.inventory[name]["zip_mode"])
            self.selected_bytes += count
        assert file_identity(target) == {key:self.selected[name][key] for key in ("bytes", "sha256")}
        return target.read_bytes()

    def read_original(self, path, expected=None):
        name = self.member_for(path)
        if expected is not None:
            self.check_identity(path, expected)
        return self.select(name)

    def reread_selected(self):
        for name, row in self.selected.items():
            target = self.output / row["output"]
            assert not target.is_symlink() and stat.S_IMODE(target.stat().st_mode) == 0o600
            assert file_identity(target) == {key:row[key] for key in ("bytes", "sha256")}
            count = 0
            digest = hashlib.sha256()
            with self.archive.open(self.infos[name], "r") as source:
                while True:
                    chunk = source.read(CHUNK)
                    if not chunk:
                        break
                    count += len(chunk)
                    digest.update(chunk)
            assert dict(bytes=count, sha256=digest.hexdigest()) == {key:row[key] for key in ("bytes", "sha256")}
        write_json(self.output / "selected-members.json", self.selected)
        return dict(files=len(self.selected), bytes=self.selected_bytes, reread_original_members=True,
            reread_retained_copies=True, archive_files_loaded_as_programs=False)

def bind_original_metadata(output, token):
    base = "/repos/" + REPOSITORY
    run = metadata(base + "/actions/runs/" + str(CASE["run"]), token, output / "api-run.json")
    job = metadata(base + "/actions/jobs/" + str(CASE["job"]), token, output / "api-job.json")
    artifact = metadata(base + "/actions/artifacts/" + str(CASE["artifact"]), token, output / "api-artifact.json")
    commit = metadata(base + "/git/commits/" + CASE["head"], token, output / "api-original-commit.json")
    tree = metadata(base + "/git/trees/" + CASE["tree"] + "?recursive=1", token, output / "api-original-tree.json")
    assert run["id"] == CASE["run"] and run["run_attempt"] == CASE["attempt"]
    assert run["head_sha"] == CASE["head"] and run["head_branch"] == CASE["branch"]
    assert run["repository"]["full_name"] == REPOSITORY
    assert run["path"] == ".github/workflows/native-ext2-vfs-syscall.yml"
    assert run["status"] == "completed" and run["conclusion"] == "failure"
    assert (job["id"], job["run_id"], job["run_attempt"], job["head_sha"]) == (
        CASE["job"], CASE["run"], CASE["attempt"], CASE["head"])
    assert job["status"] == "completed" and job["conclusion"] == "failure"
    steps = {entry["number"]:entry for entry in job["steps"]}
    assert len(steps) == len(job["steps"])
    expected = {
        30: ("Qualify actual boot memory admission and the standalone disk runtime", "failure"),
        31: ("Qualify positional provider state and original request restoration", "skipped"),
        32: ("Record the exact coordinated runtime receipt", "skipped"),
        33: ("Run actions/upload-artifact@v4", "success"),
    }
    for number, (name, conclusion) in expected.items():
        assert steps[number]["name"] == name and steps[number]["status"] == "completed"
        assert steps[number]["conclusion"] == conclusion
    assert artifact["id"] == CASE["artifact"] and artifact["expired"] is False
    assert artifact["name"] == "native-ext2-vfs-syscall-" + CASE["head"]
    assert artifact["size_in_bytes"] == CASE["archive_bytes"]
    assert artifact["digest"] == "sha256:" + CASE["archive_sha256"]
    assert artifact["workflow_run"]["id"] == CASE["run"]
    assert artifact["workflow_run"]["head_sha"] == CASE["head"]
    assert artifact["workflow_run"]["head_branch"] == CASE["branch"]
    assert commit["sha"] == CASE["head"] and commit["tree"]["sha"] == CASE["tree"]
    assert tree["sha"] == CASE["tree"] and tree["truncated"] is False
    names = [row["path"] for row in tree["tree"]]
    assert len(names) == len(set(names))
    blobs = {row["path"]:row for row in tree["tree"] if row["type"] == "blob"}
    preserved = dict(source_commit=CASE["head"], run=CASE["run"], attempt=CASE["attempt"],
        job=CASE["job"], conclusion="failure",
        aggregate_step=steps[30], skipped_steps=[steps[31], steps[32]], artifact_upload_step=steps[33])
    write_json(output / "original-job-outcome.json", preserved)
    return blobs, preserved

def original_log(output):
    raw = (ROOT / EVIDENCE_LOG).read_bytes()
    assert len(raw) == CASE["log_bytes"] and sha(raw) == CASE["log_sha256"]
    assert git_blob(raw) == CASE["log_git_blob"]
    target = output / "original-job.log"
    target.write_bytes(raw)
    target.chmod(0o600)
    assert file_identity(target) == dict(bytes=CASE["log_bytes"], sha256=CASE["log_sha256"])
    text = raw.decode("utf-8")
    old_assertion = "assert built['native_call_binding']['stop_report']['target_symbol'] == 'native_disk_init_stop_report'"
    assert old_assertion in text and 'test_disk_init_stop_paths.py", line 285' in text
    observations = []
    for line in text.splitlines():
        match = re.match(r"^\d{4}-\d\d-\d\dT\S+Z (.*)$", line)
        body = match.group(1) if match else line
        if not body.startswith("{"):
            continue
        try:
            value = strict_json(body)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and value.get("schema") == "heptakernel.disk-init-runtime-preflight.v1":
            observations.append(value)
    assert len(observations) == 1
    preflight = observations[0]
    assert preflight["source_commit"] == CASE["head"]
    assert preflight["status"] == "BUILT_AND_STATICALLY_BOUND"
    assert preflight["build_report"] == dict(path=ORIGINAL_OUTPUT + "/report.json",
        bytes=CASE["report_bytes"], sha256=CASE["report_sha256"])
    assert preflight["runtime_qualified"] is False and preflight["full_linux_acceptance"] == "HOLD"
    write_json(output / "original-printed-preflight.json", preflight)
    return preflight

def image_call_bytes(raw, address, length):
    """Read an existing ELF .text slice as data; no module or disassembler is loaded."""
    assert raw[:4] == b"\x7fELF" and raw[5:7] == b"\x01\x01"
    cls = raw[4]
    assert cls in (1, 2)
    def integer(offset, size):
        assert 0 <= offset <= len(raw) - size
        return int.from_bytes(raw[offset:offset + size], "little")
    if cls == 2:
        shoff, entry_size, count, strings_index = integer(40, 8), integer(58, 2), integer(60, 2), integer(62, 2)
        expected_size = 64
        offsets = (16, 24, 32)
        word = 8
    else:
        shoff, entry_size, count, strings_index = integer(32, 4), integer(46, 2), integer(48, 2), integer(50, 2)
        expected_size = 40
        offsets = (12, 16, 20)
        word = 4
    assert entry_size == expected_size and 0 < count <= 4096 and strings_index < count
    assert shoff + count * entry_size <= len(raw)
    rows = []
    for index in range(count):
        at = shoff + index * entry_size
        rows.append(dict(name_offset=integer(at, 4), kind=integer(at + 4, 4),
            address=integer(at + offsets[0], word), offset=integer(at + offsets[1], word),
            bytes=integer(at + offsets[2], word)))
    names_row = rows[strings_index]
    assert names_row["kind"] == 3 and names_row["offset"] + names_row["bytes"] <= len(raw)
    names = raw[names_row["offset"]:names_row["offset"] + names_row["bytes"]]
    matching = []
    for row in rows:
        start = row["name_offset"]
        assert start < len(names)
        end = names.find(b"\0", start)
        assert end >= start
        if names[start:end] == b".text":
            matching.append(row)
    assert len(matching) == 1
    text = matching[0]
    assert text["kind"] == 1 and text["offset"] + text["bytes"] <= len(raw)
    relative = address - text["address"]
    assert 0 <= relative and relative + length <= text["bytes"]
    contents = raw[text["offset"] + relative:text["offset"] + relative + length]
    return contents, dict(ELF_class=cls, machine=integer(18, 2), text=text)

def read_runtime(reader, output, blobs, printed_preflight):
    raw = reader.read_original(ORIGINAL_OUTPUT + "/report.json",
        dict(bytes=CASE["report_bytes"], sha256=CASE["report_sha256"]))
    report = strict_json(raw)
    assert report["schema"] == "heptakernel.disk-init-runtime-build.v1" and report["status"] == "BUILT"
    assert report["output"] == ORIGINAL_OUTPUT
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["native_linked_object_count"] == report["native"]["linked_object_count"] == 98
    assert len(report["native_call_binding"]) == 27
    preflight = strict_json(reader.read_original(ORIGINAL_ROOT + "build/disk-init-runtime-preflight/report.json"))
    assert preflight == printed_preflight
    assert preflight["native_objects"] == 98 and preflight["static_native_call_sites"] == 27

    call = report["native_call_binding"]["stop_report"]
    stop = report["native_stop_start_binding"]
    assert stop == report["native_stop_report_binding"]
    assert call["target_symbol"] == stop["native_export"]
    assert call["return_site"] == call["call_site"] + 5
    expected_call = bytes.fromhex(call["bytes_hex"])
    assert len(expected_call) == 5 and expected_call[0] == 0xe8
    assert sha(expected_call) == call["sha256"]
    assert call["return_site"] + int.from_bytes(expected_call[1:], "little", signed=True) == call["target"]
    symbols = report["physical_binding"]["symbols"]
    assert symbols[call["target_symbol"]] == call["target"]
    assert symbols["stop_report_call_site"] == call["call_site"]
    assert symbols["stop_report_call_return"] == call["return_site"]
    images = {}
    for role, expected in IMAGES.items():
        original = report["executable"][role]
        assert {key:original[key] for key in ("bytes", "sha256")} == expected
        assert preflight["images"][role] == original
        contents = reader.read_original(original["path"], original)
        actual_call, structure = image_call_bytes(contents, call["call_site"], 5)
        assert actual_call == expected_call
        images[role] = dict(original=original, archive_member=reader.member_for(original["path"]),
            verified_bytes=len(contents), verified_sha256=sha(contents), ELF_data=structure,
            stop_call_bytes_hex=actual_call.hex(), stop_call_bytes_match_original_receipt=True)
    write_json(output / "original-images-and-stop-call.json", images)
    stop_readback = dict(
        provenance="Parsed from the hash-pinned original runtime report and matched to both original ELF text slices",
        actual_native_call_binding=call, actual_coordinator_binding=stop,
        historical_role_binding_equal=True,
        original_fault_publication_binding=report["native_fault_publish_binding"],
        old_test_expected_target="native_disk_init_stop_report",
        actual_reported_target=call["target_symbol"], recorded_provider_target=stop["provider_export"],
        old_test_target_matches_actual=call["target_symbol"] == "native_disk_init_stop_report",
        actual_stop_target_matches_recorded_coordinator=True,
        symbols_used={name:symbols[name] for name in (
            "fatal_trap", "fatal_status", "fault_top", "stop_report_call_site",
            "stop_report_call_return", "stop_report_restore_return", "halt_forever", call["target_symbol"])},
        code_was_not_executed=True, new_native_entries=0, new_guest_executions=0,
    )
    write_json(output / "original-stop-binding-readback.json", stop_readback)
    print("RUNTIME98_ORIGINAL_STOP_BINDING_BEGIN")
    print(json.dumps(stop_readback, sort_keys=True, indent=2))
    print("RUNTIME98_ORIGINAL_STOP_BINDING_END")

    proofs = {}
    summaries = {}
    for key, (name, schema, maximum, required, capacity) in PROOFS.items():
        proof = report[key]
        assert proof["schema"] == schema and proof["status"] == "PASS"
        assert (proof["maximum_stack_bytes"], proof["required_stack_bytes"], proof["configured_stack_bytes"]) == (
            maximum, required, capacity)
        assert proof["minimum_capacity_multiple"] == 3 and proof["additional_reserve_bytes"] == 4096
        assert required == 3 * maximum + 4096 <= capacity
        summary = {field:proof[field] for field in (
            "schema", "maximum_stack_bytes", "required_stack_bytes", "configured_stack_bytes",
            "minimum_capacity_multiple", "additional_reserve_bytes")}
        assert preflight["proofs"][name] == summary
        proofs[key] = proof
        summaries[name] = summary
    assert proofs["fault_stack_proof"]["actual_publication_kind"] == "hia-fault-publish-v1"
    assert proofs["fault_stack_proof"]["fatal_path_kind"] == "hia-stop-start-v1"
    assert proofs["syscall_exit_stack_proof"]["actual_completion_kind"] == "hia-callback-finish-v1"
    write_json(output / "original-complete-three-stack-proofs.json", proofs)
    print("RUNTIME98_ORIGINAL_STACK_READBACK_BEGIN")
    print(json.dumps(summaries, sort_keys=True, indent=2))
    print("RUNTIME98_ORIGINAL_STACK_READBACK_END")

    bindings = {}
    for name, row in sorted(report["source_inputs"].items()):
        safe_relative(name)
        assert row["path"] == ORIGINAL_ROOT + name
        assert name in blobs and blobs[name]["mode"] in ("100644", "100755")
        saved_path = ORIGINAL_OUTPUT + "/inputs/" + name
        contents = reader.read_original(saved_path, row)
        blob = git_blob(contents)
        assert blob == blobs[name]["sha"], ("source Git blob differs from original 4ae tree", name)
        assert len(contents) == row["bytes"] and sha(contents) == row["sha256"]
        bindings[name] = dict(original_identity=row, original_commit=CASE["head"],
            git_blob=blob, git_mode=blobs[name]["mode"],
            archive_member=reader.member_for(saved_path),
            retained_file=str((output / "selected-data" / reader.member_for(saved_path)).relative_to(output)),
            current_diagnostic_checkout_not_used_as_the_original_source=True)
    assert bindings
    write_json(output / "original-source-bindings.json", bindings)

    manifest_identity = report["artifact_manifest"]
    manifest_raw = reader.read_original(manifest_identity["path"], manifest_identity)
    manifest = strict_json(manifest_raw)
    assert isinstance(manifest, dict) and len(manifest) == manifest_identity["files"]
    manifest_rows = {}
    for name, expected in sorted(manifest.items()):
        safe_relative(name)
        assert set(expected) == {"bytes", "sha256"}
        row = reader.check_identity(ORIGINAL_OUTPUT + "/" + name, expected)
        manifest_rows[name] = dict(original=expected, archive_member=row["name"], CRC32=row["CRC32"])
    write_json(output / "original-runtime-manifest-readback.json", manifest_rows)
    prefix = reader.member_for(ORIGINAL_OUTPUT + "/report.json").rsplit("/", 1)[0] + "/"
    retained_in_runtime = [name for name, row in reader.inventory.items()
        if name.startswith(prefix) and not row["directory"]]
    covered = {row["archive_member"] for row in manifest_rows.values()}
    extras = sorted(set(retained_in_runtime) - covered)
    write_json(output / "original-runtime-manifest-coverage.json", dict(
        original_manifest=manifest_identity, all_original_rows_matched=True,
        matched_files=len(manifest_rows), actual_retained_files_in_runtime=len(retained_in_runtime),
        members_outside_original_manifest=extras,
        original_manifest_excludes_basename_report_json_and_artifact_manifest_json=True,
        no_claim_that_later_extra_files_belong_to_original_manifest=True))

    object_paths = report["native"]["object_paths"]
    object_hashes = report["native"]["object_sha256"]
    assert len(object_paths) == len(set(object_paths)) == len(object_hashes) == 98
    objects = []
    for index, (path, expected_sha) in enumerate(zip(object_paths, object_hashes, strict=True)):
        assert isinstance(expected_sha, str) and re.fullmatch(r"[0-9a-f]{64}", expected_sha)
        row = reader.row_for(path)
        assert row["name"] in covered, ("original native object outside complete manifest", path)
        assert row["sha256"] == expected_sha, ("original native object hash/order differs", path)
        objects.append(dict(index=index, original_path=path, member=row["name"],
            bytes=row["bytes"], sha256=row["sha256"], CRC32=row["CRC32"],
            original_object_sha256=expected_sha))
    write_json(output / "original-98-native-object-identities.json", objects)

    selected_logs = []
    for name in sorted(reader.inventory):
        if not name.startswith(prefix):
            continue
        suffix = name[len(prefix):]
        if "/" not in suffix and suffix.endswith((".command.json", ".stdout", ".stderr")):
            reader.select(name)
            selected_logs.append(name)
    selected_reports = {}
    for stem in (
        "disk-init-stop-start-binding", "disk-init-fault-publish-binding",
        "disk-init-callback-finish-binding", "disk-init-boot-stack-host",
        "disk-init-fault-stack-controls", "disk-init-syscall-exit-stack-controls",
        "disk-init-runtime-cache-test",
    ):
        path = ORIGINAL_ROOT + "build/" + stem + "/report.json"
        name = reader.member_for(path)
        if name in reader.inventory:
            data = reader.select(name)
            value = strict_json(data)
            selected_reports[stem] = dict(member=name, bytes=len(data), sha256=sha(data),
                schema=value.get("schema"), status=value.get("status"))
        else:
            selected_reports[stem] = dict(member=name, present=False, qualification_inferred=False)
    absent_reports = {}
    for stem in ("disk-init-stop-paths", "disk-init-coordination-summary"):
        name = reader.member_for(ORIGINAL_ROOT + "build/" + stem + "/report.json")
        absent_reports[stem] = dict(member=name, present=name in reader.inventory)
        assert name not in reader.inventory, ("unexpected terminal campaign or skipped receipt", name)
    write_json(output / "selected-original-report-index.json", dict(
        reports=selected_reports, direct_build_logs=selected_logs, absent_reports=absent_reports))
    return dict(original_runtime_report=dict(path=ORIGINAL_OUTPUT + "/report.json",
            member=reader.member_for(ORIGINAL_OUTPUT + "/report.json"),
            bytes=CASE["report_bytes"], sha256=CASE["report_sha256"], status=report["status"]),
        original_native_objects=98, original_native_call_sites=27,
        actual_stop_target=call["target_symbol"], actual_provider_target=stop["provider_export"],
        old_stop_target_assertion_matches=stop_readback["old_test_target_matches_actual"],
        original_stop_call_binding=call, original_images=images,
        original_stack_summaries=summaries, complete_original_proofs_retained=True,
        proofs_recomputed=False, original_source_input_count=len(bindings),
        original_source_inputs_all_saved_bytes_and_original_Git_blobs_checked=True,
        original_runtime_manifest_files=len(manifest_rows),
        original_runtime_manifest_all_entries_checked=True,
        original_native_object_identities_checked=len(objects),
        original_build_tool_identities=report["tools"],
        original_tool_binaries_not_claimed_reread=True,
        selected_original_reports=selected_reports, absent_original_reports=absent_reports)

def persist_output_manifest(output):
    rows = {}
    for path in sorted(output.rglob("*")):
        assert not path.is_symlink()
        if not path.is_file() or (path.name in ("readback-report.json", "output-files.json") and path.parent == output):
            continue
        rows[str(path.relative_to(output))] = dict(file_identity(path), mode=stat.S_IMODE(path.stat().st_mode))
    write_json(output / "output-files.json", rows)
    return dict(file_identity(output / "output-files.json"), files=len(rows), path="output-files.json")

def diagnose(output):
    output = Path(output).resolve()
    assert output.is_relative_to(ROOT / "build") and not output.exists()
    output.mkdir(parents=True)
    assert os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
    current = os.environ["GITHUB_SHA"]
    assert re.fullmatch(r"[0-9a-f]{40}", current)
    token = os.environ.pop("GH_TOKEN")
    sys.addaudithook(forbid_execution)
    result = dict(schema=SCHEMA, status="FAIL", source_commit=current,
        original_source_commit=CASE["head"], original_run_id=CASE["run"],
        original_run_attempt=CASE["attempt"], original_job_id=CASE["job"],
        original_artifact_id=CASE["artifact"], original_aggregate_conclusion="failure",
        original_step31_conclusion="skipped", original_step32_conclusion="skipped",
        original_full_runtime_result="FAIL", original_runtime_qualified=False,
        original_complete_guest_count=None,
        new_author_invocations=0, new_compiler_invocations=0, new_disassembler_invocations=0,
        new_native_subject_entries=0, new_provider_entries=0, new_guest_executions=0,
        archive_programs_imported_or_executed=False, archived_objects_loaded=False,
        runtime_qualified=False, full_linux_acceptance="HOLD",
        evidence_scope="Read original bytes and recorded static proofs; no rerun or newly qualified runtime")
    try:
        disk = shutil.disk_usage(output)
        required_free = CASE["archive_bytes"] + MAX_SELECTED_BYTES + 2 * RESERVE_BYTES
        write_json(output / "resource-check.json", dict(free_bytes=disk.free,
            required_free_bytes=required_free, maximum_selected_bytes=MAX_SELECTED_BYTES,
            maximum_expanded_bytes_streamed_not_extracted=MAX_EXPANDED_BYTES))
        assert disk.free >= required_free, ("insufficient space for exact ZIP, bounded selected data and error reserve", disk.free, required_free)
        sources = {}
        for name in (SELF, WORKFLOW, DOC, EVIDENCE_LOG):
            raw = (ROOT / name).read_bytes()
            target = output / "diagnostic-inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o600)
            sources[name] = dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))
        write_json(output / "diagnostic-source-inputs.json", sources)
        blobs, outcome = bind_original_metadata(output, token)
        result["original_job_outcome"] = outcome
        preflight = original_log(output)
        archive_path = output / "original-artifact.zip"
        result["transport"] = download(token, archive_path, output / "progress.json")
        with zipfile.ZipFile(archive_path) as archive:
            reader = ArchiveReader(archive, output)
            result["archive_inventory"] = reader.scan()
            result["archive_layout"] = reader.establish_layout()
            result.update(read_runtime(reader, output, blobs, preflight))
            result["selected_readback"] = reader.reread_selected()
        assert file_identity(archive_path) == dict(bytes=CASE["archive_bytes"], sha256=CASE["archive_sha256"])
        for name, row in sources.items():
            raw = (ROOT / name).read_bytes()
            assert dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw)) == row
            assert (output / "diagnostic-inputs" / name).read_bytes() == raw
        result.update(status="PASS", original_archive=file_identity(archive_path),
            complete_original_archive_retained=True, all_original_members_stream_read=True,
            original_failure_preserved=True, source_inputs=sources,
            diagnostic_python=dict(version=sys.version, executable=file_identity(Path(sys.executable).resolve())),
            duration_seconds=time.monotonic() - STARTED)
    except BaseException as error:
        # No locals, token or signed URL is serialized. Metadata and partial
        # download/member journals remain available for an always-upload step.
        import traceback
        details = traceback.format_exc().replace(token, "<redacted-token>")
        details = re.sub(r"https://[^\s'\"<>]+", lambda match:match.group(0).split("?", 1)[0] + "?<redacted>", details)
        failure = output / "failure.txt"
        failure.write_text(details, encoding="utf-8")
        failure.chmod(0o600)
        result.update(status="FAIL", error_type=type(error).__name__,
            failure_file="failure.txt", duration_seconds=time.monotonic() - STARTED)
        sys.stderr.write(details)
        raise SystemExit(1) from None
    finally:
        try:
            result["output_manifest"] = persist_output_manifest(output)
        except BaseException as manifest_error:
            result.update(status="FAIL", output_manifest_error_type=type(manifest_error).__name__)
        write_json(output / "readback-report.json", result)
        print("RUNTIME98_ORIGINAL_ARTIFACT_READBACK_RECEIPT_BEGIN")
        print(json.dumps(result, sort_keys=True, indent=2))
        print("RUNTIME98_ORIGINAL_ARTIFACT_READBACK_RECEIPT_END")
    assert result["status"] == "PASS", ("readback did not complete", result.get("output_manifest_error_type"))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    diagnose(args.output)

STARTED = time.monotonic()
if __name__ == "__main__":
    main()
