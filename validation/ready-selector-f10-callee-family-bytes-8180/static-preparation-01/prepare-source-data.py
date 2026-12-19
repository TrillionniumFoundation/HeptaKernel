#!/usr/bin/env python3
"""One new static data preparation. No archive member/checker is executed."""
import argparse
import ast
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys
import tarfile
import time
import traceback
import zlib
from decimal import Decimal

ROOT = Path("/tmp/heptakernel-8180-f10-family-bytes-preparation-l-01")
TARGET = Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01")
SELF = ROOT / "prepare-source-data.py"
PLAN = ROOT / "preparation-plan.json"
REPORT = ROOT / "preparation-result.json"
FAILURE = ROOT / "preparation-first-failure.json"
BEGIN = ROOT / "preparation-begin.json"
PINNED = json.loads(r'''{
  "checker": {
    "bytes": 97400,
    "sha256": "65102a99bc3e1c301491ed4aef912236586b1c65adb52c305606a884f34b5a67",
    "git_blob": "2aad5b3b72c2b5f8e05e8b270b1926a9658fa7e1"
  },
  "manifest": {
    "bytes": 25569,
    "sha256": "59bcc1ce9fa8b2eb95860c9c2c25d1bd6a2ef170ebcfe8d637efd502b8b5c307",
    "git_blob": "038b36947e39e293febb8335fa3e3467dbbe1a65"
  },
  "recipe": {
    "bytes": 24426,
    "sha256": "a832d371886c11aa1c0efc642d866e153b37dc91b18b6c3c69f77f3280c6a16d",
    "git_blob": "e4966d3af8a7b35bdfb2a422de569f8a8f0aaffb"
  },
  "archive_manifest": {
    "bytes": 46062,
    "sha256": "0d889dbda86471e72a8671a0be29424b4d3888c6ec5d22472e44fe3581eed595",
    "git_blob": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e"
  }
}''')
STAT_KEYS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
             "st_mtime_ns", "st_ctime_ns")
MAX_FILE = 16777216
MAX_TAR = 16777216
MAX_RESULT = 8388608


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def trio(value):
    require(type(value) is dict and type(value.get("bytes")) is int, "identity envelope")
    require(type(value.get("sha256")) is str and
            re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None, "SHA256 syntax")
    require(type(value.get("git_blob")) is str and
            re.fullmatch(r"[0-9a-f]{40}", value["git_blob"]) is not None, "Git syntax")
    return {k: value[k] for k in ("bytes", "sha256", "git_blob")}


def stable(st):
    return {k: str(getattr(st, k)) for k in STAT_KEYS}


def ancestors(path):
    require(path.is_absolute(), "absolute pathname")
    for parent in reversed(path.parents):
        st = os.lstat(parent)
        require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
                "non-symlink directory ancestor: " + str(parent))


def read_file(requested, pin=None, private=True, sha=None):
    path = requested if private else requested.resolve(strict=True)
    ancestors(path)
    pre = os.lstat(path)
    require(stat.S_ISREG(pre.st_mode) and not stat.S_ISLNK(pre.st_mode), "regular input")
    if private:
        require(stat.S_IMODE(pre.st_mode) == 0o600 and pre.st_nlink == 1,
                "private input mode/link")
    require(0 <= pre.st_size <= MAX_FILE, "bounded input")
    if pin is not None:
        require(pre.st_size == pin["bytes"], "fixed input length")
    else:
        require(requested in (SELF, PLAN) and sha is not None, "bootstrap fixed path")
        require(pre.st_size <= 262144, "bootstrap cap")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(stable(os.fstat(fd)) == stable(pre), "open stable stat")
        chunks, left = [], pre.st_size
        while left:
            chunk = os.read(fd, min(left, 1048576))
            require(bool(chunk), "short input")
            chunks.append(chunk)
            left -= len(chunk)
        require(os.read(fd, 1) == b"", "input length changed")
        post_fd = os.fstat(fd)
    finally:
        os.close(fd)
    post = os.lstat(path)
    require(stable(pre) == stable(post_fd) == stable(post), "input stat changed")
    raw = b"".join(chunks)
    actual = identity(raw)
    require(actual == trio(pin) if pin is not None else actual["sha256"] == sha,
            "whole input identity")
    return raw, {"path": str(requested), "opened_path": str(path),
                 **actual, "stat": stable(post)}


def pairs(items):
    out = {}
    for key, value in items:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def load_json(raw):
    def bad(value):
        raise ValueError("nonfinite JSON " + value)
    return json.loads(raw.decode("ascii"), object_pairs_hook=pairs, parse_int=int,
                      parse_float=Decimal, parse_constant=bad)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def fresh(path):
    require(not os.path.lexists(path), "fresh destination: " + str(path))


def write_new(path, raw):
    require(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded write")
    ancestors(path)
    fresh(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        position = 0
        while position < len(raw):
            count = os.write(fd, raw[position:])
            require(count > 0, "short write")
            position += count
        os.fsync(fd)
    finally:
        os.close(fd)
    back, receipt = read_file(path, identity(raw))
    require(back == raw, "whole copied-byte readback")
    return receipt


def write_json(path, value):
    raw = encoded(value)
    require(len(raw) <= MAX_RESULT, "JSON output bound")
    return write_new(path, raw)


def validate_plan(plan):
    require(plan["schema"] == "heptakernel.f10-family-byte-source-static-preparation.v1"
            and plan["name"] == "one-new-static-family-byte-source-preparation",
            "preparation schema/name")
    require(plan["preparation_root"] == str(ROOT) and plan["target_root"] == str(TARGET),
            "fixed preparation roots")
    for key, pin in PINNED.items():
        require(trio(plan[key]) == pin, "fixed authority pin " + key)
    require(plan["staged_file_count"] == len(plan["staged_files"]) == 41 and
            plan["staged_bytes"] == 12197340, "staging totals")
    require(sum(x["identity"]["bytes"] for x in plan["staged_files"]) == 12197340,
            "all staged bytes")
    require(plan["expected"] == {
        "private_target_files": 33, "host_files": 4, "target_whole_receipts": 37,
        "staged_files_with_preparer_and_plan": 43, "staged_with_hosts": 47,
        "archive_members": 138, "archive_member_payload_bytes": 11948578,
        "selected_object_files": 9, "selected_object_bytes": 476296,
        "AST_parse_calls": 1, "checker_imports": 0, "checker_calls": 0,
        "old_member_or_method_calls": 0,
    }, "fixed finite preparation counts")
    require(plan["limits"] == {
        "cpu_seconds": 60, "alarm_seconds": 90, "address_space_bytes": 536870912,
        "file_size_bytes": 16777216, "open_files": 64,
        "max_input_file_bytes": 16777216, "max_tar_bytes": 16777216,
        "max_json_output_bytes": 8388608,
    }, "fixed preparation resources")
    require(plan["fresh_target_paths"] == [
        "data-01", "byte-relations-01.stdout", "byte-relations-01.stderr"],
        "fixed future fresh paths")
    require(len({x["key"] for x in plan["staged_files"]}) == 41 and
            len({x["relative_path"] for x in plan["staged_files"]}) == 41,
            "unique stage roles/paths")
    for item in plan["staged_files"]:
        require(type(item["relative_path"]) is str and
                item["relative_path"].startswith("stage/") and
                all(p not in ("", ".", "..") for p in item["relative_path"].split("/")),
                "confined stage path")
    require(len(plan["target_inputs"]) == 31 and len(plan["hosts"]) == 4,
            "target input/host counts")


def bind_target_contract(plan, raws):
    manifest = load_json(raws["manifest"])
    recipe = load_json(raws["recipe"])
    require(manifest["schema"] == "heptakernel.f10-family-fixed-saved-object-inputs.v1"
            and manifest["status"] == "FIXED_SOURCE_ONLY_NOT_OBSERVED", "target manifest")
    require(manifest["execution_root"] == str(TARGET) and
            manifest["inputs"] == plan["target_inputs"] and
            manifest["hosts"] == plan["hosts"], "complete target files and hosts")
    require(trio(manifest["source"]) == PINNED["checker"], "target checker manifest pin")
    require(trio(recipe["source"]) == PINNED["checker"] and
            trio(recipe["manifest"]) == PINNED["manifest"] and
            recipe["execution_root"] == str(TARGET), "future recipe pins")
    require(recipe["status"] == "SOURCE_ONLY_NOT_AUTHORIZATION_TO_CALL", "recipe not a gate")
    require(recipe["fixed_inputs"] == plan["target_inputs"] and
            recipe["fixed_hosts"] == plan["hosts"], "future recipe complete inputs")
    require(recipe["maximum_calls"]["analyze_fixed_data"] == 1 and
            recipe["maximum_calls"]["old_decoders"] == 0 and
            recipe["maximum_calls"]["target_or_object"] == 0, "future scope")
    require(identity(raws["checker"]) == PINNED["checker"] and
            identity(raws["manifest"]) == PINNED["manifest"] and
            identity(raws["recipe"]) == PINNED["recipe"], "three complete frozen files")
    return manifest


def recover_objects(plan, raws):
    archive_manifest = load_json(raws["archive_manifest"])
    require(identity(raws["archive_manifest"]) == PINNED["archive_manifest"],
            "whole original archive manifest")
    require(archive_manifest["schema"] ==
            "heptakernel.next-nine-first-pairs-complete-data-custody.v1" and
            archive_manifest["status"] ==
            "ALL_FROZEN_ROOT_ORIGINALS_ARCHIVED_AND_WHOLE_BYTES_POSTCHECKED",
            "original archive status")
    require(trio(archive_manifest["archive"]) == trio(plan["archive"]), "fixed gzip pin")
    parts = archive_manifest["parts"]
    require(len(parts) == 16, "all original archive parts")
    fragments, part_receipts = [], []
    for index, item in enumerate(parts, 1):
        key = "archive_part_" + str(index).zfill(4)
        raw = raws[key]
        require(identity(raw) == trio(item), "complete original Base64 part")
        require(raw.endswith(b"\n") and raw.count(b"\n") == 1, "canonical part LF")
        fragment = raw[:-1]
        require(re.fullmatch(rb"[A-Za-z0-9+/]*={0,2}", fragment) is not None,
                "canonical Base64 characters")
        require(len(fragment) % 4 == 0, "whole Base64 units")
        fragments.append(fragment)
        part_receipts.append({"key": key, "path": item["path"], **identity(raw)})
    joined = b"".join(fragments)
    compressed = base64.b64decode(joined, validate=True)
    require(base64.b64encode(compressed) == joined, "whole canonical Base64 roundtrip")
    require(identity(compressed) == trio(plan["archive"]), "complete compressed archive")
    inflater = zlib.decompressobj(wbits=31)
    tar_raw = inflater.decompress(compressed, MAX_TAR + 1)
    require(len(tar_raw) <= MAX_TAR and inflater.eof and
            inflater.unused_data == b"" and inflater.unconsumed_tail == b"",
            "single complete bounded gzip with CRC/ISIZE")
    require(inflater.flush() == b"", "no residual decompressed bytes")
    require(len(tar_raw) % 512 == 0, "whole tar blocks")
    files = archive_manifest["files"]
    require(len(files) == 138 and len({x["path"] for x in files}) == 138 and
            sum(x["bytes"] for x in files) == 11948578, "all member pins")
    expected = {x["path"]: x for x in files}
    wanted = {x["origin"]["member"]: x for x in plan["target_inputs"]
              if x["kind"] == "elf_data"}
    require(len(wanted) == 9 and sum(x["identity"]["bytes"] for x in wanted.values()) == 476296,
            "nine fixed object members")
    selected, receipts, seen = {}, [], set()
    position = 0
    # The old writer used PAX_FORMAT. Only bounded path-only PAX metadata is
    # accepted; tar members remain in memory and no extraction API is used.
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as archive:
        for member in archive:
            require(len(seen) < 138 and member.name in expected and member.name not in seen,
                    "exact allowlisted archive member")
            require(member.isfile() and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and member.linkname == "", "ordinary non-link tar member")
            require(member.mode == 0o600 and member.uid == member.gid == 0 and
                    member.mtime == 0 and member.uname == member.gname == "",
                    "original tar data-copy metadata")
            require(set(member.pax_headers) <= {"path"} and
                    all(k == "path" and v == member.name for k, v in member.pax_headers.items()),
                    "only exact path PAX metadata")
            require(member.offset == position and
                    512 <= member.offset_data - member.offset <= 8192 and
                    (member.offset_data - member.offset) % 512 == 0,
                    "complete ordered tar header coverage")
            pin = expected[member.name]
            require(member.size == pin["bytes"] and 0 <= member.size <= MAX_FILE,
                    "fixed member length")
            end = member.offset_data + member.size
            next_position = (end + 511) & ~511
            require(next_position <= len(tar_raw) and
                    not any(tar_raw[end:next_position]), "zero member padding")
            extracted = archive.extractfile(member)
            require(extracted is not None, "regular member byte reader")
            with extracted:
                body = extracted.read(MAX_FILE + 1)
            require(len(body) == member.size and identity(body) == trio(pin),
                    "whole original member identity")
            require(body == tar_raw[member.offset_data:end], "raw member offset equality")
            receipts.append({"path": member.name, **identity(body), "mode": "0600",
                             "header_offset": member.offset, "data_offset": member.offset_data,
                             "next_header_offset": next_position,
                             "path_only_PAX": dict(member.pax_headers)})
            if member.name in wanted:
                target = wanted[member.name]
                require(identity(body) == target["identity"], "selected object target pin")
                selected[target["role"]] = body
            seen.add(member.name)
            position = next_position
    require(seen == set(expected) and len(selected) == 9, "all 138 members and nine objects")
    require(len(tar_raw) - position >= 1024 and not any(tar_raw[position:]),
            "complete zero tar end records/trailing padding")
    return selected, {
        "archive_manifest": PINNED["archive_manifest"], "parts": part_receipts,
        "compressed": identity(compressed), "uncompressed_tar": identity(tar_raw),
        "single_gzip_CRC_and_ISIZE_validated": True,
        "all_original_members": receipts, "member_count": len(receipts),
        "member_payload_bytes": sum(x["bytes"] for x in receipts),
        "selected_object_count": len(selected),
        "selected_object_bytes": sum(len(x) for x in selected.values()),
        "members_written_or_executed_other_than_nine_data_copies": 0,
        "archive_member_code_executions": 0,
    }


def postread(entries, before):
    out = {}
    good = len(before) == len(entries)
    for key, path, pin, private, sha in entries:
        try:
            _, receipt = read_file(path, pin, private, sha)
            equal = key in before and receipt == before[key]
            out[key] = {"equal_to_before": equal, "whole": receipt}
            good = good and equal
        except Exception as error:
            good = False
            out[key] = {"equal_to_before": False, "error": str(error)[:800]}
    return out, good


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256", required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for kind, value in ((resource.RLIMIT_CPU, 60), (resource.RLIMIT_AS, 536870912),
                        (resource.RLIMIT_FSIZE, 16777216), (resource.RLIMIT_NOFILE, 64)):
        resource.setrlimit(kind, (value, value))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(90)
    start_ns = time.monotonic_ns()
    before, target_before, raws = {}, {}, {}
    entries = [("preparer", SELF, None, True, args.self_sha256),
               ("plan", PLAN, None, True, args.plan_sha256)]
    target_entries = []
    result = None
    first_failure = None
    ast_calls = 0
    try:
        require(Path(__file__).absolute() == SELF and Path.cwd() == Path("/"),
                "fixed preparer path/cwd")
        ancestors(ROOT)
        root_stat = os.lstat(ROOT)
        require(stat.S_ISDIR(root_stat.st_mode) and
                stat.S_IMODE(root_stat.st_mode) == 0o700 and
                root_stat.st_uid == os.geteuid(), "private owned preparation root")
        for path in (TARGET, REPORT, FAILURE, BEGIN):
            fresh(path)
        for key, path, pin, private, sha in entries:
            raws[key], before[key] = read_file(path, pin, private, sha)
        plan = load_json(raws["plan"])
        validate_plan(plan)
        entries.extend((x["key"], ROOT / x["relative_path"], x["identity"], True, None)
                       for x in plan["staged_files"])
        entries.extend((x["role"], Path(x["path"]), x["identity"], False, None)
                       for x in plan["hosts"])
        require(len(entries) == len({x[0] for x in entries}) == 47, "47 unique source receipts")
        for key, path, pin, private, sha in entries[2:]:
            raw, receipt = read_file(path, pin, private, sha)
            before[key] = receipt
            if not key.startswith("host_"):
                raws[key] = raw
        bind_target_contract(plan, raws)
        write_json(BEGIN, {
            "schema": "heptakernel.f10-family-static-preparation-begin.v1",
            "preparer": identity(raws["preparer"]), "plan": identity(raws["plan"]),
            "source_inputs_whole_before": before,
            "checker_and_archive_member_invocations": 0,
        })
        selected, archive_receipt = recover_objects(plan, raws)
        payloads = {}
        for item in plan["target_inputs"]:
            role = item["role"]
            body = selected[role] if item["kind"] == "elf_data" else raws[role]
            require(identity(body) == item["identity"], "all 31 payload whole pins")
            require(item["relative_path"] == "inputs/" + role + ".data" and
                    re.fullmatch(r"[a-z0-9_]+", role) is not None, "target input pathname")
            payloads[item["relative_path"]] = (role, body, item["identity"])
        payloads["check-saved-object-relations.py"] = ("method", raws["checker"], PINNED["checker"])
        payloads["input-manifest.json"] = ("manifest", raws["manifest"], PINNED["manifest"])
        require(len(payloads) == 33, "33 private target payloads")
        # Exactly one syntax-only parse. No AST node, module or function is executed.
        ast_calls += 1
        tree = ast.parse(raws["checker"].decode("ascii"),
                         filename=str(TARGET / "check-saved-object-relations.py"),
                         mode="exec")
        require(type(tree) is ast.Module, "complete syntax tree")
        ast_record = {
            "checker": PINNED["checker"], "parse_calls": 1, "mode": "exec",
            "top_level_definitions": [x.name for x in tree.body
                                      if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))],
            "top_level_nodes": len(tree.body), "imports_executed": 0,
            "nodes_or_checker_functions_executed": 0,
        }
        fresh(TARGET)
        TARGET.mkdir(mode=0o700)
        (TARGET / "inputs").mkdir(mode=0o700)
        for relative, (role, body, pin) in payloads.items():
            destination = TARGET / relative
            target_before[role] = write_new(destination, body)
            target_entries.append((role, destination, pin, True, None))
        for host in plan["hosts"]:
            _, target_before[host["role"]] = read_file(Path(host["path"]), host["identity"], False)
            target_entries.append((host["role"], Path(host["path"]), host["identity"], False, None))
        require(len(target_entries) == len(target_before) == 37, "37 complete target receipts")
        for relative in plan["fresh_target_paths"]:
            fresh(TARGET / relative)
        actual_files = sorted(str(p.relative_to(TARGET)) for p in TARGET.rglob("*") if p.is_file())
        require(actual_files == sorted(payloads), "exact private target file set")
        result = {
            "schema": "heptakernel.f10-family-byte-source-static-preparation-result.v1",
            "status": "COMPLETE_FIXED_INPUTS_AND_ONE_AST_ONLY_PREPARED",
            "preparer": identity(raws["preparer"]), "plan": identity(raws["plan"]),
            "checker": PINNED["checker"], "manifest": PINNED["manifest"],
            "recipe": PINNED["recipe"], "target_root": str(TARGET),
            "archive_recovery": archive_receipt, "syntax": ast_record,
            "private_target_files": 33,
            "private_target_bytes": sum(len(body) for _, body, _ in payloads.values()),
            "target_source_inputs": 31, "target_source_input_bytes": 8550737,
            "source_inputs_whole_before": before, "target_whole_before": target_before,
            "fresh_target_paths": [{"path": str(TARGET / p), "absent": True}
                                   for p in plan["fresh_target_paths"]],
            "calls": {"checker": 0, "analyze_fixed_data": 0, "main": 0,
                      "checker_import": 0, "old_decoder_or_author": 0,
                      "archive_member": 0, "target": 0, "compiler": 0,
                      "guest_owner_loader": 0, "AST_parse": 1, "refs_written": 0},
            "actual_observation_requires_distinct_ROOT_gate": True,
        }
    except Exception as error:
        first_failure = {"type": type(error).__name__, "message": str(error)[:1200],
                         "traceback": traceback.format_exc()[-16384:]}
    source_after, source_equal = postread(entries, before)
    target_after, target_equal = postread(target_entries, target_before)
    target_equal = target_equal and len(target_entries) == 37
    if first_failure is None and not (source_equal and target_equal):
        first_failure = {"type": "ValueError", "message": "complete stable postreads required",
                         "traceback": ""}
    if first_failure is not None:
        failed = {
            "schema": "heptakernel.f10-family-static-preparation-failure.v1",
            "status": "FIRST_STATIC_PREPARATION_FAILED", "first_failure": first_failure,
            "source_inputs_whole_before": before, "source_inputs_whole_after": source_after,
            "target_whole_before": target_before, "target_whole_after": target_after,
            "all_source_afterreads_equal": source_equal,
            "all_37_target_afterreads_equal": target_equal,
            "AST_parse_calls": ast_calls, "checker_calls": 0, "old_method_target_calls": 0,
        }
        try:
            write_json(FAILURE, failed)
        except Exception as preservation_error:
            try:
                sys.stderr.write("preservation error: " + str(preservation_error) + "\n")
            except Exception:
                pass
        try:
            sys.stderr.write(json.dumps(first_failure, sort_keys=True) + "\n")
            sys.stderr.flush()
        except Exception:
            pass
        return 1
    result.update({
        "source_inputs_whole_after": source_after, "all_47_source_afterreads_equal": True,
        "target_whole_after": target_after, "all_37_target_afterreads_equal": True,
        "elapsed_ns": time.monotonic_ns() - start_ns, "first_failure": None,
    })
    receipt = write_json(REPORT, result)
    sys.stdout.buffer.write(encoded({
        "schema": "heptakernel.f10-family-static-preparation-terminal.v1",
        "status": result["status"], "report": trio(receipt), "archive_members": 138,
        "object_files": 9, "private_target_files": 33, "target_whole_receipts": 37,
        "AST_parse_calls": 1, "source_and_target_afterreads_equal": True,
        "checker_or_old_method_or_target_calls": 0,
    }))
    sys.stdout.buffer.flush()
    signal.alarm(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
