#!/usr/bin/env python3
"""Seal the one completed vm_stat_account source-model run as raw bytes only."""
from pathlib import Path
import base64
import hashlib
import json
import stat
import sys
import zipfile

RUN = Path("/tmp/heptakernel-8180-analysis/vm-stat-account-model-01")
DEST = Path("/tmp/heptakernel-8180-analysis/vm-stat-account-model-evidence-01")
REPORT_SHA = "e6f36f96043d1d5560cafe07dd8f13a05d70a9fe6cafa4ac5d2c5b87dc8c6d66"
REPORT_GIT = "669d483d9fe1927d93801900c54e0e53c9808a7d"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def regular(path):
    need(stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink(),
         "regular nonsymlink input required")
    return path.read_bytes()


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    made = False
    try:
        with path.open("xb") as stream:
            made = True
            need(stream.write(raw) == len(raw), "short write")
        path.chmod(0o600)
        need(regular(path) == raw, "full output readback")
    except BaseException:
        if made:
            path.unlink(missing_ok=True)
        raise


def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
         "invoke isolated Python")
    need(not DEST.exists(), "fresh evidence directory")
    DEST.mkdir(parents=True)
    result = {"schema": "heptakernel.linux-vm-stat-account-raw-archive.v1",
              "status": "STARTED", "source_model_calls": 0,
              "compiler_invocations": 0, "linker_invocations": 0,
              "native_subject_entries": 0, "provider_entries": 0,
              "native_library_loads": 0, "guest_runs": 0}
    try:
        raw_report = regular(RUN / "report.json")
        rid = identity(raw_report)
        need(rid["sha256"] == REPORT_SHA and rid["git_blob_sha"] == REPORT_GIT
             and rid["bytes"] == 39931, "fixed actual report")
        report = json.loads(raw_report)
        need(report["status"] == "SOURCE_MODEL_CHECKS_PASS"
             and report["completed_compared_cases"] == 2866
             and report["source_model_export_returns"] == 2866
             and report["model_contract_refusals"] == 8, "fixed completed run")
        wanted = dict(report["artifacts"])
        need(len(wanted) == 40 and "report.json" not in wanted, "complete raw inventory")
        wanted["report.json"] = rid
        actual = {p.relative_to(RUN).as_posix() for p in RUN.rglob("*") if p.is_file()}
        need(actual == set(wanted), "no missing or extra raw run files")
        need(all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in RUN.rglob("*")),
             "nonregular raw run path")
        entries = []
        for name in sorted(wanted):
            path = RUN / name
            raw = regular(path)
            need(identity(raw) == wanted[name], "raw run artifact identity")
            entries.append({"member": "run/" + name, "original_path": str(path),
                            "mode": stat.S_IMODE(path.stat().st_mode),
                            "raw": raw, **identity(raw)})
        extra = (
            ("preflight.json",
             Path("/tmp/heptakernel-8180-analysis/vm-stat-account-model-preflight-01.json"),
             "64ec55633ec0a3e63cddeec7592dcc80bbd7640a578f70eb40fac1e1cf52b096"),
            ("independent-driver-review.json",
             Path("/tmp/heptakernel-8180/vm-stat-account-model-independent-review/review-01/review.json"),
             "57162b5a9cbec2bba19664fada5fa7ae7ecbb7c5996f8b4340a1deac075b4942"),
            ("outer-tool-observation.json",
             Path("/tmp/heptakernel-8180-analysis/vm-stat-account-model-outer-tool-observation.json"),
             "52ddafc037f558be7a5ceaf5c8533871726e1029f8aa4bc6589c916130daeb30"),
        )
        for name, path, sha in extra:
            raw = regular(path)
            need(identity(raw)["sha256"] == sha, "fixed extra evidence identity")
            entries.append({"member": name, "original_path": str(path),
                            "mode": stat.S_IMODE(path.stat().st_mode),
                            "raw": raw, **identity(raw)})
        need(len(entries) == 44 and len({e["member"] for e in entries}) == 44,
             "archive member inventory")
        archive = DEST / "vm-stat-account-source-model-raw.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=9, strict_timestamps=True) as out:
            for entry in entries:
                info = zipfile.ZipInfo(entry["member"], date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | entry["mode"]) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                out.writestr(info, entry["raw"], compress_type=zipfile.ZIP_DEFLATED,
                             compresslevel=9)
        archive.chmod(0o600)
        with zipfile.ZipFile(archive, "r") as saved:
            need(saved.namelist() == [e["member"] for e in entries], "archive names/order")
            need(saved.testzip() is None, "archive CRC read")
            for entry in entries:
                info = saved.getinfo(entry["member"])
                need(stat.S_IMODE(info.external_attr >> 16) == entry["mode"]
                     and saved.read(entry["member"]) == entry["raw"],
                     "complete original archive member readback")
        archive_raw = regular(archive)
        archive_id = identity(archive_raw)
        base = base64.b64encode(archive_raw)
        parts = []
        for index, start in enumerate(range(0, len(base), 196608)):
            raw = base[start:start + 196608] + b"\n"
            path = DEST / "parts" / f"part-{index:04d}.b64"
            save(path, raw)
            parts.append({"path": path.relative_to(DEST).as_posix(),
                          "base64_character_start": start,
                          "base64_characters": len(raw) - 1, **identity(raw)})
        rebuilt = base64.b64decode(b"".join(
            regular(DEST / part["path"]).removesuffix(b"\n") for part in parts), validate=True)
        need(rebuilt == archive_raw, "all encoded parts complete byte reconstruction")
        for entry in entries:
            need(regular(Path(entry["original_path"])) == entry["raw"],
                 "original raw evidence changed during sealing")
        need(regular(archive) == archive_raw, "archive final full byte reread")
        result.update({
            "status": "RAW_BYTES_SEALED",
            "original_report": rid,
            "archive": {"path": archive.name, **archive_id,
                        "git_blob_identity_computed_from_binary": True,
                        "binary_git_object_upload_claimed": False},
            "member_count": len(entries),
            "original_member_bytes": sum(e["bytes"] for e in entries),
            "members": [{key: value for key, value in e.items() if key != "raw"} for e in entries],
            "base64_parts": parts,
            "base64_encoding": "RFC4648 standard alphabet; each part has one terminal LF; remove that LF and concatenate in listed order before decoding.",
            "all_44_raw_members_and_modes_read_back": True,
            "all_parts_decode_to_exact_original_archive": True,
            "all_original_evidence_final_byte_readback": True,
            "raw_JSON_reports_preserved_without_reserialization": True,
            "source_and_HIA_files_treated_only_as_bytes": True,
        })
        save(DEST / "archive.json", encoded(result))
        print(json.dumps({"status": result["status"], "members": len(entries),
                          "archive": archive_id, "parts": len(parts),
                          "archive_report": identity(regular(DEST / "archive.json")),
                          "source_model_calls": 0, "native_subject_entries": 0}, sort_keys=True))
    except BaseException as exc:
        (DEST / "archive.json").unlink(missing_ok=True)
        result.update(status="FAILED", error_type=type(exc).__name__, error=str(exc))
        try:
            save(DEST / "archive.json", encoded(result))
        except BaseException:
            (DEST / "archive.json").unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    main()
