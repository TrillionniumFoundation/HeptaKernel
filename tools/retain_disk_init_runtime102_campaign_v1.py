#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the completed 102-object configuration campaign and its exact dependencies.

This reader checks retained bytes and report consistency. The unchanged production
runner's independent aggregate supplies the semantic replay; this tool never
executes a compiler, native payload, subprocess, or guest.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

FORMAT = "heptakernel.runtime102-campaign-evidence.v1"
BASE_FORMAT = "heptakernel.exec-frontier-content-addressed-evidence.v1"
BASE_SHA = "21c2ce3e229a035b62c4b3e0a30d3aabcbdeab0bc5d7634f527574fce37c5cd4"
BASE_COMMIT = "18350b9e122c0421acffe547db7861a9565d1346"
RUNNER = "repo/tools/run_disk_init_anon_config_runtime_v1.py"
RUNNER_SHA = "75dd13849b28e93cc88744230d358cba260934ffa10ac97cd9cf16efb0cc5949"
IMAGE_SHA = "f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae"
EXECUTION = "production102-r1/execution-r2/report.json"
AGGREGATE = "production102-r1/aggregate-r2/report.json"
ACQUISITION = "production102-r1/campaign-r2-acquisition.json"
PTY = "production102-r1/root-pty-receipt-r2.json"
PART_BYTES = 8 * 1024 * 1024

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result

def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest())

def safe(name):
    p = PurePosixPath(name)
    require(bool(p.parts) and not p.is_absolute() and ".." not in p.parts
            and p.as_posix() == name, "Unsafe logical path: " + str(name))
    return name

def same_bytes(row, raw):
    require(row["bytes"] == len(raw) and row["sha256"] == sha(raw),
            "Retained identity mismatch: " + str(row.get("path", "")))

def read_capsule(source, expected_format, base_sizes=None):
    base_sizes = {} if base_sizes is None else base_sizes
    found, sizes, selected = set(), {}, {}
    manifest = None
    with tarfile.open(fileobj=source, mode="r|xz") as archive:
        for member in archive:
            require(member.isfile() and member.mode == 0o444
                    and member.name not in found, "Invalid or duplicate archive member")
            found.add(member.name)
            raw = archive.extractfile(member).read()
            require(len(raw) == member.size, "Truncated archive member")
            if member.name == "manifest.json":
                require(len(found) == 1, "Manifest must be first")
                manifest = decode(raw)
                require(manifest["format"] == expected_format, "Wrong archive format")
                claims = set(manifest.get("claim_files", []))
                wanted = {r["sha256"] for r in manifest["files"] if r["path"] in claims}
            else:
                require(manifest is not None and member.name.startswith("blobs/"),
                        "Unexpected archive member")
                digest = member.name[6:]
                require(len(digest) == 64 and sha(raw) == digest,
                        "Archive payload digest mismatch")
                require(digest not in base_sizes, "Redundant base payload")
                sizes[digest] = len(raw)
                if digest in wanted:
                    selected[digest] = raw
    require(manifest is not None, "Missing archive manifest")
    rows = manifest["files"]
    names = [r["path"] for r in rows]
    require(names == sorted(names) and len(set(names)) == len(names), "Invalid file inventory")
    combined = dict(base_sizes)
    combined.update(sizes)
    for row in rows:
        safe(row["path"])
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777, "Invalid mode")
        require(type(row["bytes"]) is int and row["bytes"] >= 0
                and combined.get(row["sha256"]) == row["bytes"], "Missing or short payload")
    needed = {r["sha256"] for r in rows}
    require(set(sizes) == needed - set(base_sizes), "Unreferenced or missing new payload")
    require(manifest["logical_files"] == len(rows)
            and manifest["logical_bytes"] == sum(r["bytes"] for r in rows),
            "Logical totals differ")
    if expected_format == BASE_FORMAT:
        require(manifest["unique_payloads"] == len(sizes)
                and manifest["unique_bytes"] == sum(sizes.values()), "Base totals differ")
    else:
        require(manifest["new_payloads"] == len(sizes)
                and manifest["new_payload_bytes"] == sum(sizes.values()), "Delta totals differ")
    return manifest, sizes, selected

def read_base(path):
    row = identity(path)
    require(row["sha256"] == BASE_SHA, "Wrong published dependency archive")
    with Path(path).open("rb") as handle:
        manifest, sizes, _ = read_capsule(handle, BASE_FORMAT)
    return manifest, sizes

def expected_cases():
    rows = set()
    for board in ("pc", "q35"):
        for variant in ("a", "b"):
            for suite in ("runtime", "anon", "mprotect", "usercopy"):
                rows.add((suite, board + "-" + variant))
        for kind in ("missing-second", "bad-elf", "bad-layout"):
            rows.add(("runtime", board + "-" + kind))
    rows |= {("runtime", "pc-low-ram"), ("runtime", "q35-module-overlap")}
    return rows

def check_claims(manifest, get):
    base = Path(manifest["original_base"])
    by_name = {r["path"]: r for r in manifest["files"]}
    def logical(path):
        p = Path(path)
        require(p.is_absolute() and p.is_relative_to(base), "Claim outside retained task")
        return safe(p.relative_to(base).as_posix())
    def bound(row):
        name = logical(row["path"])
        item = by_name.get(name)
        require(item is not None and item["bytes"] == row["bytes"]
                and item["sha256"] == row["sha256"], "Claim dependency missing: " + name)
        return name
    def obj(name):
        raw = get(name)
        same_bytes(by_name[name], raw)
        return decode(raw)
    require(by_name[RUNNER]["sha256"] == RUNNER_SHA, "Original runner changed")
    execution, aggregate = obj(EXECUTION), obj(AGGREGATE)
    schema = "heptakernel.disk-init-anon-config-runtime-qualification.v1"
    require(execution["schema"] == schema and aggregate["schema"] == schema + ".aggregate",
            "Wrong original report schemas")
    for report in (execution, aggregate):
        require(report["status"] == "PASS" and report["runtime_qualified"] is True
                and report["complete_production_matrix_qualified"] is True
                and report["native_linked_object_count"] == 102, "Incomplete campaign")
        for key in ("new_provider_preflight_and_final_readback", "original_functions_unchanged",
                    "all_captured_cases_semantically_replayed"):
            require(report[key] is True, "Missing original qualification: " + key)
        for key in ("default_runtime_installed", "generic_linux_compatibility_qualified",
                    "scheduler_or_smp_qualified", "initial_six_frame_release_qualified",
                    "guest_memory_or_registers_modified", "live_guest_mutation",
                    "original_main_functions_executed", "original_module_globals_modified",
                    "original_validator_functions_replaced", "old_guest_credit_transferred",
                    "internal_configuration_calls_directly_traced"):
            require(report[key] is False, "Qualification scope changed: " + key)
        require(report["full_linux_acceptance"] == "HOLD", "Full Linux scope changed")
        require(report["newly_executed_hia_compilers"] == report["privileged_host_executions"] == 0,
                "Unexpected execution class")
        require(report["runtime_image"]["sha256"] == IMAGE_SHA, "Wrong runtime image")
        for row in (report["build_report"], report["runtime_image"], report["provider_view"],
                    report["semantic_replay"], report["artifact_manifest"]):
            bound(row)
        for name, row in report["source_inputs"].items():
            require(bound(row) == "repo/" + name, "Source path mismatch")
            snapshot = logical(str(Path(report["output"]) / "inputs" / name))
            require(by_name[snapshot]["sha256"] == row["sha256"]
                    and by_name[snapshot]["bytes"] == row["bytes"], "Source snapshot mismatch")
        root = logical(report["output"])
        artifact_row = report["artifact_manifest"]
        entries = obj(bound(artifact_row))
        require(len(entries) == artifact_row["files"], "Artifact count differs")
        actual = {name[len(root) + 1:]: dict(bytes=row["bytes"], sha256=row["sha256"])
                  for name, row in by_name.items() if name.startswith(root + "/")
                  and name not in (root + "/report.json", root + "/artifact-manifest.json")}
        require(entries == actual, "Artifact manifest does not cover complete campaign tree")
        semantic = obj(bound(report["semantic_replay"]))
        require(semantic["status"] == "PASS" and semantic["counts"] == report["counts"]
                and semantic["new_guest_executions"] == semantic["new_native_subject_calls"]
                == semantic["new_compiler_invocations"] == 0, "Saved replay scope differs")
        rows = report["results"]
        require(len(rows) == 24 and {(r["suite"], r["case"]["name"]) for r in rows} == expected_cases(),
                "Exact original 24 cases required")
        require(len(semantic["results"]) == 24, "Incomplete saved replay")
        for entry, replayed in zip(rows, semantic["results"], strict=True):
            require(entry["suite"] == replayed["suite"] and entry["case"] == replayed["case"]
                    and entry["case_report"] == replayed["case_report"], "Saved replay order differs")
            case = obj(bound(entry["case_report"]))
            require(case["status"] == "PASS" and case["case"] == entry["case"], "Case incomplete")
            require(case["observations"] == replayed["observations"], "Saved observations differ")
            require(entry["configuration_observation"] == replayed["configuration_observation"],
                    "Configuration observations differ")
            for row in case["machine"]["dumps"].values():
                bound(row["file"])
        counts = report["counts"]
        require(counts["boots"] == 24 and counts["complete_24_case_matrix"] is True
                and counts["successful_configuration_observations"] == 16
                and counts["early_zero_header_refusals"] == 8, "Matrix totals differ")
        require(counts["actual_syscalls"] == sum(r["observations"]["actual_syscalls"] for r in semantic["results"])
                and counts["completed_returns"] == sum(r["observations"]["completed_returns"] for r in semantic["results"]),
                "Syscall totals differ")
    require(execution["new_guest_executions"] == 24 and aggregate["new_guest_executions"] == 0
            and aggregate["qualified_observed_guest_boots"] == 24, "Boot credit differs")
    require(execution["counts"] == aggregate["counts"]
            and aggregate["execution_reports"] == [dict(path=str(base / EXECUTION),
                bytes=by_name[EXECUTION]["bytes"], sha256=by_name[EXECUTION]["sha256"])],
            "Aggregate references another execution")
    acquisition = obj(ACQUISITION)
    require(acquisition["status"] == "PASS" and len(acquisition["steps"]) == 2, "CLI acquisition incomplete")
    require([r["name"] for r in acquisition["steps"]] == ["execution-r2", "aggregate-r2"]
            and all(r["exit_code"] == 0 and r["finished_unix"] > r["started_unix"]
                    for r in acquisition["steps"]), "CLI exits or chronology differ")
    pty = obj(PTY)
    final = pty["final_observation"]
    raw = bytes.fromhex(final["bytes_hex"])
    require(final["status"]["state"] == "exited" and final["status"]["exit_code"] == 0
            and final["output_complete"] is True and final["offset"] == 0
            and final["next_offset"] == len(raw) == final["status"]["bytes_stored"]
            and sha(raw) == final["chunk_sha256"] and raw.decode() == final["text"],
            "Controller terminal receipt incomplete")
    require(decode(final["text"].splitlines()[-1]) == acquisition, "Terminal final receipt differs")
    return dict(status="PASS", counts=execution["counts"], observed_guest_boots=24,
                independent_aggregate_new_guest_boots=0, native_linked_objects=102,
                default_runtime_installed=False, full_linux_acceptance="HOLD",
                new_subject_executions_by_retainer=0,
                check_scope="complete retained bytes and original report consistency",
                semantics_source="unchanged original execution and independent aggregate")

class PartsReader(io.RawIOBase):
    def __init__(self, paths):
        self.paths, self.index, self.handle = list(paths), 0, None
    def readable(self):
        return True
    def read(self, size=-1):
        if size < 0:
            return b"".join(iter(lambda: self.read(1024 * 1024), b""))
        result = bytearray()
        while len(result) < size:
            if self.handle is None:
                if self.index == len(self.paths):
                    break
                self.handle = self.paths[self.index].open("rb")
                self.index += 1
            chunk = self.handle.read(size - len(result))
            if chunk:
                result.extend(chunk)
            else:
                self.handle.close()
                self.handle = None
        return bytes(result)
    def close(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None
        super().close()

def verify(parts_path, base_archive):
    base_manifest, base_sizes = read_base(base_archive)
    parts_path = Path(parts_path)
    parts = decode(parts_path.read_bytes())
    require(parts["schema"] == FORMAT + ".parts" and parts["base_archive_sha256"] == BASE_SHA,
            "Wrong parts manifest")
    paths, digest, total = [], hashlib.sha256(), 0
    require(bool(parts["parts"]), "No archive parts")
    for index, row in enumerate(parts["parts"]):
        name = row["name"]
        require(name == "raw-evidence.tar.xz.part-" + str(index).zfill(3), "Invalid part order")
        path = parts_path.parent / name
        require(not path.is_symlink(), "Archive part must be regular")
        raw = path.read_bytes()
        same_bytes(row, raw)
        require(len(raw) <= PART_BYTES and (index == len(parts["parts"]) - 1 or len(raw) == PART_BYTES),
                "Invalid part length")
        digest.update(raw)
        total += len(raw)
        paths.append(path)
    require(total == parts["archive"]["bytes"] and digest.hexdigest() == parts["archive"]["sha256"],
            "Assembled archive digest differs")
    with PartsReader(paths) as handle:
        manifest, sizes, selected = read_capsule(handle, FORMAT, base_sizes)
    require(manifest["base_dependency"]["sha256"] == BASE_SHA
            and manifest["base_dependency"]["commit"] == BASE_COMMIT
            and manifest["original_base"] == base_manifest["original_base"], "Base dependency changed")
    by_name = {r["path"]: r for r in manifest["files"]}
    for row in base_manifest["files"]:
        require(by_name.get(row["path"]) == row, "Frozen base inventory changed")
    links = {r["path"]: r for r in manifest["symlinks"]}
    require(len(links) == len(manifest["symlinks"]), "Duplicate symlink")
    original = manifest["original_base"]
    for row in links.values():
        safe(row["path"]); safe(row["resolved_path"])
        require(row["path"] not in by_name, "Symlink conflicts with regular file")
        name, seen = row["path"], set()
        while name in links:
            require(name not in seen, "Symlink cycle")
            seen.add(name)
            link = links[name]["target"]
            absolute = posixpath.normpath(link if link.startswith("/") else
                       posixpath.join(original, posixpath.dirname(name), link))
            require(absolute.startswith(original + "/"), "Symlink escaped original base")
            name = safe(absolute[len(original) + 1:])
        require(name == row["resolved_path"], "Symlink chain differs")
        if row["kind"] == "file":
            require(name in by_name and by_name[name]["sha256"] == row["target_sha256"],
                    "Symlink target bytes differ")
        else:
            require(row["kind"] == "directory" and any(k.startswith(name + "/") for k in by_name),
                    "Symlink directory target absent")
    claims = check_claims(manifest, lambda name: selected[by_name[name]["sha256"]])
    return dict(**claims, archive=parts["archive"], archive_parts=len(paths),
                logical_files=manifest["logical_files"], logical_bytes=manifest["logical_bytes"],
                new_payloads=len(sizes), new_payload_bytes=sum(sizes.values()),
                retained_symlinks=len(manifest["symlinks"]), complete_archive_readback=True,
                base_dependency=manifest["base_dependency"])

def capture(base, base_archive, output):
    base, output = Path(base).resolve(), Path(output).resolve()
    require(not output.exists(), "Use a fresh retention directory")
    base_manifest, base_sizes = read_base(base_archive)
    require(base_manifest["original_base"] == str(base), "Original base must be preserved")
    records = {r["path"]: dict(r) for r in base_manifest["files"]}
    paths, links, new_sources = set(), [], {}
    claims = {EXECUTION, AGGREGATE, ACQUISITION, PTY}
    execution, aggregate = (decode((base / name).read_bytes()) for name in (EXECUTION, AGGREGATE))
    for report in (execution, aggregate):
        for row in (report["semantic_replay"], report["artifact_manifest"]):
            claims.add(Path(row["path"]).relative_to(base).as_posix())
        for entry in report["results"]:
            claims.add(Path(entry["case_report"]["path"]).relative_to(base).as_posix())
    for relative in ("production102-r1/execution-r2", "production102-r1/aggregate-r2",
                     "qemu-10.0.13/root", "qemu-10.0.13/firmware"):
        directory = base / relative
        require(directory.is_dir() and directory.resolve() == directory, "Missing completed input tree")
        for path in directory.rglob("*"):
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                paths.add(path)
            elif stat.S_ISLNK(mode):
                target = path.resolve(strict=True)
                require(target.is_relative_to(base) and (target.is_file() or target.is_dir()),
                        "Unsupported external symlink")
                link = os.readlink(path)
                row = dict(path=path.relative_to(base).as_posix(), target=link,
                           resolved_path=target.relative_to(base).as_posix(),
                           kind="file" if target.is_file() else "directory")
                if target.is_file():
                    row["target_sha256"] = identity(target)["sha256"]
                    paths.add(target)
                links.append(row)
            else:
                require(stat.S_ISDIR(mode), "Special file in completed input tree")
    for name in (ACQUISITION, PTY, "production102-r1/execution-r2.stdout",
                 "production102-r1/execution-r2.stderr", "production102-r1/aggregate-r2.stdout",
                 "production102-r1/aggregate-r2.stderr", "qemu-10.0.13/qemu-system-x86_64",
                 "qemu-10.0.13/ready.json"):
        paths.add(base / name)
    paths.add(Path(__file__).resolve())
    for report in (execution, aggregate):
        for row in report["source_inputs"].values():
            paths.add(Path(row["path"]))
    for path in (base / "qemu-10.0.13").iterdir():
        if path.is_file() and not path.is_symlink():
            paths.add(path)
    for path in (base / "runtime102-retention-acquisition-r1").rglob("*"):
        if path.is_file() and not path.is_symlink():
            paths.add(path)
    for path in sorted(paths):
        require(path.resolve() == path and not path.is_symlink() and path.is_relative_to(base),
                "Noncanonical capture source")
        before = path.stat()
        raw = path.read_bytes()
        after = path.stat()
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                "Capture source changed while reading")
        name = path.relative_to(base).as_posix()
        row = dict(path=name, bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(before.st_mode))
        if name in records:
            require(records[name] == row, "Frozen dependency changed: " + name)
        records[name] = row
        if row["sha256"] not in base_sizes:
            new_sources.setdefault(row["sha256"], path)
    files = [records[name] for name in sorted(records)]
    external = dict(base_manifest["external_system_tool_identities"])
    for report in (execution, aggregate):
        for row in report["tools"].values():
            path = Path(row["path"])
            if path.is_relative_to(base):
                recorded = records[path.relative_to(base).as_posix()]
                require(recorded["bytes"] == row["bytes"] and recorded["sha256"] == row["sha256"],
                        "Retained tool differs")
            else:
                require(identity(path) == row, "External tool changed")
                external[str(path)] = row
    manifest = dict(format=FORMAT, original_base=str(base), files=files,
        logical_files=len(files), logical_bytes=sum(r["bytes"] for r in files),
        new_payloads=len(new_sources),
        new_payload_bytes=sum(records[p.relative_to(base).as_posix()]["bytes"] for p in new_sources.values()),
        symlinks=sorted(links, key=lambda row: row["path"]), claim_files=sorted(claims),
        base_dependency=dict(commit=BASE_COMMIT, sha256=BASE_SHA,
          repository_path="validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz"),
        external_system_tool_identities=dict(sorted(external.items())),
        retention_source=identity(Path(__file__).resolve()),
        new_subject_executions_by_retainer=0, default_runtime_installed=False,
        full_linux_acceptance="HOLD")
    check_claims(manifest, lambda name: (base / name).read_bytes())
    output.mkdir(parents=True, exist_ok=False)
    archive_path = output / "raw-evidence.tar.xz"
    def add(archive, name, raw):
        item = tarfile.TarInfo(name)
        item.size, item.mode, item.mtime = len(raw), 0o444, 0
        item.uid = item.gid = 0
        archive.addfile(item, io.BytesIO(raw))
    with tarfile.open(archive_path, "w:xz", preset=6, format=tarfile.USTAR_FORMAT) as archive:
        add(archive, "manifest.json", encode(manifest))
        for digest, path in sorted(new_sources.items()):
            raw = path.read_bytes()
            require(sha(raw) == digest, "Input changed before archive publication")
            add(archive, "blobs/" + digest, raw)
    archive_row = identity(archive_path)
    parts = []
    with archive_path.open("rb") as handle:
        while raw := handle.read(PART_BYTES):
            name = "raw-evidence.tar.xz.part-" + str(len(parts)).zfill(3)
            (output / name).write_bytes(raw)
            parts.append(dict(name=name, bytes=len(raw), sha256=sha(raw)))
    part_manifest = dict(schema=FORMAT + ".parts", base_archive_sha256=BASE_SHA,
                         archive={k: archive_row[k] for k in ("bytes", "sha256")}, parts=parts)
    parts_path = output / "archive-parts.json"
    parts_path.write_bytes(encode(part_manifest))
    checked = verify(parts_path, base_archive)
    (output / "summary.json").write_bytes(encode(checked))
    return checked

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-archive", required=True, type=Path)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-parts", type=Path)
    args = parser.parse_args()
    if args.verify_parts:
        require(args.base is None and args.output is None, "Choose verification or capture")
        result = verify(args.verify_parts, args.base_archive)
    else:
        require(args.base is not None and args.output is not None, "Capture needs base and output")
        result = capture(args.base, args.base_archive, args.output)
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
