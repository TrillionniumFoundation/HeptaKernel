#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check mechanical prerequisites for complete Linux rewrite review.

Exit 2: HOLD (unfinished obligations or missing evidence).
Exit 1: unreadable/invalid manifest or baseline identity mismatch.
Exit 0: manifest conditions are present; independent review is still required.

This tool checks declarations and evidence files. It does not establish Linux
compatibility, prove HIA safety, or authenticate the conclusions in a report.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

SCHEMA = "heptakernel.linux-coverage.v1"
CANDIDATE_SCHEMA = "heptakernel.candidate-source.v1"
QUALIFICATION_SCHEMA = "heptakernel.candidate-qualification.v1"
# These contain reports/documentation, not the source inputs being qualified.
# In particular the ledger and its receipts cannot hash themselves.
CANDIDATE_EXCLUDED_PREFIXES = ("validation/", "docs/")
CANDIDATE_EXCLUDED_FILES = {"compatibility/coverage.json", "README.md"}
LINUX_SHA = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SCOPE = "entire pinned Linux source and behavior; first x86_64 tranche does not reduce this scope"
GATE_IDS = (
    "scope-source-inventory", "hia-target-purity", "hia-machine-semantics",
    "reproducible-build", "boot-platforms", "memory-management",
    "scheduler-processes", "linux-user-abi", "vfs-filesystems", "block-storage",
    "networking", "drivers-platforms", "security-isolation",
    "concurrency-ordering", "upstream-test-compatibility",
    "whole-system-workloads", "full-hia-closure",
)
# Hash sorted (path, upstream_tree_sha) identities, not editable status fields.
FAMILY_IDENTITIES = {
    "arch": (21, "e99dd00d651c8baa6648d1a3fabdeb81b07ce188c11888e8e7d164f0b9019894"),
    "drivers": (144, "ff21a879633cf954def309a9059e90b385e5cf3026568bd5432d60e7dd80ca45"),
    "fs": (76, "f37815fcdaf37f9a7ba0d926b8e123719e6a9129e6e6b5e769067a7cfe1c4547"),
    "net": (66, "ee0c6b644ce38e889565d410f7cb4c36a7021f9d5cfbf47f3a17bc6c3bebad20"),
    "security": (13, "67019070e63506400338339aaaf48e5fd1d1b9f41f9ef4f62a1cc3a25d1babd5"),
    "kernel": (22, "7f539d5d5d2e5ed8b08b25a8c705ad72a178c5674b09baa9edb69271cd36a55d"),
    "mm": (5, "e9a07404f2012dc77b08b1249f4627ff7ceeb60a7c3ead1fbe092d83232405ee"),
}
# Additions are disjoint leaf selections derived from all 6,285 pinned trees.
# The original seven FAMILY_IDENTITIES values above remain unchanged.
# Hash sorted (path, tree, kind, leaf_count, tree_count, leaf_identity_sha256).
ADDED_FAMILY_IDENTITIES = {
    "@root": (1, "49a948d83625636bbc3153cbd09e7c8902ae31e3886c7fbe28087355a41dabc8"),
    "Documentation": (76, "96800aacfe2e94ad6244084e1890a148f899d7ead5b633165e5f81d1038e7a9a"),
    "LICENSES": (4, "f9b13e9ae30cc3a5602711223878d5d14aef7d8541f05f2df359a0835a42af29"),
    "arch": (1, "49622de8ede99ec2b7602df64696060d2c5bf43e2ccd391e0ca28565ab4ded95"),
    "block": (2, "a760e302db3daefb90f4da0d42705983d743c227de6634aa786068133cf0d192"),
    "certs": (1, "09d1be6dcbaf08a1869fa81201385624d96a048b022b38c14b5fab8678319399"),
    "crypto": (4, "acb753d9d5d85f41777f72644ae65dbac47c0e87981382bde1c96a68658c888f"),
    "drivers": (1, "2ac3323a4136645cc560cdd1215078936dabf3d384d4cc2de3646192126029d5"),
    "fs": (1, "55089bd0c9e12c8ae8f7b6af604b7c3085db0093d87dbebd7533a23c080b4f7f"),
    "include": (32, "dcdffdbe8b977b3e4bca870c79254fae08f4c4a1de263a6a1575dc4be0c232dc"),
    "init": (1, "512b002c5371b885955f13014b7042634fee3a99d7d784331a94c369a535f026"),
    "io_uring": (1, "32b71019a959e20dfb726435b2159012f42a669e8070882842bab653b52f7650"),
    "ipc": (1, "8e1c5d034aa982210852f254495a01911d34d43e4abd32fb2ab38bfe6139ed91"),
    "kernel": (1, "531056de24b7bda7b7842143af8acedab65696a4cb2a86af5ce1f192eb4dd5f3"),
    "lib": (21, "8adacf4a6c6e12d977ce6f92120ac77267d2cacfb4e0dfb6618e7b67b90063aa"),
    "mm": (1, "95a10aae58f40466266fe4e6032b502617452e12a6bd3c3b9ab348c5a4fc8296"),
    "net": (1, "096867d732cbab6081685994a56b8338710e46a3b2d190f145aab9cdc39ac8ff"),
    "rust": (12, "5bece0c88506cc1339cf02aebb637ad9674e3b95504987589cae59b443871245"),
    "samples": (46, "dc35c23aff2565083ace79ed696e86f2fa3202ceed42e5d94981a8b88d582dbd"),
    "scripts": (23, "0a871149f37cb43a48124f0bd9180fb15a50f0ab45996a0f28886115807458e6"),
    "security": (1, "c870c1d24ac01a2ebc6f7343c36b932cbc3be5f477d7b5c9f336ecfaf5b74b67"),
    "sound": (26, "bc4d0cf529a9a6ab294aa7e08e3fedd17b327b3d28601d70b1e8c3bf5d4c9031"),
    "tools": (48, "7a8a40aa3c80da9da125e7d911b4f02dea1e6be3c4f03ac640ef388da46cba60"),
    "usr": (3, "550a87713a95fe7bb861997d8773c9cdfe85aa66926b848b31f8b6cf7ad5c94e"),
    "virt": (3, "310ea28e89fe44fb5318c71e469701e444e2ae12a74cf45c730c43a7fe5bf29a"),
}
FAMILY_SELECTION_FIELDS = (
    "selection_kind", "tracked_leaf_count", "tree_position_count",
    "leaf_identity_sha256",
)
SYSCALL_COUNT = 422
SYSCALL_IDENTITIES = "ef2d9eee05c035d8a0dcbe84f8cec8753df839e3e46f320592ef797702c7f1ba"
STATES = {
    "NOT_IMPLEMENTED", "IN_PROGRESS", "IMPLEMENTED_UNVERIFIED",
    "VERIFIED_SCOPE", "FAILED", "BLOCKED", "NOT_APPLICABLE_WITH_EVIDENCE",
}
# These are descriptions/data, not instructions executed by the target CPU.
NONEXECUTABLE_SUFFIXES = {
    ".ld", ".md", ".rst", ".txt", ".json", ".toml", ".yaml", ".yml", ".csv", ".tbl",
}
LIMITATION = (
    "This checks manifest structure, fixed baseline identities, source-bound "
    "qualification receipts, local evidence hashes and declared target-source language. "
    "Receipt assertions remain untrusted declarations. A ready result does not "
    "prove the evidence claims, full Linux compatibility or HIA semantic safety; "
    "independent review of the exact candidate remains required."
)


class ManifestError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise ManifestError(message)


def canonical_sha(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def repository_path(root, value):
    need(isinstance(value, str) and value.strip(), "empty or non-string evidence/source path")
    rel = Path(value)
    need(not rel.is_absolute() and ".." not in rel.parts,
         "evidence/source paths must stay relative to the repository")
    resolved = (root / rel).resolve()
    need(resolved.is_relative_to(root), "evidence/source symlink leaves repository")
    return resolved


def candidate_sources(root):
    """Hash actual tracked and nonignored new source inputs, never index blobs.

    Git supplies the inventory and ignore rules, not the bytes. Deleted tracked
    inputs, unresolved Git metadata, symlinks and submodules fail closed. The
    exact compiler/build/test/CI inputs are part of the same content identity.
    """
    result = {"schema": CANDIDATE_SCHEMA, "sha256": None, "files": [], "problems": []}
    try:
        location = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                                  capture_output=True, check=False, timeout=30)
        if location.returncode or Path(location.stdout.decode("utf-8").strip()).resolve() != root:
            result["problems"].append({"code": "candidate_repository_root_unavailable"})
            return result
        command = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others",
             "--exclude-standard", "-z"], capture_output=True, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["problems"].append({"code": "candidate_inventory_unavailable", "detail": str(exc)})
        return result
    if command.returncode:
        result["problems"].append({"code": "candidate_inventory_unavailable",
                                   "detail": command.stderr.decode(errors="replace").strip()})
        return result
    try:
        paths = sorted(set(p.decode("utf-8") for p in command.stdout.split(b"\0") if p))
    except UnicodeDecodeError:
        result["problems"].append({"code": "candidate_non_utf8_path"})
        return result
    for relative in paths:
        if relative in CANDIDATE_EXCLUDED_FILES or relative.startswith(CANDIDATE_EXCLUDED_PREFIXES):
            continue
        path = root / relative
        # Inspect the link itself; repository_path resolves links for other callers.
        if path.is_symlink():
            result["problems"].append({"code": "candidate_symlink_unsupported", "path": relative})
            continue
        path = repository_path(root, relative)
        try:
            mode = path.stat().st_mode
            if not stat.S_ISREG(mode):
                result["problems"].append({"code": "candidate_nonregular_input", "path": relative})
                continue
            data = path.read_bytes()
        except OSError as exc:
            result["problems"].append({"code": "candidate_input_unreadable", "path": relative,
                                       "detail": str(exc)})
            continue
        result["files"].append({"path": relative, "mode": "100755" if mode & 0o111 else "100644",
                                "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    if not result["files"]:
        result["problems"].append({"code": "candidate_inventory_empty"})
    if not result["problems"]:
        result["sha256"] = canonical_sha({"schema": CANDIDATE_SCHEMA, "files": result["files"]})
    return result


def evidence_problems(root, items, *, require_hash=False):
    need(isinstance(items, list), "evidence must be an array")
    problems = [] if items else [{"code": "evidence_empty"}]
    for item in items:
        if isinstance(item, str):
            path = repository_path(root, item)
            expected = None
        else:
            need(isinstance(item, dict), "evidence item must be a path or {path, sha256}")
            path = repository_path(root, item.get("path"))
            expected = item.get("sha256")
            need(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected),
                 "evidence object requires a lowercase SHA-256")
        if not path.is_file() or path.stat().st_size == 0:
            problems.append({"code": "evidence_missing_or_empty", "path": str(path.relative_to(root))})
        elif expected is not None:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != expected:
                problems.append({"code": "evidence_hash_mismatch", "path": str(path.relative_to(root)),
                                 "expected_sha256": expected, "actual_sha256": actual})
        if require_hash and expected is None:
            problems.append({"code": "evidence_hash_missing", "path": str(path.relative_to(root))})
    return problems


def evidence_ready(root, items):
    return not evidence_problems(root, items)


def paths_ready(root, values):
    need(isinstance(values, list), "implementation_paths must be an array")
    ready = bool(values)
    for value in values:
        path = repository_path(root, value)
        if not path.is_file() or path.stat().st_size == 0:
            ready = False
    return ready


def obligation_id(row, kind):
    if kind == "gate":
        return row["id"]
    if kind == "source":
        return row["path"]
    return f'{row["number"]}:{row["abi"]}:{row["name"]}'


def declaration_sha(row):
    # The reference to the qualification is the only self-referential field.
    return canonical_sha({key: value for key, value in row.items() if key != "qualification"})


def qualification_problems(root, row, kind, candidate_sha, cache):
    """Bind one exact obligation and all of its evidence to the current inputs."""
    qualification = row.get("qualification")
    if qualification is None:
        return [{"code": "qualification_missing"}]
    need(isinstance(qualification, dict), "qualification must be a {path, sha256} object")
    errors = evidence_problems(root, [qualification], require_hash=True)
    if errors:
        return errors
    path = repository_path(root, qualification.get("path"))
    key = (str(path), qualification["sha256"])
    if key not in cache:
        try:
            cache[key] = json.loads(path.read_text())
        except (OSError, UnicodeError, ValueError):
            cache[key] = None
    receipt = cache[key]
    if not isinstance(receipt, dict) or receipt.get("schema") != QUALIFICATION_SCHEMA:
        return [{"code": "qualification_schema_invalid", "path": qualification["path"]}]
    problems = []
    if receipt.get("status") != "PASS":
        problems.append({"code": "qualification_not_pass", "path": qualification["path"]})
    if candidate_sha is None or receipt.get("candidate_sha256") != candidate_sha:
        problems.append({"code": "qualification_candidate_mismatch", "path": qualification["path"],
                         "expected_sha256": candidate_sha,
                         "actual_sha256": receipt.get("candidate_sha256")})
    bindings = receipt.get("obligations")
    if not isinstance(bindings, list) or not all(isinstance(b, dict) for b in bindings):
        return problems + [{"code": "qualification_obligations_invalid", "path": qualification["path"]}]
    identity = obligation_id(row, kind)
    matches = [b for b in bindings if b.get("kind") == kind and b.get("id") == identity]
    if len(matches) != 1:
        return problems + [{"code": "qualification_obligation_not_unique", "path": qualification["path"]}]
    expected = {"kind": kind, "id": identity, "status": row["status"],
                "declaration_sha256": declaration_sha(row),
                "implementation_paths": row["implementation_paths"], "evidence": row["evidence"]}
    if "baseline_evidence" in row:
        expected["baseline_evidence"] = row["baseline_evidence"]
    if matches[0] != expected:
        problems.append({"code": "qualification_obligation_mismatch", "path": qualification["path"]})
    return problems


def row_ready(root, row, *, kind, candidate_sha=None, candidate_paths=(), diagnostics=None, cache=None):
    need(isinstance(row, dict), "obligation must be an object")
    need(row.get("status") in STATES, "unknown obligation status")
    claimed = row["status"] in ("VERIFIED_SCOPE", "NOT_APPLICABLE_WITH_EVIDENCE")
    problems = evidence_problems(root, row.get("evidence"), require_hash=claimed)
    evidence_ok = not problems
    paths_exist = paths_ready(root, row.get("implementation_paths"))
    implementation_ok = paths_exist
    if claimed:
        for value in row["implementation_paths"]:
            relative = repository_path(root, value).relative_to(root).as_posix()
            if relative not in candidate_paths:
                implementation_ok = False
                problems.append({"code": "implementation_outside_candidate", "path": value})
    declared_implementation_ok = not row["implementation_paths"] or implementation_ok
    qualification_ok = False
    if claimed or "qualification" in row:
        qualification_errors = qualification_problems(root, row, kind, candidate_sha,
                                                       {} if cache is None else cache)
        qualification_ok = not qualification_errors
        problems.extend(qualification_errors)
    if diagnostics is not None:
        for problem in problems:
            if problem["code"] == "evidence_empty" and not claimed:
                diagnostics["missing_evidence_counts"][kind] += 1
            else:
                diagnostics["problems"].append({"kind": kind, "id": obligation_id(row, kind), **problem})
        implementation_required = (kind == "source" or
                                   (kind == "syscall" and row.get("entry") not in (None, "sys_ni_syscall")))
        if claimed and not paths_exist and (row["implementation_paths"] or implementation_required):
            diagnostics["problems"].append({"kind": kind, "id": obligation_id(row, kind),
                                            "code": "implementation_missing_or_empty"})
    if row["status"] == "NOT_APPLICABLE_WITH_EVIDENCE":
        # Only an explicitly obsolete/unimplemented upstream syscall can take
        # this path. The upstream source note and the decision both need records.
        obsolete = (kind == "syscall" and
                    row.get("baseline_behavior") ==
                    "UPSTREAM_UNIMPLEMENTED_OR_OBSOLETE_REQUIRES_MATCHING_ERRNO" and
                    row.get("entry") in (None, "sys_ni_syscall"))
        baseline_errors = evidence_problems(root, row.get("baseline_evidence", []), require_hash=True)
        if diagnostics is not None:
            diagnostics["problems"].extend({"kind": kind, "id": obligation_id(row, kind),
                                            "role": "baseline_evidence", **p} for p in baseline_errors)
            if not obsolete:
                diagnostics["problems"].append({"kind": kind, "id": obligation_id(row, kind),
                                                "code": "not_applicable_for_supported_obligation"})
        return bool(obsolete and evidence_ok and not baseline_errors and qualification_ok and declared_implementation_ok)
    if row["status"] != "VERIFIED_SCOPE":
        return False
    if kind == "gate":
        return evidence_ok and qualification_ok and declared_implementation_ok
    if kind == "syscall" and row.get("entry") in (None, "sys_ni_syscall"):
        return evidence_ok and qualification_ok and declared_implementation_ok
    return evidence_ok and implementation_ok and qualification_ok


def check_source_family_identities(families):
    """Keep all legacy locks and require every additional immutable selection."""
    need(isinstance(families, dict)
         and set(families) == set(FAMILY_IDENTITIES) | set(ADDED_FAMILY_IDENTITIES),
         "source-family inventory keys changed")
    for family, rows in families.items():
        need(isinstance(rows, list), family + " source families must be an array")
        need(all(isinstance(row, dict) and isinstance(row.get("path"), str)
                 and isinstance(row.get("upstream_tree_sha"), str) for row in rows),
             family + " source-family identity missing")
        legacy = ([row for row in rows if row["path"].startswith(family + "/")]
                  if family in FAMILY_IDENTITIES else [])
        added = ([row for row in rows if not row["path"].startswith(family + "/")]
                 if family in FAMILY_IDENTITIES else rows)
        if family in FAMILY_IDENTITIES:
            expected_count, expected_hash = FAMILY_IDENTITIES[family]
            need(len(legacy) == expected_count,
                 family + " original source-family count changed")
            need(all(not any(field in row for field in FAMILY_SELECTION_FIELDS)
                     for row in legacy),
                 family + " original subtree cannot be re-scoped")
            identities = sorted((row["path"], row["upstream_tree_sha"]) for row in legacy)
            need(canonical_sha(identities) == expected_hash,
                 family + " original source-family identities changed")
        expected_count, expected_hash = ADDED_FAMILY_IDENTITIES[family]
        need(len(added) == expected_count,
             family + " added source-family count changed")
        need(all(row.get("selection_kind") in ("SUBTREE", "DIRECT_CHILD_LEAVES")
                 and type(row.get("tracked_leaf_count")) is int
                 and row["tracked_leaf_count"] >= 0
                 and type(row.get("tree_position_count")) is int
                 and row["tree_position_count"] >= 0
                 and isinstance(row.get("leaf_identity_sha256"), str)
                 and re.fullmatch(r"[0-9a-f]{64}", row["leaf_identity_sha256"])
                 for row in added), family + " added source-family selection missing")
        identities = sorted((
            row["path"], row["upstream_tree_sha"], row["selection_kind"],
            row["tracked_leaf_count"], row["tree_position_count"],
            row["leaf_identity_sha256"],
        ) for row in added)
        need(canonical_sha(identities) == expected_hash,
             family + " added source-family identities changed")


def inspect(manifest, root):
    root = root.resolve()
    need(isinstance(manifest, dict), "manifest must be an object")
    need(manifest.get("schema") == SCHEMA, "unexpected coverage schema")
    need(manifest.get("scope") == SCOPE, "full Linux target scope changed")
    baseline = manifest.get("baseline")
    need(isinstance(baseline, dict), "missing baseline")
    need(baseline.get("linux_version") == "7.3.4" and
         baseline.get("linux_commit") == LINUX_SHA, "Linux baseline changed")
    for flag in ("inventory_complete", "full_rewrite_complete"):
        need(type(manifest.get(flag)) is bool, flag + " must be a boolean")

    gates = manifest.get("gates")
    need(isinstance(gates, list), "gates must be an array")
    need(all(isinstance(g, dict) and isinstance(g.get("id"), str) for g in gates),
         "gate identity missing")
    counts = Counter(g["id"] for g in gates)
    need(set(counts) == set(GATE_IDS) and all(n == 1 for n in counts.values()),
         "the fixed 17 gate IDs must each occur exactly once")
    candidate = candidate_sources(root)
    candidate_paths = {entry["path"] for entry in candidate["files"]}
    diagnostics = {"missing_evidence_counts": {"gate": 0, "source": 0, "syscall": 0}, "problems": []}
    receipt_cache = {}
    def ready_row(row, kind):
        return row_ready(root, row, kind=kind, candidate_sha=candidate["sha256"],
                         candidate_paths=candidate_paths, diagnostics=diagnostics, cache=receipt_cache)
    gate_pending = [g["id"] for g in gates if not ready_row(g, "gate")]

    families = manifest.get("source_family_obligations")
    check_source_family_identities(families)
    family_pending = {
        family: sum(not ready_row(row, "source") for row in rows)
        for family, rows in families.items()
    }

    syscalls = manifest.get("x86_64_syscall_table")
    need(isinstance(syscalls, list) and len(syscalls) == SYSCALL_COUNT,
         "x86 syscall table must preserve all 422 baseline rows")
    keys = ("number", "abi", "name", "entry", "extra", "baseline_behavior")
    need(all(isinstance(r, dict) and all(k in r for k in keys) for r in syscalls),
         "syscall identity missing")
    identities = sorted([{k: r[k] for k in keys} for r in syscalls],
                        key=lambda r: (r["number"], r["abi"]))
    need(canonical_sha(identities) == SYSCALL_IDENTITIES, "x86 syscall identities changed")
    syscall_pending = sum(not ready_row(r, "syscall") for r in syscalls)

    non_hia = []
    target_directories_missing = []
    hia_sources = 0
    for dirname in ("src", "arch"):
        directory = root / dirname
        if not directory.is_dir():
            target_directories_missing.append(dirname)
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            need(path.resolve().is_relative_to(root), "target source symlink leaves repository")
            if path.suffix == ".hepta":
                if path.read_bytes().startswith(b"hia-asm.v1 "):
                    hia_sources += 1
                else:
                    non_hia.append(relative + " (missing HIA source header)")
            elif path.suffix.lower() not in NONEXECUTABLE_SUFFIXES:
                non_hia.append(relative)

    flags_pending = [key for key in ("inventory_complete", "full_rewrite_complete")
                     if not manifest[key]]
    candidate_after = candidate_sources(root)
    if candidate_after != candidate:
        candidate["problems"].append({"code": "candidate_changed_during_inspection"})
    ready = not (candidate["problems"] or flags_pending or gate_pending or any(family_pending.values()) or
                 syscall_pending or non_hia or target_directories_missing or not hia_sources)
    return {
        "schema": "heptakernel.closure-check.v1",
        "status": "MANIFEST_READY_FOR_INDEPENDENT_REVIEW" if ready else "HOLD",
        "mechanical_conditions_complete": ready,
        "independently_qualified": False,
        "linux_version": "7.3.4",
        "linux_commit": LINUX_SHA,
        "flags_pending": flags_pending,
        "gate_ids_pending": gate_pending,
        "pending_counts": {"gates": len(gate_pending), "source_families": family_pending,
                           "x86_syscall_rows": syscall_pending},
        "non_hia_target_sources": non_hia,
        "target_directories_missing": target_directories_missing,
        "hia_source_count": hia_sources,
        "candidate_source": {k: v for k, v in candidate.items() if k != "files"},
        "candidate_source_file_count": len(candidate["files"]),
        "evidence_diagnostics": diagnostics,
        "limitation": LIMITATION,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--candidate-only", action="store_true",
                        help="emit the source input inventory and digest; this is not qualification")
    args = parser.parse_args()
    root = args.root.resolve()
    manifest_path = args.manifest or root / "compatibility/coverage.json"
    try:
        if args.candidate_only:
            candidate = candidate_sources(root)
            print(json.dumps(candidate, sort_keys=True))
            return 1 if candidate["problems"] else 0
        manifest = json.loads(manifest_path.read_text())
        report = inspect(manifest, root)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"schema": "heptakernel.closure-check.v1", "status": "INVALID_MANIFEST",
                          "error": str(exc), "independently_qualified": False,
                          "limitation": LIMITATION}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report["mechanical_conditions_complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

