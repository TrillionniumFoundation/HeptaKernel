#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls against shrinking or falsely closing the Linux ledger."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("heptakernel_closure", ROOT / "tools/check_closure.py")
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)


def all_rows(data):
    yield from (("gate", row) for row in data["gates"])
    for rows in data["source_family_obligations"].values():
        yield from (("source", row) for row in rows)
    yield from (("syscall", row) for row in data["x86_64_syscall_table"])


def write_receipt(root, data, receipt):
    path = root / "validation/qualification.json"
    path.write_text(json.dumps(receipt, sort_keys=True) + "\n")
    reference = {"path": "validation/qualification.json",
                 "sha256": closure.hashlib.sha256(path.read_bytes()).hexdigest()}
    for _, row in all_rows(data):
        row["qualification"] = reference.copy()


def bind_fixture(root, data):
    bindings = []
    for kind, row in all_rows(data):
        binding = {"kind": kind, "id": closure.obligation_id(row, kind),
                   "status": row["status"], "implementation_paths": row["implementation_paths"],
                   "evidence": row["evidence"], "declaration_sha256": closure.declaration_sha(row)}
        if "baseline_evidence" in row:
            binding["baseline_evidence"] = row["baseline_evidence"]
        bindings.append(binding)
    receipt = {"schema": closure.QUALIFICATION_SCHEMA, "status": "PASS",
               "candidate_sha256": closure.candidate_sources(root)["sha256"],
               "obligations": bindings}
    write_receipt(root, data, receipt)
    return receipt


def candidate_controls(baseline):
    """Synthetic files exercise the aggregator, never claim kernel execution."""
    controls = 0
    with tempfile.TemporaryDirectory(prefix="heptakernel-closure-") as temporary:
        root = Path(temporary).resolve()
        files = {".gitignore": "/build/\n", "Makefile": "all:\n\ttrue\n",
                 "src/mock.hepta": "hia-asm.v1 synthetic-aggregator-fixture\n",
                 "arch/marker.json": "{}\n", "tools/producer.py": "# synthetic source\n",
                 "tests/oracle.py": "# synthetic observer\n",
                 "docs/patches/mock.patch": "--- source\n+++ source\n@@ -1 +1 @@\n-old\n+new\n",
                 "compatibility/hia-lock.json": "{}\n",
                 ".github/workflows/verify.yml": "name: synthetic\n"}
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
        (root / "validation").mkdir()
        raw = root / "validation/raw.txt"
        raw.write_text("Synthetic aggregator fixture; no kernel execution.\n")
        evidence = {"path": "validation/raw.txt", "sha256": closure.hashlib.sha256(raw.read_bytes()).hexdigest()}
        data = copy.deepcopy(baseline)
        data.update(inventory_complete=True, full_rewrite_complete=True)
        for _, row in all_rows(data):
            row.update(status="VERIFIED_SCOPE", evidence=[evidence.copy()],
                       implementation_paths=["src/mock.hepta"])
            row.pop("qualification", None)
            row.pop("baseline_evidence", None)
        legacy = closure.inspect(data, root)
        assert legacy["status"] == "HOLD"
        assert any(p["code"] == "qualification_missing" for p in legacy["evidence_diagnostics"]["problems"])
        controls += 1
        receipt = bind_fixture(root, data)
        valid = closure.inspect(data, root)
        assert valid["status"] == "MANIFEST_READY_FOR_INDEPENDENT_REVIEW", valid
        assert valid["independently_qualified"] is False
        digest = valid["candidate_source"]["sha256"]
        inventory = closure.candidate_sources(root)
        assert inventory["schema"] == "heptakernel.candidate-source.v2"
        assert "docs/patches/mock.patch" in {row["path"] for row in inventory["files"]}

        def held(candidate=data, code=None, source_code=None):
            nonlocal controls
            report = closure.inspect(candidate, root)
            assert report["status"] == "HOLD", (code, source_code)
            if code:
                assert any(p["code"] == code for p in report["evidence_diagnostics"]["problems"]), (code, report)
            if source_code:
                assert any(p["code"] == source_code for p in report["candidate_source"]["problems"]), (source_code, report)
            controls += 1
            return report

        # Actual checkout bytes, not old index blobs, define the candidate.
        for name in ("src/mock.hepta", "tools/producer.py", "tests/oracle.py", "Makefile",
                     "compatibility/hia-lock.json", ".github/workflows/verify.yml",
                     "docs/patches/mock.patch"):
            path = root / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            held(code="qualification_candidate_mismatch")
            path.write_bytes(original)
        new = root / "src/new.hepta"
        new.write_text("hia-asm.v1 new-untracked-input\n")
        held(code="qualification_candidate_mismatch")
        new.unlink()
        producer = root / "tools/producer.py"
        old_mode = producer.stat().st_mode
        producer.chmod(old_mode | 0o111)
        held(code="qualification_candidate_mismatch")
        producer.chmod(old_mode)
        original = producer.read_bytes()
        producer.unlink()
        held(source_code="candidate_input_unreadable")
        producer.write_bytes(original)
        link = root / "tools/foreign.py"
        link.symlink_to("/dev/null")
        held(source_code="candidate_symlink_unsupported")
        link.unlink()

        # Generated outputs and evidence are excluded from the source digest;
        # their expected hashes still control evidence readiness.
        (root / "build").mkdir()
        (root / "build/output.bin").write_bytes(b"generated output")
        (root / "docs").mkdir(exist_ok=True)
        (root / "docs/note.md").write_text("Documentation is not an execution input.\n")
        assert closure.candidate_sources(root)["sha256"] == digest
        raw_original = raw.read_bytes()
        raw.write_bytes(raw_original + b"tampered")
        mismatch = held(code="evidence_hash_mismatch")
        assert mismatch["candidate_source"]["sha256"] == digest
        raw.unlink()
        held(code="evidence_missing_or_empty")
        raw.write_bytes(raw_original)

        # A v1 receipt omitted the build patch. Keep that old identity intact
        # and require a new v2 source qualification instead of reissuing it.
        legacy_receipt = copy.deepcopy(receipt)
        legacy_receipt["candidate_sha256"] = closure.canonical_sha({
            "schema": "heptakernel.candidate-source.v1",
            "files": [row for row in inventory["files"]
                      if not row["path"].startswith("docs/patches/")],
        })
        write_receipt(root, data, legacy_receipt)
        held(code="qualification_candidate_mismatch")
        write_receipt(root, data, receipt)

        for mutation, code in (
            (lambda r: r.update(candidate_sha256="0" * 64), "qualification_candidate_mismatch"),
            (lambda r: r.update(status="FAIL"), "qualification_not_pass"),
            (lambda r: r.update(schema="unbound-legacy-report"), "qualification_schema_invalid"),
            (lambda r: r["obligations"].pop(0), "qualification_obligation_not_unique"),
            (lambda r: r["obligations"].append(copy.deepcopy(r["obligations"][0])), "qualification_obligation_not_unique"),
            (lambda r: r["obligations"][0].update(implementation_paths=[]), "qualification_obligation_mismatch"),
            (lambda r: r["obligations"][0].update(evidence=[]), "qualification_obligation_mismatch"),
        ):
            changed = copy.deepcopy(receipt)
            mutation(changed)
            write_receipt(root, data, changed)
            held(code=code)
        write_receipt(root, data, receipt)
        changed_requirement = copy.deepcopy(data)
        changed_requirement["gates"][0]["acceptance"] = "A weaker requirement after execution"
        held(changed_requirement, code="qualification_obligation_mismatch")
        (root / "validation/qualification.json").write_text("{}\n")
        held(code="evidence_hash_mismatch")
        write_receipt(root, data, receipt)

        # An envelope cannot bless unhashed evidence, an excluded implementation
        # or a not-applicable claim about a supported baseline obligation.
        unhashed = copy.deepcopy(data)
        unhashed["gates"][0]["evidence"] = ["validation/raw.txt"]
        bind_fixture(root, unhashed)
        held(unhashed, code="evidence_hash_missing")
        excluded = copy.deepcopy(data)
        excluded["source_family_obligations"]["arch"][0]["implementation_paths"] = ["validation/raw.txt"]
        bind_fixture(root, excluded)
        held(excluded, code="implementation_outside_candidate")
        unsupported_na = copy.deepcopy(data)
        unsupported_na["gates"][0].update(status="NOT_APPLICABLE_WITH_EVIDENCE", baseline_evidence=[evidence.copy()])
        bind_fixture(root, unsupported_na)
        held(unsupported_na, code="not_applicable_for_supported_obligation")
        write_receipt(root, data, receipt)

        before = closure.candidate_sources(root)
        after = copy.deepcopy(before)
        after["sha256"] = "0" * 64
        with patch.object(closure, "candidate_sources", side_effect=[before, after]):
            held(source_code="candidate_changed_during_inspection")
        (root / ".git").rename(root / ".git-hidden")
        held(source_code="candidate_repository_root_unavailable")
    return controls


def main():
    baseline = json.loads((ROOT / "compatibility/coverage.json").read_text())
    mutations = {
        "changed schema": lambda d: d.update(schema="other"),
        "narrowed target": lambda d: d.update(scope="x86 only"),
        "changed baseline": lambda d: d["baseline"].update(linux_commit="0" * 40),
        "removed gate": lambda d: d["gates"].pop(),
        "duplicated gate": lambda d: d["gates"].append(copy.deepcopy(d["gates"][0])),
        "removed source family": lambda d: d["source_family_obligations"]["arch"].pop(),
        "changed source identity": lambda d: d["source_family_obligations"]["arch"][0].update(
            upstream_tree_sha="0" * 40),
        "removed syscall": lambda d: d["x86_64_syscall_table"].pop(),
        "changed syscall identity": lambda d: d["x86_64_syscall_table"][0].update(number=999999),
        "non-boolean closure flag": lambda d: d.update(full_rewrite_complete="true"),
        "invalid status": lambda d: d["gates"][0].update(status="PASS"),
        "external evidence path": lambda d: d["gates"][0].update(evidence=["../external.json"]),
    }
    for name, mutate in mutations.items():
        data = copy.deepcopy(baseline)
        mutate(data)
        try:
            closure.inspect(data, ROOT)
        except closure.ManifestError:
            pass
        else:
            raise AssertionError("invalid manifest accepted: " + name)
    false_claim = copy.deepcopy(baseline)
    false_claim.update(inventory_complete=True, full_rewrite_complete=True)
    for gate in false_claim["gates"]:
        gate.update(status="NOT_IMPLEMENTED", evidence=[])
    assert closure.inspect(false_claim, ROOT)["status"] == "HOLD"
    candidate_count = candidate_controls(baseline)
    print(json.dumps({
        "schema": "heptakernel.closure-negative-controls.v1",
        "status": "PASS",
        "malformed_manifests_rejected": len(mutations),
        "false_completion_claims_held": 1,
        "candidate_binding_controls": candidate_count,
        "whole_kernel_qualified": False,
    }, sort_keys=True))


if __name__ == "__main__":
    main()

