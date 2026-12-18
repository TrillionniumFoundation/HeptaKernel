#!/usr/bin/env python3
"""Stage immutable source-only CI evidence; never execute project/archive code."""
from pathlib import Path
import hashlib, json, re, stat, zipfile

ROOT = Path("/workspace/scratch/284970d60e09")
PUB = ROOT / "publication153"
PREFIX = "validation/wait-family-source-only-ci-20261217/run50275290082"
DEST = PUB / "files" / PREFIX
ORIGINAL = ROOT / "source-ci-observation134/run-50275290082"
ZIP_NAME = "hia-waitid-wait4-source-only-50275290082-1.zip"

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def fresh_write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    if path.read_bytes() != raw:
        raise AssertionError("write readback differs: " + path.name)

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

if not DEST.is_dir():
    raise AssertionError("initial public metadata was not staged")
copies = [
    ZIP_NAME, "run-poll21-original.json", "jobs-poll21-original.json",
    "clock-poll21-original.json", "terminal-artifacts-original.json",
    "zip-download-readback.json", "artifact-audit-revision3.json",
    "artifact-audit-revision3.stdout", "artifact-audit-revision3.stderr",
    "artifact-audit-revision3.exit",
]
copied = {}
for name in copies:
    raw = (ORIGINAL / name).read_bytes()
    fresh_write(DEST / name, raw)
    copied[name] = {"source_path": str(ORIGINAL / name), **identity(raw)}
auditor = ROOT / "source-ci-observation134/audit-source-only-artifact-revision3.py"
raw = auditor.read_bytes()
assert identity(raw)["sha256"] == "c3126fcf83598e775cb518c02a8b7048c5f1e0cdddc6b6194245381bc152fdf0"
fresh_write(DEST / auditor.name, raw)
copied[auditor.name] = {"source_path": str(auditor), **identity(raw)}
assert (DEST / "artifact-audit-revision3.exit").read_bytes() == b"0\n"
assert (DEST / "artifact-audit-revision3.stderr").read_bytes() == b""
audit = json.loads((DEST / "artifact-audit-revision3.json").read_bytes())
assert audit["status"] == "SOURCE_ONLY_CI_ARTIFACT_PASS"
assert identity((DEST / ZIP_NAME).read_bytes()) == {
    "bytes": 4008183,
    "sha256": "4e3e594b75874b5205d92317f6e0330614cef9a2287170ea38d4f0c14a679722",
    "git_blob": "f48e9f20aa9732b384c366dfc6490baa354b3bed",
}

membership = {"schema": "heptakernel.source-only-ci-retained-membership.v1",
              "run_id": 50275290082, "status": "PASS", "project_imports": 0,
              "project_controller_runs": 0, "HIA_compiler_invocations": 0,
              "C_compiler_invocations": 0, "native_component_entries": 0, "sets": {}}
with zipfile.ZipFile(DEST / ZIP_NAME) as archive:
    names = {x.filename for x in archive.infolist() if not x.is_dir()}
    assert len(names) == 658
    snapshot = json.loads(archive.read("source-snapshot-manifest.json"))
    for label, prefix, mapping in [
        ("complete_source_snapshot", "source-snapshot/", snapshot),
        *[(name, name + "/prepared/inputs/",
           json.loads(archive.read(name + "/prepared/report.json"))["source_inputs"])
          for name in ("composition", "wait4")],
    ]:
        assert isinstance(mapping, dict)
        expected = {prefix + key for key in mapping}
        actual = {name for name in names if name.startswith(prefix)}
        assert actual == expected, label + " membership differs"
        membership["sets"][label] = {
            "exact_membership": True, "file_count": len(actual),
            "no_unlisted_extra_files": True, "no_missing_declared_files": True,
            "members": sorted(actual)}
    membership["ZIP_regular_file_count"] = len(names)
fresh_write(DEST / "retained-file-membership-check.json", json_bytes(membership))

readme = """# Source-only CI run 50275290082: retained original evidence

The GitHub push run for owner commit 3a9af4d5ed982ade97bd76bcbaecd7f2c4b42c91
(tree cdbb4b4867323a98c01538ba9f88a7fba7495528), attempt 1, completed successfully.
The original API run, job, and artifact responses and the exact downloaded artifact
ZIP are retained here. Job 155067536966 executed the source-controller step from
2026-12-18T11:21:53Z to 2026-12-18T11:22:08Z; its upload completed successfully.

## Observed source acceptance

| Component | Actual source files | Required tools | verify_inputs wall seconds |
| --- | ---: | ---: | --- |
| Composition | 202 | 58 | 0.211622334 / 0.212299290 / 0.211283632 |
| Wait4 original baseline | 189 | 56 | 0.953295099 / 0.938304583 / 0.943798427 |

Each component completed one prepare call and three complete current/saved input
verification calls. Complete source bytes and both critical Python AST identities
were checked. The original prepared reports remained byte-identical. Both component
paths had a recorded peak process RSS of 64,618,496 bytes. Timing observations belong
to this CI environment and do not qualify a local execution budget.

The 1,826 composition and 888 wait4 case inventories, plus 994 and 1,680 comparator
rejections, are source/model observations. Recorded HIA compiler, C compiler, and
project native component entry counts are all zero. Runtime and host qualification
remain false; full Linux acceptance remains HOLD. The five wait4 source-order
lexical fixtures are retained and were independently reconstructed by the passive
artifact audit; they are not native execution probes.

## Independent passive artifact audit

The original 4,008,183-byte ZIP has SHA-256
4e3e594b75874b5205d92317f6e0330614cef9a2287170ea38d4f0c14a679722.
All 658 retained files (15,830,599 uncompressed bytes) were hashed. The audit binds
214 complete source snapshots, all declared current/saved source inputs, controller
and workflow Git objects, every pinned source, the complete 8,548-leaf Git tree,
source preservation before/after, original Git metadata, all six timing records,
the artifact inventory, and the terminal receipt. A supplementary exact-membership
check also confirms there are no additional or missing files in the retained
source-snapshot and component prepared-input subtrees.

artifact-audit-revision3.json is the full audit. The auditor source, exact invocation,
stdout, stderr, exit record, and original tool return are retained. The local auditor
performed no project imports, controller calls, HIA/C compilation, or native component
calls. The original ZIP contains the controller's raw stdout/stderr and source records.

## Scope and separation

This package belongs only to run 50275290082. Runs 50281576052, 50279379035, and
50282283960 are independent and their outcomes are not substituted here. Local source
run 138 is also separate. The previous local formatter UNKNOWN result remains
unresolved by this CI observation. Private signed-download material is excluded from
this public evidence package.

This is a prepared validation-only publication package. Creation of this package
does not create a Git commit, update a ref, start CI, or rerun any job.
"""
fresh_write(DEST / "README.md", readme.encode())
fresh_write(DEST / "package-checker.py", Path(__file__).read_bytes())

private = ORIGINAL / "artifact-download-receipt.PRIVATE.json"
assert stat.S_IMODE(private.stat().st_mode) == 0o600
private_text = private.read_text()
private_data = json.loads(private_text)
def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from strings(child)
needles = set()
for value in strings(private_data):
    for url in re.findall(r"https://[^\s\"'<>]+", value):
        if "oaiusercontent.com" in url and "?" in url:
            needles.add(url.encode())
assert needles, "private signed URL was not located for exact exclusion check"

def public_scan():
    scanned = []
    for path in sorted(DEST.rglob("*")):
        if not path.is_file():
            continue
        assert not path.is_symlink()
        assert "PRIVATE" not in path.name
        raw = path.read_bytes()
        assert not any(needle in raw for needle in needles), "private URL in public file"
        if path.suffix == ".zip":
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist():
                    assert not any(needle in archive.read(member) for needle in needles), "private URL in ZIP member"
        scanned.append(str(path.relative_to(DEST)))
    return scanned

scanned = public_scan()
checks = {
    "schema": "heptakernel.source-only-ci-publication-staging-check.v1",
    "status": "PASS", "run_id": 50275290082,
    "exact_original_copies": copied, "private_receipt_mode": "0600",
    "private_receipt_excluded": True, "exact_private_signed_URL_not_present": True,
    "public_regular_files_scanned_before_this_receipt": scanned,
    "ZIP_members_scanned_for_private_signed_URL": 658,
    "project_imports": 0, "project_controller_runs": 0,
    "HIA_compiler_invocations": 0, "C_compiler_invocations": 0, "native_component_entries": 0,
    "Git_mutations": 0, "CI_starts": 0, "CI_reruns": 0,
}
fresh_write(DEST / "publication-staging-check.json", json_bytes(checks))
all_public = public_scan()
entries = []
for path in sorted(DEST.rglob("*")):
    if path.is_file():
        raw = path.read_bytes()
        repo_path = PREFIX + "/" + str(path.relative_to(DEST))
        entries.append({"path": repo_path, "local_path": str(path), "mode": "100644",
                        "type": "blob", "encoding": "base64" if path.suffix == ".zip" else "utf-8",
                        **identity(raw)})
manifest = {"schema": "heptakernel.validation-only-upload-manifest.v1",
            "status": "PREPARED_NOT_PUBLISHED", "repository": "TrillionniumFoundation/HeptaKernel",
            "allowed_repository_prefix": PREFIX + "/", "Git_mutations": 0,
            "source_run_id": 50275290082,
            "source_run_head": "3a9af4d5ed982ade97bd76bcbaecd7f2c4b42c91",
            "current_owner_base_not_claimed": True,
            "intended_changes": "new validation evidence paths only",
            "private_signed_download_material_excluded": True,
            "file_count": len(entries), "total_file_bytes": sum(x["bytes"] for x in entries),
            "entries": entries}
manifest_path = PUB / "upload-manifest.json"
fresh_write(manifest_path, json_bytes(manifest))
reloaded = json.loads(manifest_path.read_bytes())
assert reloaded == manifest
assert len(all_public) == len(entries)
for entry in entries:
    assert identity(Path(entry["local_path"]).read_bytes()) == {k: entry[k] for k in ("bytes", "sha256", "git_blob")}
print(json.dumps({"status": "PASS", "manifest": str(manifest_path),
                  "manifest_identity": identity(manifest_path.read_bytes()),
                  "file_count": len(entries), "total_file_bytes": manifest["total_file_bytes"],
                  "exact_copied_original_files": len(copied),
                  "membership_counts": {k:v["file_count"] for k,v in membership["sets"].items()},
                  "private_signed_download_material_excluded": True,
                  "Git_mutations": 0, "CI_starts": 0, "CI_reruns": 0}))
