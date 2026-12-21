#!/usr/bin/env python3
"""Read back current small parts and retain exact GitHub blob receipts."""
import hashlib
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent


def load(name):
    return json.loads((ROOT / name).read_text())


def save(name, value):
    data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    path = ROOT / name
    if path.exists():
        assert path.read_bytes() == data, name
    else:
        with path.open("xb") as stream:
            stream.write(data)


def identity(name):
    path = ROOT / name
    raw = path.read_bytes()
    git_sha = subprocess.check_output(["git", "hash-object", "--", str(path)], text=True).strip()
    assert git_sha == hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    return dict(path=str(path), relative_path=name, bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(), git_blob_sha=git_sha)


small = load("archive-small-parts.json")
archive = small["archive"]
assert small["part_count"] == len(small["parts"]) == 18
joined = hashlib.sha256()
total = 0
receipts = []
for index, row in enumerate(small["parts"]):
    assert row["index"] == index and row["offset"] == total
    actual = identity(row["relative_path"])
    assert all(actual[key] == row[key] for key in actual)
    raw = (ROOT / row["relative_path"]).read_bytes()
    joined.update(raw)
    total += len(raw)
    receipt = load(f"github-small-blobs/part{index:03d}.json")
    assert receipt["source"] == row and receipt["verified"] is True
    assert receipt["operation"] == "create_blob_only"
    assert receipt["repository_full_name"] == "TrillionniumFoundation/HeptaKernel"
    assert receipt["response"].get("isError") is False
    assert receipt["response"]["structuredContent"]["sha"] == row["git_blob_sha"]
    receipts.append(receipt)
assert total == archive["bytes"] and joined.hexdigest() == archive["sha256"]
original = identity(archive["filename"])
assert original["bytes"] == total and original["sha256"] == archive["sha256"]
assert load("local-readback.status.json")["exit_code"] == 0
save("github-small-blob-receipts.json", dict(
    schema="heptakernel-github-small-blob-receipts-v1",
    status="ALL_RETURNED_IDENTITIES_VERIFIED", archive=archive,
    part_count=18, receipts=receipts, tree_created=False,
    commit_created=False, ref_updated=False))
save("publication-local-readback.json", dict(
    schema="heptakernel-small-publication-readback-v1", status="PASS",
    archive=archive, parts=18, parts_bytes=total, concatenated_sha256=joined.hexdigest(),
    github_returned_shas_match_local_git_hash_object=True,
    prior_full_archive_verifier_exit_code=0, new_native_runs=0, new_guest_runs=0,
    scope="Local part bytes and original create_blob responses only. Earlier independent full member readback is retained. External tools were verified remotely, not downloaded or re-executed here."))
names = [row["relative_path"] for row in load("source-blob-manifest.json")["files"]
         if not row["relative_path"].startswith("parts/")]
names += ["source-blob-manifest.json", "archive-small-parts.json", "SMALL-PARTS.md",
          "github-small-blob-receipts.json", "publication-local-readback.json",
          "download-receiver-r1.py", "download-receiver-r2.py", "download-small-files.py",
          "local-delivery-driver.py", "download-attempt-r1.json",
          "download-attempt-r1-empty.partial", "download-attempt-r1-empty.jsonl",
          "split-small-parts.py", "finalize-publication.py", "github-blob-part002.json"]
names += [row["relative_path"] for row in small["parts"]]
assert len(names) == len(set(names))
files = [dict(identity(name), github_blob_created_by_child=name.startswith("parts-1m/"))
         for name in names]
save("publication-source-blob-manifest.json", dict(
    schema="heptakernel-current-publication-source-blobs-v1",
    status="READY_FOR_ROOT_PUBLICATION", files=files, archive=archive,
    github_archive_blob_count=18, full_manifest_embedded_only=True,
    full_archive_not_duplicated_in_git=True, original_three_parts_preserved_locally=True,
    github_ref_updated=False,
    scope="Current publication inventory. Original source-blob-manifest.json is unchanged pre-upload history. Entries marked false claim verified local identities only. Root owns tree/commit/ref changes."))
print(json.dumps(dict(status="READY_FOR_ROOT_PUBLICATION", publication_files=len(files),
    parts=[dict(index=row["index"], git_blob_sha=row["git_blob_sha"]) for row in small["parts"]],
    outputs=[identity(name) for name in ("archive-small-parts.json",
        "github-small-blob-receipts.json", "publication-local-readback.json",
        "publication-source-blob-manifest.json", "SMALL-PARTS.md")]), sort_keys=True))
