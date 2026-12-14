#!/usr/bin/env python3
"""Retain exact, already-passing Actions ZIPs in an evidence-only draft release."""
from __future__ import annotations
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

REPOSITORY = "TrillionniumFoundation/HeptaKernel"
REPOSITORY_ID = 1459035565
API_PREFIX = "/repos/" + REPOSITORY
ARCHIVE_TAG = "validation-evidence-2026-12-14-r1"
TARGET = "69ca8b327eb163db7d09ffdca33ffbe85c0bd18e"
MANIFEST_NAME = "heptakernel-validation-archive-20261214-r1.json"
BLOCK = 1024 * 1024

class ArchiveError(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise ArchiveError(reason)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None

OPENER = urllib.request.build_opener(NoRedirect())

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")

def api(path, token, method="GET", value=None, allow_missing=False):
    require(path.startswith(API_PREFIX + "/"), "API path outside this repository")
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": "Bearer " + token,
               "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "HeptaKernel-validation-archive"}
    data = None
    if value is not None:
        data = json_bytes(value)
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request("https://api.github.com" + path,
                                     data=data, headers=headers, method=method)
    try:
        with OPENER.open(request, timeout=60) as response:
            body = response.read(4 * BLOCK + 1)
            require(len(body) <= 4 * BLOCK, "API metadata exceeds bound")
            return json.loads(body)
    except urllib.error.HTTPError as error:
        if error.code == 404 and allow_missing:
            return None
        raise ArchiveError("GitHub API returned HTTP " + str(error.code)) from None

def storage_location(location):
    parsed = urllib.parse.urlsplit(location)
    host = parsed.hostname or ""
    allowed = (host.endswith(".blob.core.windows.net")
               or host.endswith(".githubusercontent.com")
               or host == "githubusercontent.com"
               or host.endswith(".s3.amazonaws.com"))
    require(parsed.scheme == "https" and parsed.port in (None, 443)
            and parsed.username is None and parsed.password is None
            and not parsed.fragment and allowed,
            "Artifact redirect is not an expected HTTPS storage origin")
    return location

def artifact_response(artifact_id, token):
    path = API_PREFIX + "/actions/artifacts/" + str(artifact_id) + "/zip"
    request = urllib.request.Request("https://api.github.com" + path,
        headers={"Accept": "application/vnd.github+json",
                 "Authorization": "Bearer " + token,
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "HeptaKernel-validation-archive"})
    try:
        return OPENER.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        require(error.code in (301, 302, 303, 307, 308),
                "Artifact API did not return an archive or redirect")
        location = storage_location(error.headers.get("Location", ""))
    # Never forward the GitHub credential to the storage redirect.
    for _ in range(4):
        try:
            return OPENER.open(urllib.request.Request(location), timeout=60)
        except urllib.error.HTTPError as error:
            require(error.code in (301, 302, 303, 307, 308),
                    "Artifact storage download failed")
            location = storage_location(error.headers.get("Location", ""))
    raise ArchiveError("Artifact redirect chain exceeds bound")

def validate_manifest(manifest):
    require(manifest["schema"] == "heptakernel.validation-archive.v1",
            "Unknown archive schema")
    require(manifest["repository"] == REPOSITORY
            and manifest["repository_id"] == REPOSITORY_ID,
            "Repository identity mismatch")
    require(manifest["archive_tag"] == ARCHIVE_TAG
            and manifest["target_commit"] == TARGET, "Archive target mismatch")
    require(manifest["draft"] is True and manifest["prerelease"] is True
            and manifest["full_rewrite_complete"] is False
            and manifest["full_linux_acceptance"] == "HOLD", "Archive scope mismatch")
    entries = manifest["artifacts"]
    require(isinstance(entries, list) and len(entries) == 6,
            "Expected exactly six reviewed ZIPs")
    seen = set()
    for entry in entries:
        require(type(entry["artifact_id"]) is int and entry["artifact_id"] > 0
                and type(entry["run_id"]) is int and entry["run_id"] > 0,
                "Invalid artifact or run identity")
        require(re.fullmatch(r"[0-9a-f]{40}", entry["source_commit"]) is not None
                and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is not None,
                "Invalid source or digest")
        require(type(entry["bytes"]) is int and 0 < entry["bytes"] < 2**31,
                "Invalid archive byte length")
        name = entry["asset_name"]
        require(re.fullmatch(r"[A-Za-z0-9._-]+[.]zip", name) is not None
                and name == entry["name"] + ".zip"
                and name not in seen, "Invalid or duplicate asset filename")
        seen.add(name)
    require(sum(entry["bytes"] for entry in entries) == 1115179398,
            "Reviewed archive total changed")
    return entries

def validate_remote(entry, token, observed_runs):
    run_id = entry["run_id"]
    if run_id not in observed_runs:
        observed_runs[run_id] = api(API_PREFIX + "/actions/runs/" + str(run_id), token)
    run = observed_runs[run_id]
    require(run["id"] == run_id and run["head_sha"] == entry["source_commit"]
            and run["repository"]["id"] == REPOSITORY_ID
            and run["head_repository"]["id"] == REPOSITORY_ID
            and run["event"] == "push" and run["status"] == "completed"
            and run["conclusion"] == "success",
            "Original run is not a successful exact-source repository push")
    artifact = api(API_PREFIX + "/actions/artifacts/" + str(entry["artifact_id"]), token)
    origin = artifact["workflow_run"]
    require(artifact["id"] == entry["artifact_id"] and artifact["name"] == entry["name"]
            and artifact["size_in_bytes"] == entry["bytes"]
            and artifact["digest"] == "sha256:" + entry["sha256"]
            and artifact["expired"] is False and origin["id"] == run_id
            and origin["repository_id"] == REPOSITORY_ID
            and origin["head_repository_id"] == REPOSITORY_ID
            and origin["head_sha"] == entry["source_commit"],
            "Original artifact identity changed or expired")
    return artifact

def download_verified(entry, token, directory):
    destination = directory / entry["asset_name"]
    partial = directory / (entry["asset_name"] + ".partial")
    digest = hashlib.sha256()
    size = 0
    with artifact_response(entry["artifact_id"], token) as response:
        require(response.status == 200, "Archive response is not HTTP 200")
        with partial.open("xb") as output:
            while True:
                chunk = response.read(BLOCK)
                if not chunk:
                    break
                size += len(chunk)
                require(size <= entry["bytes"], "Archive exceeds expected size")
                digest.update(chunk)
                output.write(chunk)
    require(size == entry["bytes"] and digest.hexdigest() == entry["sha256"],
            "Downloaded archive bytes do not match the qualified ZIP")
    require(not destination.exists(), "Archive output already exists")
    partial.rename(destination)
    return destination

def find_draft(token, manifest_digest):
    matches = []
    for page in range(1, 11):
        releases = api(API_PREFIX + "/releases?per_page=100&page=" + str(page), token)
        require(isinstance(releases, list), "Release listing is not a list")
        matches.extend(r for r in releases if r["tag_name"] == ARCHIVE_TAG)
        if len(releases) < 100:
            break
    else:
        raise ArchiveError("Release listing exceeds bounded pagination")
    require(len(matches) <= 1, "Multiple releases use the evidence tag")
    tag = api(API_PREFIX + "/git/ref/tags/" + ARCHIVE_TAG, token, allow_missing=True)
    if tag is not None:
        require(tag["object"]["type"] == "commit" and tag["object"]["sha"] == TARGET,
                "Existing evidence tag points to a different object")
    title = "HeptaKernel validation evidence 2026-12-14 r1 (draft)"
    body = ("Evidence archive only. Full Linux acceptance remains HOLD; "
            "full_rewrite_complete=false. This is not a kernel product release.\n\n"
            "Original complete Actions ZIPs are retained without extraction "
            "or execution. Each source run, source commit, byte length and "
            "SHA-256 is pinned in " + MANIFEST_NAME + ".\n\n"
            "Manifest SHA-256: " + manifest_digest + "\n"
            "Reference main commit: " + TARGET + "\n")
    if matches:
        release = matches[0]
    else:
        release = api(API_PREFIX + "/releases", token, "POST", {
            "tag_name": ARCHIVE_TAG, "target_commitish": TARGET, "name": title,
            "body": body, "draft": True, "prerelease": True,
            "generate_release_notes": False})
    require(type(release["id"]) is int and release["id"] > 0
            and release["draft"] is True and release["prerelease"] is True
            and release["published_at"] is None and release["tag_name"] == ARCHIVE_TAG
            and release["target_commitish"] == TARGET
            and release["name"] == title and release["body"] == body,
            "Existing or created release differs from the exact draft scope")
    return release

def verify_asset(asset, name, size, digest):
    require(asset["name"] == name and asset["state"] == "uploaded"
            and asset["size"] == size and asset["digest"] == "sha256:" + digest,
            "Release asset identity differs from verified bytes")

def upload_asset(release, token, path, digest, existing):
    size = path.stat().st_size
    if path.name in existing:
        asset = existing[path.name]
        verify_asset(asset, path.name, size, digest)
        return asset
    endpoint = (API_PREFIX + "/releases/" + str(release["id"])
                + "/assets?" + urllib.parse.urlencode({"name": path.name}))
    connection = http.client.HTTPSConnection("uploads.github.com", timeout=60,
                                            context=ssl.create_default_context())
    try:
        connection.putrequest("POST", endpoint)
        connection.putheader("Authorization", "Bearer " + token)
        connection.putheader("Accept", "application/vnd.github+json")
        connection.putheader("X-GitHub-Api-Version", "2022-11-28")
        connection.putheader("User-Agent", "HeptaKernel-validation-archive")
        connection.putheader("Content-Type", "application/zip"
                             if path.suffix == ".zip" else "application/json")
        connection.putheader("Content-Length", str(size))
        connection.endheaders()
        with path.open("rb") as source:
            while True:
                chunk = source.read(BLOCK)
                if not chunk:
                    break
                connection.send(chunk)
        response = connection.getresponse()
        payload = response.read(4 * BLOCK + 1)
        require(response.status == 201 and len(payload) <= 4 * BLOCK,
                "Release asset upload failed")
        asset = json.loads(payload)
    finally:
        connection.close()
    verify_asset(asset, path.name, size, digest)
    return asset

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and os.environ.get("GITHUB_REF", "").startswith(
                "refs/heads/codex/hia-evidence-archive-"),
            "Archive execution is limited to this repository's evidence push")
    token = os.environ.get("GH_TOKEN", "")
    require(bool(token), "Repository Actions token is unavailable")
    raw_manifest = args.manifest.read_bytes()
    manifest = json.loads(raw_manifest)
    entries = validate_manifest(manifest)
    manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
    args.output.mkdir(parents=True, exist_ok=False)
    observed_runs = {}
    metadata = []
    verified_paths = []
    for entry in entries:
        metadata.append(validate_remote(entry, token, observed_runs))
        verified_paths.append(download_verified(entry, token, args.output))
        print(json.dumps({"artifact_id": entry["artifact_id"],
                          "bytes": entry["bytes"], "sha256": entry["sha256"],
                          "download_verified": True}), flush=True)
    # All original ZIPs must verify before any remote write is attempted.
    manifest_path = args.output / MANIFEST_NAME
    manifest_path.write_bytes(raw_manifest)
    release = find_draft(token, manifest_digest)
    assets = api(API_PREFIX + "/releases/" + str(release["id"])
                 + "/assets?per_page=100", token)
    require(isinstance(assets, list) and len(assets) < 100,
            "Evidence asset listing exceeds scope")
    existing = {asset["name"]: asset for asset in assets}
    expected_names = {entry["asset_name"] for entry in entries} | {MANIFEST_NAME}
    require(len(existing) == len(assets) and set(existing) <= expected_names,
            "Draft contains unrelated or duplicate assets")
    for entry, path in zip(entries, verified_paths):
        upload_asset(release, token, path, entry["sha256"], existing)
    upload_asset(release, token, manifest_path, manifest_digest, existing)
    final_release = api(API_PREFIX + "/releases/" + str(release["id"]), token)
    require(final_release["id"] == release["id"]
            and final_release["draft"] is True and final_release["prerelease"] is True
            and final_release["published_at"] is None
            and final_release["tag_name"] == ARCHIVE_TAG
            and final_release["name"] == release["name"]
            and final_release["target_commitish"] == TARGET
            and final_release["body"] == release["body"],
            "Evidence release scope changed during upload")
    final_assets = api(API_PREFIX + "/releases/" + str(release["id"])
                       + "/assets?per_page=100", token)
    require(len(final_assets) == len(expected_names)
            and {a["name"] for a in final_assets} == expected_names,
            "Final evidence asset inventory differs")
    expected = {e["asset_name"]: (e["bytes"], e["sha256"]) for e in entries}
    expected[MANIFEST_NAME] = (len(raw_manifest), manifest_digest)
    for asset in final_assets:
        verify_asset(asset, asset["name"], *expected[asset["name"]])
    receipt = {"schema": "heptakernel.validation-archive-receipt.v1",
               "status": "PASS", "draft": True, "published": False,
               "repository": REPOSITORY, "target_commit": TARGET,
               "archive_tag": ARCHIVE_TAG, "release_id": release["id"],
               "release_url": final_release["html_url"],
               "manifest_sha256": manifest_digest,
               "archive_workflow_commit": os.environ.get("GITHUB_SHA"),
               "archive_workflow_run": os.environ.get("GITHUB_RUN_ID"),
               "zip_count": len(entries),
               "total_original_zip_bytes": sum(e["bytes"] for e in entries),
               "downloaded_originals_verified": True,
               "uploaded_assets_verified": True,
               "archives_extracted": False, "native_code_executions": 0,
               "full_linux_acceptance": "HOLD", "full_rewrite_complete": False,
               "assets": final_assets, "original_artifacts": metadata}
    (args.output / "receipt.json").write_bytes(json_bytes(receipt))
    print(json.dumps(receipt, sort_keys=True), flush=True)

if __name__ == "__main__":
    try:
        main()
    except ArchiveError as error:
        print("ARCHIVE HOLD: " + str(error), file=sys.stderr)
        raise SystemExit(1)
    except Exception as error:
        # Do not disclose request URLs, credentials or signed storage locations.
        print("ARCHIVE HOLD: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
