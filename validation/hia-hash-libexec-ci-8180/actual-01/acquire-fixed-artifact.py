#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Fresh read-only acquisition of one fixed GitHub Actions artifact, as data.
import hashlib
import json
import os
import pathlib
import signal
import sys
import urllib.parse
import urllib.request

DEST = pathlib.Path("/workspace/scratch/8180d1087e74/source-review-02/hash-original-success-review-k-01")
COMPONENT = sys.argv[1]
PINS = {
    "integer": (17290140216, 2213339, "8f5c43e40ffd1d8280bb7b30cfbc07e07452112339693fbf67aee761c4f14256"),
    "byte": (17290260409, 2330525, "77191af68afab8ad4a2956bfa1f0098fc85d99adc0db51cd0958e40cd208f421"),
}
ARTIFACT_ID, EXPECTED_BYTES, EXPECTED_SHA256 = PINS[COMPONENT]

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 35.0)
    # The temporary capability URL is supplied by the authorized download tool.
    # It is never retained in output, report, or source.
    url = sys.stdin.readline(16384).rstrip("\n")
    parsed = urllib.parse.urlsplit(url)
    assert parsed.scheme == "https" and parsed.hostname and parsed.username is None and parsed.password is None
    assert parsed.port in (None, 443)
    request = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(request, timeout=25) as response:
        assert response.status == 200
        assert urllib.parse.urlsplit(response.geturl()).scheme == "https"
        raw = response.read(EXPECTED_BYTES + 1)
    observed = identity(raw)
    assert len(raw) == EXPECTED_BYTES and observed["sha256"] == EXPECTED_SHA256
    os.chmod(DEST, 0o700)
    output = DEST / (COMPONENT + "-original-artifact.zip")
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert output.read_bytes() == raw
    assert output.stat().st_mode & 0o777 == 0o600
    print(json.dumps({"status": "FIXED_ORIGINAL_ZIP_WHOLE_IDENTITY_VERIFIED",
                      "artifact_id": ARTIFACT_ID, "run_id": 50430077468, "component": COMPONENT,
                      "tool": "github_download_workflow_artifact",
                      "HTTP_status": 200, "file": observed,
                      "whole_saved_file_readback": True, "saved_mode": "0600",
                      "archive_members_opened": 0, "original_subjects_executed": 0},
                     sort_keys=True))

try:
    main()
except Exception as error:
    # Do not echo a temporary credential-bearing URL in exception text.
    print(json.dumps({"status": "ACQUISITION_FAILED", "error_type": type(error).__name__}), file=sys.stderr)
    raise SystemExit(1)
