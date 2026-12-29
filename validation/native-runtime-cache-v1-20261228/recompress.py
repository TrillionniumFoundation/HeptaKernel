#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Losslessly recompress the retained tar stream with a larger XZ dictionary."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
source = HERE / "raw-evidence.tar.xz"
target = HERE / "raw-evidence-compact.tar.xz"
if target.exists():
    raise SystemExit("Refusing to replace an existing archive")
def identity(path):
    digest = hashlib.sha256(); size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk); size += len(chunk)
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest())
available = 0
for line in Path("/proc/meminfo").read_text().splitlines():
    if line.startswith("MemAvailable:"):
        available = int(line.split()[1]) * 1024
dictionary = (128 if available >= 3 * 1024**3 else 64 if available >= 2 * 1024**3 else 32) * 1024**2
receipt = dict(status="RUNNING", source=identity(source), source_script=identity(Path(__file__)),
               dictionary_bytes=dictionary, started_unix=time.time(), new_subject_executions=0)
(HERE / "recompression.json").write_text(json.dumps(receipt, indent=2) + "\n")
before = hashlib.sha256(); size = 0
with lzma.open(source, "rb") as reader, lzma.open(target, "wb",
        filters=[dict(id=lzma.FILTER_LZMA2, preset=9, dict_size=dictionary)]) as writer:
    while chunk := reader.read(1024 * 1024):
        before.update(chunk); size += len(chunk); writer.write(chunk)
after = hashlib.sha256(); after_size = 0
with lzma.open(target, "rb") as reader:
    while chunk := reader.read(1024 * 1024):
        after.update(chunk); after_size += len(chunk)
if (size, before.hexdigest()) != (after_size, after.hexdigest()):
    raise SystemExit("Uncompressed original tar stream changed")
if identity(source) != receipt["source"]:
    raise SystemExit("Original archive changed during recompression")
command = [sys.executable, "-I", "-S", "-B", str(HERE / "capture.py"), "--verify", str(target)]
with (HERE / "compact-verification.stdout").open("wb") as out, (HERE / "compact-verification.stderr").open("wb") as err:
    result = subprocess.run(command, stdout=out, stderr=err)
receipt.update(status="PASS" if result.returncode == 0 else "FAIL", target=identity(target),
               uncompressed_bytes=size, uncompressed_sha256=before.hexdigest(),
               full_original_tar_stream_preserved=True, verification_argv=command,
               verification_exit_code=result.returncode, finished_unix=time.time())
(HERE / "recompression.json").write_text(json.dumps(receipt, indent=2) + "\n")
print(json.dumps(receipt), flush=True)
raise SystemExit(result.returncode)
