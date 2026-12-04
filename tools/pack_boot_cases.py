#!/usr/bin/env python3
"""Pack independent requests and expected results; never generate HIA source."""
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

source, output = map(Path, sys.argv[1:])
data = json.loads(source.read_text())
if data["schema"] != "heptakernel.boot-cases.v1" or not data["cases"]:
    raise SystemExit("invalid boot fixtures")
chunks = []
for case in data["cases"]:
    if len(case["request"]) != 4 or len(case["expected"]) != 2:
        raise SystemExit("invalid boot case: " + case["name"])
    chunks.append(struct.pack("<6Q", *case["request"], *case["expected"]))
payload = b"".join(chunks)
if not output.is_file() or output.read_bytes() != payload:
    # Independent guest builders may request the same immutable fixture while
    # parallel make jobs assemble .incbin users. Publish complete bytes at once.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
