# SPDX-License-Identifier: GPL-2.0-only
"""CPL3 observer; only numerically refused inputs may reach privileged code."""
import ctypes
import json
from pathlib import Path
import sys

MASK = (1 << 64) - 1

def admitted(values):
    cap, low, top = values
    return (all(0 <= v <= MASK for v in values)
            and not ((cap | low | top) & 15)
            and low > 0 and top <= (1 << 30)
            and top - low == 16384 and cap == top - 208)

library = ctypes.CDLL(sys.argv[1])
fn = library.native_disk_init_fault_controls
fn.argtypes = [ctypes.c_uint64] * 3
fn.restype = ctypes.c_uint64
fixture = json.loads(Path(sys.argv[2]).read_text())
observed = []
for row in fixture["cases"]:
    args = [int(word) for word in row["input"]["arguments"]]
    if admitted(args):
        continue
    value = fn(*args)
    observed.append({"id": row["id"], "arguments": list(map(str, args)),
                     "return_u64": str(value)})
    if value != MASK - 21:
        raise SystemExit("wrong numeric refusal: " + row["id"])
if len(observed) != 125:
    raise SystemExit("review changed refusal fixture domain")
# A real mapped output buffer must also remain byte-identical on refusal.
buffer = ctypes.create_string_buffer(bytes([0xA5]) * (16384 + 32))
base = (ctypes.addressof(buffer) + 15) & ~15
top, cap = base + 16384 + 16, base + 16384 - 208
if admitted([cap, base, top]):
    raise SystemExit("mapped refusal unexpectedly admitted; do not execute CR reads in CPL3")
before = bytes(buffer)
value = fn(cap, base, top)
if value != MASK - 21 or bytes(buffer) != before:
    raise SystemExit("mapped-refusal buffer changed")
print(json.dumps({"status": "PASS", "fixture_refusal_calls": len(observed),
                  "mapped_refusal_calls": 1, "native_calls": len(observed) + 1,
                  "observations": observed, "mapped_refusal_return": str(value),
                  "mapped_buffer_unchanged": True}, sort_keys=True))
