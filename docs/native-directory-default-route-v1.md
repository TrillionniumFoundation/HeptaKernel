# Directory default-off syscall route candidate v1

The existing production callback dispatcher and the qualified direct CPL3
directory fixture are unchanged. The separate generated assembly candidate
is not a Make/default image input. Its enable word is statically zero and
has no writer in this revision. It does not claim a production route switch.

The HIA selector accepts precisely the original 160-byte CapturedFrame,
and a full-width boolean owner enable word. Disabled or low-32-bit syscall
other than 217 returns legacy route 0. Enabled and number 217 returns
whole-call route 1. Bad frame length/enable returns full-width -EINVAL.
The selector neither normalizes the high RAX word nor modifies the frame.

The candidate preserves the OBSERVE, legacy FrameBridge and dispatch finish
paths. Only on explicit route 1 does it acquire/check the 327-page lease,
copy the raw Capture record to the appended sibling context, invoke the
six-word source dispatcher against the original disk, recheck/release the
lease, publish Capture, and use the original callback finish. Any nonzero
selected operation status fails closed, never silently dispatches twice.
The unchanged original context is 122880 bytes; an adjacent 160-byte sibling
extends the new context to 123040 bytes. The physical owner span remains
1336192 bytes at 0x620000.

## Reproducible current scope

Use `tools/author_directory_default_route_v1.py` to reproduce the new
assembly from the exact original boot source. Run
`tests/test_directory_default_route_v1.py` with the pinned disjoint and
kernel native compilers and the exact linked whole-call dispatcher object
from the independent CPL3 validation, in a new output directory.

Real verification: 2+2 identical native ET_REL compiler executions,
10,310 actual native selector calls (10,270 normals, 40 refusals), complete
raw frame and both guards preserved, actual assembler and relocatable
link with original lease and dispatcher objects, ordered six call sites,
five fail-closed status edges, unchanged legacy bridge/finish, adjacent raw
frame sibling, disjoint config/state, default-zero no-writer gate.
This is not a complete boot link, actual privileged lease invocation,
physical claim/activation, or a guest run. Those gates stay HOLD; no
controlled synthetic boot record will be promoted to physical provenance.
