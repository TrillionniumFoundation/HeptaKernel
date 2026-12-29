# Native range CLOEXEC / real exec evidence

This directory contains one fresh ai395 campaign and its independent saved-byte
replay. Both passed. No inaccessible cloud run is included.

- Campaign durable job: 1a2bfc9555a-49c7-1071e (exit 0).
- Saved replay durable job: 1a2bfcec226-49c7-1081d (exit 0).
- Host working root: /home/qq/heptakernel-b6dee9659703.
- Run root: /home/qq/heptakernel-b6dee9659703/close-range-r1.
- Checkout HEAD observed at packaging: 88be39fad9d1e21a37185c480d8f904d6545804e.
- Frozen input closure: 189 files.
- Archive: close-range-r1.tar.xz, 10386672 bytes.
- Archive SHA256: 1926c4191ab975d444553afd3d226cf9b00bb0f92312e9e7d9556781ffaf58da.
- Archived files: 6149; original total bytes: 181008858.

report.json is the unchanged complete campaign report. saved-replay.json is the
successful fresh replay receipt with eight detected report controls.
manifest.json binds every archive member by size and SHA256. receipt.json binds
these files and records the aggregate counts.

The archive preserves the complete run directory: frozen copied sources,
compiled objects, linked ELF/image bytes, guest ELF fixtures, independent model
histories, complete raw capture streams, serial output, traces, process argv,
original/derived fixture bytes and reports. Absolute paths in original reports
are retained. External execution-tool identities are recorded, not bundled.

For strict replay on the recorded host, use the repository reader with
--report /home/qq/heptakernel-b6dee9659703/close-range-r1/report.json --output /fresh/replay.json --controls.
After extracting elsewhere, byte-for-byte transport verification can use
manifest.json; strict semantic replay also requires restoring the recorded
artifact paths and tool identities. A fresh native campaign is independently
reproducible with the documented compiler and QEMU arguments.

There are 12 positive guests and 4 compiled incorrect-graph control guests.
Positive counts are 846 raw captures, 834 selected returns, 36 successful exec
publications, 36 native range calls and 34 new-path failed execs. The host Linux
same-byte ELF reference is separate and is not the pinned Linux tree.
Saved replay runs no new guests, compilers or subject calls.

The candidate remains bounded and opt-in. Default runtime adoption is false,
all-target-HIA is false, and full Linux acceptance remains HOLD.
