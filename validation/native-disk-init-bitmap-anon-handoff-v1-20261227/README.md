# Executed bitmap-to-anonymous HIA phase transfer

This capsule preserves the actual host execution of the HIA phase-transfer
entry, its six compiled incorrect variants, the complete frozen inputs and
the independent saved replay.

| Observation | Executed result |
| --- | --- |
| Production native calls | 702 |
| Successful transfers | 8 |
| Refused repeat calls on the same mappings | 8 |
| Other refused production calls | 686 |
| Incorrect HIA controls detected semantically | 6 of 6 |
| Complete before/after bytes checked by saved replay | 108,573,708 |
| Accessible mapping bytes and canaries checked | 59,981,824 |
| New calls made by saved replay | 0 |
| Guest boots | 0 |

The source SHA-256 is `df0f272cda2866347ffbbdf8480543d15ee2af5d001c90329c8473dd3858fd3d`.
The production object SHA-256 is `cd90f3dd861e6be73e4926d23926c2fe871090ec61b5e55c3e9cdb1cd050fbc5`.
The raw capsule contains **174 files**, **7,914,571 uncompressed bytes**.
Its size is **1,349,562 bytes**, SHA-256
`ce333b6c845038ffd62d4543670d68f007a9f0098b06bca1d086896abff3fa20`.

The source and ABI are in `src/disk_init_bitmap_anon_handoff_v1.hepta` and
`compatibility/disk-init-bitmap-anon-handoff-v1.json`.
See `docs/native-disk-init-bitmap-anon-handoff-v1.md` for the exact phase and
preserved-state contract.

Run `python3 -I -S -B verify_capsule.py` from this directory to check every
archive member, size, mode and digest. That command performs integrity
verification only. It does not extract files, load the HIA subject or claim a
new semantic execution.

The original native report and every artifact it names are under `native/`
inside the archive. The independent replay receipt is `replay/report.json`.
Absolute paths within those raw reports identify the original ai395 execution
directories and were preserved unchanged. Reproduce fresh execution using
`make -f tools/disk_init_bitmap_anon_handoff_v1.mk test-bitmap-anon-handoff`
from the repository root with fresh output paths.

The host fixtures supply cold-owner results explicitly. Real cold boot,
anonymous VM integration, the final guest stack and default-runtime adoption
are separate gates. Full Linux acceptance remains HOLD.
